//! The daily buttons of the pages (docs/ui-plan.md section 5). A press sends a click to the server, exactly as `sw` does,
//! and the page says what the server answered. Until the server's receipt and the report after it are in, the app is
//! shown as being started or stopped, because the last report still says how it was before.

use std::collections::VecDeque;

use sw_api::Fail;
use sw_docs::v2::Action;
use sw_docs::v2::click::{Ask, Click, Target};
use sw_docs::v2::wire::{Lines, Read, ReadKind};
use sw_frame::{Frame, Kind};
use sw_horizon::form::Form;
use sw_horizon::outbox::{self, Asks};
use sw_store::View;
use sw_ui::page::Told;
use sw_ui::press::Act;

use crate::api::clicks::send;
use crate::http::{Reply, bad_request, redirect};
use crate::members::Ctx;
use crate::seen;
use crate::state::{App, lock};
use crate::views::{self, apps, events};

/// The most presses and results that are held at once. The oldest goes first.
const MOST: usize = 500;
/// After this long nobody waits for the end of an action any more. Its receipt still comes.
const WAITED: u64 = 300;
/// A result stays this long after its first page, because the page is loaded again while something is being done. One
/// that no page has shown is forgotten after the second time.
const SHOWN: u64 = 9;
const TOLD: u64 = 120;

/// A press that a server took and that has not ended as far as Horizon knows.
#[derive(Clone, Debug)]
pub(crate) struct Waiting {
    pub node: String,
    /// `None` for the server itself.
    pub app: Option<String>,
    pub verb: Action,
    id: String,
    since: u64,
    /// The session of the page it was pressed on, to say how it ended. `None` when it came from `sw`.
    session: Option<[u8; 32]>,
    /// The server's receipt.
    ended: Option<seen::Receipt>,
}

/// What the pages remember of clicks, their own and those of `sw`. It is in memory only: after a restart the next report says how things are.
#[derive(Debug, Default)]
pub(crate) struct Pressed {
    waiting: VecDeque<Waiting>,
    /// The last result of a session, and until when it is shown.
    told: VecDeque<([u8; 32], u64, Told)>,
}

impl Pressed {
    /// A server took a click.
    pub(crate) fn taken(&mut self, click: &Click, session: Option<[u8; 32]>) {
        let app = match &click.target {
            Target::App(name) => Some(name.clone()),
            Target::Server => None,
            // The pages do not show the containers of Docker yet.
            Target::Docker(_) => return,
        };
        if self.waiting.len() >= MOST {
            self.waiting.pop_front();
        }
        self.waiting.push_back(Waiting {
            node: click.node.clone(),
            app,
            verb: click.verb,
            id: click.id.clone(),
            since: click.created,
            session,
            ended: None,
        });
    }

    fn tell(&mut self, session: [u8; 32], now: u64, told: Told) {
        self.told.retain(|(held, _, _)| *held != session);
        if self.told.len() >= MOST {
            self.told.pop_front();
        }
        self.told
            .push_back((session, now.saturating_add(TOLD), told));
    }

    /// The result to show to this session.
    pub(crate) fn show(&mut self, session: &[u8; 32], now: u64) -> Option<Told> {
        self.told.retain(|(_, until, _)| now < *until);
        let (_, until, held) = self.told.iter_mut().find(|(held, _, _)| held == session)?;
        let told = held.clone();
        if !held.again {
            held.again = true;
            *until = now.saturating_add(SHOWN);
        }
        Some(told)
    }
}

/// The receipt of a click, if it is in.
fn receipt_of(view: &View, waiting: &Waiting) -> Result<Option<seen::Receipt>, sw_store::Error> {
    let held = match &waiting.app {
        Some(app) => view.app_receipts(&waiting.node, app, 20)?,
        None => view.recent_receipts(50)?,
    };
    Ok(held
        .iter()
        .filter(|held| held.node == waiting.node)
        .filter_map(|held| seen::receipt(&held.document))
        .find(|receipt| receipt.reference.as_deref() == Some(&waiting.id)))
}

/// Asks a server for a report now, so that the page does not say for half a minute how things were.
fn ask_report(app: &App, node: &str) {
    let asked = || {
        let read = Read {
            id: sw_sig::new_id().ok()?,
            kind: ReadKind::Report,
            app: None,
            container: None,
            docker: Vec::new(),
            image: None,
            lines: Lines::default(),
        };
        let frame = Frame::new(Kind::Read.byte(), vec![read.to_bytes().ok()?]);
        Some((read.id, frame.to_bytes().ok()?))
    };
    // It only makes the page right sooner. The next report comes by itself.
    if let Some((id, frame)) = asked()
        && let Err(why) = outbox::queue(&app.layout, node, &id, Asks::Read, &frame, app.now())
    {
        (app.log)(&format!("the outbox: {why}"));
    }
}

/// What still goes on, after what has ended was taken out.
pub(crate) fn waiting(
    app: &App,
    view: Option<&View>,
    nodes: &[views::Node],
) -> Result<Vec<Waiting>, sw_store::Error> {
    let now = app.now();
    let mut pressed = lock(&app.pressed);
    pressed
        .waiting
        .retain(|w| now < w.since.saturating_add(WAITED));
    let mut ask = Vec::new();
    if let Some(view) = view {
        for waiting in pressed.waiting.iter_mut().filter(|w| w.ended.is_none()) {
            waiting.ended = receipt_of(view, waiting)?;
            if waiting.ended.is_some() && !ask.contains(&waiting.node) {
                ask.push(waiting.node.clone());
            }
        }
    }
    // A report that knows the receipt was made after it, and has the new state. The times do not say so, for both can be
    // of the same second.
    let shown = |w: &Waiting| {
        let report = nodes
            .iter()
            .find(|n| n.name == w.node)
            .and_then(|n| n.report.as_ref());
        matches!((&w.ended, report), (Some(ended), Some(report)) if report.newest >= ended.at)
    };
    ask.retain(|node| {
        pressed
            .waiting
            .iter()
            .any(|w| w.node == *node && w.ended.is_some() && !shown(w))
    });
    let (over, left): (Vec<Waiting>, Vec<Waiting>) = pressed.waiting.drain(..).partition(shown);
    pressed.waiting.extend(left.iter().cloned());
    // A lock was done at once, and the page said so.
    for w in &over {
        if let (Some(app), Some(end), Some(session)) = (&w.app, &w.ended, w.session) {
            let (good, words) = events::outcome(w.verb, app, &w.node, end);
            let told = Told {
                good,
                words,
                again: false,
            };
            pressed.tell(session, now, told);
        }
    }
    drop(pressed);
    for node in ask {
        ask_report(app, &node);
    }
    Ok(left)
}

/// Why the server did not take the click, for each code of C2 9.3 that these verbs meet.
fn refused(verb: Action, node: &str, app: &str, code: &str) -> String {
    match (code, verb) {
        ("locked", _) => format!("{node} is locked, so it takes no action from Horizon."),
        ("rate", _) => format!(
            "Too many actions. {node} takes 10 for an app in ten minutes and 60 a day. Try again later."
        ),
        ("unknown_app", _) => format!("There is no app {app} on {node}."),
        ("click_denied", _) => format!(
            "The policy of {node} does not allow Horizon to {} {app}. Root can change it on the server.",
            verb.as_str()
        ),
        ("policy_denied", _) => {
            format!("{app} no longer fits the policy of {node}. It can only be stopped.")
        }
        ("nothing_to_do", Action::Start) => format!("{app} is running already."),
        ("nothing_to_do", Action::Stop) => format!("{app} is stopped already."),
        ("nothing_to_do", Action::Restart) => format!("{app} is stopped. Start it instead."),
        ("nothing_to_do", _) => format!("{node} is locked already."),
        ("busy", _) => format!("{node} is busy with something else. Try again in a moment."),
        ("expired" | "not_yet", _) => format!(
            "The clocks of {node} and Horizon are more than a minute apart. Correct them and try again."
        ),
        _ => format!("{node} refused it ({code})."),
    }
}

/// What the page says after a press, and whether the server took it.
fn result(verb: Action, node: &str, app: &str, said: Result<Option<String>, Fail>) -> Told {
    let (good, words) = match said {
        Ok(None) => (
            true,
            match verb {
                Action::Start => format!("Starting {app} on {node}."),
                Action::Stop => {
                    format!("Stopping {app} on {node}. It stays stopped until you start it.")
                }
                Action::Restart => format!("Restarting {app} on {node}."),
                _ => format!("{node} is locked. Its apps keep running."),
            },
        ),
        Ok(Some(code)) => (false, refused(verb, node, app, &code)),
        Err(why) => (
            false,
            match why {
                Fail::NotFound => format!("There is no server {node}."),
                Fail::NodeOffline => format!("{node} is offline, so nothing was sent."),
                Fail::BadVersion => {
                    format!(
                        "{node} has an outdated agent, which takes no actions. Update it first."
                    )
                }
                Fail::Timeout => format!(
                    "{node} did not answer in time. It may still have done it, so look before you try again."
                ),
                Fail::Busy => {
                    format!("Too much is waiting for {node}. Try again in a moment.")
                }
                _ => format!("{node} could not do that because of an internal error."),
            },
        ),
    };
    Told {
        good,
        words,
        again: false,
    }
}

/// The page that a press came from. Only pages of ours, whatever the form says.
fn back(form: &Form, otherwise: &str) -> String {
    match form.get("back") {
        "overview" => "/".to_owned(),
        "servers" => "/servers".to_owned(),
        "apps" => "/apps".to_owned(),
        list => list
            .strip_prefix("apps?")
            .map(|query| apps::Filter::of(query).address())
            .unwrap_or_else(|| otherwise.to_owned()),
    }
}

/// Keeps a result for the next page of this session.
pub(crate) fn tell(ctx: &Ctx<'_>, told: Told) {
    lock(&ctx.app.pressed).tell(ctx.signed.token, ctx.app.now(), told);
}

async fn press(ctx: &Ctx<'_>, node: &str, app: Option<&str>, verb: Action, to: &str) -> Reply {
    let state = ctx.app;
    let ask = Ask {
        verb,
        target: app.map_or(Target::Server, |app| Target::App(app.to_owned())),
    };
    let session = ctx.signed.token;
    let said = send(state, &ctx.client.person, node, ask, Some(session)).await;
    let told = result(
        verb,
        node,
        app.unwrap_or_default(),
        said.as_ref()
            .map(|said| said.refused.clone())
            .map_err(|why| *why),
    );
    lock(&state.pressed).tell(session, state.now(), told);
    redirect(to)
}

/// `POST /apps/{node}/{app}`: start, stop or restart.
pub(crate) async fn app(ctx: &Ctx<'_>, node: &str, name: &str, form: &Form) -> Reply {
    if let Err(reply) = ctx.writer() {
        return reply;
    }
    if let Err(reply) = crate::apps::known(ctx, node, name) {
        return reply;
    }
    let verb = form.get("verb");
    let verb = [
        (Act::Start, Action::Start),
        (Act::Stop, Action::Stop),
        (Act::Restart, Action::Restart),
    ]
    .into_iter()
    .find(|(act, _)| act.verb() == verb);
    let Some((_, verb)) = verb else {
        return bad_request();
    };
    let to = back(form, &format!("/apps/{node}/{name}"));
    press(ctx, node, Some(name), verb, &to).await
}

/// `POST /servers/{name}`: lock.
pub(crate) async fn server(ctx: &Ctx<'_>, name: &str, form: &Form) -> Reply {
    if let Err(reply) = ctx.writer() {
        return reply;
    }
    if sw_text::Scalar::Name.parse(name).is_err() {
        return ctx.missing();
    }
    if form.get("verb") != Act::Lock.verb() {
        return bad_request();
    }
    let to = back(form, &format!("/servers/{name}"));
    press(ctx, name, None, Action::Lock, &to).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        Action, Click, Fail, Form, MOST, Pressed, SHOWN, TOLD, Target, Told, back, result,
    };

    #[test]
    fn a_form_leads_only_to_our_pages() {
        let go = |to: &str| {
            let form = Form::parse(format!("back={to}").as_bytes()).unwrap();
            back(&form, "/apps/app-1/shop")
        };
        assert_eq!(go("overview"), "/");
        assert_eq!(go("apps%3Fshow%3Dattention"), "/apps?show=attention");
        for strange in ["https%3A%2F%2Fexample.com", "%2F%2Fexample.com", "", "app"] {
            assert_eq!(go(strange), "/apps/app-1/shop", "{strange}");
        }
        assert_eq!(go("apps%3Fshow%3D%2F%2Fexample.com"), "/apps");
    }

    #[test]
    fn a_result_is_shown_to_its_session_for_a_moment() {
        let told = |n: usize| Told {
            good: true,
            words: n.to_string(),
            again: false,
        };
        let mut pressed = Pressed::default();
        pressed.tell([1; 32], 10, told(1));
        pressed.tell([1; 32], 11, told(2));
        assert_eq!(pressed.show(&[2; 32], 12), None);
        assert_eq!(pressed.show(&[1; 32], 12), Some(told(2)));
        // The page that is loaded again says it again, and knows that it does.
        assert!(pressed.show(&[1; 32], 12 + SHOWN - 1).unwrap().again);
        assert_eq!(pressed.show(&[1; 32], 12 + SHOWN), None);
        pressed.tell([1; 32], 20, told(3));
        assert_eq!(pressed.show(&[1; 32], 20 + TOLD), None);
        for n in 0..MOST + 5 {
            let mut session = [0; 32];
            session[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
            pressed.tell(session, 30, told(n));
        }
        assert_eq!(pressed.told.len(), MOST);
    }

    /// A click of `sw` is waited for as one of a page, so that the pages show it and ask for a report after it.
    #[test]
    fn a_click_of_sw_is_waited_for_too() {
        let click = |target| Click {
            id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
            node: "app-1".to_owned(),
            created: 100,
            verb: Action::Stop,
            target,
            by: "admin-ops".to_owned(),
        };
        let mut pressed = Pressed::default();
        pressed.taken(&click(Target::App("shop".to_owned())), None);
        pressed.taken(&click(Target::Server), Some([1; 32]));
        pressed.taken(&click(Target::Docker([7; 32])), None);
        let held: Vec<_> = pressed
            .waiting
            .iter()
            .map(|w| (w.app.as_deref(), w.since, w.session))
            .collect();
        assert_eq!(
            held,
            [(Some("shop"), 100, None), (None, 100, Some([1; 32]))]
        );
        for _ in 0..MOST {
            pressed.taken(&click(Target::Server), None);
        }
        assert_eq!(pressed.waiting.len(), MOST);
    }

    #[test]
    fn every_answer_has_words() {
        for verb in [Action::Start, Action::Stop, Action::Restart, Action::Lock] {
            assert!(result(verb, "app-1", "shop", Ok(None)).good);
            for code in ["locked", "rate", "nothing_to_do", "busy", "something_new"] {
                let told = result(verb, "app-1", "shop", Ok(Some(code.to_owned())));
                assert!(!told.good && !told.words.contains("  "), "{}", told.words);
            }
            for why in [
                Fail::NodeOffline,
                Fail::BadVersion,
                Fail::Timeout,
                Fail::Internal,
            ] {
                assert!(!result(verb, "app-1", "shop", Err(why)).good);
            }
        }
    }
}
