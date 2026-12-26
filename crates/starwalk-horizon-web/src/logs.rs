//! The log of an app on a page. Only an Admin and an Operator read logs, since an app can print a secret into them
//! (C6 7). The page is kept open while the server is asked, and with Live it goes on: Horizon asks for what is new every
//! 3 seconds and adds it at the end (docs/ui-plan.md 11.1).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Bytes;
use sw_api::{Fail, MOST_LINES};
use sw_docs::v2::wire::{self, Read, ReadKind};
use sw_horizon::form::Form;
use sw_store::Role;
use sw_ui::page::Told;
use tokio::sync::mpsc::Sender;
use tokio::time::Instant;

use crate::api::journal;
use crate::apps;
use crate::door::Client;
use crate::http::{Reply, attachment, redirect};
use crate::members::Ctx;
use crate::pressed;
use crate::seen::{self, Line, Lines};
use crate::session;
use crate::state::{App, lock};
use crate::views::logs::{self as view, Asked, MARKS, PARTS, Plan};
use crate::views::scene::Scene;

/// How often a page that follows asks. A server is asked at most every 2 seconds, so two pages can follow one server.
const EVERY: Duration = Duration::from_secs(3);
/// How long a page waits for its turn to ask a server, and how often it tries.
const PATIENCE: Duration = Duration::from_secs(10);
const AGAIN: Duration = Duration::from_millis(400);
/// A line can come a little later than a newer one of another container. So this far back is asked for again.
const OVERLAP: u64 = 2;
/// The most lines that one page adds before it goes on as a fresh one.
const MOST_ADDED: usize = 5000;
/// A browser that takes nothing for this long is gone.
const TAKES: Duration = Duration::from_secs(30);

/// What is asked of which server, for whom.
struct Reader {
    app: Arc<App>,
    client: Client,
    token: [u8; 32],
    node: String,
    name: String,
    asked: Asked,
    plan: Plan,
}

/// One of the pages that a person can keep open. It is given back when this goes.
struct Open {
    app: Arc<App>,
    person: String,
}

impl Open {
    fn take(app: &Arc<App>, person: &str) -> Option<Open> {
        lock(&app.limits).page_opened(person).then(|| Open {
            app: app.clone(),
            person: person.to_owned(),
        })
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        lock(&self.app.limits).page_ended(&self.person);
    }
}

/// The lines that a page has from the time that is asked for again, so that none comes twice.
struct Shown {
    /// The second of the newest line, or when the page began.
    newest: u64,
    /// Older ones than this were left out on purpose.
    floor: Option<(u64, u16)>,
    held: HashMap<Line, u32>,
}

impl Shown {
    fn new(first: &Lines, now: u64) -> Shown {
        let mut shown = Shown {
            newest: now,
            floor: None,
            held: HashMap::new(),
        };
        if let Some(last) = first.list.last().and_then(|line| line.moment) {
            shown.newest = last.0;
            shown.floor = first
                .more
                .then(|| first.list.first().and_then(|line| line.moment))
                .flatten();
        }
        for line in &first.list {
            shown.keep(line);
        }
        shown
    }

    fn since(&self) -> u64 {
        self.newest.saturating_sub(OVERLAP)
    }

    fn keep(&mut self, line: &Line) {
        if line
            .moment
            .is_some_and(|(second, _)| second >= self.since())
        {
            *self.held.entry(line.clone()).or_default() += 1;
        }
    }

    /// The lines of an answer that the page does not have. Two that are the same in everything are two.
    fn fresh(&mut self, list: Vec<Line>) -> Vec<Line> {
        let mut met: HashMap<Line, u32> = HashMap::new();
        let mut fresh = Vec::new();
        for line in list {
            let count = met.entry(line.clone()).or_default();
            *count += 1;
            let old = self.held.get(&line).copied().unwrap_or(0) >= *count;
            if !old && self.floor.is_none_or(|floor| line.moment >= Some(floor)) {
                fresh.push(line);
            }
        }
        if let Some((second, _)) = fresh.iter().filter_map(|line| line.moment).max() {
            self.newest = self.newest.max(second);
        }
        for line in &fresh {
            self.keep(line);
        }
        let since = self.since();
        self.held
            .retain(|line, _| line.moment.is_some_and(|(second, _)| second >= since));
        fresh
    }
}

impl Reader {
    /// The question: the newest lines of the page's view, from `since` on.
    fn question(&self, since: u64, first: bool) -> wire::Lines {
        let simple = wire::Lines {
            lines: Some(MOST_LINES),
            since: Some(since),
            ..wire::Lines::default()
        };
        if self.plan.outdated {
            return simple;
        }
        let find = &self.asked.find;
        let counts = first && self.asked.before.is_none();
        let marks = counts || self.asked.only;
        wire::Lines {
            before: self.asked.before,
            find: (!find.is_empty()).then(|| find.clone()),
            marks: if marks {
                MARKS.map(str::to_owned).to_vec()
            } else {
                Vec::new()
            },
            marked: self.asked.only,
            slots: counts.then_some(PARTS),
            ..simple
        }
    }

    /// Asks the server. While it answers somebody else, this waits for its turn.
    async fn ask(&self, lines: wire::Lines) -> Result<Lines, Fail> {
        let read = Read {
            id: String::new(),
            kind: ReadKind::Logs,
            app: Some(self.name.clone()),
            container: self.asked.of.clone(),
            docker: Vec::new(),
            image: None,
            lines,
        };
        let until = Instant::now() + PATIENCE;
        loop {
            match journal::fetch(&self.app, &self.node, &read).await {
                Err(Fail::Rate(_)) if Instant::now() < until => tokio::time::sleep(AGAIN).await,
                Ok(held) => {
                    return seen::logs(&held.document, &held.body, &read.lines).ok_or_else(|| {
                        (self.app.log)(&format!(
                            "{} sent logs that do not answer the question",
                            self.node
                        ));
                        Fail::Internal
                    });
                }
                Err(fail) => return Err(fail),
            }
        }
    }

    /// Whether this person may still read: neither cut off, nor in a role that may not, nor signed out.
    fn may(&self) -> May {
        match self.app.door.still(&self.client) {
            Some(client) if writes(client.role) => {
                if session::still(&self.app, &client, &self.token) {
                    May::Yes
                } else {
                    May::SignedOut
                }
            }
            _ => May::No,
        }
    }

    /// Adds to the page. `false` ends it: nobody takes it, or this person may not read any more.
    async fn say(&self, add: &Sender<Bytes>, html: String) -> bool {
        let html = match self.may() {
            May::Yes => html,
            May::No => return false,
            May::SignedOut => {
                let last = view::signed_out().into_string();
                let _ = tokio::time::timeout(TAKES, add.send(Bytes::from(last))).await;
                return false;
            }
        };
        html.is_empty()
            || matches!(
                tokio::time::timeout(TAKES, add.send(Bytes::from(html))).await,
                Ok(Ok(()))
            )
    }

    fn record(&self) {
        (self.app.log)(&format!(
            "the logs of {} on {} were read by {}",
            self.name, self.node, self.client.person
        ));
    }

    fn page(&self) -> String {
        format!("/apps/{}/{}/logs", self.node, self.name)
    }

    /// All that comes after the page's first part.
    async fn run(&self, add: &Sender<Bytes>, end: Bytes) {
        let page = self.page();
        let here = self.asked.address(&page);
        let now = self.app.now();
        let since = now.saturating_sub(self.asked.minutes * 60);
        let found = match self.ask(self.question(since, true)).await {
            Ok(found) => found,
            Err(fail) => {
                let words = said(&fail, &self.node, &self.name);
                if self
                    .say(add, view::problem(&words, &here).into_string())
                    .await
                {
                    let _ = add.send(end).await;
                }
                return;
            }
        };
        self.record();
        let mut day = now / 86_400;
        let mut html = view::first(&found, &self.asked, self.plan, &page, &mut day, now);
        if self.plan.live {
            html.push_str(&view::word(None, &here, self.app.now()).into_string());
        }
        if !self.say(add, html).await {
            return;
        }
        if self.plan.live && !self.follow(add, &found, day, &here).await {
            return;
        }
        let mut last = view::END.as_bytes().to_vec();
        last.extend_from_slice(&end);
        let _ = add.send(Bytes::from(last)).await;
    }

    /// Adds what is new. `true` when the page is to be ended well.
    async fn follow(&self, add: &Sender<Bytes>, first: &Lines, mut day: u64, here: &str) -> bool {
        let until = Instant::now() + self.app.kept_open;
        let mut shown = Shown::new(first, self.app.now());
        let mut added = 0;
        while Instant::now() < until && added < MOST_ADDED {
            tokio::time::sleep(EVERY).await;
            let (now, mut html) = (self.app.now(), String::new());
            let trouble = match self.ask(self.question(shown.since(), false)).await {
                Ok(found) => {
                    let more = found.more;
                    let fresh = shown.fresh(found.list);
                    if more && !fresh.is_empty() {
                        html.push_str(&view::skipped().into_string());
                    }
                    added += fresh.len();
                    html.push_str(
                        &view::list(&fresh, &self.asked.find, self.plan.named, &mut day, now)
                            .into_string(),
                    );
                    None
                }
                // Others read from this server. The next turn may be this page's.
                Err(Fail::Rate(_)) => None,
                Err(fail) => Some(said(&fail, &self.node, &self.name)),
            };
            html.push_str(&view::word(trouble.as_deref(), here, now).into_string());
            if !self.say(add, html).await {
                return false;
            }
        }
        self.say(add, view::again().into_string()).await
    }
}

enum May {
    Yes,
    SignedOut,
    No,
}

fn writes(role: Role) -> bool {
    matches!(role, Role::Admin | Role::Operator)
}

fn said(fail: &Fail, node: &str, name: &str) -> String {
    match fail {
        Fail::NotFound => format!("{node} does not report {name} now"),
        Fail::NodeOffline => format!("{node} is offline"),
        Fail::Rate(_) => format!("Others are reading logs of {node}"),
        Fail::Timeout => format!("{node} did not answer in time"),
        _ => format!("The log of {name} could not be read"),
    }
}

/// `GET /apps/{node}/{app}/logs`.
pub(crate) fn show(ctx: &Ctx<'_>, node: &str, name: &str, query: &Form) -> Reply {
    if let Err(reply) = ctx.writer() {
        return reply;
    }
    let mut asked = Asked::read(query);
    let mut open = None;
    let mut goes = None;
    let mut reply = apps::page(
        ctx,
        node,
        name,
        "/logs",
        apps::MOST_SHOWN,
        |scene, at, _| {
            if asked
                .of
                .as_ref()
                .is_some_and(|of| at.app.containers.iter().all(|c| c.name != *of))
            {
                asked.of = None;
            }
            if at.node.cut || !at.node.reporting(scene.now) {
                return view::logs(scene, at, &asked, None);
            }
            let outdated = at.node.report.as_ref().is_some_and(|r| r.outdated);
            let runs = !matches!(at.app.state.as_str(), "stopped" | "done");
            let wanted = !outdated && asked.before.is_none() && asked.live.unwrap_or(runs);
            if wanted && asked.readable() {
                open = Open::take(ctx.app, &ctx.client.person);
            }
            let plan = Plan {
                outdated,
                named: !outdated && at.app.containers.len() > 1 && asked.of.is_none(),
                live: open.is_some(),
                full: wanted && open.is_none(),
            };
            goes = Some(plan);
            view::logs(scene, at, &asked, Some(plan))
        },
    );
    let Some((plan, (add, end))) = goes.zip(reply.body_mut().open()) else {
        return reply;
    };
    let reader = Reader {
        app: ctx.app.clone(),
        client: ctx.client.clone(),
        token: ctx.signed.token,
        node: node.to_owned(),
        name: name.to_owned(),
        asked,
        plan,
    };
    tokio::spawn(async move {
        // It counts as open until here.
        let _open = open;
        tokio::select! {
            // The browser has gone.
            () = add.closed() => {}
            () = reader.run(&add, end) => {}
        }
    });
    reply
}

/// `GET /apps/{node}/{app}/logs/download`: the lines of a view, at most 1,000, as a file.
pub(crate) async fn download(ctx: &Ctx<'_>, node: &str, name: &str, query: &Form) -> Reply {
    if let Err(reply) = ctx
        .writer()
        .and_then(|()| apps::known(ctx, node, name).map(drop))
    {
        return reply;
    }
    let outdated = match Scene::of(ctx) {
        Ok(scene) => scene
            .nodes
            .iter()
            .filter(|found| found.name == node)
            .any(|found| found.report.as_ref().is_some_and(|r| r.outdated)),
        Err(reply) => return reply,
    };
    let reader = Reader {
        app: ctx.app.clone(),
        client: ctx.client.clone(),
        token: ctx.signed.token,
        node: node.to_owned(),
        name: name.to_owned(),
        asked: Asked::read(query),
        plan: Plan {
            outdated,
            named: false,
            live: false,
            full: false,
        },
    };
    let since = ctx.app.now().saturating_sub(reader.asked.minutes * 60);
    let found = if reader.asked.readable() {
        reader.ask(reader.question(since, false)).await
    } else {
        Err(Fail::BadFormat)
    };
    match found {
        Ok(found) => {
            reader.record();
            attachment(
                &format!("{name}-{node}.log"),
                "text/plain; charset=utf-8",
                Bytes::from(found.text),
            )
        }
        Err(fail) => {
            pressed::tell(
                ctx,
                Told {
                    good: false,
                    words: format!("{}. Nothing was downloaded.", said(&fail, node, name)),
                    again: false,
                },
            );
            redirect(&reader.asked.address(&reader.page()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Line, Lines, Shown};

    fn line(second: u64, thousandths: u16, text: &str) -> Line {
        Line {
            moment: Some((second, thousandths)),
            container: Some("web".to_owned()),
            text: text.to_owned(),
        }
    }

    fn answer(list: Vec<Line>, more: bool) -> Lines {
        Lines {
            list,
            more,
            next: None,
            counted: None,
            slots: Vec::new(),
            text: String::new(),
        }
    }

    #[test]
    fn no_line_comes_twice_and_none_is_lost() {
        let first = answer(
            vec![line(90, 0, "old"), line(100, 5, "a"), line(100, 5, "a")],
            false,
        );
        let mut shown = Shown::new(&first, 200);
        assert_eq!(shown.since(), 98);
        // The same line a third time is a new one, and one of another container can come late.
        let next = vec![
            line(99, 0, "late"),
            line(100, 5, "a"),
            line(100, 5, "a"),
            line(100, 5, "a"),
            line(101, 0, "b"),
        ];
        let fresh = shown.fresh(next.clone());
        assert_eq!(
            fresh,
            [line(99, 0, "late"), line(100, 5, "a"), line(101, 0, "b")]
        );
        assert_eq!(shown.since(), 99);
        assert!(shown.fresh(next).is_empty());
        assert_eq!(shown.fresh(vec![line(300, 0, "c")]).len(), 1);
        assert_eq!(shown.held.len(), 1);
    }

    #[test]
    fn what_was_left_out_does_not_come_after_newer_lines() {
        let mut shown = Shown::new(&answer(vec![line(100, 5, "a")], true), 200);
        assert!(
            shown
                .fresh(vec![line(100, 4, "left out"), line(100, 5, "a")])
                .is_empty()
        );
        // A page without a line begins at its own time.
        assert_eq!(Shown::new(&answer(Vec::new(), false), 200).since(), 198);
    }
}
