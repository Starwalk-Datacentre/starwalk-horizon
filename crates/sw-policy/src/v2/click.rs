//! The decision on a click, C2 9.3, with its limits (9.4) and the lock (9.6).
//!
//! A click is not signed. Horizon says it, so a taken Horizon can say any. That is why nothing here reads more of it
//! than a verb and a name, and why every check is about what this server knows itself.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use sw_docs::v2::appstate::{self, AppState, Open};
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::nodestate::{self, NodeState};
use sw_docs::v2::policy::{Click as Allowed, Policy};
use sw_docs::v2::{Action, Step, Used};
use sw_sig::sha256;

use super::state::remembered;
use crate::Code;

/// The oldest a click may be.
pub const OLDEST: u64 = 120;

/// The furthest that a click may be ahead of the server's clock.
pub const AHEAD: u64 = 60;

/// The most clicks for one app in ten minutes.
pub const APP_TEN_MINUTES: usize = 10;

/// The most clicks for one app in 24 hours.
pub const APP_DAY: usize = appstate::MAX_CLICKED;

/// The most clicks for a server in a minute.
pub const SERVER_MINUTE: usize = 30;

/// The most clicks for a server in a day.
pub const SERVER_DAY: u32 = 2000;

/// The most actions at once (C10 5 rule 3).
pub const AT_ONCE: usize = 4;

/// The most copies that people asked for (C2 3.11).
pub const ASKED_COPIES: usize = 5;

const DAY: u64 = 86_400;

/// What the approval in force says, as far as a click asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InForce {
    /// It fits the rules of today.
    pub fits: bool,
    /// It says `updates = touch`.
    pub updates_by_touch: bool,
    /// It says `updates = self`.
    pub updates_by_itself: bool,
    /// The app has `server-docker` or `server-network`.
    pub server_access: bool,
}

/// What the server sees of an app at this moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Look {
    /// Whether it runs. `None` when nobody looked yet. It must be looked at again when an action ends.
    pub up: Option<bool>,
    /// Whether a version is ready.
    pub ready: bool,
    /// The filter between the apps and the server is not in place (C9 9.4).
    pub no_filter: bool,
    /// The approval in force. `None` for an app of 0.1.0, and when its text cannot be used.
    pub in_force: Option<InForce>,
}

/// The times of the clicks of the last minute that came as far as check 6. They are kept in memory only: what a
/// restart of the helper forgets here is still held by the number for the day.
#[derive(Clone, Debug, Default)]
pub struct Minute(VecDeque<u64>);

impl Minute {
    /// Whether there is room for one more, which is then counted.
    fn take(&mut self, now: u64) -> bool {
        self.0.retain(|&at| at <= now && now - at < 60);
        let room = self.0.len() < SERVER_MINUTE;
        if room {
            self.0.push_back(now);
        }
        room
    }
}

/// What the decision needs of the server.
#[derive(Clone, Copy)]
pub struct Server<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its rules. A policy of version 1 has no clicks (C3 3.5).
    pub policy: Option<&'a Policy>,
    /// What it keeps about itself.
    pub state: &'a NodeState,
    /// What it keeps about its apps, by name.
    pub apps: &'a BTreeMap<String, AppState>,
    /// The apps whose file is damaged (C10 6.4).
    pub damaged: &'a BTreeSet<String>,
    /// The apps for which an action runs.
    pub running: &'a BTreeSet<String>,
    /// The number of the newest receipt.
    pub newest: u32,
    /// How an app is at this moment.
    pub look: &'a dyn Fn(&str) -> Look,
}

impl fmt::Debug for Server<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A click that acts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The click.
    pub click: Click,
    /// The SHA-256 of its bytes.
    pub digest: [u8; 32],
    /// The server's state with the click in it. It is saved before anything is done.
    pub state: NodeState,
    /// The app's state with the click in it, saved before too. `None` for `lock`, and for an app with a damaged file.
    pub app: Option<AppState>,
    /// It is done as soon as the states are saved: `lock` and `self-off`. Else a worker starts.
    pub done: bool,
}

/// The decision on a click.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// It acts, and gets a receipt.
    Accepted(Box<Accepted>),
    /// It does not. The answer has the code, the report counts it, and there is no receipt.
    Refused(Code),
}

/// The checks of C2 9.3, in their order.
#[must_use]
pub fn decide(server: &Server<'_>, bytes: &[u8], minute: &mut Minute, now: u64) -> Decision {
    match accept(server, bytes, minute, now) {
        Ok(accepted) => Decision::Accepted(Box::new(accepted)),
        Err(code) => Decision::Refused(code),
    }
}

fn accept(
    server: &Server<'_>,
    bytes: &[u8],
    minute: &mut Minute,
    now: u64,
) -> Result<Accepted, Code> {
    // 1. Size and form.
    let click = Click::parse(bytes)?;
    let digest = sha256(bytes).map_err(|_| Code::Internal)?;

    // 2. This server, and the time.
    deny(click.node != server.name, Code::WrongNode)?;
    let until = click.created.saturating_add(OLDEST);
    deny(now > until, Code::Expired)?;
    deny(click.created > now.saturating_add(AHEAD), Code::NotYet)?;

    // 3. The id was not used. Ids of apps are looked at too, so that no id ever stands for two things.
    let mut state = server.state.clone();
    state.used.retain(|used| remembered(used, now));
    let is_used = |used: &[Used]| used.iter().any(|used| used.id == click.id);
    let by_app = server.apps.values().any(|app| is_used(&app.used));
    deny(by_app || is_used(&state.used), Code::Replayed)?;

    // Its id is remembered, sorted. Without room it is `busy`, but for the two that may come twice (C10 6.1).
    let room = state.used.len() < nodestate::MAX_USED;
    if room {
        let used = Used {
            id: click.id.clone(),
            until,
        };
        let at = state.used.partition_point(|other| other.id < used.id);
        state.used.insert(at, used);
    }

    // 4. `lock` and `self-off` act now.
    let name = match &click.target {
        Target::Server => {
            lock(&mut state, now)?;
            return Ok(Accepted {
                click,
                digest,
                state,
                app: None,
                done: true,
            });
        }
        Target::App(name) => Some(name.clone()),
        Target::Docker(_) => None,
    };
    let known = name
        .as_ref()
        .and_then(|name| server.apps.get(name))
        .filter(|app| is_here(app));
    let damaged = name
        .as_ref()
        .is_some_and(|name| server.damaged.contains(name));
    if click.verb == Action::SelfOff {
        deny(damaged, Code::PolicyDenied)?;
        let mut app = known.ok_or(Code::UnknownApp)?.clone();
        // An app of 0.1.0 has no updates by themselves.
        deny(app.self_off || app.form == 1, Code::NothingToDo)?;
        app.self_off = true;
        return Ok(Accepted {
            click,
            digest,
            state,
            app: Some(app),
            done: true,
        });
    }

    // 5. The server is not locked.
    deny(state.locked.is_some(), Code::Locked)?;

    // 6. Not too many. `stop` is not counted, because it only takes away.
    let counts = click.verb != Action::Stop;
    let today = u32::try_from(now / DAY).unwrap_or(u32::MAX);
    let so_far = match state.clicks {
        Some((day, number)) if day == today => number,
        _ => 0,
    };
    let clicked = known.map(|app| recent(&app.clicked, now));
    if counts {
        deny(!minute.take(now) || so_far >= SERVER_DAY, Code::Rate)?;
        if let Some(clicked) = &clicked {
            let ten = clicked.iter().filter(|&&at| now.saturating_sub(at) < 600);
            deny(ten.count() >= APP_TEN_MINUTES, Code::Rate)?;
            deny(clicked.len() >= APP_DAY, Code::Rate)?;
        }
        state.clicks = Some((today, so_far.saturating_add(1)));
    }

    // 7. The app is there. A container in Docker is not known here yet.
    let name = name.ok_or(Code::UnknownApp)?;
    let mut app = match (known, damaged) {
        (Some(app), _) => app.clone(),
        // No approval in force is known for it, and no environment. It can only be stopped (C10 6.4).
        (None, true) => {
            deny(click.verb != Action::Stop, Code::PolicyDenied)?;
            let look = (server.look)(&name);
            deny(look.up == Some(false), Code::NothingToDo)?;
            not_busy(server, &name, None, room)?;
            return Ok(Accepted {
                click,
                digest,
                state,
                app: None,
                done: false,
            });
        }
        (None, false) => return Err(Code::UnknownApp),
    };
    let look = (server.look)(&name);

    // 8. The environment's clicks have the verb.
    let verb = verb_of(click.verb).ok_or(Code::ClickDenied)?;
    let environment = server
        .policy
        .and_then(|policy| policy.environment(&app.environment));
    let allowed = environment.is_some_and(|environment| environment.clicks.contains(&verb));
    let by_touch = look
        .in_force
        .is_some_and(|approval| approval.updates_by_touch || approval.server_access);
    deny(
        !allowed || (verb == Allowed::Update && by_touch),
        Code::ClickDenied,
    )?;

    // 9. The approval in force still fits. One that cannot be read fits nothing.
    let asked = app.form != 1 && !matches!(verb, Allowed::Stop | Allowed::Backup);
    let fits = look.in_force.is_some_and(|approval| approval.fits);
    deny(asked && !fits, Code::PolicyDenied)?;

    // 10. Nothing else runs for the app. Before the next check: what an app is while it starts is not what it will be.
    deny(at_work(server, &name, Some(&app)), Code::Busy)?;

    // 11. There is something to do.
    something_to_do(verb, &app, &look, now)?;

    // 12. There is room on the server.
    not_busy(server, &name, Some(&app), room)?;

    if counts {
        let mut clicked = clicked.unwrap_or_default();
        // No two are equal in the file, so a second one in the same second is written one later.
        let at = clicked.last().map_or(now, |last| now.max(last + 1));
        clicked.push(at);
        app.clicked = clicked;
    }
    app.open = Some(Open {
        id: Some(click.id.clone()),
        digest,
        action: click.verb,
        step: first_step(verb),
        rseq: server.newest,
        copy: None,
    });
    Ok(Accepted {
        click,
        digest,
        state,
        app: Some(app),
        done: false,
    })
}

pub(super) fn deny(wrong: bool, code: Code) -> Result<(), Code> {
    if wrong { Err(code) } else { Ok(()) }
}

/// The times that still count. One from far ahead was written with a wrong clock, and counts no more.
fn recent(clicked: &[u64], now: u64) -> Vec<u64> {
    let counts = |&at: &u64| at <= now.saturating_add(AHEAD) && now.saturating_sub(at) < DAY;
    clicked.iter().copied().filter(counts).collect()
}

fn verb_of(verb: Action) -> Option<Allowed> {
    Some(match verb {
        Action::Backup => Allowed::Backup,
        Action::Restart => Allowed::Restart,
        Action::Start => Allowed::Start,
        Action::Stop => Allowed::Stop,
        Action::Undo => Allowed::Undo,
        Action::Update => Allowed::Update,
        _ => return None,
    })
}

fn first_step(verb: Allowed) -> Step {
    match verb {
        Allowed::Update => Step::Fetch,
        Allowed::Backup | Allowed::Undo => Step::Copy,
        Allowed::Restart | Allowed::Start | Allowed::Stop => Step::Start,
    }
}

pub(super) fn something_to_do(
    verb: Allowed,
    app: &AppState,
    look: &Look,
    now: u64,
) -> Result<(), Code> {
    let starts = matches!(
        verb,
        Allowed::Start | Allowed::Restart | Allowed::Update | Allowed::Undo
    );
    // An app of 0.1.0 goes on as it did before there was a filter.
    deny(starts && app.form != 1 && look.no_filter, Code::NoFilter)?;
    match verb {
        Allowed::Start => deny(!app.stopped && look.up == Some(true), Code::NothingToDo),
        Allowed::Stop => deny(app.stopped && look.up != Some(true), Code::NothingToDo),
        // Else `restart` would start an app where only `start` may.
        Allowed::Restart => deny(app.stopped, Code::NothingToDo),
        Allowed::Update => deny(app.form == 1 || !look.ready, Code::NothingReady),
        Allowed::Undo => deny(
            app.undo_until.is_none_or(|until| now > until),
            Code::NothingToUndo,
        ),
        Allowed::Backup => {
            // 0.1.0 knew no data.
            deny(app.form == 1, Code::NothingToDo)?;
            let asked = |copy: &&sw_docs::v2::DataCopy| copy.why == sw_docs::v2::CopyReason::Backup;
            let copies = app.copies.iter().filter(asked).count();
            deny(
                copies >= ASKED_COPIES || app.copies.len() >= appstate::MAX_COPIES,
                Code::CopiesFull,
            )
        }
    }
}

fn not_busy(
    server: &Server<'_>,
    name: &str,
    app: Option<&AppState>,
    room: bool,
) -> Result<(), Code> {
    let full = server.running.len() >= AT_ONCE;
    deny(at_work(server, name, app) || full || !room, Code::Busy)
}

/// Whether an action runs for this app.
pub(super) fn at_work(server: &Server<'_>, name: &str, app: Option<&AppState>) -> bool {
    app.is_some_and(|app| app.open.is_some()) || server.running.contains(name)
}

/// Whether an app is there for a click (C2 9.3, check 7). One whose first deploy failed has its name and nothing that
/// could start or stop.
fn is_here(app: &AppState) -> bool {
    app.removed.is_none() && (!app.runs.is_empty() || app.open.is_some())
}

/// What root starts, stops or restarts on the server itself (C10 4.6): without the clicks of the environment, their
/// limits and the lock. What nobody can do to the app at this moment is still refused.
///
/// # Errors
/// `unknown_app`, `policy_denied`, `no_filter`, `nothing_to_do` and `busy`.
pub fn by_root(server: &Server<'_>, name: &str, verb: Action) -> Result<(), Code> {
    let verb = verb_of(verb).ok_or(Code::BadFormat)?;
    let known = server.apps.get(name).filter(|app| is_here(app));
    let look = (server.look)(name);
    deny(at_work(server, name, known), Code::Busy)?;
    match known {
        Some(app) => something_to_do(verb, app, &look, 0)?,
        None => {
            deny(!server.damaged.contains(name), Code::UnknownApp)?;
            deny(verb != Allowed::Stop, Code::PolicyDenied)?;
            deny(look.up == Some(false), Code::NothingToDo)?;
        }
    }
    not_busy(server, name, known, true)
}

/// Whether an app takes a ready version by itself now (C2 9.5). A lock does not end it, because it does not come from
/// Horizon. That the environment's clicks have `update`, and that the app has no access that gives away the server, are
/// a part of what fits the rules.
///
/// # Errors
/// `unknown_app`, `click_denied` when it does not take versions by itself or somebody ended that, `policy_denied` when
/// its approval does not fit the rules of today, `no_filter`, `nothing_ready` and `busy`.
pub fn by_itself(server: &Server<'_>, name: &str) -> Result<(), Code> {
    let known = server.apps.get(name).filter(|app| is_here(app));
    let app = known.ok_or(Code::UnknownApp)?;
    let look = (server.look)(name);
    let approval = look.in_force.ok_or(Code::PolicyDenied)?;
    deny(
        app.self_off || !approval.updates_by_itself,
        Code::ClickDenied,
    )?;
    deny(!approval.fits, Code::PolicyDenied)?;
    something_to_do(Allowed::Update, app, &look, 0)?;
    not_busy(server, name, known, true)
}

/// From now on the server takes no click (C2 9.6). Root's own command does the same.
///
/// # Errors
/// `nothing_to_do` when it is locked. The time stays, or an `unlock` on its way would be worth nothing.
pub fn lock(state: &mut NodeState, now: u64) -> Result<(), Code> {
    deny(state.locked.is_some(), Code::NothingToDo)?;
    state.locked = Some(now);
    Ok(())
}

/// Ends the lock: root's own command, or an approval that names the time of this very lock.
///
/// # Errors
/// `nothing_to_do` when it is not locked, or when the lock that was named is another one.
pub fn unlock(state: &mut NodeState, named: Option<u64>) -> Result<(), Code> {
    let since = state.locked.ok_or(Code::NothingToDo)?;
    deny(named.is_some_and(|named| named != since), Code::NothingToDo)?;
    state.locked = None;
    Ok(())
}

/// Clears the open record after the receipt, and writes down whether somebody stopped the app.
pub fn ended(app: &mut AppState, applied: bool) {
    let Some(open) = app.open.take() else {
        return;
    };
    match open.action {
        Action::Stop if applied => app.stopped = true,
        Action::Start if applied => app.stopped = false,
        _ => {}
    }
}
