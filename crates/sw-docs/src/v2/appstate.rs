//! What a server keeps about one app, contract C10 6.1: `starwalk-appstate`, version 1.
//!
//! The rules that need the policy, the clock or the other files are not here: a port that another app has, when a
//! remembered id is dropped, that the name is the one of the file.

use sw_text::{Document, Field, Fields, Order, Refusal, Schema, Type, Value};

use super::{
    Action, Add, DataCopy, Published, Running, Step, Used, Version, all_differ, only_yes, opt_word,
    ports_hold, rows, shape,
};
use crate::common::{boolean, in_range, opt_digest, put_opt, rule, text, uint};
use crate::nodestate::{LOWEST_PORT, app_user, is_app_user};

/// The most lines, which bounds the keys that have no number of their own.
pub const MAX_LINES: usize = 1024;

/// The most versions that are not taken again.
pub const MAX_NOT_AGAIN: usize = 64;

/// The most copies.
pub const MAX_COPIES: usize = 20;

/// The most times of clicks.
pub const MAX_CLICKED: usize = 60;

/// The most remembered ids of approvals.
pub const MAX_USED: usize = 250;

const FIELDS: [Field<'static>; 25] = [
    Field::required("app", Type::NAME),
    Field::required("environment", Type::NAME),
    Field::required("generation", Type::UINT),
    Field::required("user", Type::NAME),
    Field::required("form", Type::UINT),
    Field::optional("approval", Type::DIGEST),
    Field::optional("removed", Type::TIME),
    Field::optional("data_kept", Type::BOOL),
    Field::required("stopped", Type::BOOL),
    Field::optional("self_off", Type::BOOL),
    Field::optional("undo_until", Type::TIME),
    Field::optional("docker_until", Type::TIME),
    Field::optional("open_id", Type::ID),
    Field::optional("open_digest", Type::DIGEST),
    Field::optional("open_action", Type::NAME),
    Field::optional("open_step", Type::CODE),
    Field::optional("open_rseq", Type::UINT),
    Field::optional("open_copy", Type::TIME),
    Field::optional("port", shape::PORT).repeated(Order::Sorted, MAX_LINES),
    Field::optional("runs", shape::RUNNING).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("before", shape::RUNNING).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("not_again", shape::VERSION).repeated(Order::Sorted, MAX_NOT_AGAIN),
    Field::optional("copy", shape::COPY).repeated(Order::SortedBy(0), MAX_COPIES),
    Field::optional("clicked", Type::TIME).repeated(Order::Sorted, MAX_CLICKED),
    Field::optional("used", shape::USED).repeated(Order::SortedBy(0), MAX_USED),
];

/// The format of an app's state: at most 131072 bytes and 1024 lines.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-appstate", 1, &FIELDS, &[])
    .with_max_bytes(131_072)
    .with_max_lines(MAX_LINES);

/// The write ahead record of an action in flight (C2 5 step 11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    /// The approval or the click. `None` for an update by itself and for root's own command.
    pub id: Option<String>,
    /// The SHA-256 of its bytes, or of the approval in force where there is no id.
    pub digest: [u8; 32],
    /// What it does.
    pub action: Action,
    /// The step it is at.
    pub step: Step,
    /// The number of the newest receipt when it began.
    pub rseq: u32,
    /// The copy that it made.
    pub copy: Option<u64>,
}

/// What a server keeps about one app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppState {
    /// The app.
    pub app: String,
    /// The environment of its first accepted approval.
    pub environment: String,
    /// The highest generation accepted.
    pub generation: u32,
    /// Its system user: `swa-` and the first 16 hex characters of the SHA-256 of its name.
    pub user: String,
    /// 1: 0.1.0 started it. 2: it has the form of today.
    pub form: u32,
    /// The approval in force.
    pub approval: Option<[u8; 32]>,
    /// When it was removed.
    pub removed: Option<u64>,
    /// It was removed and its data stayed.
    pub data_kept: bool,
    /// Somebody stopped it.
    pub stopped: bool,
    /// The updates by themselves were ended with a click.
    pub self_off: bool,
    /// Until when one can go one step back.
    pub undo_until: Option<u64>,
    /// Until when one can go back to Docker.
    pub docker_until: Option<u64>,
    /// The action in flight.
    pub open: Option<Open>,
    /// Its ports.
    pub ports: Vec<Published>,
    /// What runs.
    pub runs: Vec<Running>,
    /// What ran before the last update.
    pub before: Vec<Running>,
    /// The versions that failed here, or that somebody went back from.
    pub not_again: Vec<Version>,
    /// The copies of its data.
    pub copies: Vec<DataCopy>,
    /// The times of the last clicks.
    pub clicked: Vec<u64>,
    /// The ids of accepted approvals.
    pub used: Vec<Used>,
}

fn open_of(doc: &Document) -> Result<Option<Open>, Refusal> {
    let id = doc.string("open_id").map(str::to_owned);
    let copy = doc.time("open_copy");
    let whole = (
        opt_digest(doc, "open_digest"),
        opt_word(doc, "open_action")?,
        opt_word(doc, "open_step")?,
        doc.uint("open_rseq"),
    );
    match whole {
        (Some(digest), Some(action), Some(step), Some(rseq)) => Ok(Some(Open {
            id,
            digest,
            action,
            step,
            rseq,
            copy,
        })),
        (None, None, None, None) => rule(id.is_none() && copy.is_none()).map(|()| None),
        // An open record that is not whole is damaged.
        _ => Err(Refusal::BadFormat),
    }
}

impl AppState {
    /// Reads an app's state.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`. A state that breaks a rule is damaged.
    pub fn parse(bytes: &[u8]) -> Result<AppState, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let state = AppState {
            app: text(&doc, "app")?,
            environment: text(&doc, "environment")?,
            generation: uint(&doc, "generation")?,
            user: text(&doc, "user")?,
            form: uint(&doc, "form")?,
            approval: opt_digest(&doc, "approval"),
            removed: doc.time("removed"),
            data_kept: only_yes(&doc, "data_kept")?,
            stopped: boolean(&doc, "stopped")?,
            self_off: only_yes(&doc, "self_off")?,
            undo_until: doc.time("undo_until"),
            docker_until: doc.time("docker_until"),
            open: open_of(&doc)?,
            ports: rows(&doc, "port")?,
            runs: rows(&doc, "runs")?,
            before: rows(&doc, "before")?,
            not_again: rows(&doc, "not_again")?,
            copies: rows(&doc, "copy")?,
            clicked: doc.all("clicked").filter_map(Value::as_time).collect(),
            used: rows(&doc, "used")?,
        };
        state.check()?;
        Ok(state)
    }

    fn check(&self) -> Result<(), Refusal> {
        in_range(self.form, 1, 2)?;
        // 0.1.0 has no approval in force (C2 3.1).
        rule(self.form == 2 || self.approval.is_none())?;
        rule(is_app_user(&self.user))?;
        rule(self.ports.iter().all(|port| port.host >= LOWEST_PORT) && ports_hold(&self.ports))?;
        // A removed app has no port and no open record, and only a removed one can have kept its data.
        rule(self.removed.is_none() || (self.ports.is_empty() && self.open.is_none()))?;
        rule(self.removed.is_some() || !self.data_kept)?;
        // A lock is about the server, never about an app.
        let action = self.open.as_ref().map(|open| open.action);
        rule(!matches!(action, Some(Action::Lock | Action::Unlock)))?;
        rule(all_differ(self.used.iter().map(|used| &used.id)))
    }

    /// Checks that the user is the one that the app's name gives (G11), with the hash that the caller brings. This
    /// crate has no hash of its own.
    ///
    /// # Errors
    /// `bad_format` for another user.
    pub fn check_user(&self, sha256: impl Fn(&[u8]) -> [u8; 32]) -> Result<(), Refusal> {
        rule(self.user == app_user(&sha256(self.app.as_bytes())))
    }

    /// Writes the state in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken, and `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let yes = |on: bool| on.then_some(Value::Bool(true));
        let mut doc = Document::new();
        doc.set("app", Value::Name(self.app.clone()));
        doc.set("environment", Value::Name(self.environment.clone()));
        doc.set("generation", Value::Uint(self.generation));
        doc.set("user", Value::Name(self.user.clone()));
        doc.set("form", Value::Uint(self.form));
        put_opt(&mut doc, "approval", self.approval.map(Value::Digest));
        put_opt(&mut doc, "removed", self.removed.map(Value::Time));
        put_opt(&mut doc, "data_kept", yes(self.data_kept));
        doc.set("stopped", Value::Bool(self.stopped));
        put_opt(&mut doc, "self_off", yes(self.self_off));
        put_opt(&mut doc, "undo_until", self.undo_until.map(Value::Time));
        put_opt(&mut doc, "docker_until", self.docker_until.map(Value::Time));
        if let Some(open) = &self.open {
            put_opt(&mut doc, "open_id", open.id.clone().map(Value::Id));
            doc.set("open_digest", Value::Digest(open.digest));
            doc.set("open_action", Value::Name(open.action.as_str().to_owned()));
            doc.set("open_step", Value::Code(open.step.as_str().to_owned()));
            doc.set("open_rseq", Value::Uint(open.rseq));
            put_opt(&mut doc, "open_copy", open.copy.map(Value::Time));
        }
        doc.put_rows("port", &self.ports);
        doc.put_rows("runs", &self.runs);
        doc.put_rows("before", &self.before);
        doc.put_rows("not_again", &self.not_again);
        doc.put_rows("copy", &self.copies);
        for clicked in &self.clicked {
            doc.line("clicked", Value::Time(*clicked));
        }
        doc.put_rows("used", &self.used);
        sw_text::write(&doc, &SCHEMA)
    }
}
