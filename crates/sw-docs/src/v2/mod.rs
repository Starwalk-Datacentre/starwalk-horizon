//! The formats of contracts revisions 23 and 24: version 2 of the policy, the receipt, the report, the logs
//! header, the documents between Horizon and a server, the calls of the helper and its state, and the new
//! `starwalk-click` and `starwalk-appstate`. And of revision 32: the question to the lookup and its answer.
//! [`open`] has the code of a link and the session that it gives (C8 4.1), and [`sending`] how approvals come to
//! Horizon and how it lists them (C8 5). [`facts`] has what a server found out about an image (C6 7.2).
//! [`changes`] has what a person chose for an app on a page (C8 5).
//!
//! Version 1 of each stays in its own module beside this one. A server with 0.1.0 writes version 1, and an old
//! journal keeps it, so both are read. A type here is never made from bytes of version 1, except a policy
//! ([`policy::Policy::read`]), which the contract keeps valid for good (C3 3.5).
//!
//! The rules here are those that the bytes of one document decide, as everywhere in this crate.

pub mod allowed;
pub mod approval;
pub mod appstate;
pub mod changes;
pub mod click;
pub mod facts;
pub mod hcall;
pub mod logs;
pub mod lookup;
pub mod nodestate;
pub mod open;
pub mod policy;
pub mod receipt;
pub mod report;
pub mod sending;
pub mod wire;

use sw_text::{Document, Fields, InnerPort, Refusal, Section, Source, Value};

use crate::common::rule;

/// A fixed list of words, as an enum. The variants stand in the order of the words, by bytes, so a sorted list of
/// them is what a `set` of the contracts wants.
macro_rules! words {
    ($(#[$meta:meta])* $name:ident { $($(#[$about:meta])* $variant:ident = $word:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$about])* $variant,)+ }

        impl $name {
            /// Every word of the list.
            pub const ALL: &'static [$name] = &[$($name::$variant,)+];

            /// The word as the documents write it.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $($name::$variant => $word,)+ }
            }

            /// The variant of a word, or `None` for a word that is not in the list.
            #[must_use]
            pub fn from_word(word: &str) -> Option<$name> {
                $name::ALL.iter().copied().find(|w| w.as_str() == word)
            }
        }

        impl $crate::v2::Word for $name {
            fn word(self) -> &'static str { self.as_str() }
            fn find(word: &str) -> Option<$name> { $name::from_word(word) }
        }
    };
}
pub(crate) use words;

/// An enum that [`words!`] made.
pub(crate) trait Word: Copy + Ord {
    fn word(self) -> &'static str;
    fn find(word: &str) -> Option<Self>;
}

words! {
    /// What can be done to an app or a server: the actions of an approval (C2 3.1) and the verbs of a click
    /// (C2 9.2).
    Action {
        /// A copy of the data now.
        Backup = "backup",
        /// The app becomes what the approval says.
        Deploy = "deploy",
        /// From now on the server takes no click.
        Lock = "lock",
        /// The app ends, and Docker's copy starts again.
        MoveBack = "move-back",
        /// The app ends.
        Remove = "remove",
        /// Stop, then start.
        Restart = "restart",
        /// The data of one copy comes back.
        Restore = "restore",
        /// The updates by themselves end.
        SelfOff = "self-off",
        /// Start.
        Start = "start",
        /// Stop, and stay off.
        Stop = "stop",
        /// One step back.
        Undo = "undo",
        /// The lock ends.
        Unlock = "unlock",
        /// The ready versions.
        Update = "update",
    }
}

words! {
    /// The step that an action is at (C6 6, C10 6.1).
    Step {
        /// The old version comes back.
        Back = "back",
        /// It waits until the app is healthy.
        Check = "check",
        /// It copies the data.
        Copy = "copy",
        /// It fetches the images.
        Fetch = "fetch",
        /// It starts the containers.
        Start = "start",
    }
}

words! {
    /// How an app or a container is (C6 6).
    State {
        /// It ran once and ended well.
        Done = "done",
        /// It ended, or does not start.
        Failed = "failed",
        /// It runs.
        Running = "running",
        /// It starts.
        Starting = "starting",
        /// Somebody stopped it.
        Stopped = "stopped",
        /// It runs, and its check fails.
        Unhealthy = "unhealthy",
    }
}

words! {
    /// Why a copy of the data was made (C6 6).
    CopyReason {
        /// Somebody asked for one.
        Backup = "backup",
        /// Before a new version of the app.
        Deploy = "deploy",
        /// When the app came from Docker.
        Move = "move",
        /// Before an older copy came back.
        Restore = "restore",
        /// Before a step back.
        Undo = "undo",
        /// Before an update.
        Update = "update",
    }
}

/// One line of a key that repeats, as its parts.
pub(crate) trait Row: Sized {
    fn read(parts: &[Value]) -> Option<Self>;
    fn parts(&self) -> Vec<Value>;
}

/// The lines of a key that repeats. A part that a word list does not have is `bad_format`.
pub(crate) fn rows<F: Fields, R: Row>(f: &F, key: &str) -> Result<Vec<R>, Refusal> {
    f.all(key)
        .map(|line| R::read(line.as_row()?))
        .collect::<Option<Vec<R>>>()
        .ok_or(Refusal::BadFormat)
}

/// Adds lines to a key that repeats.
pub(crate) trait Add {
    fn line(&mut self, key: &str, value: Value);

    fn put_rows<R: Row>(&mut self, key: &str, rows: &[R]) {
        for row in rows {
            self.line(key, Value::Row(row.parts()));
        }
    }
}

impl Add for Document {
    fn line(&mut self, key: &str, value: Value) {
        self.add(key, value);
    }
}

impl Add for Section {
    fn line(&mut self, key: &str, value: Value) {
        self.add(key, value);
    }
}

/// The word of a key that must be there, from a fixed list.
pub(crate) fn word<F: Fields, W: Word>(f: &F, key: &str) -> Result<W, Refusal> {
    W::find(f.string(key).ok_or(Refusal::Internal)?).ok_or(Refusal::BadFormat)
}

/// The word of a key that may be there, from a fixed list.
pub(crate) fn opt_word<F: Fields, W: Word>(f: &F, key: &str) -> Result<Option<W>, Refusal> {
    f.string(key)
        .map(|w| W::find(w).ok_or(Refusal::BadFormat))
        .transpose()
}

/// A `set` of words from a fixed list. `none` is an empty list.
pub(crate) fn word_set<F: Fields, W: Word>(f: &F, key: &str) -> Result<Vec<W>, Refusal> {
    set_words(f.get(key).ok_or(Refusal::Internal)?)
}

pub(crate) fn set_words<W: Word>(value: &Value) -> Result<Vec<W>, Refusal> {
    value
        .as_list()
        .ok_or(Refusal::Internal)?
        .iter()
        .map(|item| item.as_str().and_then(W::find).ok_or(Refusal::BadFormat))
        .collect()
}

/// A `set` of words as a value, in the order that the contracts want.
pub(crate) fn words_value<W: Word>(words: &[W]) -> Value {
    let mut words = words.to_vec();
    words.sort_unstable();
    Value::Set(
        words
            .iter()
            .map(|w| Value::Name(w.word().to_owned()))
            .collect(),
    )
}

/// The key `yes` that is there or not: `no` is never written.
pub(crate) fn only_yes<F: Fields>(f: &F, key: &str) -> Result<bool, Refusal> {
    let value = f.boolean(key);
    rule(value != Some(false))?;
    Ok(value == Some(true))
}

/// No two of these are equal.
pub(crate) fn all_differ<T: Ord>(items: impl Iterator<Item = T>) -> bool {
    let mut items: Vec<T> = items.collect();
    items.sort_unstable();
    items.windows(2).all(|pair| match pair {
        [a, b] => a != b,
        _ => true,
    })
}

// The parts of a row, one by one.

pub(crate) fn part_text(part: Option<&Value>) -> Option<String> {
    part?.as_str().map(str::to_owned)
}

pub(crate) fn part_word<W: Word>(part: Option<&Value>) -> Option<W> {
    W::find(part?.as_str()?)
}

/// A `tag`, or `-` where there is none.
pub(crate) fn part_tag(part: Option<&Value>) -> Option<Option<String>> {
    match part? {
        Value::Dash => Some(None),
        tag => tag.as_str().map(|tag| Some(tag.to_owned())),
    }
}

pub(crate) fn tag_value(tag: Option<&String>) -> Value {
    tag.map_or(Value::Dash, |tag| Value::Tag(tag.clone()))
}

/// A version of a container's image: `<container> <tag> <digest>` (C6 6, C10 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// The container.
    pub container: String,
    /// The tag.
    pub tag: String,
    /// The content.
    pub digest: [u8; 32],
}

impl Row for Version {
    fn read(parts: &[Value]) -> Option<Version> {
        Some(Version {
            container: part_text(parts.first())?,
            tag: part_text(parts.get(1))?,
            digest: *parts.get(2)?.as_digest()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.container.clone()),
            Value::Tag(self.tag.clone()),
            Value::Digest(self.digest),
        ]
    }
}

/// What a container runs: `<container> <source> <tag or -> <digest> <time>` (C6 5, C10 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    /// The container.
    pub container: String,
    /// Where the image comes from.
    pub source: Source,
    /// The tag, when there is one.
    pub tag: Option<String>,
    /// The content.
    pub digest: [u8; 32],
    /// When the server first saw this content.
    pub seen: u64,
}

impl Row for Running {
    fn read(parts: &[Value]) -> Option<Running> {
        Some(Running {
            container: part_text(parts.first())?,
            source: parts.get(1)?.as_source()?.clone(),
            tag: part_tag(parts.get(2))?,
            digest: *parts.get(3)?.as_digest()?,
            seen: parts.get(4)?.as_time()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.container.clone()),
            Value::Source(self.source.clone()),
            tag_value(self.tag.as_ref()),
            Value::Digest(self.digest),
            Value::Time(self.seen),
        ]
    }
}

/// A port of a container and the port of the server that leads to it: `<container> <port> <host port>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// The container.
    pub container: String,
    /// The port inside.
    pub inner: InnerPort,
    /// The port on 127.0.0.1.
    pub host: u16,
}

impl Row for Published {
    fn read(parts: &[Value]) -> Option<Published> {
        Some(Published {
            container: part_text(parts.first())?,
            inner: parts.get(1)?.as_inner_port()?,
            host: parts.get(2)?.as_port()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.container.clone()),
            Value::InnerPort(self.inner),
            Value::Port(self.host),
        ]
    }
}

/// Each port of a container is there once, and each port of the server.
pub(crate) fn ports_hold(ports: &[Published]) -> bool {
    all_differ(ports.iter().map(|p| (&p.container, p.inner)))
        && all_differ(ports.iter().map(|p| p.host))
}

/// A copy of an app's data: `<time> <why> <MB> <approval>` (C6 6, C10 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataCopy {
    /// When it was made.
    pub time: u64,
    /// Why.
    pub why: CopyReason,
    /// Its size.
    pub mb: u32,
    /// The approval that was in force.
    pub approval: [u8; 32],
}

impl Row for DataCopy {
    fn read(parts: &[Value]) -> Option<DataCopy> {
        Some(DataCopy {
            time: parts.first()?.as_time()?,
            why: part_word(parts.get(1))?,
            mb: parts.get(2)?.as_uint()?,
            approval: *parts.get(3)?.as_digest()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Time(self.time),
            Value::Code(self.why.as_str().to_owned()),
            Value::Uint(self.mb),
            Value::Digest(self.approval),
        ]
    }
}

/// The id of a click or an approval that was used, and until when it is remembered: `<id> <until>` (C10 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Used {
    /// The id.
    pub id: String,
    /// It is dropped 60 seconds past this.
    pub until: u64,
}

impl Row for Used {
    fn read(parts: &[Value]) -> Option<Used> {
        Some(Used {
            id: part_text(parts.first())?,
            until: parts.get(1)?.as_time()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![Value::Id(self.id.clone()), Value::Time(self.until)]
    }
}

/// The types of the rows that more than one document has.
pub(crate) mod shape {
    use sw_text::{Cell, Scalar, Type};

    pub(crate) const VERSION: Type = Type::Row(&[
        Cell::Is(Scalar::Name),
        Cell::Is(Scalar::Tag),
        Cell::Is(Scalar::Digest),
    ]);
    pub(crate) const RUNNING: Type = Type::Row(&[
        Cell::Is(Scalar::Name),
        Cell::Is(Scalar::Source),
        Cell::OrDash(Scalar::Tag),
        Cell::Is(Scalar::Digest),
        Cell::Is(Scalar::Time),
    ]);
    pub(crate) const PORT: Type = Type::Row(&[
        Cell::Is(Scalar::Name),
        Cell::Is(Scalar::InnerPort),
        Cell::Is(Scalar::Port),
    ]);
    pub(crate) const COPY: Type = Type::Row(&[
        Cell::Is(Scalar::Time),
        Cell::Is(Scalar::Code),
        Cell::Is(Scalar::Uint),
        Cell::Is(Scalar::Digest),
    ]);
    pub(crate) const USED: Type = Type::Row(&[Cell::Is(Scalar::Id), Cell::Is(Scalar::Time)]);
    pub(crate) const MOMENT_COUNT: Type =
        Type::Row(&[Cell::Is(Scalar::Moment), Cell::Is(Scalar::Uint)]);
}

/// A place in a log: a moment, and how many of its newest lines are left out (C5 5, C6 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogPlace {
    /// Seconds since 1970-01-01 UTC, and thousandths.
    pub moment: (u64, u16),
    /// Of the lines of this very moment, the newest that are left out.
    pub count: u32,
}

impl LogPlace {
    pub(crate) fn from_value(value: Option<&Value>) -> Result<Option<LogPlace>, Refusal> {
        let Some(value) = value else { return Ok(None) };
        let place = || {
            let parts = value.as_row()?;
            Some(LogPlace {
                moment: parts.first()?.as_moment()?,
                count: parts.get(1)?.as_uint()?,
            })
        };
        place().map(Some).ok_or(Refusal::Internal)
    }

    pub(crate) fn to_value(self) -> Value {
        Value::Row(vec![
            Value::Moment(self.moment.0, self.moment.1),
            Value::Uint(self.count),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, CopyReason, State, Step, Word, approval, policy, receipt, report};

    fn sorted<W: Word>(all: &[W]) -> bool {
        all.windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].word() < pair[1].word())
    }

    /// A sorted list of the variants is a sorted list of the words, which `words_value` relies on.
    #[test]
    fn every_list_of_words_is_in_the_order_of_its_words() {
        assert!(sorted(Action::ALL) && sorted(Step::ALL) && sorted(State::ALL));
        assert!(sorted(CopyReason::ALL) && sorted(policy::Access::ALL));
        assert!(sorted(policy::DeviceKind::ALL) && sorted(policy::Click::ALL));
        assert!(sorted(receipt::Kind::ALL));
        assert!(sorted(approval::Right::ALL) && sorted(report::Updates::ALL));
        assert!(sorted(approval::Until::ALL) && sorted(approval::Scope::ALL));
        assert!(sorted(approval::Limited::ALL) && sorted(approval::ForDocker::ALL));
    }
}
