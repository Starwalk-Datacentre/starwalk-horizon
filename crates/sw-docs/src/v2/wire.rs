//! The documents between Horizon and a server that have a version 2 (contract C5 5): `starwalk-work`,
//! `starwalk-workack` and `starwalk-read`. The others stay as they are in [`crate::wire`], and the click is
//! [`super::click`].

use sw_text::{Document, Field, Fields, Order, Refusal, Schema, Type, Value};

use super::logs::MAX_SLOTS;
use super::{LogPlace, only_yes, shape, word, words};
use crate::common::{Put, digest, in_range, one_of, opt_digest, put_opt, rule, text, uint};
use crate::wire::{MAX_BYTES, WorkKind, WorkStatus};

const fn schema(format: &'static str, fields: &'static [Field<'static>]) -> Schema<'static> {
    Schema::new(format, 2, fields, &[]).with_max_bytes(MAX_BYTES)
}

/// The most bytes that all files of an app have together (C2 3).
pub const MAX_FILES: u32 = 524_288;

/// How many signatures come with an item, and what else comes with it. `starwalk-work` and the call `decide` say it
/// in the same keys (C5 5, C10 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parts {
    /// The bytes of the files part. `None` when there is none.
    pub files: Option<u32>,
    /// The SHA-256 of the list, and how many signatures are over it.
    pub list: Option<([u8; 32], u32)>,
    /// How many signatures are over the item, 0 to 8.
    pub signatures: u32,
}

impl Parts {
    pub(crate) fn from_keys<F: Fields>(f: &F) -> Result<Parts, Refusal> {
        let list = match (opt_digest(f, "list"), f.uint("list_signatures")) {
            (Some(digest), Some(signatures)) => Some((digest, signatures)),
            (None, None) => None,
            // `list_signatures` stands with a list only, and a list has 1 to 8.
            _ => return Err(Refusal::BadFormat),
        };
        Ok(Parts {
            files: f.uint("files"),
            list,
            signatures: uint(f, "signatures")?,
        })
    }

    pub(crate) fn check(&self, kind: WorkKind) -> Result<(), Refusal> {
        rule(self.list.is_none_or(|(_, signatures)| signatures >= 1))?;
        rule(self.signatures >= 1 || self.list.is_some())?;
        self.check_held(kind)
    }

    /// The same, for what Horizon holds and gives to `sw` (C8 5): nobody has to have signed it yet.
    fn check_held(&self, kind: WorkKind) -> Result<(), Refusal> {
        let over_list = self.list.map_or(0, |(_, signatures)| signatures);
        in_range(self.signatures, 0, 8)?;
        in_range(over_list, 0, 8)?;
        in_range(self.signatures + over_list, 0, 8)?;
        // A part is never empty (C5 4), and all files of an app together have a limit.
        self.files
            .map_or(Ok(()), |files| in_range(files, 1, MAX_FILES))?;
        rule(kind == WorkKind::Intent || (self.files.is_none() && self.list.is_none()))
    }

    pub(crate) fn put(&self, doc: &mut Document) {
        put_opt(doc, "files", self.files.map(Value::Uint));
        if let Some((digest, signatures)) = self.list {
            doc.put("list", Value::Digest(digest));
            doc.put("list_signatures", Value::Uint(signatures));
        }
        doc.put("signatures", Value::Uint(self.signatures));
    }
}

/// `starwalk-work`: the first part of a `WORK` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    /// An approval or a bundle.
    pub kind: WorkKind,
    /// Horizon's name for this delivery.
    pub id: String,
    /// The SHA-256 of the item.
    pub digest: [u8; 32],
    /// What comes with it.
    pub parts: Parts,
}

const WORK: [Field<'static>; 7] = [
    Field::required("kind", Type::CODE),
    Field::required("id", Type::ID),
    Field::required("digest", Type::DIGEST),
    Field::optional("files", Type::UINT),
    Field::optional("list", Type::DIGEST),
    Field::required("signatures", Type::UINT),
    Field::optional("list_signatures", Type::UINT),
];

/// The format of a work header, version 2.
pub const WORK_SCHEMA: Schema<'static> = schema("starwalk-work", &WORK);

impl Work {
    fn read(bytes: &[u8]) -> Result<Work, Refusal> {
        let doc = sw_text::parse(bytes, &WORK_SCHEMA)?;
        Ok(Work {
            kind: WorkKind::from_word(&text(&doc, "kind")?).ok_or(Refusal::BadFormat)?,
            id: text(&doc, "id")?,
            digest: digest(&doc, "digest")?,
            parts: Parts::from_keys(&doc)?,
        })
    }

    fn write(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("kind", Value::Code(self.kind.as_str().to_owned()));
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("digest", Value::Digest(self.digest));
        self.parts.put(&mut doc);
        sw_text::write(&doc, &WORK_SCHEMA)
    }

    /// Reads a work header.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Work, Refusal> {
        let work = Work::read(bytes)?;
        work.parts.check(work.kind)?;
        Ok(work)
    }

    /// Writes the work header.
    ///
    /// # Errors
    /// `bad_format` if a value is out of range or the parts do not go together.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.parts.check(self.kind)?;
        self.write()
    }

    /// Reads the header of a request that Horizon holds, as `GET /api/v1/proposals/<id>` gives it (C8 5): an approval,
    /// with 0 to 8 signatures. A server never gets one like this.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse_held(bytes: &[u8]) -> Result<Work, Refusal> {
        let work = Work::read(bytes)?;
        work.check_held()?;
        Ok(work)
    }

    /// Writes the header of a request that Horizon holds.
    ///
    /// # Errors
    /// `bad_format` if a value is out of range or the parts do not go together.
    pub fn to_held_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check_held()?;
        self.write()
    }

    fn check_held(&self) -> Result<(), Refusal> {
        rule(self.kind == WorkKind::Intent)?;
        self.parts.check_held(self.kind)
    }
}

/// The codes that a click is answered with (C2 9.3).
pub const CLICK_CODES: [&str; 19] = [
    "bad_format",
    "bad_version",
    "busy",
    "click_denied",
    "copies_full",
    "expired",
    "locked",
    "no_filter",
    "no_space",
    "not_yet",
    "nothing_ready",
    "nothing_to_do",
    "nothing_to_undo",
    "policy_denied",
    "rate",
    "replayed",
    "too_large",
    "unknown_app",
    "wrong_node",
];

/// `starwalk-workack`: the answer to a `WORK` and to a `CLICK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkAck {
    /// The id of the work or of the click.
    pub id: String,
    /// What became of it.
    pub status: WorkStatus,
    /// Why it was refused. With `refused`, and only then.
    pub code: Option<String>,
}

const WORKACK: [Field<'static>; 3] = [
    Field::required("id", Type::ID),
    Field::required("status", Type::CODE),
    Field::optional("code", Type::CODE),
];

/// The format of a work answer, version 2.
pub const WORKACK_SCHEMA: Schema<'static> = schema("starwalk-workack", &WORKACK);

impl WorkAck {
    /// Reads a work answer. Whether the code belongs to work or to a click is known to whoever asked.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<WorkAck, Refusal> {
        let doc = sw_text::parse(bytes, &WORKACK_SCHEMA)?;
        let ack = WorkAck {
            id: text(&doc, "id")?,
            status: WorkStatus::from_word(&text(&doc, "status")?).ok_or(Refusal::BadFormat)?,
            code: doc.string("code").map(str::to_owned),
        };
        ack.check()?;
        Ok(ack)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule((self.status == WorkStatus::Refused) == self.code.is_some())?;
        self.code.as_deref().map_or(Ok(()), |code| {
            // `internal` is the one code of work that a click does not have in its table.
            rule(code == "internal" || one_of(code, &CLICK_CODES).is_ok())
        })
    }

    /// Writes the work answer.
    ///
    /// # Errors
    /// `bad_format` if the code does not belong with the status.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("status", Value::Code(self.status.as_str().to_owned()));
        put_opt(&mut doc, "code", self.code.clone().map(Value::Code));
        sw_text::write(&doc, &WORKACK_SCHEMA)
    }
}

words! {
    /// What a `READ` asks for (C5 5).
    ReadKind {
        /// What containers in Docker are.
        Docker = "docker",
        /// What an image is today.
        Image = "image",
        /// The lines of a log.
        Logs = "logs",
        /// To look for new versions now.
        Look = "look",
        /// A report now.
        Report = "report",
        /// Files that an app wrote outside its folders.
        Writes = "writes",
    }
}

/// The most containers in Docker that one `READ` asks about.
pub const MAX_ASKED: usize = 24;

/// The most words that one `READ` counts.
pub const MAX_MARKS: usize = 8;

/// Which lines of a log somebody wants. `starwalk-read` and the call `logs` say it in the same keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lines {
    /// How many, 1 to 1000.
    pub lines: Option<u32>,
    /// Since when.
    pub since: Option<u64>,
    /// Only lines from before this place.
    pub before: Option<LogPlace>,
    /// Only lines with this in them.
    pub find: Option<String>,
    /// Words to count.
    pub marks: Vec<String>,
    /// Only lines with one of these words.
    pub marked: bool,
    /// Count the lines in so many equal parts of the time.
    pub slots: Option<u32>,
    /// The lines of the try that failed, in the place of all the others.
    pub failed: bool,
}

/// The keys of [`Lines`], in their order.
pub(crate) const LINES: [Field<'static>; 8] = [
    Field::optional("lines", Type::UINT),
    Field::optional("since", Type::TIME),
    Field::optional("before", shape::MOMENT_COUNT),
    Field::optional("find", Type::TEXT),
    Field::optional("mark", Type::TEXT).repeated(Order::Sorted, MAX_MARKS),
    Field::optional("marked", Type::BOOL),
    Field::optional("slots", Type::UINT),
    Field::optional("failed", Type::BOOL),
];

impl Lines {
    pub(crate) fn from_keys<F: Fields>(f: &F) -> Result<Lines, Refusal> {
        Ok(Lines {
            lines: f.uint("lines"),
            since: f.time("since"),
            before: LogPlace::from_value(f.get("before"))?,
            find: f.string("find").map(str::to_owned),
            marks: f
                .all("mark")
                .filter_map(|mark| mark.as_str().map(str::to_owned))
                .collect(),
            marked: only_yes(f, "marked")?,
            slots: f.uint("slots"),
            failed: only_yes(f, "failed")?,
        })
    }

    /// Whether none of the keys is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Lines::default()
    }

    /// The rules that hold whatever the lines are from.
    pub(crate) fn check(&self) -> Result<(), Refusal> {
        self.lines.map_or(Ok(()), |n| in_range(n, 1, 1000))?;
        let most = u32::try_from(MAX_SLOTS).map_err(|_| Refusal::Internal)?;
        self.slots.map_or(Ok(()), |n| in_range(n, 1, most))?;
        rule(!self.marked || !self.marks.is_empty())?;
        let alone = Lines {
            failed: true,
            ..Lines::default()
        };
        rule(!self.failed || *self == alone)
    }

    /// The rules for a container in Docker: it has no try of ours that failed, and Docker would have to read its
    /// whole log to search or to count.
    pub(crate) fn check_docker(&self) -> Result<(), Refusal> {
        rule(self.find.is_none() && self.marks.is_empty() && self.slots.is_none() && !self.failed)
    }

    pub(crate) fn put(&self, doc: &mut Document) {
        let yes = |on: bool| on.then_some(Value::Bool(true));
        put_opt(doc, "lines", self.lines.map(Value::Uint));
        put_opt(doc, "since", self.since.map(Value::Time));
        put_opt(doc, "before", self.before.map(LogPlace::to_value));
        put_opt(doc, "find", self.find.clone().map(Value::Text));
        for mark in &self.marks {
            doc.add("mark", Value::Text(mark.clone()));
        }
        put_opt(doc, "marked", yes(self.marked));
        put_opt(doc, "slots", self.slots.map(Value::Uint));
        put_opt(doc, "failed", yes(self.failed));
    }
}

/// `starwalk-read`: Horizon asks a server for something.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    /// A fresh id.
    pub id: String,
    /// What for.
    pub kind: ReadKind,
    /// The app, for `logs` and `writes`.
    pub app: Option<String>,
    /// One container of the app, for `logs`.
    pub container: Option<String>,
    /// The containers in Docker: one for `logs`, 1 to 24 for `docker`.
    pub docker: Vec<[u8; 32]>,
    /// The image and its tag, for `image`.
    pub image: Option<(sw_text::Source, String)>,
    /// Which lines, for `logs`.
    pub lines: Lines,
}

const READ: [Field<'static>; 15] = [
    Field::required("id", Type::ID),
    Field::required("kind", Type::CODE),
    Field::optional("app", Type::NAME),
    Field::optional("container", Type::NAME),
    Field::optional("docker", Type::DOCKERID).repeated(Order::Sorted, MAX_ASKED),
    Field::optional("source", Type::SOURCE),
    Field::optional("tag", Type::TAG),
    LINES[0],
    LINES[1],
    LINES[2],
    LINES[3],
    LINES[4],
    LINES[5],
    LINES[6],
    LINES[7],
];

/// The format of a read, version 2.
pub const READ_SCHEMA: Schema<'static> = schema("starwalk-read", &READ);

impl Read {
    /// Reads a read.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Read, Refusal> {
        let doc = sw_text::parse(bytes, &READ_SCHEMA)?;
        let image = match (
            doc.get("source").and_then(Value::as_source),
            doc.string("tag"),
        ) {
            (Some(source), Some(tag)) => Some((source.clone(), tag.to_owned())),
            (None, None) => None,
            // `image` takes both, and no other kind takes one of them.
            _ => return Err(Refusal::BadFormat),
        };
        let read = Read {
            id: text(&doc, "id")?,
            kind: word(&doc, "kind")?,
            app: doc.string("app").map(str::to_owned),
            container: doc.string("container").map(str::to_owned),
            docker: doc
                .all("docker")
                .filter_map(|id| id.as_dockerid().copied())
                .collect(),
            image,
            lines: Lines::from_keys(&doc)?,
        };
        read.check()?;
        Ok(read)
    }

    /// Each kind takes the keys of its row (C5 5), and no other.
    fn check(&self) -> Result<(), Refusal> {
        let kind = self.kind;
        let logs = kind == ReadKind::Logs;
        rule(self.image.is_some() == (kind == ReadKind::Image))?;
        rule(self.container.is_none() || (logs && self.app.is_some()))?;
        rule(logs || self.lines.is_empty())?;
        self.lines.check()?;
        rule(match (kind, self.app.is_some(), self.docker.len()) {
            (ReadKind::Logs, true, 0) | (ReadKind::Writes, true, 0) => true,
            (ReadKind::Logs, false, 1) => self.lines.check_docker().is_ok(),
            (ReadKind::Docker, false, asked) => (1..=MAX_ASKED).contains(&asked),
            (ReadKind::Report | ReadKind::Look | ReadKind::Image, false, 0) => true,
            _ => false,
        })
    }

    /// Writes the read.
    ///
    /// # Errors
    /// `bad_format` for a key that does not belong with the kind, or a value out of range.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("kind", Value::Code(self.kind.as_str().to_owned()));
        put_opt(&mut doc, "app", self.app.clone().map(Value::Name));
        put_opt(
            &mut doc,
            "container",
            self.container.clone().map(Value::Name),
        );
        for id in &self.docker {
            doc.add("docker", Value::Dockerid(*id));
        }
        if let Some((source, tag)) = &self.image {
            doc.set("source", Value::Source(source.clone()));
            doc.set("tag", Value::Tag(tag.clone()));
        }
        self.lines.put(&mut doc);
        sw_text::write(&doc, &READ_SCHEMA)
    }
}
