//! The header of a logs answer, contract C6 7.1, version 2. The body is bound to it through `body`.

use sw_text::{Cell, Document, Field, Fields, Order, Refusal, Scalar, Schema, Type, Value};

use super::click::Target;
use super::{Add, LogPlace, Row, rows, shape};
use crate::common::{boolean, digest, in_range, put_opt, rule, text, time, uint};
use crate::reports::{LOG_MAX_BYTES, LOG_MAX_LINES};

/// The most parts that a `READ` may ask to count (C5 5).
pub const MAX_SLOTS: usize = 96;

/// One part of the time that was counted: how many lines, and how many of them have a `mark`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// All lines.
    pub lines: u32,
    /// The lines with a word that was asked for. At most `lines`.
    pub marked: u32,
}

impl Row for Slot {
    fn read(parts: &[Value]) -> Option<Slot> {
        Some(Slot {
            lines: parts.first()?.as_uint()?,
            marked: parts.get(1)?.as_uint()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![Value::Uint(self.lines), Value::Uint(self.marked)]
    }
}

/// The header of a logs answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logs {
    /// The node.
    pub node: String,
    /// The id of the `READ` it answers.
    pub id: String,
    /// The app or the container in Docker. Never the server.
    pub target: Target,
    /// Which container of the app. `None`: all of them.
    pub container: Option<String>,
    /// The lines of the try that failed.
    pub failed: bool,
    /// When it was made.
    pub time: u64,
    /// Lines in the body.
    pub lines: u32,
    /// Bytes in the body.
    pub bytes: u32,
    /// Where the next older answer begins. `None` when there is nothing older: this is `truncated` too.
    pub next: Option<LogPlace>,
    /// The oldest line that the server still has.
    pub oldest: Option<(u64, u16)>,
    /// How far back the counts go, when the time was too short for all.
    pub counted: Option<(u64, u16)>,
    /// The counts, the oldest part first.
    pub slots: Vec<Slot>,
    /// The SHA-256 of the body.
    pub body: [u8; 32],
}

const SLOT: Type = Type::Row(&[Cell::Is(Scalar::Uint), Cell::Is(Scalar::Uint)]);

const FIELDS: [Field<'static>; 15] = [
    Field::required("node", Type::NAME),
    Field::required("id", Type::ID),
    Field::optional("app", Type::NAME),
    Field::optional("container", Type::NAME),
    Field::optional("docker", Type::DOCKERID),
    Field::required("failed", Type::BOOL),
    Field::required("time", Type::TIME),
    Field::required("lines", Type::UINT),
    Field::required("bytes", Type::UINT),
    Field::required("truncated", Type::BOOL),
    Field::optional("next", shape::MOMENT_COUNT),
    Field::optional("oldest", Type::MOMENT),
    Field::optional("counted", Type::MOMENT),
    Field::optional("slot", SLOT).repeated(Order::Given, MAX_SLOTS),
    Field::required("body", Type::DIGEST),
];

/// The format of a logs header, version 2.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-logs", 2, &FIELDS, &[]);

impl Logs {
    /// Reads a logs header.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Logs, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let next = LogPlace::from_value(doc.get("next"))?;
        // `next` stands with `truncated = yes`, and only then.
        rule(boolean(&doc, "truncated")? == next.is_some())?;
        let logs = Logs {
            node: text(&doc, "node")?,
            id: text(&doc, "id")?,
            target: Target::from_keys(&doc)?,
            container: doc.string("container").map(str::to_owned),
            failed: boolean(&doc, "failed")?,
            time: time(&doc, "time")?,
            lines: uint(&doc, "lines")?,
            bytes: uint(&doc, "bytes")?,
            next,
            oldest: doc.get("oldest").and_then(Value::as_moment),
            counted: doc.get("counted").and_then(Value::as_moment),
            slots: rows(&doc, "slot")?,
            body: digest(&doc, "body")?,
        };
        logs.check()?;
        Ok(logs)
    }

    fn check(&self) -> Result<(), Refusal> {
        let app = matches!(self.target, Target::App(_));
        rule(self.target != Target::Server)?;
        // Docker has no containers of an app, and no try of ours that failed.
        rule(app || (self.container.is_none() && !self.failed))?;
        in_range(self.lines, 0, LOG_MAX_LINES)?;
        in_range(self.bytes, 1, LOG_MAX_BYTES)?;
        // Counts are for an app's own log, and `counted` is about them (C5 5).
        rule(self.slots.is_empty() || (app && !self.failed))?;
        rule(self.counted.is_none() || !self.slots.is_empty())?;
        rule(self.slots.len() <= MAX_SLOTS)?;
        rule(self.slots.iter().all(|slot| slot.marked <= slot.lines))
    }

    /// Writes the header in its one canonical form, which is the bytes that the node signs.
    ///
    /// # Errors
    /// `bad_format` for a count out of its range or keys that do not go together.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let moment = |(seconds, thousandths)| Value::Moment(seconds, thousandths);
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("id", Value::Id(self.id.clone()));
        self.target.put(&mut doc);
        put_opt(
            &mut doc,
            "container",
            self.container.clone().map(Value::Name),
        );
        doc.set("failed", Value::Bool(self.failed));
        doc.set("time", Value::Time(self.time));
        doc.set("lines", Value::Uint(self.lines));
        doc.set("bytes", Value::Uint(self.bytes));
        doc.set("truncated", Value::Bool(self.next.is_some()));
        put_opt(&mut doc, "next", self.next.map(LogPlace::to_value));
        put_opt(&mut doc, "oldest", self.oldest.map(moment));
        put_opt(&mut doc, "counted", self.counted.map(moment));
        doc.put_rows("slot", &self.slots);
        doc.set("body", Value::Digest(self.body));
        sw_text::write(&doc, &SCHEMA)
    }
}
