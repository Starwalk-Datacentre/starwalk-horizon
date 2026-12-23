//! The call document of the helper's doors (contract C10 4.3): `starwalk-hcall`.
//!
//! The first part of every request and of every `OK` answer on the helper's two sockets. Every
//! key is optional in the format, and a verb takes exactly the keys that its row in C10 4.2 names.
//! This module holds the schema, the typed call, the table of verbs and the rules of 3.2 step 5:
//! another key, or a missing one, is `bad_format`. Whether a `since` is older than 7 days needs the
//! clock, and is the helper's.

use sw_text::{Document, Field, Fields, Refusal, Schema, Type, Value};

use crate::common::{in_range, one_of, put_opt, rule};

const FIELDS: [Field<'static>; 13] = [
    Field::optional("kind", Type::CODE),
    Field::optional("id", Type::ID),
    Field::optional("app", Type::NAME),
    Field::optional("lines", Type::UINT),
    Field::optional("since", Type::TIME),
    Field::optional("digest", Type::DIGEST),
    Field::optional("epoch", Type::UINT),
    Field::optional("rseq", Type::UINT),
    Field::optional("cert_expires", Type::TIME),
    Field::optional("node", Type::NAME),
    Field::optional("replace", Type::BOOL),
    Field::optional("owner", Type::BOOL),
    Field::optional("invalid", Type::TEXT),
];

/// The format of a helper call: `starwalk-hcall`, version 1, at most 2048 bytes and 16 lines.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-hcall", 1, &FIELDS, &[])
    .with_max_bytes(2048)
    .with_max_lines(16);

/// The two sockets of the helper (C10 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Door {
    /// `/run/starwalk-node/priv.sock`: the agent's door.
    Agent,
    /// `/run/starwalk-node/root.sock`: root's door.
    Root,
}

/// The verbs of the helper (C10 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verb {
    /// 0x01: decide on an intent or a bundle.
    Decide,
    /// 0x02: find the receipt for a digest.
    Find,
    /// 0x03: the receipts after a position.
    Receipts,
    /// 0x04: the signed report.
    Report,
    /// 0x05: bounded logs of an app.
    Logs,
    /// 0x11: begin enrolment.
    EnrolBegin,
    /// 0x12: finish enrolment.
    EnrolFinish,
    /// 0x13: install a bundle by hand.
    InstallBundle,
    /// 0x14: reload the policy file.
    Reload,
    /// 0x15: print the report public key.
    Key,
}

/// Whether a call document opens a request or an `OK` answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The first part of a request.
    Request,
    /// The first part of an `OK` answer.
    Answer,
}

impl Verb {
    /// Every verb.
    pub const ALL: [Verb; 10] = [
        Verb::Decide,
        Verb::Find,
        Verb::Receipts,
        Verb::Report,
        Verb::Logs,
        Verb::EnrolBegin,
        Verb::EnrolFinish,
        Verb::InstallBundle,
        Verb::Reload,
        Verb::Key,
    ];

    /// The type byte of the request frame.
    #[must_use]
    pub const fn type_byte(self) -> u8 {
        match self {
            Verb::Decide => 0x01,
            Verb::Find => 0x02,
            Verb::Receipts => 0x03,
            Verb::Report => 0x04,
            Verb::Logs => 0x05,
            Verb::EnrolBegin => 0x11,
            Verb::EnrolFinish => 0x12,
            Verb::InstallBundle => 0x13,
            Verb::Reload => 0x14,
            Verb::Key => 0x15,
        }
    }

    /// The verb of a type byte, or `None` for a byte that is no verb.
    #[must_use]
    pub fn from_type(byte: u8) -> Option<Verb> {
        Verb::ALL.into_iter().find(|v| v.type_byte() == byte)
    }

    /// The name of the verb, as C10 writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Verb::Decide => "decide",
            Verb::Find => "find",
            Verb::Receipts => "receipts",
            Verb::Report => "report",
            Verb::Logs => "logs",
            Verb::EnrolBegin => "enrol-begin",
            Verb::EnrolFinish => "enrol-finish",
            Verb::InstallBundle => "install-bundle",
            Verb::Reload => "reload",
            Verb::Key => "key",
        }
    }

    /// The door that the verb belongs to. A verb on the other door is `wrong_door`.
    #[must_use]
    pub const fn door(self) -> Door {
        if self.type_byte() < 0x10 {
            Door::Agent
        } else {
            Door::Root
        }
    }

    /// The keys of the call document: the ones that must be there, and the ones that may be.
    #[must_use]
    pub fn keys(self, direction: Direction) -> (&'static [&'static str], &'static [&'static str]) {
        match (direction, self) {
            (Direction::Request, Verb::Decide) => (&["kind"], &[]),
            (Direction::Request, Verb::Find) => (&["digest"], &[]),
            // The answer to `receipts` carries the helper's own position.
            (_, Verb::Receipts) => (&["epoch", "rseq"], &[]),
            (Direction::Request, Verb::Report) => (&["cert_expires"], &[]),
            (Direction::Request, Verb::Logs) => (&["id", "app"], &["lines", "since"]),
            (Direction::Request, Verb::EnrolBegin) => (&["node"], &["replace"]),
            (Direction::Request, Verb::EnrolFinish) => (&["owner"], &[]),
            (Direction::Answer, Verb::Reload) => (&[], &["invalid"]),
            // The rest have no key, and their answers have none.
            _ => (&[], &[]),
        }
    }
}

/// The helper's call document: every key is optional.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hcall {
    /// `decide`: `intent` or `bundle`.
    pub kind: Option<String>,
    /// `logs`: the id of the `READ` that it answers.
    pub id: Option<String>,
    /// `logs`: the app.
    pub app: Option<String>,
    /// `logs`: how many lines, 1 to 1000. Absent means 1000.
    pub lines: Option<u32>,
    /// `logs`: since when. Absent means 7 days. A `since` older than 7 days is `bad_format`, and
    /// that needs a clock.
    pub since: Option<u64>,
    /// `find`: the SHA-256 of the item.
    pub digest: Option<[u8; 32]>,
    /// `receipts`: the epoch of the last receipt the agent has, 0 if none. In the answer, the
    /// helper's own.
    pub epoch: Option<u32>,
    /// `receipts`: the `rseq` of the last receipt the agent has, 0 if none. In the answer, the
    /// helper's own.
    pub rseq: Option<u32>,
    /// `report`: when the agent's TLS certificate ends.
    pub cert_expires: Option<u64>,
    /// `enrol-begin`: the node's name.
    pub node: Option<String>,
    /// `enrol-begin`: replace an enrolled node.
    pub replace: Option<bool>,
    /// `enrol-finish`: whether an owner file comes with it.
    pub owner: Option<bool>,
    /// The answer to `reload`: why the policy file cannot be used, in the helper's own words.
    pub invalid: Option<String>,
}

impl Hcall {
    /// Reads a call document: the format of C1 3 under [`SCHEMA`], then the rules of the keys.
    /// Which keys a verb takes is [`Hcall::check`].
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// value that is out of its range.
    pub fn parse(bytes: &[u8]) -> Result<Hcall, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let call = Hcall {
            kind: doc.string("kind").map(str::to_owned),
            id: doc.string("id").map(str::to_owned),
            app: doc.string("app").map(str::to_owned),
            lines: doc.uint("lines"),
            since: doc.time("since"),
            digest: doc.get("digest").and_then(Value::as_digest).copied(),
            epoch: doc.uint("epoch"),
            rseq: doc.uint("rseq"),
            cert_expires: doc.time("cert_expires"),
            node: doc.string("node").map(str::to_owned),
            replace: doc.boolean("replace"),
            owner: doc.boolean("owner"),
            invalid: doc.string("invalid").map(str::to_owned),
        };
        call.check_values()?;
        Ok(call)
    }

    /// The names of the keys that are set, in the order of the format.
    #[must_use]
    pub fn keys_set(&self) -> Vec<&'static str> {
        let present = [
            ("kind", self.kind.is_some()),
            ("id", self.id.is_some()),
            ("app", self.app.is_some()),
            ("lines", self.lines.is_some()),
            ("since", self.since.is_some()),
            ("digest", self.digest.is_some()),
            ("epoch", self.epoch.is_some()),
            ("rseq", self.rseq.is_some()),
            ("cert_expires", self.cert_expires.is_some()),
            ("node", self.node.is_some()),
            ("replace", self.replace.is_some()),
            ("owner", self.owner.is_some()),
            ("invalid", self.invalid.is_some()),
        ];
        present
            .into_iter()
            .filter(|(_, set)| *set)
            .map(|(name, _)| name)
            .collect()
    }

    /// The range that a key has whatever the verb: `lines` is 1 to 1000.
    fn check_values(&self) -> Result<(), Refusal> {
        if let Some(lines) = self.lines {
            in_range(lines, 1, 1000)?;
        }
        Ok(())
    }

    /// The rules of the verb (C10 3.2 step 5): exactly the keys of its row, the ones that must be
    /// there and the ones that may be, and no other. A `decide` is for an `intent` or a `bundle`.
    ///
    /// # Errors
    /// `bad_format` for a missing key, an extra key or a value that the verb does not allow.
    pub fn check(&self, verb: Verb, direction: Direction) -> Result<(), Refusal> {
        self.check_values()?;
        let (required, optional) = verb.keys(direction);
        let set = self.keys_set();
        rule(required.iter().all(|key| set.contains(key)))?;
        rule(
            set.iter()
                .all(|key| required.contains(key) || optional.contains(key)),
        )?;
        if let (Direction::Request, Verb::Decide, Some(kind)) = (direction, verb, &self.kind) {
            one_of(kind, &["intent", "bundle"])?;
        }
        Ok(())
    }

    /// The document that holds this call, in the form of [`SCHEMA`].
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        put_opt(&mut doc, "kind", self.kind.clone().map(Value::Code));
        put_opt(&mut doc, "id", self.id.clone().map(Value::Id));
        put_opt(&mut doc, "app", self.app.clone().map(Value::Name));
        put_opt(&mut doc, "lines", self.lines.map(Value::Uint));
        put_opt(&mut doc, "since", self.since.map(Value::Time));
        put_opt(&mut doc, "digest", self.digest.map(Value::Digest));
        put_opt(&mut doc, "epoch", self.epoch.map(Value::Uint));
        put_opt(&mut doc, "rseq", self.rseq.map(Value::Uint));
        put_opt(&mut doc, "cert_expires", self.cert_expires.map(Value::Time));
        put_opt(&mut doc, "node", self.node.clone().map(Value::Name));
        put_opt(&mut doc, "replace", self.replace.map(Value::Bool));
        put_opt(&mut doc, "owner", self.owner.map(Value::Bool));
        put_opt(&mut doc, "invalid", self.invalid.clone().map(Value::Text));
        doc
    }

    /// Writes the call in its one canonical form. Which keys a verb takes is [`Hcall::check`].
    ///
    /// # Errors
    /// `bad_format` if a value is out of range or not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check_values()?;
        sw_text::write(&self.to_document(), &SCHEMA)
    }
}
