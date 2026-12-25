//! The call document of the helper, contract C10 4.3, version 2: `starwalk-hcall`, at most 4096 bytes and 32 lines.
//!
//! Every key is optional in the format. Which keys a verb takes is [`Hcall::check`]. The verb `see` of the view door
//! is not here yet: the contract has not named the keys of its question.

use sw_text::{Document, Field, Fields, Refusal, Schema, Type, Value};

use super::click::Target;
use super::wire::{LINES, Lines, Parts};
use super::{Action, opt_word};
use crate::common::{one_of, put_opt, rule};
use crate::hcall::{Direction, Door};
use crate::wire::WorkKind;

const FIELDS: [Field<'static>; 27] = [
    Field::optional("kind", Type::CODE),
    Field::optional("files", Type::UINT),
    Field::optional("list", Type::DIGEST),
    Field::optional("signatures", Type::UINT),
    Field::optional("list_signatures", Type::UINT),
    Field::optional("id", Type::ID),
    Field::optional("verb", Type::NAME),
    Field::optional("app", Type::NAME),
    Field::optional("container", Type::NAME),
    Field::optional("docker", Type::DOCKERID),
    LINES[0],
    LINES[1],
    LINES[2],
    LINES[3],
    LINES[4],
    LINES[5],
    LINES[6],
    LINES[7],
    Field::optional("digest", Type::DIGEST),
    Field::optional("epoch", Type::UINT),
    Field::optional("rseq", Type::UINT),
    Field::optional("cert_expires", Type::TIME),
    Field::optional("node", Type::NAME),
    Field::optional("replace", Type::BOOL),
    Field::optional("owner", Type::BOOL),
    Field::optional("rule", Type::STRING),
    Field::optional("invalid", Type::TEXT),
];

/// The format of a call, version 2.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-hcall", 2, &FIELDS, &[])
    .with_max_bytes(4096)
    .with_max_lines(32);

/// What a caller asks the helper for (C10 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verb {
    /// Decide on an approval or a bundle.
    Decide,
    /// Find a receipt by its item.
    Find,
    /// The receipts after a position.
    Receipts,
    /// Make a report.
    Report,
    /// The lines of a log.
    Logs,
    /// A click that Horizon sent.
    Click,
    /// Find something out.
    Facts,
    /// Look for new versions.
    Look,
    /// Make the keys of an enrolment.
    EnrolBegin,
    /// Finish an enrolment.
    EnrolFinish,
    /// Install a signed policy by hand.
    InstallBundle,
    /// Read the policy file again.
    Reload,
    /// The report's public key.
    Key,
    /// What runs here, for people.
    Apps,
    /// Root starts, stops, restarts, locks or unlocks.
    Act,
    /// A plain compose file of an app.
    Export,
    /// Root changes a rule.
    Rules,
}

impl Verb {
    /// Every verb with the byte of its frame and its name, by the byte.
    const TABLE: [(Verb, u8, &'static str); 17] = [
        (Verb::Decide, 0x01, "decide"),
        (Verb::Find, 0x02, "find"),
        (Verb::Receipts, 0x03, "receipts"),
        (Verb::Report, 0x04, "report"),
        (Verb::Logs, 0x05, "logs"),
        (Verb::Click, 0x06, "click"),
        (Verb::Facts, 0x07, "facts"),
        (Verb::Look, 0x08, "look"),
        (Verb::EnrolBegin, 0x11, "enrol-begin"),
        (Verb::EnrolFinish, 0x12, "enrol-finish"),
        (Verb::InstallBundle, 0x13, "install-bundle"),
        (Verb::Reload, 0x14, "reload"),
        (Verb::Key, 0x15, "key"),
        (Verb::Apps, 0x16, "apps"),
        (Verb::Act, 0x17, "act"),
        (Verb::Export, 0x18, "export"),
        (Verb::Rules, 0x19, "rules"),
    ];

    /// Every verb, by the byte of its frame.
    pub fn all() -> impl Iterator<Item = Verb> {
        Verb::TABLE.into_iter().map(|(verb, _, _)| verb)
    }

    /// The verb of a type byte, or `None` for a byte that is no verb.
    #[must_use]
    pub fn from_type(byte: u8) -> Option<Verb> {
        Verb::TABLE.into_iter().find(|v| v.1 == byte).map(|v| v.0)
    }

    /// The verb of a name, or `None`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Verb> {
        Verb::TABLE.into_iter().find(|v| v.2 == name).map(|v| v.0)
    }

    /// The type byte of its frame.
    #[must_use]
    pub const fn type_byte(self) -> u8 {
        match self {
            Verb::Decide => 0x01,
            Verb::Find => 0x02,
            Verb::Receipts => 0x03,
            Verb::Report => 0x04,
            Verb::Logs => 0x05,
            Verb::Click => 0x06,
            Verb::Facts => 0x07,
            Verb::Look => 0x08,
            Verb::EnrolBegin => 0x11,
            Verb::EnrolFinish => 0x12,
            Verb::InstallBundle => 0x13,
            Verb::Reload => 0x14,
            Verb::Key => 0x15,
            Verb::Apps => 0x16,
            Verb::Act => 0x17,
            Verb::Export => 0x18,
            Verb::Rules => 0x19,
        }
    }

    /// The name, as C10 writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Verb::Decide => "decide",
            Verb::Find => "find",
            Verb::Receipts => "receipts",
            Verb::Report => "report",
            Verb::Logs => "logs",
            Verb::Click => "click",
            Verb::Facts => "facts",
            Verb::Look => "look",
            Verb::EnrolBegin => "enrol-begin",
            Verb::EnrolFinish => "enrol-finish",
            Verb::InstallBundle => "install-bundle",
            Verb::Reload => "reload",
            Verb::Key => "key",
            Verb::Apps => "apps",
            Verb::Act => "act",
            Verb::Export => "export",
            Verb::Rules => "rules",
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
            (Direction::Request, Verb::Decide) => (
                &["kind", "signatures"],
                &["files", "list", "list_signatures"],
            ),
            (Direction::Request, Verb::Find) => (&["digest"], &[]),
            // The answer to `receipts` carries the helper's own position.
            (_, Verb::Receipts) => (&["epoch", "rseq"], &[]),
            (Direction::Request, Verb::Report) => (&["cert_expires"], &[]),
            (Direction::Request, Verb::Logs) => (
                &["id"],
                &[
                    "app",
                    "container",
                    "docker",
                    "lines",
                    "since",
                    "before",
                    "find",
                    "mark",
                    "marked",
                    "slots",
                    "failed",
                ],
            ),
            (Direction::Request, Verb::EnrolBegin) => (&["node"], &["replace"]),
            (Direction::Request, Verb::EnrolFinish) => (&["owner"], &[]),
            (Direction::Answer, Verb::Reload) => (&[], &["invalid"]),
            (Direction::Request, Verb::Act) => (&["verb"], &["app", "docker"]),
            (Direction::Request, Verb::Export) => (&["app"], &[]),
            (Direction::Request, Verb::Rules) => (&["rule"], &[]),
            // The rest have no key, and their answers have none.
            _ => (&[], &[]),
        }
    }
}

/// What root does through `act`.
pub const ROOT_ACTIONS: [Action; 5] = [
    Action::Lock,
    Action::Restart,
    Action::Start,
    Action::Stop,
    Action::Unlock,
];

/// The helper's call document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hcall {
    /// `decide`: `intent` or `bundle`.
    pub kind: Option<String>,
    /// `decide`: what comes with the item.
    pub parts: Option<Parts>,
    /// `logs`: the id of the `READ` that it answers.
    pub id: Option<String>,
    /// `act`: what root does.
    pub verb: Option<Action>,
    /// `logs`, `act` and `export`: what it is about. [`Target::Server`] when neither key is set.
    pub target: Target,
    /// `logs`: one container of the app.
    pub container: Option<String>,
    /// `logs`: which lines.
    pub lines: Lines,
    /// `find`: the SHA-256 of the item.
    pub digest: Option<[u8; 32]>,
    /// `receipts`: the epoch of the last receipt the agent has, 0 if none. In the answer, the helper's own.
    pub epoch: Option<u32>,
    /// `receipts`: the `rseq` of the last receipt the agent has, 0 if none. In the answer, the helper's own.
    pub rseq: Option<u32>,
    /// `report`: when the agent's TLS certificate ends.
    pub cert_expires: Option<u64>,
    /// `enrol-begin`: the node's name.
    pub node: Option<String>,
    /// `enrol-begin`: replace an enrolled node.
    pub replace: Option<bool>,
    /// `enrol-finish`: whether an owner file comes with it.
    pub owner: Option<bool>,
    /// `rules`: the words after `swn rules`.
    pub rule: Option<String>,
    /// The answer to `reload`: why the policy file cannot be used, in the helper's own words.
    pub invalid: Option<String>,
}

impl Default for Hcall {
    /// A call without any key.
    fn default() -> Hcall {
        Hcall {
            kind: None,
            parts: None,
            id: None,
            verb: None,
            target: Target::Server,
            container: None,
            lines: Lines::default(),
            digest: None,
            epoch: None,
            rseq: None,
            cert_expires: None,
            node: None,
            replace: None,
            owner: None,
            rule: None,
            invalid: None,
        }
    }
}

impl Hcall {
    /// Reads a call for a verb: the format, then exactly the keys of the verb's row.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8], verb: Verb, direction: Direction) -> Result<Hcall, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        keys_fit(&doc, verb, direction)?;
        let call = Hcall {
            kind: doc.string("kind").map(str::to_owned),
            parts: (verb == Verb::Decide && direction == Direction::Request)
                .then(|| Parts::from_keys(&doc))
                .transpose()?,
            id: doc.string("id").map(str::to_owned),
            verb: opt_word(&doc, "verb")?,
            target: Target::from_keys(&doc)?,
            container: doc.string("container").map(str::to_owned),
            lines: Lines::from_keys(&doc)?,
            digest: doc.get("digest").and_then(Value::as_digest).copied(),
            epoch: doc.uint("epoch"),
            rseq: doc.uint("rseq"),
            cert_expires: doc.time("cert_expires"),
            node: doc.string("node").map(str::to_owned),
            replace: doc.boolean("replace"),
            owner: doc.boolean("owner"),
            rule: doc
                .get("rule")
                .and_then(Value::as_any_text)
                .map(str::to_owned),
            invalid: doc.string("invalid").map(str::to_owned),
        };
        call.check(verb, direction)?;
        Ok(call)
    }

    /// The rules of the verb that go beyond its keys.
    fn check(&self, verb: Verb, direction: Direction) -> Result<(), Refusal> {
        if direction == Direction::Answer {
            return Ok(());
        }
        match verb {
            Verb::Decide => {
                let kind = self.kind.as_deref().and_then(WorkKind::from_word);
                let parts = self.parts.as_ref().ok_or(Refusal::BadFormat)?;
                parts.check(kind.ok_or(Refusal::BadFormat)?)
            }
            Verb::Logs => {
                self.lines.check()?;
                match &self.target {
                    Target::App(_) => Ok(()),
                    Target::Docker(_) => {
                        rule(self.container.is_none())?;
                        self.lines.check_docker()
                    }
                    Target::Server => Err(Refusal::BadFormat),
                }
            }
            Verb::Act => {
                let verb = self.verb.ok_or(Refusal::BadFormat)?;
                one_of(verb.as_str(), &ROOT_ACTIONS.map(Action::as_str))?;
                // A lock is about the server, and the rest is about an app or a container.
                let server = matches!(verb, Action::Lock | Action::Unlock);
                rule(server == (self.target == Target::Server))
            }
            _ => Ok(()),
        }
    }

    /// Writes the call in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if the keys are not those of the verb, or a value is out of range.
    pub fn to_bytes(&self, verb: Verb, direction: Direction) -> Result<Vec<u8>, Refusal> {
        self.check(verb, direction)?;
        let mut doc = Document::new();
        put_opt(&mut doc, "kind", self.kind.clone().map(Value::Code));
        if let Some(parts) = &self.parts {
            parts.put(&mut doc);
        }
        put_opt(&mut doc, "id", self.id.clone().map(Value::Id));
        let action = self.verb.map(|v| Value::Name(v.as_str().to_owned()));
        put_opt(&mut doc, "verb", action);
        self.target.put(&mut doc);
        put_opt(
            &mut doc,
            "container",
            self.container.clone().map(Value::Name),
        );
        self.lines.put(&mut doc);
        put_opt(&mut doc, "digest", self.digest.map(Value::Digest));
        put_opt(&mut doc, "epoch", self.epoch.map(Value::Uint));
        put_opt(&mut doc, "rseq", self.rseq.map(Value::Uint));
        put_opt(&mut doc, "cert_expires", self.cert_expires.map(Value::Time));
        put_opt(&mut doc, "node", self.node.clone().map(Value::Name));
        put_opt(&mut doc, "replace", self.replace.map(Value::Bool));
        put_opt(&mut doc, "owner", self.owner.map(Value::Bool));
        put_opt(&mut doc, "rule", self.rule.clone().map(Value::String));
        put_opt(&mut doc, "invalid", self.invalid.clone().map(Value::Text));
        keys_fit(&doc, verb, direction)?;
        sw_text::write(&doc, &SCHEMA)
    }
}

/// The keys that are set are exactly those of the verb's row (C10 3.2 step 5).
fn keys_fit(doc: &Document, verb: Verb, direction: Direction) -> Result<(), Refusal> {
    let (required, optional) = verb.keys(direction);
    rule(required.iter().all(|key| doc.get(key).is_some()))?;
    rule(
        doc.entries()
            .iter()
            .all(|(key, _)| required.contains(&key.as_str()) || optional.contains(&key.as_str())),
    )
}
