//! The receipt of contract C6 5, version 2: what a server did about one approval, click, bundle or local event.
//!
//! Format `starwalk-receipt`, version 2, at most 65536 bytes and 512 lines. The chain of receipts is checked by
//! `sw-journal`. A receipt of version 1 is [`crate::reports::Receipt`].

use sw_text::{Document, Field, Fields, Order, Refusal, Schema, Section, SectionKind, Type, Value};

use super::click::{self, Target};
use super::{Action, Add, Running, all_differ, opt_word, rows, shape, word, words};
use crate::common::{digest, one_of, opt_digest, put_opt, rule, text, time, uint};
use crate::reports::{self, RESULTS};

words! {
    /// What a receipt is about.
    Kind {
        /// An owner signed a policy.
        Bundle = "bundle",
        /// Somebody clicked.
        Click = "click",
        /// People signed an approval.
        Intent = "intent",
        /// Root did it on the server, or the journal is new.
        Local = "local",
        /// The server did it at night.
        SelfDone = "self",
    }
}

/// The refusal codes that revision 23 added, for the approval and the click (C1 7, C2 5 and 9.3).
pub const NEW_REFUSALS: [&str; 22] = [
    "address_taken",
    "base_changed",
    "cannot_lend",
    "click_denied",
    "copies_full",
    "copy_gone",
    "device_missing",
    "loan_failed",
    "locked",
    "no_filter",
    "no_port",
    "no_space",
    "no_value",
    "not_in_list",
    "nothing_ready",
    "nothing_to_do",
    "nothing_to_undo",
    "rate",
    "registry_limit",
    "source_changed",
    "source_gone",
    "unknown_app",
];

/// Whether a word is a refusal code of C1, C2 or C4.
#[must_use]
pub fn is_refusal(code: &str) -> bool {
    reports::REFUSAL_CODES.contains(&code) || NEW_REFUSALS.contains(&code)
}

/// The most bytes in a receipt.
pub const MAX_BYTES: usize = 65_536;

/// The most lines in a receipt.
pub const MAX_LINES: usize = 512;

/// One `[signature n]` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// The fingerprint of the signing key, or of the key that a file that did not verify claims.
    pub key: Option<[u8; 32]>,
    /// The person, when a key of the policy verified the signature.
    pub person: Option<String>,
    /// The flags byte of a hardware key.
    pub flags: Option<u32>,
    /// The counter of a hardware key.
    pub counter: Option<u32>,
    /// The list, when the signature was over one.
    pub list: Option<[u8; 32]>,
    /// `counted`, a refusal code, or `verified`.
    pub result: String,
}

/// A receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The node.
    pub node: String,
    /// The journal epoch.
    pub epoch: u32,
    /// The place in the epoch, from 1.
    pub rseq: u32,
    /// The SHA-256 of the receipt before this one, zeros for the first of an epoch.
    pub prev: [u8; 32],
    /// When the helper decided. After an action, when that was done.
    pub time: u64,
    /// What it is about.
    pub kind: Kind,
    /// The SHA-256 of the approval, the click or the policy.
    pub digest: [u8; 32],
    /// The id of the approval or of the click.
    pub reference: Option<String>,
    /// What was done.
    pub action: Option<Action>,
    /// For a click, whom Horizon named. It is Horizon's word.
    pub by: Option<String>,
    /// One of [`RESULTS`].
    pub result: String,
    /// `ok`, a refusal code or an outcome code.
    pub code: String,
    /// The policy in force after the decision.
    pub policy_version: u32,
    /// What it was about: [`Target::Server`] when it names neither an app nor a container in Docker.
    pub target: Target,
    /// The generation of an approval for an app.
    pub generation: Option<u32>,
    /// The approval in force after it.
    pub approval: Option<[u8; 32]>,
    /// The container that did not start.
    pub container: Option<String>,
    /// How much space is missing.
    pub missing_mb: Option<u32>,
    /// What runs after it.
    pub images: Vec<Running>,
    /// The copy that was made.
    pub copy: Option<u64>,
    /// Until when `undo` can go back.
    pub undo_until: Option<u64>,
    /// What each signature counted for, in the order they arrived.
    pub signatures: Vec<Signature>,
}

const TOP: [Field<'static>; 22] = [
    Field::required("node", Type::NAME),
    Field::required("epoch", Type::UINT),
    Field::required("rseq", Type::UINT),
    Field::required("prev", Type::DIGEST),
    Field::required("time", Type::TIME),
    Field::required("kind", Type::CODE),
    Field::required("digest", Type::DIGEST),
    Field::optional("ref", Type::ID),
    Field::optional("action", Type::NAME),
    Field::optional("by", Type::NAME),
    Field::required("result", Type::CODE),
    Field::required("code", Type::CODE),
    Field::required("policy_version", Type::UINT),
    Field::optional("app", Type::NAME),
    Field::optional("docker", Type::DOCKERID),
    Field::optional("generation", Type::UINT),
    Field::optional("approval", Type::DIGEST),
    Field::optional("container", Type::NAME),
    Field::optional("missing_mb", Type::UINT),
    Field::optional("image", shape::RUNNING).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("copy", Type::TIME),
    Field::optional("undo_until", Type::TIME),
];
const SIGNATURE: [Field<'static>; 6] = [
    Field::optional("key", Type::KEYFP),
    Field::optional("person", Type::NAME),
    Field::optional("flags", Type::UINT),
    Field::optional("counter", Type::UINT),
    Field::optional("list", Type::DIGEST),
    Field::required("result", Type::CODE),
];
const SECTIONS: [SectionKind<'static>; 1] = [SectionKind::new(
    "signature",
    reports::MAX_SIGNATURES,
    &SIGNATURE,
)];

/// The format of a receipt, version 2.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-receipt", 2, &TOP, &SECTIONS)
    .with_max_bytes(MAX_BYTES)
    .with_max_lines(MAX_LINES);

impl Receipt {
    /// Reads a receipt. The signature over it is checked first, by whoever holds the node's key.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Receipt, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let mut signatures = Vec::new();
        for (number, section) in doc.sections("signature").enumerate() {
            rule(section.name() == (number + 1).to_string())?;
            signatures.push(Signature {
                key: section.get("key").and_then(Value::as_keyfp).copied(),
                person: section.string("person").map(str::to_owned),
                flags: section.uint("flags"),
                counter: section.uint("counter"),
                list: opt_digest(section, "list"),
                result: text(section, "result")?,
            });
        }
        let receipt = Receipt {
            node: text(&doc, "node")?,
            epoch: uint(&doc, "epoch")?,
            rseq: uint(&doc, "rseq")?,
            prev: digest(&doc, "prev")?,
            time: time(&doc, "time")?,
            kind: word(&doc, "kind")?,
            digest: digest(&doc, "digest")?,
            reference: doc.string("ref").map(str::to_owned),
            action: opt_word(&doc, "action")?,
            by: doc.string("by").map(str::to_owned),
            result: text(&doc, "result")?,
            code: text(&doc, "code")?,
            policy_version: uint(&doc, "policy_version")?,
            target: Target::from_keys(&doc)?,
            generation: doc.uint("generation"),
            approval: opt_digest(&doc, "approval"),
            container: doc.string("container").map(str::to_owned),
            missing_mb: doc.uint("missing_mb"),
            images: rows(&doc, "image")?,
            copy: doc.time("copy"),
            undo_until: doc.time("undo_until"),
            signatures,
        };
        receipt.check()?;
        Ok(receipt)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule(self.rseq >= 1)?;
        one_of(&self.result, &RESULTS)?;
        rule(
            self.code == "ok"
                || is_refusal(&self.code)
                || reports::OUTCOME_CODES.contains(&self.code.as_str()),
        )?;
        rule(self.reference.is_none() || matches!(self.kind, Kind::Intent | Kind::Click))?;
        rule(self.by.is_none() || self.kind == Kind::Click)?;
        // The action of a click is one of its verbs (C2 9.2).
        let verb = self
            .action
            .is_none_or(|action| click::VERBS.contains(&action));
        rule(self.kind != Kind::Click || verb)?;
        rule(
            self.generation.is_none()
                || (self.kind == Kind::Intent && matches!(self.target, Target::App(_))),
        )?;
        rule(self.missing_mb.is_none() || self.code == "no_space")?;
        rule(all_differ(self.images.iter().map(|i| &i.container)))?;
        rule(self.signatures.is_empty() || matches!(self.kind, Kind::Intent | Kind::Bundle))?;
        rule(self.signatures.len() <= reports::MAX_SIGNATURES)?;
        for signature in &self.signatures {
            rule(
                matches!(signature.result.as_str(), "counted" | "verified")
                    || is_refusal(&signature.result),
            )?;
        }
        Ok(())
    }

    /// Writes the receipt in its one canonical form, which is the bytes that the node signs.
    ///
    /// # Errors
    /// `bad_format` for a value or a combination that the format does not allow, and `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("epoch", Value::Uint(self.epoch));
        doc.set("rseq", Value::Uint(self.rseq));
        doc.set("prev", Value::Digest(self.prev));
        doc.set("time", Value::Time(self.time));
        doc.set("kind", Value::Code(self.kind.as_str().to_owned()));
        doc.set("digest", Value::Digest(self.digest));
        put_opt(&mut doc, "ref", self.reference.clone().map(Value::Id));
        let action = self.action.map(|a| Value::Name(a.as_str().to_owned()));
        put_opt(&mut doc, "action", action);
        put_opt(&mut doc, "by", self.by.clone().map(Value::Name));
        doc.set("result", Value::Code(self.result.clone()));
        doc.set("code", Value::Code(self.code.clone()));
        doc.set("policy_version", Value::Uint(self.policy_version));
        self.target.put(&mut doc);
        put_opt(&mut doc, "generation", self.generation.map(Value::Uint));
        put_opt(&mut doc, "approval", self.approval.map(Value::Digest));
        put_opt(
            &mut doc,
            "container",
            self.container.clone().map(Value::Name),
        );
        put_opt(&mut doc, "missing_mb", self.missing_mb.map(Value::Uint));
        doc.put_rows("image", &self.images);
        put_opt(&mut doc, "copy", self.copy.map(Value::Time));
        put_opt(&mut doc, "undo_until", self.undo_until.map(Value::Time));
        for (number, signature) in self.signatures.iter().enumerate() {
            let mut section = Section::new("signature", &(number + 1).to_string());
            put_opt(&mut section, "key", signature.key.map(Value::Keyfp));
            put_opt(
                &mut section,
                "person",
                signature.person.clone().map(Value::Name),
            );
            put_opt(&mut section, "flags", signature.flags.map(Value::Uint));
            put_opt(&mut section, "counter", signature.counter.map(Value::Uint));
            put_opt(&mut section, "list", signature.list.map(Value::Digest));
            section.set("result", Value::Code(signature.result.clone()));
            doc.add_section(section);
        }
        sw_text::write(&doc, &SCHEMA)
    }
}
