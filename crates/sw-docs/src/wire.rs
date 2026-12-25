//! The header documents of the agent protocol (contract C5 5): `starwalk-hello`,
//! `starwalk-welcome`, `starwalk-bye`, `starwalk-work`, `starwalk-workack`, `starwalk-read`,
//! `starwalk-stored` and `starwalk-csr`.
//!
//! Each is StarWalk text (C1) and at most 4096 bytes. Only the certificate request is signed, as
//! the connection authenticates the rest. The rules here are those that the bytes of one document
//! decide. Which document may follow which is the session's business, and a `time` is compared
//! with a clock by whoever holds one.

use sw_text::{Document, Field, Fields, KeyKind, PublicKey, Refusal, Schema, Type, Value};

use crate::common::{
    digest, in_range, one_of, pubkey, put_opt, rule, text, time, uint, uint_list, version,
};

/// The most bytes in a header document (C5 5).
pub const MAX_BYTES: usize = 4096;

const fn schema(format: &'static str, fields: &'static [Field<'static>]) -> Schema<'static> {
    Schema::new(format, 1, fields, &[]).with_max_bytes(MAX_BYTES)
}

/// `starwalk-hello`: the node to Horizon, first frame of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The node. Horizon checks it against the certificate.
    pub node: String,
    /// The version of the agent.
    pub agent_version: (u16, u16, u16),
    /// The protocol versions that the agent speaks.
    pub protocols: Vec<u32>,
    /// The node's clock. For finding skew, and never trusted.
    pub time: u64,
    /// The node's journal epoch.
    pub epoch: u32,
    /// The newest receipt the node has made in this epoch, 0 if none.
    pub rseq: u32,
    /// The newest receipt the node knows Horizon has stored, 0 if none.
    pub stored: u32,
}

const HELLO: [Field<'static>; 7] = [
    Field::required("node", Type::NAME),
    Field::required("agent_version", Type::VERSION),
    Field::required("protocols", Type::List(sw_text::Scalar::Uint)),
    Field::required("time", Type::TIME),
    Field::required("epoch", Type::UINT),
    Field::required("rseq", Type::UINT),
    Field::required("stored", Type::UINT),
];

/// The format of a hello.
pub const HELLO_SCHEMA: Schema<'static> = schema("starwalk-hello", &HELLO);

impl Hello {
    /// Reads a hello.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Hello, Refusal> {
        let doc = sw_text::parse(bytes, &HELLO_SCHEMA)?;
        Ok(Hello {
            node: text(&doc, "node")?,
            agent_version: version(&doc, "agent_version")?,
            protocols: uint_list(&doc, "protocols")?,
            time: time(&doc, "time")?,
            epoch: uint(&doc, "epoch")?,
            rseq: uint(&doc, "rseq")?,
            stored: uint(&doc, "stored")?,
        })
    }

    /// Writes the hello in its one canonical form. The protocols are sorted as text, which is how
    /// the list is written.
    ///
    /// # Errors
    /// `bad_format` if a value is not the canonical form of its type, or a protocol repeats.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut protocols = self.protocols.clone();
        protocols.sort_by_key(ToString::to_string);
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        let (a, b, c) = self.agent_version;
        doc.set("agent_version", Value::Version(a, b, c));
        doc.set(
            "protocols",
            Value::List(protocols.into_iter().map(Value::Uint).collect()),
        );
        doc.set("time", Value::Time(self.time));
        doc.set("epoch", Value::Uint(self.epoch));
        doc.set("rseq", Value::Uint(self.rseq));
        doc.set("stored", Value::Uint(self.stored));
        sw_text::write(&doc, &HELLO_SCHEMA)
    }
}

/// `starwalk-welcome`: Horizon to the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Welcome {
    /// The protocol version chosen from the node's list.
    pub protocol: u32,
    /// Horizon's clock.
    pub time: u64,
    /// Seconds of quiet before a side sends `PING`, 5 to 300.
    pub ping: u32,
    /// Seconds of quiet before a side closes, 15 to 900.
    pub idle: u32,
}

const WELCOME: [Field<'static>; 4] = [
    Field::required("protocol", Type::UINT),
    Field::required("time", Type::TIME),
    Field::required("ping", Type::UINT),
    Field::required("idle", Type::UINT),
];

/// The format of a welcome.
pub const WELCOME_SCHEMA: Schema<'static> = schema("starwalk-welcome", &WELCOME);

impl Welcome {
    /// Reads a welcome.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Welcome, Refusal> {
        let doc = sw_text::parse(bytes, &WELCOME_SCHEMA)?;
        let welcome = Welcome {
            protocol: uint(&doc, "protocol")?,
            time: time(&doc, "time")?,
            ping: uint(&doc, "ping")?,
            idle: uint(&doc, "idle")?,
        };
        welcome.check()?;
        Ok(welcome)
    }

    fn check(&self) -> Result<(), Refusal> {
        in_range(self.ping, 5, 300)?;
        in_range(self.idle, 15, 900)
    }

    /// Writes the welcome.
    ///
    /// # Errors
    /// `bad_format` if a value is out of range.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("protocol", Value::Uint(self.protocol));
        doc.set("time", Value::Time(self.time));
        doc.set("ping", Value::Uint(self.ping));
        doc.set("idle", Value::Uint(self.idle));
        sw_text::write(&doc, &WELCOME_SCHEMA)
    }
}

/// The words that a `BYE` may carry (C5 5).
pub const BYE_CODES: [&str; 13] = [
    "bad_format",
    "bad_version",
    "too_large",
    "bad_signature",
    "unknown_signer",
    "busy",
    "rate",
    "denied",
    "replaced",
    "idle",
    "timeout",
    "shutdown",
    "internal",
];

/// `starwalk-bye`: either way, before closing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bye {
    /// Why. One of [`BYE_CODES`].
    pub code: String,
}

const BYE: [Field<'static>; 1] = [Field::required("code", Type::CODE)];

/// The format of a bye.
pub const BYE_SCHEMA: Schema<'static> = schema("starwalk-bye", &BYE);

impl Bye {
    /// Reads a bye.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Bye, Refusal> {
        let doc = sw_text::parse(bytes, &BYE_SCHEMA)?;
        let bye = Bye {
            code: text(&doc, "code")?,
        };
        one_of(&bye.code, &BYE_CODES)?;
        Ok(bye)
    }

    /// Writes the bye.
    ///
    /// # Errors
    /// `bad_format` for a word that a bye does not carry.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        one_of(&self.code, &BYE_CODES)?;
        let mut doc = Document::new();
        doc.set("code", Value::Code(self.code.clone()));
        sw_text::write(&doc, &BYE_SCHEMA)
    }
}

/// What a piece of work is (C5 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkKind {
    /// An intent (C2).
    Intent,
    /// A policy bundle (C4).
    Bundle,
}

impl WorkKind {
    /// The word as the documents write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            WorkKind::Intent => "intent",
            WorkKind::Bundle => "bundle",
        }
    }

    /// The kind that a document writes with this word.
    #[must_use]
    pub fn from_word(word: &str) -> Option<WorkKind> {
        match word {
            "intent" => Some(WorkKind::Intent),
            "bundle" => Some(WorkKind::Bundle),
            _ => None,
        }
    }
}

/// `starwalk-work`: the first part of a `WORK` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    /// An intent or a bundle.
    pub kind: WorkKind,
    /// Horizon's name for this delivery. For an intent it is the intent's own id.
    pub id: String,
    /// The SHA-256 of the second part.
    pub digest: [u8; 32],
    /// How many signature files follow the item, 1 to 8.
    pub signatures: u32,
}

const WORK: [Field<'static>; 4] = [
    Field::required("kind", Type::CODE),
    Field::required("id", Type::ID),
    Field::required("digest", Type::DIGEST),
    Field::required("signatures", Type::UINT),
];

/// The format of a work header.
pub const WORK_SCHEMA: Schema<'static> = schema("starwalk-work", &WORK);

impl Work {
    /// Reads a work header.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Work, Refusal> {
        let doc = sw_text::parse(bytes, &WORK_SCHEMA)?;
        let work = Work {
            kind: WorkKind::from_word(&text(&doc, "kind")?).ok_or(Refusal::BadFormat)?,
            id: text(&doc, "id")?,
            digest: digest(&doc, "digest")?,
            signatures: uint(&doc, "signatures")?,
        };
        in_range(work.signatures, 1, 8)?;
        Ok(work)
    }

    /// Writes the work header.
    ///
    /// # Errors
    /// `bad_format` if a value is out of range or not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        in_range(self.signatures, 1, 8)?;
        let mut doc = Document::new();
        doc.set("kind", Value::Code(self.kind.as_str().to_owned()));
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("digest", Value::Digest(self.digest));
        doc.set("signatures", Value::Uint(self.signatures));
        sw_text::write(&doc, &WORK_SCHEMA)
    }
}

/// What the agent says of a `WORK` it received (C5 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkStatus {
    /// It is with the helper.
    Received,
    /// The node has a receipt for it already.
    Duplicate,
    /// Refused at the door, not by a decision.
    Refused,
}

impl WorkStatus {
    /// The word as the documents write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            WorkStatus::Received => "received",
            WorkStatus::Duplicate => "duplicate",
            WorkStatus::Refused => "refused",
        }
    }

    pub(crate) fn from_word(word: &str) -> Option<WorkStatus> {
        match word {
            "received" => Some(WorkStatus::Received),
            "duplicate" => Some(WorkStatus::Duplicate),
            "refused" => Some(WorkStatus::Refused),
            _ => None,
        }
    }
}

/// The codes that a refused `WORKACK` may carry (C5 5).
pub const WORKACK_CODES: [&str; 4] = ["too_large", "bad_format", "busy", "internal"];

/// `starwalk-workack`: the node to Horizon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkAck {
    /// The id of the work.
    pub id: String,
    /// What became of it.
    pub status: WorkStatus,
    /// Why it was refused: with `refused`, and only then.
    pub code: Option<String>,
}

const WORKACK: [Field<'static>; 3] = [
    Field::required("id", Type::ID),
    Field::required("status", Type::CODE),
    Field::optional("code", Type::CODE),
];

/// The format of a work answer.
pub const WORKACK_SCHEMA: Schema<'static> = schema("starwalk-workack", &WORKACK);

impl WorkAck {
    /// Reads a work answer.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<WorkAck, Refusal> {
        let doc = sw_text::parse(bytes, &WORKACK_SCHEMA)?;
        let status = WorkStatus::from_word(&text(&doc, "status")?).ok_or(Refusal::BadFormat)?;
        let ack = WorkAck {
            id: text(&doc, "id")?,
            status,
            code: doc.string("code").map(str::to_owned),
        };
        ack.check()?;
        Ok(ack)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule((self.status == WorkStatus::Refused) == self.code.is_some())?;
        self.code
            .as_ref()
            .map_or(Ok(()), |code| one_of(code, &WORKACK_CODES))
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

/// What a `READ` asks for (C5 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    /// A fresh id.
    pub id: String,
    /// `true` for logs, `false` for a report.
    pub logs: bool,
    /// The app: with logs, and only then.
    pub app: Option<String>,
    /// How many lines, 1 to 1000, only with logs.
    pub lines: Option<u32>,
    /// Since when, only with logs. Not older than 7 days, which needs a clock.
    pub since: Option<u64>,
}

const READ: [Field<'static>; 5] = [
    Field::required("id", Type::ID),
    Field::required("kind", Type::CODE),
    Field::optional("app", Type::NAME),
    Field::optional("lines", Type::UINT),
    Field::optional("since", Type::TIME),
];

/// The format of a read.
pub const READ_SCHEMA: Schema<'static> = schema("starwalk-read", &READ);

impl Read {
    /// Reads a read.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Read, Refusal> {
        let doc = sw_text::parse(bytes, &READ_SCHEMA)?;
        let logs = match text(&doc, "kind")?.as_str() {
            "report" => false,
            "logs" => true,
            _ => return Err(Refusal::BadFormat),
        };
        let read = Read {
            id: text(&doc, "id")?,
            logs,
            app: doc.string("app").map(str::to_owned),
            lines: doc.uint("lines"),
            since: doc.time("since"),
        };
        read.check()?;
        Ok(read)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule(self.logs == self.app.is_some())?;
        rule(self.logs || (self.lines.is_none() && self.since.is_none()))?;
        match self.lines {
            Some(lines) => in_range(lines, 1, 1000),
            None => Ok(()),
        }
    }

    /// Writes the read.
    ///
    /// # Errors
    /// `bad_format` for a key that does not belong with the kind, or a value out of range.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("id", Value::Id(self.id.clone()));
        let kind = if self.logs { "logs" } else { "report" };
        doc.set("kind", Value::Code(kind.to_owned()));
        put_opt(&mut doc, "app", self.app.clone().map(Value::Name));
        put_opt(&mut doc, "lines", self.lines.map(Value::Uint));
        put_opt(&mut doc, "since", self.since.map(Value::Time));
        sw_text::write(&doc, &READ_SCHEMA)
    }
}

/// `starwalk-stored`: how far Horizon has stored a node's receipts. It is also the file that the
/// agent and the listener keep this position in (C10 7 and 9.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    /// The journal epoch.
    pub epoch: u32,
    /// The newest receipt stored, with none missing before it.
    pub rseq: u32,
}

const STORED: [Field<'static>; 2] = [
    Field::required("epoch", Type::UINT),
    Field::required("rseq", Type::UINT),
];

/// The format of a stored position.
pub const STORED_SCHEMA: Schema<'static> = schema("starwalk-stored", &STORED);

impl Stored {
    /// Reads a position.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Stored, Refusal> {
        let doc = sw_text::parse(bytes, &STORED_SCHEMA)?;
        Ok(Stored {
            epoch: uint(&doc, "epoch")?,
            rseq: uint(&doc, "rseq")?,
        })
    }

    /// Writes the position.
    ///
    /// # Errors
    /// Only if the schema itself is broken.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("epoch", Value::Uint(self.epoch));
        doc.set("rseq", Value::Uint(self.rseq));
        sw_text::write(&doc, &STORED_SCHEMA)
    }
}

/// `starwalk-csr`: the first part of `RENEW`, signed with the new key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Csr {
    /// The node.
    pub node: String,
    /// `renew` on the agent connection, `enrol` in C8.
    pub purpose: String,
    /// The node's new TLS key: a software key.
    pub public_key: PublicKey,
    /// Horizon accepts this within 300 seconds of its own clock.
    pub time: u64,
}

const CSR: [Field<'static>; 4] = [
    Field::required("node", Type::NAME),
    Field::required("purpose", Type::CODE),
    Field::required("public_key", Type::PUBKEY),
    Field::required("time", Type::TIME),
];

/// The format of a certificate request.
pub const CSR_SCHEMA: Schema<'static> = schema("starwalk-csr", &CSR);

impl Csr {
    /// Reads a certificate request. The signature over it is checked by the reader of the frame,
    /// against the key inside (C5 9).
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Csr, Refusal> {
        let doc = sw_text::parse(bytes, &CSR_SCHEMA)?;
        let csr = Csr {
            node: text(&doc, "node")?,
            purpose: text(&doc, "purpose")?,
            public_key: pubkey(&doc, "public_key")?,
            time: time(&doc, "time")?,
        };
        csr.check()?;
        Ok(csr)
    }

    fn check(&self) -> Result<(), Refusal> {
        one_of(&self.purpose, &["renew", "enrol"])?;
        rule(self.public_key.kind() == KeyKind::Software)
    }

    /// Writes the certificate request.
    ///
    /// # Errors
    /// `bad_format` for a hardware key or another purpose.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("purpose", Value::Code(self.purpose.clone()));
        doc.set("public_key", Value::Pubkey(self.public_key.clone()));
        doc.set("time", Value::Time(self.time));
        sw_text::write(&doc, &CSR_SCHEMA)
    }
}

#[cfg(test)]
mod tests {
    use super::{Bye, Csr, Hello, Read, Stored, Welcome, Work, WorkAck, WorkKind, WorkStatus};
    use sw_text::Refusal;

    /// Every document of the worked example of C5 12 is read and written back to the same bytes.
    #[test]
    fn wire_examples() {
        macro_rules! round_trip {
            ($type:ty, $name:literal) => {{
                let bytes =
                    include_bytes!(concat!("../../../docs/contracts/examples/wire/", $name));
                let value = <$type>::parse(bytes).expect($name);
                assert_eq!(value.to_bytes().as_deref(), Ok(&bytes[..]), "{}", $name);
                value
            }};
        }
        let hello = round_trip!(Hello, "hello");
        assert_eq!(hello.node, "app-1");
        assert_eq!(hello.protocols, [1]);
        assert_eq!(
            (hello.epoch, hello.rseq, hello.stored),
            (1_797_599_000, 2, 1)
        );
        round_trip!(Welcome, "welcome");
        round_trip!(Bye, "bye");
        let work = round_trip!(Work, "work");
        assert_eq!(work.kind, WorkKind::Intent);
        assert_eq!(work.signatures, 2);
        let ack = round_trip!(WorkAck, "workack");
        assert_eq!(ack.status, WorkStatus::Received);
        round_trip!(Read, "read");
        round_trip!(Stored, "stored");
        round_trip!(Csr, "csr");
    }

    #[test]
    fn a_read_keeps_to_its_kind() {
        let base = "format = starwalk-read\nversion = 1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\n";
        let report = format!("{base}kind = report\n");
        assert!(Read::parse(report.as_bytes()).is_ok());
        for extra in ["app = shop\n", "lines = 5\n", "since = 1797603000\n"] {
            let text = format!("{base}kind = report\n{extra}");
            assert_eq!(
                Read::parse(text.as_bytes()),
                Err(Refusal::BadFormat),
                "{extra}"
            );
        }
        for (lines, ok) in [("1", true), ("1000", true), ("0", false), ("1001", false)] {
            let text = format!("{base}kind = logs\napp = shop\nlines = {lines}\n");
            assert_eq!(Read::parse(text.as_bytes()).is_ok(), ok, "lines {lines}");
        }
        let no_app = format!("{base}kind = logs\n");
        assert_eq!(Read::parse(no_app.as_bytes()), Err(Refusal::BadFormat));
    }

    #[test]
    fn a_work_answer_has_a_code_only_when_refused() {
        let base = "format = starwalk-workack\nversion = 1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\n";
        for (rest, ok) in [
            ("status = received\n", true),
            ("status = duplicate\n", true),
            ("status = refused\ncode = busy\n", true),
            ("status = refused\n", false),
            ("status = received\ncode = busy\n", false),
            ("status = refused\ncode = expired\n", false),
        ] {
            let text = format!("{base}{rest}");
            assert_eq!(WorkAck::parse(text.as_bytes()).is_ok(), ok, "{rest}");
        }
    }

    #[test]
    fn hello_protocols_are_written_in_byte_order() {
        let hello = Hello {
            node: "app-1".to_owned(),
            agent_version: (0, 1, 0),
            protocols: vec![2, 10, 1],
            time: 1,
            epoch: 0,
            rseq: 0,
            stored: 0,
        };
        let bytes = hello.to_bytes().expect("written");
        assert!(String::from_utf8_lossy(&bytes).contains("protocols = 1,10,2\n"));
        assert_eq!(
            Hello::parse(&bytes).map(|h| h.protocols),
            Ok(vec![1, 10, 2])
        );
    }
}
