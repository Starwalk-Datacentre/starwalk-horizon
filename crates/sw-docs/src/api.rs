//! The documents of C8: `starwalk-enrol`, the proof that a node holds its new TLS key;
//! `starwalk-nodeconf`, where a node's agent connects; `starwalk-error`, the one form of a refusal on
//! the API and on the local sockets (C10 3.1); the four of the people's side, `starwalk-challenge`
//! and `starwalk-session` (signing in with a key), `starwalk-keys` (registering signing keys) and
//! `starwalk-proposals` (the list of what waits); and `starwalk-swconf` and `starwalk-swnode`, what
//! `sw` keeps (C8 3.1).

use sw_text::{
    Document, Field, Fields, KeyKind, PublicKey, Refusal, Schema, Section, SectionKind, Type, Value,
};

use crate::common::{digest, pubkey, put_opt, rule, text, time, uint};

/// A number that may be left out.
fn optional_uint(doc: &Document, key: &str) -> Result<Option<u32>, Refusal> {
    match doc.get(key) {
        Some(_) => uint(doc, key).map(Some),
        None => Ok(None),
    }
}

/// `starwalk-enrol`: signed by the new TLS key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrol {
    /// The node.
    pub node: String,
    /// The new TLS key.
    pub public_key: PublicKey,
    /// The report key.
    pub report_key: PublicKey,
    /// Within 300 seconds of Horizon's clock.
    pub time: u64,
}

const ENROL: [Field<'static>; 4] = [
    Field::required("node", Type::NAME),
    Field::required("public_key", Type::PUBKEY),
    Field::required("report_key", Type::PUBKEY),
    Field::required("time", Type::TIME),
];

/// The format of an enrolment proof.
pub const ENROL_SCHEMA: Schema<'static> = Schema::new("starwalk-enrol", 1, &ENROL, &[]);

impl Enrol {
    /// Reads an enrolment proof. Its signature is checked against `public_key`, as for a
    /// certificate request (C8 6).
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Enrol, Refusal> {
        let doc = sw_text::parse(bytes, &ENROL_SCHEMA)?;
        let enrol = Enrol {
            node: text(&doc, "node")?,
            public_key: pubkey(&doc, "public_key")?,
            report_key: pubkey(&doc, "report_key")?,
            time: time(&doc, "time")?,
        };
        enrol.check()?;
        Ok(enrol)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule(self.public_key.kind() == KeyKind::Software)?;
        rule(self.report_key.kind() == KeyKind::Software)
    }

    /// Writes the proof.
    ///
    /// # Errors
    /// `bad_format` for a hardware key.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("public_key", Value::Pubkey(self.public_key.clone()));
        doc.set("report_key", Value::Pubkey(self.report_key.clone()));
        doc.set("time", Value::Time(self.time));
        sw_text::write(&doc, &ENROL_SCHEMA)
    }
}

/// `starwalk-nodeconf`: kept on the node at `/etc/starwalk-node/node.conf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConf {
    /// The node.
    pub node: String,
    /// Where the agent connects.
    pub horizon: String,
    /// The port there.
    pub agent_port: u16,
}

const NODECONF: [Field<'static>; 3] = [
    Field::required("node", Type::NAME),
    Field::required("horizon", Type::HOST),
    Field::required("agent_port", Type::PORT),
];

/// The format of a node's config.
pub const NODECONF_SCHEMA: Schema<'static> = Schema::new("starwalk-nodeconf", 1, &NODECONF, &[]);

impl NodeConf {
    /// Reads a node's config.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<NodeConf, Refusal> {
        let doc = sw_text::parse(bytes, &NODECONF_SCHEMA)?;
        Ok(NodeConf {
            node: text(&doc, "node")?,
            horizon: text(&doc, "horizon")?,
            agent_port: match doc.get("agent_port") {
                Some(Value::Port(port)) => *port,
                _ => return Err(Refusal::Internal),
            },
        })
    }

    /// Writes the config.
    ///
    /// # Errors
    /// `bad_format` if a value is not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("horizon", Value::Host(self.horizon.clone()));
        doc.set("agent_port", Value::Port(self.agent_port));
        sw_text::write(&doc, &NODECONF_SCHEMA)
    }
}

/// `starwalk-error`: a refusal as a document. It never holds text from the caller.
///
/// A reader takes any `code` that has the form of one: C8 7 lists the codes of the API, C10 adds
/// those of the local sockets, and no contract gives one list. A code that a reader does not know
/// is a refusal all the same. A writer here only writes codes from those lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorDoc {
    /// The code.
    pub code: String,
    /// Seconds to wait, only with `rate`.
    pub retry: Option<u32>,
}

const ERROR: [Field<'static>; 2] = [
    Field::required("code", Type::CODE),
    Field::optional("retry", Type::UINT),
];

/// The format of an error.
pub const ERROR_SCHEMA: Schema<'static> = Schema::new("starwalk-error", 1, &ERROR, &[]);

impl ErrorDoc {
    /// An error with a code and no `retry`.
    #[must_use]
    pub fn new(code: &str) -> ErrorDoc {
        ErrorDoc {
            code: code.to_owned(),
            retry: None,
        }
    }

    /// Reads an error.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<ErrorDoc, Refusal> {
        let doc = sw_text::parse(bytes, &ERROR_SCHEMA)?;
        let error = ErrorDoc {
            code: text(&doc, "code")?,
            retry: match doc.get("retry") {
                Some(_) => Some(uint(&doc, "retry")?),
                None => None,
            },
        };
        error.check()?;
        Ok(error)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule(self.retry.is_none() || self.code == "rate")
    }

    /// Writes the error.
    ///
    /// # Errors
    /// `bad_format` for a `retry` without `rate`, or a `code` that is not the form of one.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("code", Value::Code(self.code.clone()));
        put_opt(&mut doc, "retry", self.retry.map(Value::Uint));
        sw_text::write(&doc, &ERROR_SCHEMA)
    }
}

/// `starwalk-challenge`: what a person's key signs to sign in (C8 4). The namespace is `starwalk-request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// The person, from the certificate.
    pub person: String,
    /// Random, used once.
    pub nonce: String,
    /// When it was made.
    pub time: u64,
    /// The SHA-256 of the DER of the certificate that this connection presented.
    pub cert: [u8; 32],
}

const CHALLENGE: [Field<'static>; 4] = [
    Field::required("person", Type::NAME),
    Field::required("nonce", Type::ID),
    Field::required("time", Type::TIME),
    Field::required("cert", Type::DIGEST),
];

/// The format of a challenge.
pub const CHALLENGE_SCHEMA: Schema<'static> = Schema::new("starwalk-challenge", 1, &CHALLENGE, &[]);

impl Challenge {
    /// Reads a challenge.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Challenge, Refusal> {
        let doc = sw_text::parse(bytes, &CHALLENGE_SCHEMA)?;
        Ok(Challenge {
            person: text(&doc, "person")?,
            nonce: text(&doc, "nonce")?,
            time: time(&doc, "time")?,
            cert: digest(&doc, "cert")?,
        })
    }

    /// Writes the challenge. These bytes are what the key signs.
    ///
    /// # Errors
    /// `bad_format` if a value is not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("person", Value::Name(self.person.clone()));
        doc.set("nonce", Value::Id(self.nonce.clone()));
        doc.set("time", Value::Time(self.time));
        doc.set("cert", Value::Digest(self.cert));
        sw_text::write(&doc, &CHALLENGE_SCHEMA)
    }
}

/// `starwalk-session`: what signing in gives (C8 4). The token is sent as `Authorization: Bearer` on a
/// connection with the same certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionDoc {
    /// The person.
    pub person: String,
    /// 128 random bits.
    pub token: String,
    /// An hour after it was made.
    pub expires: u64,
}

const SESSION: [Field<'static>; 3] = [
    Field::required("person", Type::NAME),
    Field::required("token", Type::ID),
    Field::required("expires", Type::TIME),
];

/// The format of a session.
pub const SESSION_SCHEMA: Schema<'static> = Schema::new("starwalk-session", 1, &SESSION, &[]);

impl SessionDoc {
    /// Reads a session.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<SessionDoc, Refusal> {
        let doc = sw_text::parse(bytes, &SESSION_SCHEMA)?;
        Ok(SessionDoc {
            person: text(&doc, "person")?,
            token: text(&doc, "token")?,
            expires: time(&doc, "expires")?,
        })
    }

    /// Writes the session.
    ///
    /// # Errors
    /// `bad_format` if a value is not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("person", Value::Name(self.person.clone()));
        doc.set("token", Value::Id(self.token.clone()));
        doc.set("expires", Value::Time(self.expires));
        sw_text::write(&doc, &SESSION_SCHEMA)
    }
}

/// `starwalk-keys`: the signing keys of a person (C8 4 and 5), one to four, used in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    /// The person, who must be the caller.
    pub person: String,
    /// `key_1` and on. Never empty, never more than four.
    pub keys: Vec<PublicKey>,
}

const KEYS: [Field<'static>; 5] = [
    Field::required("person", Type::NAME),
    Field::required("key_1", Type::PUBKEY),
    Field::optional("key_2", Type::PUBKEY),
    Field::optional("key_3", Type::PUBKEY),
    Field::optional("key_4", Type::PUBKEY),
];

const KEY_NAMES: [&str; 4] = ["key_1", "key_2", "key_3", "key_4"];

/// The format of a keys document.
pub const KEYS_SCHEMA: Schema<'static> = Schema::new("starwalk-keys", 1, &KEYS, &[]);

impl Keys {
    /// Reads a keys document.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Keys, Refusal> {
        let doc = sw_text::parse(bytes, &KEYS_SCHEMA)?;
        let mut keys = Vec::new();
        for name in KEY_NAMES {
            if doc.get(name).is_some() {
                keys.push(pubkey(&doc, name)?);
            }
        }
        Ok(Keys {
            person: text(&doc, "person")?,
            keys,
        })
    }

    /// Writes the document.
    ///
    /// # Errors
    /// `bad_format` for no key, or more than four.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        rule((1..=KEY_NAMES.len()).contains(&self.keys.len()))?;
        let mut doc = Document::new();
        doc.set("person", Value::Name(self.person.clone()));
        for (name, key) in KEY_NAMES.iter().zip(&self.keys) {
            doc.set(name, Value::Pubkey(key.clone()));
        }
        sw_text::write(&doc, &KEYS_SCHEMA)
    }
}

/// One entry of `starwalk-proposals` (C8 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// The name of its section. A writer names it for the first 8 characters of the id. A reader takes
    /// what it finds: whether the two agree is for the reader that shows the list to check.
    pub section: String,
    /// The intent's id.
    pub id: String,
    /// The node.
    pub node: String,
    /// The app.
    pub app: String,
    /// The environment.
    pub environment: String,
    /// `deploy` or `remove`.
    pub action: String,
    /// Who proposed it.
    pub proposer: String,
    /// When Horizon made the intent.
    pub created: u64,
    /// When it ends.
    pub expires: u64,
    /// The SHA-256 of the intent bytes, the request digest `sw` shows.
    pub digest: [u8; 32],
    /// How many signatures Horizon holds.
    pub signatures: u32,
}

/// `starwalk-proposals`: what waits, in order of `created` (C8 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposals {
    /// When the list was made.
    pub time: u64,
    /// The proposals.
    pub items: Vec<Proposal>,
}

const PROPOSALS_TOP: [Field<'static>; 1] = [Field::required("time", Type::TIME)];

const PROPOSAL: [Field<'static>; 10] = [
    Field::required("id", Type::ID),
    Field::required("node", Type::NAME),
    Field::required("app", Type::NAME),
    Field::required("environment", Type::NAME),
    Field::required("action", Type::NAME),
    Field::required("proposer", Type::NAME),
    Field::required("created", Type::TIME),
    Field::required("expires", Type::TIME),
    Field::required("digest", Type::DIGEST),
    Field::required("signatures", Type::UINT),
];

const PROPOSALS_SECTIONS: [SectionKind<'static>; 1] =
    [SectionKind::new("proposal", usize::MAX, &PROPOSAL)];

/// The format of the list of proposals.
pub const PROPOSALS_SCHEMA: Schema<'static> =
    Schema::new("starwalk-proposals", 1, &PROPOSALS_TOP, &PROPOSALS_SECTIONS);

impl Proposal {
    /// The name that a writer gives a proposal's section: the first 8 characters of its id.
    #[must_use]
    pub fn short(id: &str) -> String {
        id.chars().take(8).collect()
    }
}

impl Proposals {
    /// Reads the list. The section names, the order and the ids are the reader's to check: the format holds
    /// the keys and their types, and a reader that shows a list does not trust it.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Proposals, Refusal> {
        let doc = sw_text::parse(bytes, &PROPOSALS_SCHEMA)?;
        let mut items = Vec::new();
        for section in doc.sections("proposal") {
            items.push(Proposal {
                section: section.name().to_owned(),
                id: text(section, "id")?,
                node: text(section, "node")?,
                app: text(section, "app")?,
                environment: text(section, "environment")?,
                action: text(section, "action")?,
                proposer: text(section, "proposer")?,
                created: time(section, "created")?,
                expires: time(section, "expires")?,
                digest: digest(section, "digest")?,
                signatures: uint(section, "signatures")?,
            });
        }
        Ok(Proposals {
            time: time(&doc, "time")?,
            items,
        })
    }

    /// Writes the list.
    ///
    /// # Errors
    /// `bad_format` if two entries have the same section name, or a value is not canonical.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("time", Value::Time(self.time));
        for (number, item) in self.items.iter().enumerate() {
            // A name twice would replace the section before it and lose a proposal.
            rule(
                !self
                    .items
                    .iter()
                    .take(number)
                    .any(|other| other.section == item.section),
            )?;
            let mut section = Section::new("proposal", &item.section);
            section.set("id", Value::Id(item.id.clone()));
            section.set("node", Value::Name(item.node.clone()));
            section.set("app", Value::Name(item.app.clone()));
            section.set("environment", Value::Name(item.environment.clone()));
            section.set("action", Value::Name(item.action.clone()));
            section.set("proposer", Value::Name(item.proposer.clone()));
            section.set("created", Value::Time(item.created));
            section.set("expires", Value::Time(item.expires));
            section.set("digest", Value::Digest(item.digest));
            section.set("signatures", Value::Uint(item.signatures));
            doc.add_section(section);
        }
        sw_text::write(&doc, &PROPOSALS_SCHEMA)
    }
}

/// `starwalk-swconf`: `sw.conf`, what `sw` keeps about Horizon and about the person (C8 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwConf {
    /// Horizon's address, as the person uses it.
    pub horizon: String,
    /// The people port.
    pub people_port: u16,
    /// The name on the person's certificate.
    pub person: String,
    /// The signing key's file, as `ssh-keygen -f` takes it.
    pub key: Option<String>,
}

const SWCONF: [Field<'static>; 4] = [
    Field::required("horizon", Type::HOST),
    Field::required("people_port", Type::PORT),
    Field::required("person", Type::NAME),
    Field::optional("key", Type::TEXT),
];

/// The format of `sw.conf`.
pub const SWCONF_SCHEMA: Schema<'static> =
    Schema::new("starwalk-swconf", 1, &SWCONF, &[]).with_max_bytes(1024);

impl SwConf {
    /// Reads the file.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<SwConf, Refusal> {
        let doc = sw_text::parse(bytes, &SWCONF_SCHEMA)?;
        Ok(SwConf {
            horizon: text(&doc, "horizon")?,
            people_port: match doc.get("people_port") {
                Some(Value::Port(port)) => *port,
                _ => return Err(Refusal::Internal),
            },
            person: text(&doc, "person")?,
            key: match doc.get("key") {
                Some(_) => Some(text(&doc, "key")?),
                None => None,
            },
        })
    }

    /// Writes the file.
    ///
    /// # Errors
    /// `bad_format` for a value that is not the form of its type, such as a path with a byte that is not
    /// printable ASCII, and `too_large` past the limit of a `text`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("horizon", Value::Host(self.horizon.clone()));
        doc.set("people_port", Value::Port(self.people_port));
        doc.set("person", Value::Name(self.person.clone()));
        put_opt(&mut doc, "key", self.key.clone().map(Value::Text));
        sw_text::write(&doc, &SWCONF_SCHEMA)
    }
}

/// `starwalk-swnode`: what `sw` keeps about a node it has pinned, one file for each (C8 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwNode {
    /// The node, which is also the file's name.
    pub node: String,
    /// The pinned report key.
    pub report_key: PublicKey,
    /// When it was pinned.
    pub pinned: u64,
    /// The epoch of the last receipt verified (C6 9).
    pub epoch: Option<u32>,
    /// The number of that receipt.
    pub rseq: Option<u32>,
    /// Its digest.
    pub rdigest: Option<[u8; 32]>,
    /// The number of the last report seen.
    pub seq: Option<u32>,
    /// The highest policy version of a bundle that this `sw` sent for the node.
    pub bundle: Option<u32>,
}

const SWNODE: [Field<'static>; 8] = [
    Field::required("node", Type::NAME),
    Field::required("report_key", Type::PUBKEY),
    Field::required("pinned", Type::TIME),
    Field::optional("epoch", Type::UINT),
    Field::optional("rseq", Type::UINT),
    Field::optional("rdigest", Type::DIGEST),
    Field::optional("seq", Type::UINT),
    Field::optional("bundle", Type::UINT),
];

/// The format of a pinned node.
pub const SWNODE_SCHEMA: Schema<'static> =
    Schema::new("starwalk-swnode", 1, &SWNODE, &[]).with_max_bytes(512);

impl SwNode {
    /// Reads the file.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<SwNode, Refusal> {
        let doc = sw_text::parse(bytes, &SWNODE_SCHEMA)?;
        let node = SwNode {
            node: text(&doc, "node")?,
            report_key: pubkey(&doc, "report_key")?,
            pinned: time(&doc, "pinned")?,
            epoch: optional_uint(&doc, "epoch")?,
            rseq: optional_uint(&doc, "rseq")?,
            rdigest: match doc.get("rdigest") {
                Some(_) => Some(digest(&doc, "rdigest")?),
                None => None,
            },
            seq: optional_uint(&doc, "seq")?,
            bundle: optional_uint(&doc, "bundle")?,
        };
        node.check()?;
        Ok(node)
    }

    fn check(&self) -> Result<(), Refusal> {
        // A report key is a software key (C6 3), as in the registry.
        rule(self.report_key.kind() == KeyKind::Software)
    }

    /// Writes the file.
    ///
    /// # Errors
    /// `bad_format` for a hardware key or a value that is not the form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("report_key", Value::Pubkey(self.report_key.clone()));
        doc.set("pinned", Value::Time(self.pinned));
        put_opt(&mut doc, "epoch", self.epoch.map(Value::Uint));
        put_opt(&mut doc, "rseq", self.rseq.map(Value::Uint));
        put_opt(&mut doc, "rdigest", self.rdigest.map(Value::Digest));
        put_opt(&mut doc, "seq", self.seq.map(Value::Uint));
        put_opt(&mut doc, "bundle", self.bundle.map(Value::Uint));
        sw_text::write(&doc, &SWNODE_SCHEMA)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Challenge, Enrol, ErrorDoc, Keys, NodeConf, Proposal, Proposals, SessionDoc, SwNode,
    };
    use sw_text::Refusal;

    fn example(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../docs/contracts/examples/api/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).expect(name)
    }

    #[test]
    fn the_api_examples() {
        let bytes = example("enrol");
        assert_eq!(Enrol::parse(&bytes).and_then(|e| e.to_bytes()), Ok(bytes));
        let bytes = example("nodeconf");
        assert_eq!(
            NodeConf::parse(&bytes).and_then(|c| c.to_bytes()),
            Ok(bytes)
        );
    }

    #[test]
    fn the_people_side_examples() {
        let bytes = example("challenge");
        let challenge = Challenge::parse(&bytes).expect("a challenge");
        assert_eq!(challenge.person, "admin-ops");
        assert_eq!(challenge.to_bytes(), Ok(bytes));
        let bytes = example("session");
        let session = SessionDoc::parse(&bytes).expect("a session");
        assert_eq!(session.expires, 1_797_607_400);
        assert_eq!(session.to_bytes(), Ok(bytes));
        let bytes = example("keys");
        let keys = Keys::parse(&bytes).expect("keys");
        assert_eq!(keys.keys.len(), 1);
        assert_eq!(keys.to_bytes(), Ok(bytes));
        let bytes = example("proposals");
        let list = Proposals::parse(&bytes).expect("proposals");
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].section, Proposal::short(&list.items[0].id));
        assert_eq!(list.to_bytes(), Ok(bytes));
    }

    #[test]
    fn keys_hold_one_to_four_and_no_gap() {
        let keys = Keys::parse(&example("keys")).expect("keys");
        let none = Keys {
            person: keys.person.clone(),
            keys: Vec::new(),
        };
        assert_eq!(none.to_bytes(), Err(Refusal::BadFormat));
        let five = Keys {
            person: keys.person.clone(),
            keys: vec![keys.keys[0].clone(); 5],
        };
        assert_eq!(five.to_bytes(), Err(Refusal::BadFormat));
        // key_2 with no key_1 is not a document.
        let text = String::from_utf8(example("keys")).expect("text");
        let gap = text.replace("key_1 =", "key_2 =");
        assert_eq!(Keys::parse(gap.as_bytes()), Err(Refusal::BadFormat));
    }

    #[test]
    fn a_pinned_node_is_read_as_written_and_takes_a_software_key_only() {
        let bytes = example("swnode");
        let node = SwNode::parse(&bytes).expect("a pinned node");
        assert_eq!(node.node, "app-3");
        assert_eq!(node.to_bytes(), Ok(bytes));
        let hardware = Keys::parse(&example("keys")).expect("keys").keys.remove(0);
        let wrong = SwNode {
            report_key: hardware,
            ..node.clone()
        };
        assert_eq!(wrong.to_bytes(), Err(Refusal::BadFormat));
        // With nothing of the chain yet, only what was pinned is written.
        let fresh = SwNode {
            epoch: None,
            rseq: None,
            rdigest: None,
            seq: None,
            ..node
        };
        let text = String::from_utf8(fresh.to_bytes().expect("written")).expect("text");
        assert!(!text.contains("epoch") && !text.contains("seq"), "{text}");
    }

    #[test]
    fn retry_comes_only_with_rate() {
        let rate = ErrorDoc {
            code: "rate".to_owned(),
            retry: Some(5),
        };
        let bytes = rate.to_bytes().expect("written");
        assert_eq!(ErrorDoc::parse(&bytes), Ok(rate));
        let busy = ErrorDoc {
            code: "busy".to_owned(),
            retry: Some(5),
        };
        assert_eq!(busy.to_bytes(), Err(Refusal::BadFormat));
        assert_eq!(ErrorDoc::new("Busy").to_bytes(), Err(Refusal::BadFormat));
    }
}
