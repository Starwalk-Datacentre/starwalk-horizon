//! The documents of C8 that the node's programs use: `starwalk-enrol`, the proof that a node holds
//! its new TLS key; `starwalk-nodeconf`, where a node's agent connects; and `starwalk-error`, the
//! one form of a refusal on the API and on the local sockets (C10 3.1).

use sw_text::{Document, Field, Fields, KeyKind, PublicKey, Refusal, Schema, Type, Value};

use crate::common::{pubkey, put_opt, rule, text, time, uint};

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

#[cfg(test)]
mod tests {
    use super::{Enrol, ErrorDoc, NodeConf};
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
