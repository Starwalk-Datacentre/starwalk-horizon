//! Horizon's config, `/etc/starwalk/horizon.conf` (contract C9 7): `starwalk-config`. Root writes it
//! when Horizon goes live, and the web process and the agent listener read it.

use sw_text::{Document, Field, Fields, Refusal, Schema, Type, Value};

use crate::common::{boolean, one_of, put_opt, rule, text, time};

const FIELDS: [Field<'static>; 8] = [
    Field::required("org", Type::TEXT),
    Field::required("address", Type::HOST),
    Field::required("people_port", Type::PORT),
    Field::required("agent_port", Type::PORT),
    Field::required("mode", Type::CODE),
    Field::optional("node", Type::NAME),
    Field::required("software_keys", Type::BOOL),
    Field::required("created", Type::TIME),
];

/// The format of the config: `starwalk-config`, version 1, at most 2048 bytes.
pub const SCHEMA: Schema<'static> =
    Schema::new("starwalk-config", 1, &FIELDS, &[]).with_max_bytes(2048);

/// How Horizon runs (design 14.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Horizon and one node on one machine. The claims for that machine are narrower.
    Single,
    /// Horizon on a machine of its own.
    Separate,
}

impl Mode {
    /// The value of the `mode` key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Single => "single",
            Mode::Separate => "separate",
        }
    }
}

/// The config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The organisation's name.
    pub org: String,
    /// The address people and nodes use. It cannot change (C7 3.1).
    pub address: String,
    /// The port people use.
    pub people_port: u16,
    /// The port nodes use.
    pub agent_port: u16,
    /// Single machine or separate.
    pub mode: Mode,
    /// The local node's name, only with `single`.
    pub node: Option<String>,
    /// Whether people may sign in with a software key and register one (C8 4). Only root changes it.
    pub software_keys: bool,
    /// When the file was first written.
    pub created: u64,
}

impl Config {
    /// Reads a config.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// `mode` that is not `single` or `separate`, or a `node` with `separate`.
    pub fn parse(bytes: &[u8]) -> Result<Config, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let mode = text(&doc, "mode")?;
        one_of(&mode, &["single", "separate"])?;
        let config = Config {
            org: text(&doc, "org")?,
            address: text(&doc, "address")?,
            people_port: crate::common::port_opt(&doc, "people_port").ok_or(Refusal::BadFormat)?,
            agent_port: crate::common::port_opt(&doc, "agent_port").ok_or(Refusal::BadFormat)?,
            mode: if mode == "single" {
                Mode::Single
            } else {
                Mode::Separate
            },
            node: doc.string("node").map(str::to_owned),
            software_keys: boolean(&doc, "software_keys")?,
            created: time(&doc, "created")?,
        };
        config.check()?;
        Ok(config)
    }

    /// The rule of one config alone: a local node is named only in single machine mode.
    ///
    /// # Errors
    /// `bad_format` if it is broken.
    pub fn check(&self) -> Result<(), Refusal> {
        rule(self.node.is_none() || self.mode == Mode::Single)
    }

    /// Writes the config in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken or a value is not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("org", Value::Text(self.org.clone()));
        doc.set("address", Value::Host(self.address.clone()));
        doc.set("people_port", Value::Port(self.people_port));
        doc.set("agent_port", Value::Port(self.agent_port));
        doc.set("mode", Value::Code(self.mode.as_str().to_owned()));
        put_opt(&mut doc, "node", self.node.clone().map(Value::Name));
        doc.set("software_keys", Value::Bool(self.software_keys));
        doc.set("created", Value::Time(self.created));
        sw_text::write(&doc, &SCHEMA)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Config, Mode};

    const EXAMPLE: &str = "format = starwalk-config\nversion = 1\norg = example-org\naddress = 10.0.0.5\npeople_port = 8443\nagent_port = 9443\nmode = single\nnode = this-machine\nsoftware_keys = no\ncreated = 1797603000\n";

    #[test]
    fn the_worked_example_reads_and_writes_back() {
        let config = Config::parse(EXAMPLE.as_bytes()).unwrap();
        assert_eq!(config.mode, Mode::Single);
        assert_eq!(config.node.as_deref(), Some("this-machine"));
        assert_eq!(config.to_bytes().unwrap(), EXAMPLE.as_bytes());
    }

    #[test]
    fn a_node_is_named_only_in_single_machine_mode() {
        let separate = EXAMPLE.replace("mode = single", "mode = separate");
        assert!(Config::parse(separate.as_bytes()).is_err());
        let without = separate.replace("node = this-machine\n", "");
        assert!(Config::parse(without.as_bytes()).is_ok());
    }
}
