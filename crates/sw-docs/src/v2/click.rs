//! The click of contract C2 9: `starwalk-click`, version 1.
//!
//! Horizon says it over the connection that the server opened, and it is not signed. So a server believes nothing
//! of it but the verb and the name. There is no key for anything else, and one more key is `bad_format`: a click
//! cannot carry a version, a port or a power. Everything that needs the server's clock, its rules or its state
//! (C2 9.3 from check 2 on) is not here.

use sw_text::{Document, Field, Fields, Refusal, Schema, Type, Value};

use super::{Action, word};
use crate::common::{rule, text, time};

const FIELDS: [Field<'static>; 7] = [
    Field::required("id", Type::ID),
    Field::required("node", Type::NAME),
    Field::required("created", Type::TIME),
    Field::required("verb", Type::NAME),
    Field::optional("app", Type::NAME),
    Field::optional("docker", Type::DOCKERID),
    Field::required("by", Type::NAME),
];

/// The format of a click: at most 512 bytes and 16 lines.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-click", 1, &FIELDS, &[])
    .with_max_bytes(512)
    .with_max_lines(16);

/// The verbs of a click (C2 9.2).
pub const VERBS: [Action; 8] = [
    Action::Backup,
    Action::Lock,
    Action::Restart,
    Action::SelfOff,
    Action::Start,
    Action::Stop,
    Action::Undo,
    Action::Update,
];

/// The verbs that a container in Docker takes too.
pub const DOCKER_VERBS: [Action; 3] = [Action::Restart, Action::Start, Action::Stop];

/// What something is done to: an app of StarWalk, a container in Docker, or the server itself.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    /// An app, by its name.
    App(String),
    /// A container in Docker, by its id.
    Docker([u8; 32]),
    /// The server. Only for `lock` and `unlock`.
    Server,
}

impl Target {
    /// From the two keys `app` and `docker`, of which at most one is there.
    pub(crate) fn from_keys<F: Fields>(f: &F) -> Result<Target, Refusal> {
        match (
            f.string("app"),
            f.get("docker").and_then(Value::as_dockerid),
        ) {
            (Some(app), None) => Ok(Target::App(app.to_owned())),
            (None, Some(id)) => Ok(Target::Docker(*id)),
            (None, None) => Ok(Target::Server),
            (Some(_), Some(_)) => Err(Refusal::BadFormat),
        }
    }

    pub(crate) fn put(&self, doc: &mut Document) {
        match self {
            Target::App(app) => doc.set("app", Value::Name(app.clone())),
            Target::Docker(id) => doc.set("docker", Value::Dockerid(*id)),
            Target::Server => {}
        }
    }
}

/// A click.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Click {
    /// Used once.
    pub id: String,
    /// The server it is for.
    pub node: String,
    /// When Horizon made it.
    pub created: u64,
    /// One of [`VERBS`].
    pub verb: Action,
    /// The app or the container. The server only with `lock`.
    pub target: Target,
    /// The person that Horizon names. It is Horizon's word.
    pub by: String,
}

impl Click {
    /// Reads a click.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Click, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let click = Click {
            id: text(&doc, "id")?,
            node: text(&doc, "node")?,
            created: time(&doc, "created")?,
            verb: word(&doc, "verb")?,
            target: Target::from_keys(&doc)?,
            by: text(&doc, "by")?,
        };
        click.check()?;
        Ok(click)
    }

    /// `lock` is about the server and nothing else is. A container in Docker takes three of the verbs.
    fn check(&self) -> Result<(), Refusal> {
        rule(VERBS.contains(&self.verb))?;
        rule(match &self.target {
            Target::Server => self.verb == Action::Lock,
            Target::App(_) => self.verb != Action::Lock,
            Target::Docker(_) => DOCKER_VERBS.contains(&self.verb),
        })
    }

    /// Writes the click.
    ///
    /// # Errors
    /// `bad_format` for a verb that a click does not have, or one that does not go with its target.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("created", Value::Time(self.created));
        doc.set("verb", Value::Name(self.verb.as_str().to_owned()));
        self.target.put(&mut doc);
        doc.set("by", Value::Name(self.by.clone()));
        sw_text::write(&doc, &SCHEMA)
    }
}
