//! The click of contract C2 9: `starwalk-click`, version 1. And what `sw` asks Horizon for and hears back about one
//! (C8 5): `starwalk-ask` and `starwalk-answer`.
//!
//! Horizon says it over the connection that the server opened, and it is not signed. So a server believes nothing
//! of it but the verb and the name. There is no key for anything else, and one more key is `bad_format`: a click
//! cannot carry a version, a port or a power. Everything that needs the server's clock, its rules or its state
//! (C2 9.3 from check 2 on) is not here.

use sw_text::{Document, Field, Fields, Refusal, Schema, Type, Value};

use super::wire::CLICK_CODES;
use super::{Action, word};
use crate::common::{one_of, put_opt, rule, text, time};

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

/// `lock` is about the server and nothing else is. A container in Docker takes three of the verbs.
fn fits(verb: Action, target: &Target) -> Result<(), Refusal> {
    rule(VERBS.contains(&verb))?;
    rule(match target {
        Target::Server => verb == Action::Lock,
        Target::App(_) => verb != Action::Lock,
        Target::Docker(_) => DOCKER_VERBS.contains(&verb),
    })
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

    fn check(&self) -> Result<(), Refusal> {
        fits(self.verb, &self.target)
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

/// The format of what a person asks for: a click without what Horizon adds.
pub const ASK_SCHEMA: Schema<'static> = Schema::new(
    "starwalk-ask",
    1,
    &[
        Field::required("verb", Type::NAME),
        Field::optional("app", Type::NAME),
        Field::optional("docker", Type::DOCKERID),
    ],
    &[],
);

/// `starwalk-ask`: what `sw` asks Horizon to click (C8 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    /// One of [`VERBS`].
    pub verb: Action,
    /// The app or the container. The server only with `lock`.
    pub target: Target,
}

impl Ask {
    /// Reads what is asked for.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Ask, Refusal> {
        let doc = sw_text::parse(bytes, &ASK_SCHEMA)?;
        let ask = Ask {
            verb: word(&doc, "verb")?,
            target: Target::from_keys(&doc)?,
        };
        fits(ask.verb, &ask.target)?;
        Ok(ask)
    }

    /// Writes it.
    ///
    /// # Errors
    /// `bad_format` for a verb that a click does not have, or one that does not go with its target.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        fits(self.verb, &self.target)?;
        let mut doc = Document::new();
        doc.set("verb", Value::Name(self.verb.as_str().to_owned()));
        self.target.put(&mut doc);
        sw_text::write(&doc, &ASK_SCHEMA)
    }
}

/// The format of what the server said to a click.
pub const ANSWER_SCHEMA: Schema<'static> = Schema::new(
    "starwalk-answer",
    1,
    &[
        Field::required("id", Type::ID),
        Field::required("status", Type::CODE),
        Field::optional("code", Type::CODE),
    ],
    &[],
);

/// `starwalk-answer`: what the server said to a click, as Horizon passes it on (C8 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The id of the click.
    pub id: String,
    /// Why the server refused it, one of [`CLICK_CODES`]. `None` when it took it.
    pub refused: Option<String>,
}

impl Answer {
    /// Reads the answer.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Answer, Refusal> {
        let doc = sw_text::parse(bytes, &ANSWER_SCHEMA)?;
        let refused = doc.string("code").map(str::to_owned);
        let status = if refused.is_some() {
            "refused"
        } else {
            "received"
        };
        rule(doc.string("status") == Some(status))?;
        let answer = Answer {
            id: text(&doc, "id")?,
            refused,
        };
        answer.check()?;
        Ok(answer)
    }

    fn check(&self) -> Result<(), Refusal> {
        match &self.refused {
            Some(code) => one_of(code, &CLICK_CODES).map(|_| ()),
            None => Ok(()),
        }
    }

    /// Writes the answer.
    ///
    /// # Errors
    /// `bad_format` for a code that a click is not answered with.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("id", Value::Id(self.id.clone()));
        let status = if self.refused.is_some() {
            "refused"
        } else {
            "received"
        };
        doc.set("status", Value::Code(status.to_owned()));
        put_opt(&mut doc, "code", self.refused.clone().map(Value::Code));
        sw_text::write(&doc, &ANSWER_SCHEMA)
    }
}
