//! What the link of StarWalk's window carries (contract C8 4 and 4.1): `starwalk-open`, the code of the link, and
//! `starwalk-session` in version 2, which says what the link is about. Signing in with a key gives the same document
//! without `about`.
//!
//! What a session is about says which request the window opens with. It is not a power: the server decides about the
//! approval, and Horizon about what the session may ask for.

use std::fmt;

use sw_text::{Document, Field, Fields, Refusal, Schema, Type, Value};

use super::Action;
use crate::common::{rule, text, time};

/// The format of a code.
pub const OPEN_SCHEMA: Schema<'static> = Schema::new(
    "starwalk-open",
    1,
    &[Field::required("code", Type::ID)],
    &[],
);

/// `starwalk-open`: the code of a link, which works once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    /// Made by Horizon for one person and one request.
    pub code: String,
}

impl Open {
    /// Reads the code.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Open, Refusal> {
        let doc = sw_text::parse(bytes, &OPEN_SCHEMA)?;
        Ok(Open {
            code: text(&doc, "code")?,
        })
    }

    /// Writes it.
    ///
    /// # Errors
    /// `bad_format` if the code is not an `id`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("code", Value::Id(self.code.clone()));
        sw_text::write(&doc, &OPEN_SCHEMA)
    }
}

/// The format of what the window says first.
pub const WINDOW_SCHEMA: Schema<'static> = Schema::new(
    "starwalk-window",
    1,
    &[Field::required("release", Type::TEXT)],
    &[],
)
.with_max_bytes(256);

/// `starwalk-window` (contract C10 3.4): what StarWalk's window says to `sw` first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// The version of the release that the window came with.
    pub release: String,
}

impl Window {
    /// Reads it.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Window, Refusal> {
        let doc = sw_text::parse(bytes, &WINDOW_SCHEMA)?;
        Ok(Window {
            release: text(&doc, "release")?,
        })
    }

    /// Writes it.
    ///
    /// # Errors
    /// `bad_format` if the release is not a text.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("release", Value::Text(self.release.clone()));
        sw_text::write(&doc, &WINDOW_SCHEMA)
    }
}

/// The most characters of an address: a host name of 253, the code, and what stands around them.
const MAX_ADDRESS: usize = 300;
const SCHEME: &str = "starwalk:";

/// The address that a button on a page opens: `starwalk:<Horizon's host>/<code>`. Any page on the web can hold one, so
/// it names no request and proves nothing. Whoever reads it compares the host with their own Horizon first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// Horizon's host, without a port.
    pub host: String,
    /// The code.
    pub code: String,
}

impl Address {
    /// Reads an address. It takes one spelling of each and nothing after it.
    ///
    /// # Errors
    /// `too_large` for a text that no address can be, and `bad_format` for anything else that is not one.
    pub fn parse(text: &str) -> Result<Address, Refusal> {
        if text.len() > MAX_ADDRESS {
            return Err(Refusal::TooLarge);
        }
        let rest = text.strip_prefix(SCHEME).ok_or(Refusal::BadFormat)?;
        let (host, code) = rest.split_once('/').ok_or(Refusal::BadFormat)?;
        Type::HOST.parse(host)?;
        Type::ID.parse(code)?;
        Ok(Address {
            host: host.to_owned(),
            code: code.to_owned(),
        })
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}", self.host, self.code)
    }
}

/// What an action of a link is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum For {
    /// The server: a new app, or the end of a lock.
    Server,
    /// An app of StarWalk.
    App(String),
    /// A container in Docker. `deploy` moves it over.
    Docker([u8; 32]),
}

/// What the window opens with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum About {
    /// An action that the person asks for.
    Ask {
        /// Any action of C2 3.1 that goes with what it is for.
        action: Action,
        /// The server.
        node: String,
        /// What on it.
        what: For,
    },
    /// An approval that waits for this person's signature, by its id.
    Approve(String),
    /// What the person chose for this app on a page.
    Change {
        /// The server.
        node: String,
        /// The app.
        app: String,
    },
}

/// A lock is about the server and nothing else is, except a new app. A container in Docker is started, stopped,
/// restarted, and moved over.
fn fits(action: Action, what: &For) -> bool {
    match what {
        For::Server => matches!(action, Action::Deploy | Action::Unlock),
        For::App(_) => !matches!(action, Action::Unlock | Action::Lock | Action::SelfOff),
        For::Docker(_) => matches!(
            action,
            Action::Deploy | Action::Start | Action::Stop | Action::Restart
        ),
    }
}

fn name(text: &str) -> Result<String, Refusal> {
    Type::NAME.parse(text).map(|_| text.to_owned())
}

impl About {
    /// Reads what a link is about.
    ///
    /// # Errors
    /// `bad_format` for anything that is not one of the forms of C8 4.1.
    pub fn parse(text: &str) -> Result<About, Refusal> {
        let words: Vec<&str> = text.split(' ').collect();
        match words.as_slice() {
            ["approve", id] => {
                Type::ID.parse(id)?;
                Ok(About::Approve((*id).to_owned()))
            }
            ["change", node, app] => Ok(About::Change {
                node: name(node)?,
                app: name(app)?,
            }),
            [action, node, rest @ ..] => {
                let action = Action::from_word(action).ok_or(Refusal::BadFormat)?;
                let what = match rest {
                    [] => For::Server,
                    [one] => match Type::DOCKERID.parse(one) {
                        Ok(id) => For::Docker(*id.as_dockerid().ok_or(Refusal::BadFormat)?),
                        Err(_) => For::App(name(one)?),
                    },
                    _ => return Err(Refusal::BadFormat),
                };
                rule(fits(action, &what))?;
                Ok(About::Ask {
                    action,
                    node: name(node)?,
                    what,
                })
            }
            _ => Err(Refusal::BadFormat),
        }
    }
}

impl fmt::Display for About {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            About::Approve(id) => write!(f, "approve {id}"),
            About::Change { node, app } => write!(f, "change {node} {app}"),
            About::Ask { action, node, what } => {
                write!(f, "{} {node}", action.as_str())?;
                match what {
                    For::Server => Ok(()),
                    For::App(app) => write!(f, " {app}"),
                    For::Docker(id) => write!(f, " {}", Value::Dockerid(*id)),
                }
            }
        }
    }
}

/// The format of a session.
pub const SESSION_SCHEMA: Schema<'static> = Schema::new(
    "starwalk-session",
    2,
    &[
        Field::required("person", Type::NAME),
        Field::required("token", Type::ID),
        Field::required("expires", Type::TIME),
        Field::optional("about", Type::TEXT),
    ],
    &[],
);

/// `starwalk-session`: what signing in with a key gives, or the code of a link. The token is sent as
/// `Authorization: Bearer` on a connection with the same certificate.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionDoc {
    /// The person.
    pub person: String,
    /// 128 random bits.
    pub token: String,
    /// An hour after it was made. For the session of a link, 15 minutes.
    pub expires: u64,
    /// Only in the session of a link: the request.
    pub about: Option<About>,
}

impl fmt::Debug for SessionDoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("person", &self.person)
            .field("expires", &self.expires)
            .field("about", &self.about)
            .finish_non_exhaustive()
    }
}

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
            about: doc.string("about").map(About::parse).transpose()?,
        })
    }

    /// Writes the session.
    ///
    /// # Errors
    /// `bad_format` if a value is not the canonical form of its type, or an action does not go with what it is for.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("person", Value::Name(self.person.clone()));
        doc.set("token", Value::Id(self.token.clone()));
        doc.set("expires", Value::Time(self.expires));
        if let Some(about) = &self.about {
            let line = about.to_string();
            rule(About::parse(&line)? == *about)?;
            doc.set("about", Value::Text(line));
        }
        sw_text::write(&doc, &SESSION_SCHEMA)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{About, Action, Address, For, SessionDoc};

    const ID: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";

    #[test]
    fn an_address_has_one_spelling() {
        for host in ["horizon.example.com", "10.0.0.5"] {
            let text = format!("starwalk:{host}/{ID}");
            let read = Address::parse(&text).unwrap();
            assert_eq!((read.host.as_str(), read.code.as_str()), (host, ID));
            assert_eq!(read.to_string(), text);
        }
        let long = "a".repeat(400);
        for text in [
            format!("starwalk://horizon.example.com/{ID}"),
            format!("Starwalk:horizon.example.com/{ID}"),
            format!("starwalk:horizon.example.com:8443/{ID}"),
            format!("starwalk:me@horizon.example.com/{ID}"),
            format!("starwalk:Horizon.example.com/{ID}"),
            format!("starwalk:horizon.example.com/{ID}/"),
            format!("starwalk:horizon.example.com/{ID}?x=1"),
            format!("starwalk:horizon.example.com/{ID}\n"),
            format!("starwalk:/{ID}"),
            "starwalk:horizon.example.com/".to_owned(),
            "starwalk:horizon.example.com".to_owned(),
            format!("https:horizon.example.com/{ID}"),
            format!("starwalk:{long}/{ID}"),
        ] {
            assert!(Address::parse(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn each_form_of_c8_reads_and_writes_the_same() {
        let docker = "ab".repeat(32);
        for line in [
            "deploy app-1".to_owned(),
            "unlock app-1".to_owned(),
            "deploy app-1 photos".to_owned(),
            "move-back app-1 photos".to_owned(),
            "remove app-1 photos".to_owned(),
            format!("deploy app-1 {docker}"),
            format!("restart app-1 {docker}"),
            format!("approve {ID}"),
            "change app-1 photos".to_owned(),
            // The names of the other forms are names of servers and apps too.
            "deploy approve change".to_owned(),
        ] {
            let about = About::parse(&line).unwrap();
            assert_eq!(about.to_string(), line);
        }
    }

    #[test]
    fn what_is_no_form_is_refused() {
        let docker = "ab".repeat(32);
        for line in [
            "".to_owned(),
            "deploy".to_owned(),
            "deploy  app-1".to_owned(),
            "deploy app-1 ".to_owned(),
            "Deploy app-1".to_owned(),
            "deploy app-1 photos more".to_owned(),
            // An app is missing, or one is there that must not be.
            "start app-1".to_owned(),
            "remove app-1".to_owned(),
            "unlock app-1 photos".to_owned(),
            // Two words that only a click has (C2 9.2).
            "lock app-1".to_owned(),
            "self-off app-1 photos".to_owned(),
            format!("remove app-1 {docker}"),
            format!("update app-1 {docker}"),
            "approve app-1".to_owned(),
            format!("approve {ID} photos"),
            "change app-1".to_owned(),
            format!("change app-1 {docker}"),
        ] {
            assert!(About::parse(&line).is_err(), "{line}");
        }
    }

    #[test]
    fn a_session_never_shows_its_token_and_never_writes_what_does_not_fit() {
        let mut session = SessionDoc {
            person: "admin-ops".to_owned(),
            token: ID.to_owned(),
            expires: 1_797_607_400,
            about: Some(About::Ask {
                action: Action::Deploy,
                node: "app-1".to_owned(),
                what: For::Server,
            }),
        };
        assert!(!format!("{session:?}").contains(ID));
        assert_eq!(
            SessionDoc::parse(&session.to_bytes().unwrap()).unwrap(),
            session
        );
        session.about = Some(About::Ask {
            action: Action::Remove,
            node: "app-1".to_owned(),
            what: For::Server,
        });
        assert!(session.to_bytes().is_err());
    }
}
