//! The node's state of contract C10 6.1: `starwalk-nodestate`.
//!
//! What the helper keeps between decisions: the journal's epoch, the highest bundle accepted, the
//! apps with their generation, port, user and write ahead record, and the intent ids that it
//! remembers. Format `starwalk-nodestate`, version 1, at most 65536 bytes and 2048 lines, at most
//! 200 `[app]` sections and 250 `[seen]` sections.
//!
//! This module holds the schema, the typed state and the rules that the bytes of one state decide.
//! The rules that need the policy (a port outside its range), the clock (when a `seen` entry
//! is dropped), or the next decision (the `busy` caps of C10 5, the loss table of 6.4) are not
//! here. A state that breaks a rule is damaged, and the helper treats it as lost (6.4).

use sw_text::{Document, Field, Fields, Refusal, Schema, Section, SectionKind, Type, Value};

use crate::common::{one_of, opt_digest, put_opt, rule, text, time, uint};

const TOP: [Field<'static>; 7] = [
    Field::required("node", Type::NAME),
    Field::required("epoch", Type::UINT),
    Field::required("seq", Type::UINT),
    Field::optional("bundle_version", Type::UINT),
    Field::optional("bundle_digest", Type::DIGEST),
    Field::optional("quarantine_until", Type::TIME),
    Field::required("created", Type::TIME),
];
const APP: [Field<'static>; 8] = [
    Field::required("environment", Type::NAME),
    Field::required("generation", Type::UINT),
    Field::optional("port", Type::PORT),
    Field::required("user", Type::NAME),
    Field::optional("removed", Type::TIME),
    Field::optional("open_id", Type::ID),
    Field::optional("open_digest", Type::DIGEST),
    Field::optional("open_action", Type::NAME),
];
const SEEN: [Field<'static>; 1] = [Field::required("expires", Type::TIME)];
const SECTIONS: [SectionKind<'static>; 2] = [
    SectionKind::new("app", 200, &APP),
    SectionKind::new("seen", 250, &SEEN),
];

/// The format of a node state: `starwalk-nodestate`, version 1, at most 65536 bytes and 2048
/// lines, at most 200 apps and 250 remembered ids.
pub const SCHEMA: Schema<'static> =
    Schema::new("starwalk-nodestate", 1, &TOP, &SECTIONS).with_max_bytes(65_536);

/// The most app records, removed ones included (C10 6.1).
pub const MAX_APPS: usize = 200;

/// The most remembered intent ids (C10 6.1).
pub const MAX_SEEN: usize = 250;

/// The lowest host port that an app may have (C10 6.1).
pub const LOWEST_PORT: u16 = 1024;

/// Seconds that a removed app's record stays: the longest an intent lives plus the skew
/// (C10 6.1). Used by the helper with its clock.
pub const REMOVED_KEPT_SECONDS: u64 = 86_460;

/// The write ahead record of an intent in flight (C2 5 step 10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    /// The intent's id.
    pub id: String,
    /// The SHA-256 of the intent's bytes.
    pub digest: [u8; 32],
    /// What it does: `deploy` or `remove`.
    pub action: String,
}

/// An app record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRecord {
    /// The app's name.
    pub name: String,
    /// The environment of the app's first accepted intent.
    pub environment: String,
    /// The highest generation accepted.
    pub generation: u32,
    /// The app's own host port, 1024 or more. Unique in the file. Absent once removed.
    pub port: Option<u16>,
    /// The app's system user: `swa-` and the first 16 hex characters of the SHA-256 of its name.
    /// Unique.
    pub user: String,
    /// When it was removed. The record stays [`REMOVED_KEPT_SECONDS`] longer.
    pub removed: Option<u64>,
    /// The intent in flight, if any.
    pub open: Option<Open>,
}

/// A remembered intent id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The intent's id.
    pub id: String,
    /// The intent's `expires`. The record is dropped 60 seconds past it.
    pub expires: u64,
}

/// A node's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeState {
    /// This node.
    pub node: String,
    /// The journal's epoch.
    pub epoch: u32,
    /// A ceiling, higher than every report `seq` used so far.
    pub seq: u32,
    /// The highest bundle accepted and its digest: both or neither.
    pub bundle: Option<(u32, [u8; 32])>,
    /// Set when the state was lost. Every intent is `state_lost` until then.
    pub quarantine_until: Option<u64>,
    /// When the state was made.
    pub created: u64,
    /// The app records, by name.
    pub apps: Vec<AppRecord>,
    /// The remembered intent ids, by id.
    pub seen: Vec<Seen>,
}

impl NodeState {
    /// Reads a state: the format of C1 3 under [`SCHEMA`], then the rules of C10 6.1.
    ///
    /// # Errors
    /// `too_large` (more sections than the caps, or a limit of C1), `bad_version` and
    /// `bad_format` as `sw-text` gives them, and `bad_format` for a rule that the bytes break.
    pub fn parse(bytes: &[u8]) -> Result<NodeState, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let bundle = match (
            doc.uint("bundle_version"),
            opt_digest(&doc, "bundle_digest"),
        ) {
            (Some(version), Some(digest)) => Some((version, digest)),
            (None, None) => None,
            // Both or neither.
            _ => return Err(Refusal::BadFormat),
        };
        let apps = doc
            .sections("app")
            .map(app_of)
            .collect::<Result<Vec<_>, Refusal>>()?;
        let seen = doc
            .sections("seen")
            .map(|s| {
                Ok(Seen {
                    id: s.name().to_owned(),
                    expires: time(s, "expires")?,
                })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        let state = NodeState {
            node: text(&doc, "node")?,
            epoch: uint(&doc, "epoch")?,
            seq: uint(&doc, "seq")?,
            bundle,
            quarantine_until: doc.time("quarantine_until"),
            created: time(&doc, "created")?,
            apps,
            seen,
        };
        state.check()?;
        Ok(state)
    }

    /// The rules of C10 6.1 that one state decides. The reader and the writer both run it.
    ///
    /// # Errors
    /// `bad_format` for a rule that is broken, and `too_large` over a cap.
    pub fn check(&self) -> Result<(), Refusal> {
        if self.apps.len() > MAX_APPS || self.seen.len() > MAX_SEEN {
            return Err(Refusal::TooLarge);
        }
        for (i, app) in self.apps.iter().enumerate() {
            let earlier = self.apps.iter().take(i);
            rule(app.port.is_none_or(|port| port >= LOWEST_PORT))?;
            // `user` is `swa-` and 16 lowercase hex characters, and no two apps share one.
            rule(is_app_user(&app.user))?;
            rule(!earlier.clone().any(|other| other.user == app.user))?;
            rule(!earlier.clone().any(|other| other.name == app.name))?;
            // A port is unique in the file.
            if let Some(port) = app.port {
                rule(!earlier.clone().any(|other| other.port == Some(port)))?;
            }
            // A removed app has no port and no open record.
            if app.removed.is_some() {
                rule(app.port.is_none() && app.open.is_none())?;
            }
            if let Some(open) = &app.open {
                one_of(&open.action, &["deploy", "remove"])?;
            }
        }
        // A remembered id is the name of its section, so it is an `id`, and each is there once.
        for (i, seen) in self.seen.iter().enumerate() {
            rule(Type::ID.check(&seen.id).is_ok())?;
            rule(!self.seen.iter().take(i).any(|other| other.id == seen.id))?;
        }
        Ok(())
    }

    /// Checks that each app's user is `swa-` and the first 16 hex characters of the SHA-256 of
    /// its name (G11), with the hash that the caller gives. This crate has no hash of its own.
    ///
    /// # Errors
    /// `bad_format` for a user that is not the one its app's name gives.
    pub fn check_users(&self, sha256: impl Fn(&[u8]) -> [u8; 32]) -> Result<(), Refusal> {
        for app in &self.apps {
            rule(app.user == app_user(&sha256(app.name.as_bytes())))?;
        }
        Ok(())
    }

    /// The document that holds this state, in the form of [`SCHEMA`].
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("epoch", Value::Uint(self.epoch));
        doc.set("seq", Value::Uint(self.seq));
        if let Some((version, digest)) = self.bundle {
            doc.set("bundle_version", Value::Uint(version));
            doc.set("bundle_digest", Value::Digest(digest));
        }
        put_opt(
            &mut doc,
            "quarantine_until",
            self.quarantine_until.map(Value::Time),
        );
        doc.set("created", Value::Time(self.created));
        for app in &self.apps {
            let mut section = Section::new("app", &app.name);
            section.set("environment", Value::Name(app.environment.clone()));
            section.set("generation", Value::Uint(app.generation));
            put_opt(&mut section, "port", app.port.map(Value::Port));
            section.set("user", Value::Name(app.user.clone()));
            put_opt(&mut section, "removed", app.removed.map(Value::Time));
            if let Some(open) = &app.open {
                section.set("open_id", Value::Id(open.id.clone()));
                section.set("open_digest", Value::Digest(open.digest));
                section.set("open_action", Value::Name(open.action.clone()));
            }
            doc.add_section(section);
        }
        for seen in &self.seen {
            let mut section = Section::new("seen", &seen.id);
            section.set("expires", Value::Time(seen.expires));
            doc.add_section(section);
        }
        doc
    }

    /// Writes the state in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken, and `too_large` over a cap or a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        sw_text::write(&self.to_document(), &SCHEMA)
    }
}

/// `swa-` and 16 lowercase hex characters.
pub(crate) fn is_app_user(user: &str) -> bool {
    user.strip_prefix("swa-").is_some_and(|hex| {
        hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The user name for an app whose name hashes to `hash`: `swa-` and the first 16 hex characters.
#[must_use]
pub fn app_user(hash: &[u8; 32]) -> String {
    let mut user = String::from("swa-");
    for byte in hash.iter().take(8) {
        user.push_str(&format!("{byte:02x}"));
    }
    user
}

/// An `[app <name>]` section.
fn app_of(section: &Section) -> Result<AppRecord, Refusal> {
    let open = match (
        section.get("open_id").and_then(Value::as_str),
        section.get("open_digest").and_then(Value::as_digest),
        section.string("open_action"),
    ) {
        (Some(id), Some(digest), Some(action)) => Some(Open {
            id: id.to_owned(),
            digest: *digest,
            action: action.to_owned(),
        }),
        (None, None, None) => None,
        // All or none: an open record that is not whole is damaged.
        _ => return Err(Refusal::BadFormat),
    };
    Ok(AppRecord {
        name: section.name().to_owned(),
        environment: text(section, "environment")?,
        generation: uint(section, "generation")?,
        port: section.get("port").and_then(Value::as_port),
        user: text(section, "user")?,
        removed: section.time("removed"),
        open,
    })
}
