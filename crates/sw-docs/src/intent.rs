//! The intent of contract C2: a signed request to change one app on one node.
//!
//! Format `starwalk-intent`, version 1, at most 4096 bytes. This module holds the schema, the
//! typed intent, and the rules that the bytes of one intent decide: ranges, the order of the keys,
//! which keys an action has. What needs a clock, a policy or the node's state (`not_yet`,
//! `expired`, the policy's `max_validity` and ceilings, the generation against the node's, the
//! signers) is decided in `sw-policy`.

use sw_text::{Document, Field, Fields, Health, Image, Refusal, Schema, Type, Value};

use crate::common::{in_range, one_of, put_opt, rule, text, time, uint};

/// The keys, in order. The last six belong to `deploy`: a `remove` has none of them, so the format
/// lists them as optional and `Intent::parse` requires them for a `deploy`.
const FIELDS: [Field<'static>; 16] = [
    Field::required("id", Type::ID),
    Field::required("node", Type::NAME),
    Field::required("app", Type::NAME),
    Field::required("environment", Type::NAME),
    Field::required("generation", Type::UINT),
    Field::required("created", Type::TIME),
    Field::required("expires", Type::TIME),
    Field::required("proposer", Type::NAME),
    Field::required("action", Type::NAME),
    Field::required("reason", Type::TEXT),
    Field::optional("image", Type::IMAGE),
    Field::optional("port", Type::PORT),
    Field::optional("health", Type::HEALTH),
    Field::optional("health_wait", Type::UINT),
    Field::optional("memory_mb", Type::UINT),
    Field::optional("cpu_millis", Type::UINT),
];

/// The format of an intent: `starwalk-intent`, version 1, at most 4096 bytes.
pub const SCHEMA: Schema<'static> =
    Schema::new("starwalk-intent", 1, &FIELDS, &[]).with_max_bytes(4096);

/// The most seconds an intent may live: `expires` minus `created` (C2 3).
pub const MAX_LIFETIME_SECONDS: u64 = 86_400;

/// Seconds to wait for the first health check when `health_wait` is not set (C2 3).
pub const DEFAULT_HEALTH_WAIT: u32 = 30;

/// The keys that only a `deploy` has.
const DEPLOY_KEYS: [&str; 6] = [
    "image",
    "port",
    "health",
    "health_wait",
    "memory_mb",
    "cpu_millis",
];

/// What an intent asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Run an image by digest.
    Deploy(Deploy),
    /// Stop the app and take it away. It has no further keys.
    Remove,
}

impl Action {
    /// The value of the `action` key.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Action::Deploy(_) => "deploy",
            Action::Remove => "remove",
        }
    }
}

/// The keys of a `deploy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deploy {
    /// The image, by digest only. Its registry must be in the node's policy.
    pub image: Image,
    /// The port the app listens on inside its container.
    pub port: u16,
    /// How the node checks that the app started. There is always a check.
    pub health: Health,
    /// Seconds to wait for the check to pass, 1 to 600. `None` means [`DEFAULT_HEALTH_WAIT`].
    pub health_wait: Option<u32>,
    /// The memory limit in MiB, 16 to 65536. `None` means the policy's ceiling.
    pub memory_mb: Option<u32>,
    /// The CPU limit in thousandths of a CPU, 50 to 64000. `None` means no limit of the intent.
    pub cpu_millis: Option<u32>,
}

/// An intent: a signed request to change one app on one node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    /// Random, fresh for each intent. Its first 8 characters are the short reference.
    pub id: String,
    /// The only node that may act on it.
    pub node: String,
    /// The app. A first intent for a new name creates the app.
    pub app: String,
    /// The environment the app belongs to.
    pub environment: String,
    /// At least 1. The node decides whether it is high enough.
    pub generation: u32,
    /// When Horizon made it.
    pub created: u64,
    /// After `created`, at most 86400 seconds after it.
    pub expires: u64,
    /// The person who asked. For display. It carries no authority.
    pub proposer: String,
    /// What it asks for.
    pub action: Action,
    /// Why, in a line, for the people who sign.
    pub reason: String,
}

impl Intent {
    /// Reads an intent: the format of C1 3 under [`SCHEMA`], then the rules of the document.
    ///
    /// The caller has already checked the signatures (C1 5 step 2). Nothing here looks at a clock,
    /// a policy or the node's state.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// rule of the intent that the bytes break.
    pub fn parse(bytes: &[u8]) -> Result<Intent, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let action = match doc.string("action") {
            Some("deploy") => Action::Deploy(deploy_of(&doc)?),
            Some("remove") => {
                // A `remove` has no further keys.
                rule(DEPLOY_KEYS.iter().all(|key| doc.get(key).is_none()))?;
                Action::Remove
            }
            _ => return Err(Refusal::BadFormat),
        };
        let intent = Intent {
            id: text(&doc, "id")?,
            node: text(&doc, "node")?,
            app: text(&doc, "app")?,
            environment: text(&doc, "environment")?,
            generation: uint(&doc, "generation")?,
            created: time(&doc, "created")?,
            expires: time(&doc, "expires")?,
            proposer: text(&doc, "proposer")?,
            action,
            reason: text(&doc, "reason")?,
        };
        intent.check()?;
        Ok(intent)
    }

    /// The rules that the fields of one intent must meet: ranges and the relation of `created` and
    /// `expires`. The reader and the writer both run it.
    ///
    /// # Errors
    /// `bad_format` for a rule that is broken.
    pub fn check(&self) -> Result<(), Refusal> {
        one_of(self.action.name(), &["deploy", "remove"])?;
        // At least 1: generation 0 is what a node has before its first accepted intent.
        rule(self.generation >= 1)?;
        // After `created`, and at most 86400 seconds after it.
        let lifetime = self
            .expires
            .checked_sub(self.created)
            .ok_or(Refusal::BadFormat)?;
        rule((1..=MAX_LIFETIME_SECONDS).contains(&lifetime))?;
        if let Action::Deploy(deploy) = &self.action {
            if let Some(wait) = deploy.health_wait {
                in_range(wait, 1, 600)?;
            }
            if let Some(memory) = deploy.memory_mb {
                in_range(memory, 16, 65_536)?;
            }
            if let Some(cpu) = deploy.cpu_millis {
                in_range(cpu, 50, 64_000)?;
            }
        }
        Ok(())
    }

    /// The first 8 characters of the id: the short reference that people type.
    #[must_use]
    pub fn short_ref(&self) -> &str {
        self.id.get(..8).unwrap_or(&self.id)
    }

    /// The registry of the image of a `deploy`, which the node's policy must list.
    #[must_use]
    pub fn image_registry(&self) -> Option<&str> {
        match &self.action {
            Action::Deploy(deploy) => Some(deploy.image.registry.as_str()),
            Action::Remove => None,
        }
    }

    /// The document that holds this intent, in the form of [`SCHEMA`].
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("app", Value::Name(self.app.clone()));
        doc.set("environment", Value::Name(self.environment.clone()));
        doc.set("generation", Value::Uint(self.generation));
        doc.set("created", Value::Time(self.created));
        doc.set("expires", Value::Time(self.expires));
        doc.set("proposer", Value::Name(self.proposer.clone()));
        doc.set("action", Value::Name(self.action.name().to_owned()));
        doc.set("reason", Value::Text(self.reason.clone()));
        if let Action::Deploy(deploy) = &self.action {
            doc.set("image", Value::Image(deploy.image.clone()));
            doc.set("port", Value::Port(deploy.port));
            doc.set("health", Value::Health(deploy.health.clone()));
            put_opt(&mut doc, "health_wait", deploy.health_wait.map(Value::Uint));
            put_opt(&mut doc, "memory_mb", deploy.memory_mb.map(Value::Uint));
            put_opt(&mut doc, "cpu_millis", deploy.cpu_millis.map(Value::Uint));
        }
        doc
    }

    /// Writes the intent in its one canonical form: the bytes that are signed.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken or a value is not the canonical form of its type, and
    /// `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        sw_text::write(&self.to_document(), &SCHEMA)
    }
}

/// The keys of a `deploy`: `image`, `port` and `health` are required.
fn deploy_of(doc: &Document) -> Result<Deploy, Refusal> {
    Ok(Deploy {
        image: doc
            .get("image")
            .and_then(Value::as_image)
            .cloned()
            .ok_or(Refusal::BadFormat)?,
        port: doc
            .get("port")
            .and_then(Value::as_port)
            .ok_or(Refusal::BadFormat)?,
        health: doc
            .get("health")
            .and_then(Value::as_health)
            .cloned()
            .ok_or(Refusal::BadFormat)?,
        health_wait: doc.uint("health_wait"),
        memory_mb: doc.uint("memory_mb"),
        cpu_millis: doc.uint("cpu_millis"),
    })
}
