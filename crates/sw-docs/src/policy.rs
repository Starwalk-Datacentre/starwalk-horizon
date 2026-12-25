//! The node policy of contract C3: who may sign, how many signatures an environment needs, where
//! images may come from, how big an app may be, and which powers are on.
//!
//! Format `starwalk-policy`, version 1, at most 65536 bytes. This module holds the schema, the
//! typed policy and the rules of section 3.3 that the bytes of one policy decide. Whether the
//! policy is for this node (`applies_to`), whether it is newer than the one in force, and whether a
//! power is widened are decided in `sw-policy`, which has the node's name and state.

use sw_text::{
    Document, Field, Fields, KeyKind, PublicKey, Refusal, Scalar, Schema, Section, SectionKind,
    Type, Value,
};

use crate::common::{boolean, in_range, one_of, put_opt, rule, text, uint};

const TOP: [Field<'static>; 12] = [
    Field::required("policy_version", Type::UINT),
    Field::required("applies_to", Type::Star(Scalar::Name)),
    Field::required("max_validity", Type::UINT),
    Field::required("registries", Type::List(Scalar::Registry)),
    Field::required("memory_mb_per_app", Type::UINT),
    Field::optional("cpu_millis_per_app", Type::UINT),
    Field::required("apps_max", Type::UINT),
    Field::optional("app_ports_first", Type::PORT),
    Field::optional("app_ports_last", Type::PORT),
    Field::required("power_config", Type::BOOL),
    Field::required("power_self_update", Type::BOOL),
    Field::required("power_software_keys", Type::BOOL),
];
const ENVIRONMENT: [Field<'static>; 2] = [
    Field::required("signers", Type::UINT),
    Field::optional("verify_required", Type::BOOL),
];
/// The key of an `[app <name>]` section, in both versions.
pub(crate) const APP: [Field<'static>; 1] = [Field::required("environment", Type::NAME)];
/// The keys of a `[signer <name>]` section, in both versions.
pub(crate) const SIGNER: [Field<'static>; 6] = [
    Field::required("key_1", Type::PUBKEY),
    Field::optional("key_2", Type::PUBKEY),
    Field::optional("key_3", Type::PUBKEY),
    Field::optional("key_4", Type::PUBKEY),
    Field::required("apps", Type::Star(Scalar::Name)),
    Field::required("actions", Type::Star(Scalar::Name)),
];
const KEY_NAMES: [&str; 4] = ["key_1", "key_2", "key_3", "key_4"];
const SECTIONS: [SectionKind<'static>; 3] = [
    SectionKind::new("environment", 16, &ENVIRONMENT),
    SectionKind::new("app", 256, &APP),
    SectionKind::new("signer", 64, &SIGNER),
];

/// The format of a policy: `starwalk-policy`, version 1, at most 65536 bytes. At most 16
/// environments, 256 app pins and 64 signers.
pub const SCHEMA: Schema<'static> =
    Schema::new("starwalk-policy", 1, &TOP, &SECTIONS).with_max_bytes(65_536);

/// The first host port of the range when the policy does not say (C3 3.1).
pub const DEFAULT_PORTS_FIRST: u16 = 20_000;

/// The last host port of the range when the policy does not say (C3 3.1).
pub const DEFAULT_PORTS_LAST: u16 = 20_999;

/// The actions that version 1 knows.
pub const ACTIONS: [&str; 2] = ["deploy", "remove"];

/// `*`, or a list of names: the type `star(list(name))` of the contracts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Star {
    /// Every name.
    All,
    /// These names, sorted by byte value with no repeats.
    Only(Vec<String>),
}

impl Star {
    /// True if `name` is covered: always for `*`, and when it is listed otherwise.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        match self {
            Star::All => true,
            Star::Only(names) => names.iter().any(|n| n == name),
        }
    }

    pub(crate) fn from_value(value: Option<&Value>) -> Result<Star, Refusal> {
        match value {
            Some(Value::All) => Ok(Star::All),
            Some(Value::List(items)) => Ok(Star::Only(
                items
                    .iter()
                    .map(|v| v.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(Refusal::Internal)?,
            )),
            _ => Err(Refusal::Internal),
        }
    }

    pub(crate) fn to_value(&self) -> Value {
        match self {
            Star::All => Value::All,
            Star::Only(names) => Value::List(names.iter().cloned().map(Value::Name).collect()),
        }
    }
}

/// An environment: how many different people must sign for the apps in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    /// The name, such as `production`.
    pub name: String,
    /// How many different people must sign, 1 to 8.
    pub signers: u32,
    /// `Some(true)` asks for the user verification flag as well. `None` is `no`.
    pub verify_required: Option<bool>,
}

/// An app that the policy pins to an environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPin {
    /// The name of the app.
    pub app: String,
    /// The environment it belongs to. It must be in the policy.
    pub environment: String,
}

/// A person who may sign, with the keys they sign with and what they may sign for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    /// The person.
    pub person: String,
    /// One to four keys: `key_1` to `key_4`, in order.
    pub keys: Vec<PublicKey>,
    /// The apps this person may sign for.
    pub apps: Star,
    /// The actions this person may sign for. `deploy` and `remove` in version 1.
    pub actions: Star,
}

/// A node policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Names this policy in reports and receipts. At least 1.
    pub policy_version: u32,
    /// The nodes this policy is for. The node's own name must be in it, or it is `*`.
    pub applies_to: Star,
    /// The longest an intent may live, 60 to 86400 seconds.
    pub max_validity: u32,
    /// Where images may come from. Sorted, with no repeats.
    pub registries: Vec<String>,
    /// A memory ceiling for each app in MiB, 16 to 65536.
    pub memory_mb_per_app: u32,
    /// A CPU ceiling for each app, 50 to 64000. No ceiling if `None`.
    pub cpu_millis_per_app: Option<u32>,
    /// The most apps on the node, 1 to 200.
    pub apps_max: u32,
    /// The first host port of the range, 1024 or more. `None` means [`DEFAULT_PORTS_FIRST`].
    pub app_ports_first: Option<u16>,
    /// The last host port, not below the first. `None` means [`DEFAULT_PORTS_LAST`].
    pub app_ports_last: Option<u16>,
    /// Must be `false` in version 1.
    pub power_config: bool,
    /// Must be `false` in version 1.
    pub power_self_update: bool,
    /// `true` lets signers use software keys.
    pub power_software_keys: bool,
    /// The environments, by name.
    pub environments: Vec<Environment>,
    /// The apps that are pinned to an environment, by name.
    pub apps: Vec<AppPin>,
    /// The people who may sign, by name.
    pub signers: Vec<Signer>,
}

/// Where the sample app comes from, `traefik/whoami` pinned by digest (the phase 1 plan). A new node takes
/// images from nowhere else until root or a bundle says so.
pub const SAMPLE_REGISTRY: &str = "docker.io";

impl Policy {
    /// The first policy of a node (C3 8), as `swh enrol-local` writes it for a single machine and `sw node add`
    /// for another server. With no key there is no signer, and nobody can sign until root adds one.
    #[must_use]
    pub fn first(node: &str, person: &str, key: Option<&PublicKey>) -> Policy {
        Policy {
            policy_version: 1,
            applies_to: Star::Only(vec![node.to_owned()]),
            max_validity: 3600,
            registries: vec![SAMPLE_REGISTRY.to_owned()],
            memory_mb_per_app: 512,
            cpu_millis_per_app: None,
            apps_max: 20,
            app_ports_first: None,
            app_ports_last: None,
            power_config: false,
            power_self_update: false,
            power_software_keys: false,
            environments: ["production", "staging"]
                .map(|name| Environment {
                    name: name.to_owned(),
                    signers: 1,
                    verify_required: None,
                })
                .to_vec(),
            apps: Vec::new(),
            signers: key
                .map(|key| Signer {
                    person: person.to_owned(),
                    keys: vec![key.clone()],
                    apps: Star::All,
                    actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
                })
                .into_iter()
                .collect(),
        }
    }

    /// Reads a policy: the format of C1 3 under [`SCHEMA`], then the rules of section 3.3 that
    /// one policy decides.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// rule that the bytes break.
    pub fn parse(bytes: &[u8]) -> Result<Policy, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let policy = Policy::from_document(&doc)?;
        policy.check()?;
        Ok(policy)
    }

    /// The values of a document that was read under [`SCHEMA`], before the rules of C3 3.3 ([`Policy::check`]).
    ///
    /// # Errors
    /// `internal` for a document of another schema.
    pub fn from_document(doc: &Document) -> Result<Policy, Refusal> {
        let environments = doc
            .sections("environment")
            .map(|s| {
                Ok(Environment {
                    name: s.name().to_owned(),
                    signers: uint(s, "signers")?,
                    verify_required: s.boolean("verify_required"),
                })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        Ok(Policy {
            policy_version: uint(doc, "policy_version")?,
            applies_to: Star::from_value(doc.get("applies_to"))?,
            max_validity: uint(doc, "max_validity")?,
            registries: registries_of(doc)?,
            memory_mb_per_app: uint(doc, "memory_mb_per_app")?,
            cpu_millis_per_app: doc.uint("cpu_millis_per_app"),
            apps_max: uint(doc, "apps_max")?,
            app_ports_first: doc.get("app_ports_first").and_then(Value::as_port),
            app_ports_last: doc.get("app_ports_last").and_then(Value::as_port),
            power_config: boolean(doc, "power_config")?,
            power_self_update: boolean(doc, "power_self_update")?,
            power_software_keys: boolean(doc, "power_software_keys")?,
            environments,
            apps: pins_of(doc)?,
            signers: signers_of(doc)?,
        })
    }

    /// The host port range for apps, with the defaults filled in: `(first, last)`.
    #[must_use]
    pub fn ports(&self) -> (u16, u16) {
        (
            self.app_ports_first.unwrap_or(DEFAULT_PORTS_FIRST),
            self.app_ports_last.unwrap_or(DEFAULT_PORTS_LAST),
        )
    }

    /// The environment of this name.
    #[must_use]
    pub fn environment(&self, name: &str) -> Option<&Environment> {
        self.environments.iter().find(|e| e.name == name)
    }

    /// The rules of C3 3.1 and 3.3 that the bytes of one policy decide. The reader and the writer
    /// both run it.
    ///
    /// # Errors
    /// `bad_format` for a rule that is broken.
    pub fn check(&self) -> Result<(), Refusal> {
        rule(self.broken_rule().is_none())
    }

    /// The first rule of C3 3.1 and 3.3 that this policy breaks, in words for the person who edits the file, or
    /// `None`. The words are fixed: none are taken from the policy.
    #[must_use]
    pub fn broken_rule(&self) -> Option<&'static str> {
        let outside = |n: u32, low: u32, high: u32| in_range(n, low, high).is_err();
        // The fields of 3.1.
        if self.policy_version < 1 {
            return Some("policy_version is at least 1");
        }
        if outside(self.max_validity, 60, 86_400) {
            return Some("max_validity is from 60 to 86400");
        }
        if outside(self.memory_mb_per_app, 16, 65_536) {
            return Some("memory_mb_per_app is from 16 to 65536");
        }
        if self
            .cpu_millis_per_app
            .is_some_and(|cpu| outside(cpu, 50, 64_000))
        {
            return Some("cpu_millis_per_app is from 50 to 64000");
        }
        if outside(self.apps_max, 1, 200) {
            return Some("apps_max is from 1 to 200");
        }
        if self.app_ports_first.is_some_and(|first| first < 1024) {
            return Some("app_ports_first is at least 1024");
        }
        if self.power_config || self.power_self_update {
            return Some("power_config and power_self_update must be no in this version");
        }

        // The port range, with its defaults filled in, is not backwards and holds one stable
        // port for each app and 8 more for the temporary ports of health checks.
        let (first, last) = self.ports();
        let ports = u32::from(last).saturating_sub(u32::from(first)) + 1;
        if last < first || ports < self.apps_max + 8 {
            return Some("the port range is too small: it needs apps_max and 8 more");
        }

        // The sections of 3.2.
        for (i, environment) in self.environments.iter().enumerate() {
            if outside(environment.signers, 1, 8) {
                return Some("signers is from 1 to 8 in every environment");
            }
            if self
                .environments
                .iter()
                .take(i)
                .any(|e| e.name == environment.name)
            {
                return Some("an environment is there twice");
            }
        }
        broken_pins(&self.apps, |name| self.environment(name).is_some())
            .or_else(|| broken_signers(&self.signers, self.power_software_keys))
    }

    /// The document that holds this policy, in the form of [`SCHEMA`].
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("policy_version", Value::Uint(self.policy_version));
        doc.set("applies_to", self.applies_to.to_value());
        doc.set("max_validity", Value::Uint(self.max_validity));
        doc.set(
            "registries",
            Value::List(
                self.registries
                    .iter()
                    .cloned()
                    .map(Value::Registry)
                    .collect(),
            ),
        );
        doc.set("memory_mb_per_app", Value::Uint(self.memory_mb_per_app));
        put_opt(
            &mut doc,
            "cpu_millis_per_app",
            self.cpu_millis_per_app.map(Value::Uint),
        );
        doc.set("apps_max", Value::Uint(self.apps_max));
        put_opt(
            &mut doc,
            "app_ports_first",
            self.app_ports_first.map(Value::Port),
        );
        put_opt(
            &mut doc,
            "app_ports_last",
            self.app_ports_last.map(Value::Port),
        );
        doc.set("power_config", Value::Bool(self.power_config));
        doc.set("power_self_update", Value::Bool(self.power_self_update));
        doc.set("power_software_keys", Value::Bool(self.power_software_keys));
        for environment in &self.environments {
            let mut section = Section::new("environment", &environment.name);
            section.set("signers", Value::Uint(environment.signers));
            put_opt(
                &mut section,
                "verify_required",
                environment.verify_required.map(Value::Bool),
            );
            doc.add_section(section);
        }
        put_people(&mut doc, &self.apps, &self.signers);
        doc
    }

    /// Writes the policy in its one canonical form: the bytes that the owner signs.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken or a value is not the canonical form of its type, and
    /// `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        sw_text::write(&self.to_document(), &SCHEMA)
    }
}

/// A `[signer <name>]` section. The keys are used in order: `key_2` only if `key_1` is there, and
/// so on, so a gap is a broken rule.
fn signer_of(section: &Section) -> Result<Signer, Refusal> {
    let mut keys = Vec::new();
    let mut gap = false;
    for name in KEY_NAMES {
        match section.get(name).and_then(Value::as_pubkey) {
            Some(key) if !gap => keys.push(key.clone()),
            Some(_) => return Err(Refusal::BadFormat),
            None => gap = true,
        }
    }
    Ok(Signer {
        person: section.name().to_owned(),
        keys,
        apps: Star::from_value(section.get("apps"))?,
        actions: Star::from_value(section.get("actions"))?,
    })
}

/// The registries of a policy, in both versions.
pub(crate) fn registries_of(doc: &Document) -> Result<Vec<String>, Refusal> {
    doc.get("registries")
        .and_then(Value::as_list)
        .ok_or(Refusal::Internal)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .ok_or(Refusal::Internal)
}

/// The `[app <name>]` sections, in both versions.
pub(crate) fn pins_of(doc: &Document) -> Result<Vec<AppPin>, Refusal> {
    doc.sections("app")
        .map(|s| {
            Ok(AppPin {
                app: s.name().to_owned(),
                environment: text(s, "environment")?,
            })
        })
        .collect()
}

/// The `[signer <name>]` sections, in both versions.
pub(crate) fn signers_of(doc: &Document) -> Result<Vec<Signer>, Refusal> {
    doc.sections("signer").map(signer_of).collect()
}

/// The first rule that the pinned apps break: an environment that is not there, or an app twice.
pub(crate) fn broken_pins(
    pins: &[AppPin],
    environment: impl Fn(&str) -> bool,
) -> Option<&'static str> {
    for (i, pin) in pins.iter().enumerate() {
        if !environment(&pin.environment) {
            return Some("an [app] names an environment that is not in the file");
        }
        if pins.iter().take(i).any(|p| p.app == pin.app) {
            return Some("an [app] is there twice");
        }
    }
    None
}

/// The first rule that the signers break (C3 3.2 and 3.3).
pub(crate) fn broken_signers(signers: &[Signer], software_keys: bool) -> Option<&'static str> {
    let mut seen: Vec<&PublicKey> = Vec::new();
    for (i, signer) in signers.iter().enumerate() {
        if signers.iter().take(i).any(|s| s.person == signer.person) {
            return Some("a [signer] is there twice");
        }
        if !(1..=4).contains(&signer.keys.len()) {
            return Some("a [signer] has 1 to 4 keys");
        }
        for key in &signer.keys {
            // A key appears once in the whole file: under two people, or twice under one.
            if seen.contains(&key) {
                return Some("the same key is in the file twice");
            }
            seen.push(key);
            if !software_keys && key.kind() != KeyKind::Hardware {
                return Some("a signer has a software key, and power_software_keys is no");
            }
        }
        if let Star::Only(actions) = &signer.actions
            && actions
                .iter()
                .any(|action| one_of(action, &ACTIONS).is_err())
        {
            return Some("actions are deploy and remove");
        }
    }
    None
}

/// Adds the sections of the pinned apps and of the signers.
pub(crate) fn put_people(doc: &mut Document, apps: &[AppPin], signers: &[Signer]) {
    for pin in apps {
        let mut section = Section::new("app", &pin.app);
        section.set("environment", Value::Name(pin.environment.clone()));
        doc.add_section(section);
    }
    for signer in signers {
        let mut section = Section::new("signer", &signer.person);
        for (name, key) in KEY_NAMES.iter().zip(&signer.keys) {
            section.set(name, Value::Pubkey(key.clone()));
        }
        section.set("apps", signer.apps.to_value());
        section.set("actions", signer.actions.to_value());
        doc.add_section(section);
    }
}
