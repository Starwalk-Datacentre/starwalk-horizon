//! The node policy of contract C3, version 2: who may sign, what a click may do, what a person may allow, and where
//! images may come from.
//!
//! Format `starwalk-policy`, version 2, at most 131072 bytes and 4096 lines. [`Policy::read`] also takes version 1,
//! which stays valid for good. What version 1 does not say is closed (C3 3.5).

use sw_text::{
    Cell, Document, Field, Fields, Order, PublicKey, Refusal, Scalar, Schema, Section, SectionKind,
    Type, Value,
};

use super::{Add, Row, Word, all_differ, part_text, rows, word, word_set, words, words_value};
use crate::common::{boolean, in_range, put_opt, rule, text, uint};
use crate::policy::{self as old, AppPin, Signer, Star, broken_pins, broken_signers, put_people};

words! {
    /// What a click may do in an environment (C3 3.2). `self-off` and `lock` are always allowed.
    Click {
        /// A copy of the data now.
        Backup = "backup",
        /// Stop, then start.
        Restart = "restart",
        /// Start.
        Start = "start",
        /// Stop.
        Stop = "stop",
        /// One step back.
        Undo = "undo",
        /// The ready versions.
        Update = "update",
    }
}

words! {
    /// What a person may allow an app in an environment, beyond the usual (C2 3.7, C3 3.2).
    Access {
        /// All rights inside its container.
        AllRights = "all-rights",
        /// To look at the containers of StarWalk and Docker.
        Containers = "containers",
        /// A device of the server.
        Device = "device",
        /// A Docker of its own.
        Docker = "docker",
        /// An address at home.
        Home = "home",
        /// To open an app's page in the network at home.
        Open = "open",
        /// The server's own Docker. Needs root's switch.
        ServerDocker = "server-docker",
        /// The server's own network. Needs root's switch.
        ServerNetwork = "server-network",
        /// Rights over its own network.
        Vpn = "vpn",
    }
}

words! {
    /// The kinds of device that may be lent (C3 6.1).
    DeviceKind {
        /// Graphics cards.
        Graphics = "graphics",
        /// Serial ports on USB.
        Serial = "serial",
        /// Television receivers.
        Tuner = "tuner",
    }
}

words! {
    /// The rights of a container (C3 3.2).
    Rights {
        /// Each container says `rights = none`.
        None = "none",
        /// The usual ones.
        Usual = "usual",
    }
}

/// The three sets of rules (C3 3.4). They are a help for writing the file, not a word in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Set {
    /// Daily work is a click, and one person allows new things.
    Normal,
    /// As Normal, but an update takes a touch.
    Careful,
    /// Two people, no clicks, no folders and no access.
    Strict,
}

const MIRROR: Type = Type::Row(&[
    Cell::Is(Scalar::Registry),
    Cell::Either(Scalar::Registry, Scalar::Source),
]);
pub(crate) const DEVICE: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::Is(Scalar::Device)]);

/// The most lines in a policy. Where C3 names no number for a key that repeats, this is the bound.
pub const MAX_LINES: usize = 4096;

const TOP: [Field<'static>; 20] = [
    Field::required("policy_version", Type::UINT),
    Field::required("applies_to", Type::Star(Scalar::Name)),
    Field::required("max_validity", Type::UINT),
    Field::required("registries", Type::List(Scalar::Registry)),
    Field::optional("mirror", MIRROR).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("memory_mb_per_app", Type::UINT),
    Field::optional("cpu_millis_per_app", Type::UINT),
    Field::optional("apps_max", Type::UINT),
    Field::optional("log_mb", Type::UINT),
    Field::optional("app_ports_first", Type::PORT),
    Field::optional("app_ports_last", Type::PORT),
    Field::required("docker", Type::NAME),
    Field::required("devices", Type::Set(Scalar::Name)),
    Field::optional("device", DEVICE).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("home_card", Type::TAG),
    Field::required("power_config", Type::BOOL),
    Field::required("power_self_update", Type::BOOL),
    Field::required("power_server_docker", Type::BOOL),
    Field::required("power_server_network", Type::BOOL),
    Field::required("power_software_keys", Type::BOOL),
];

/// The keys of an environment, in a policy and in a report (C3 3.2, C6 6).
pub(crate) const ENVIRONMENT: [Field<'static>; 8] = [
    Field::required("signers", Type::UINT),
    Field::required("verify_required", Type::BOOL),
    Field::required("clicks", Type::Set(Scalar::Name)),
    Field::required("accesses", Type::Set(Scalar::Name)),
    Field::required("rights", Type::NAME),
    Field::required("lend", Type::Set(Scalar::Folder)),
    Field::required("wait_days_min", Type::UINT),
    Field::required("memory_named", Type::BOOL),
];

/// The most environments.
pub const MAX_ENVIRONMENTS: usize = 16;

const SECTIONS: [SectionKind<'static>; 3] = [
    SectionKind::new("environment", MAX_ENVIRONMENTS, &ENVIRONMENT),
    SectionKind::new("app", 256, &old::APP),
    SectionKind::new("signer", 64, &old::SIGNER),
];

/// The format of a policy, version 2.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-policy", 2, &TOP, &SECTIONS)
    .with_max_bytes(131_072)
    .with_max_lines(MAX_LINES);

/// The fewest ports that the range holds (C3 3.3).
pub const FEWEST_PORTS: u32 = 64;

/// The most apps when the policy does not say.
pub const DEFAULT_APPS_MAX: u32 = 500;

/// The log of one container in MB when the policy does not say.
pub const DEFAULT_LOG_MB: u32 = 10;

/// `mirror`: images of the first registry come from the second.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mirror {
    /// The registry that an approval names.
    pub registry: String,
    /// Where its images come from: a registry, with or without a path.
    pub from: String,
}

impl Row for Mirror {
    fn read(parts: &[Value]) -> Option<Mirror> {
        Some(Mirror {
            registry: part_text(parts.first())?,
            from: parts.get(1)?.to_string(),
        })
    }

    fn parts(&self) -> Vec<Value> {
        // A path makes it a source. Anything else is refused by the writer.
        let from = Scalar::Source
            .parse(&self.from)
            .unwrap_or_else(|_| Value::Registry(self.from.clone()));
        vec![Value::Registry(self.registry.clone()), from]
    }
}

/// `device`: one more device that may be lent, by root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Its name.
    pub name: String,
    /// Its path, which starts with `/dev/`.
    pub path: String,
}

impl Row for Device {
    fn read(parts: &[Value]) -> Option<Device> {
        Some(Device {
            name: part_text(parts.first())?,
            path: parts.get(1)?.as_any_text()?.to_owned(),
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.name.clone()),
            Value::Device(self.path.clone()),
        ]
    }
}

/// An environment: how many sign, what a click may do, and what a person may allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    /// The name, such as `production`. Never `none`.
    pub name: String,
    /// How many different people must sign, 1 to 8.
    pub signers: u32,
    /// Whether a signature needs a PIN or a fingerprint too.
    pub verify_required: bool,
    /// What a click may do.
    pub clicks: Vec<Click>,
    /// What a person may allow.
    pub accesses: Vec<Access>,
    /// The rights that a container may have.
    pub rights: Rights,
    /// The folders that may be lent, with all inside.
    pub lend: Vec<String>,
    /// The least that `wait_days` may be, 0 to 30.
    pub wait_days_min: u32,
    /// Whether each app names its memory.
    pub memory_named: bool,
}

impl Environment {
    /// An environment with one of the three sets (C3 3.4).
    #[must_use]
    pub fn new(name: &str, set: Set) -> Environment {
        let strict = set == Set::Strict;
        let unless_strict = |all: &[&str]| match strict {
            true => Vec::new(),
            false => all.iter().map(|&s| s.to_owned()).collect(),
        };
        Environment {
            name: name.to_owned(),
            signers: if strict { 2 } else { 1 },
            verify_required: false,
            clicks: match set {
                Set::Normal => Click::ALL.to_vec(),
                Set::Careful => without(Click::ALL, &[Click::Update]),
                Set::Strict => Vec::new(),
            },
            accesses: match strict {
                true => Vec::new(),
                false => without(Access::ALL, &[Access::ServerDocker, Access::ServerNetwork]),
            },
            rights: if strict { Rights::None } else { Rights::Usual },
            lend: unless_strict(&["/media", "/mnt", "/srv"]),
            wait_days_min: if strict { 3 } else { 0 },
            memory_named: strict,
        }
    }

    /// The set that this environment has now, or `None` when root changed a line of it. `verify_required` is in
    /// none of the sets.
    #[must_use]
    pub fn set(&self) -> Option<Set> {
        [Set::Normal, Set::Careful, Set::Strict]
            .into_iter()
            .find(|&set| {
                let mut other = Environment::new(&self.name, set);
                other.verify_required = self.verify_required;
                other == *self
            })
    }

    pub(crate) fn from_section(section: &Section) -> Result<Environment, Refusal> {
        let lend = section.get("lend").and_then(Value::as_list);
        Ok(Environment {
            name: section.name().to_owned(),
            signers: uint(section, "signers")?,
            verify_required: boolean(section, "verify_required")?,
            clicks: word_set(section, "clicks")?,
            accesses: word_set(section, "accesses")?,
            rights: word(section, "rights")?,
            lend: lend
                .ok_or(Refusal::Internal)?
                .iter()
                .map(|folder| folder.as_any_text().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or(Refusal::Internal)?,
            wait_days_min: uint(section, "wait_days_min")?,
            memory_named: boolean(section, "memory_named")?,
        })
    }

    pub(crate) fn to_section(&self) -> Section {
        let mut section = Section::new("environment", &self.name);
        section.set("signers", Value::Uint(self.signers));
        section.set("verify_required", Value::Bool(self.verify_required));
        section.set("clicks", words_value(&self.clicks));
        section.set("accesses", words_value(&self.accesses));
        section.set("rights", Value::Name(self.rights.as_str().to_owned()));
        let mut lend: Vec<Value> = self.lend.iter().cloned().map(Value::Folder).collect();
        lend.sort_by_cached_key(ToString::to_string);
        section.set("lend", Value::Set(lend));
        section.set("wait_days_min", Value::Uint(self.wait_days_min));
        section.set("memory_named", Value::Bool(self.memory_named));
        section
    }

    /// The first range of C3 3.2 that is broken, in fixed words.
    pub(crate) fn broken_range(&self) -> Option<&'static str> {
        if in_range(self.signers, 1, 8).is_err() {
            Some("signers is from 1 to 8 in every environment")
        } else if in_range(self.wait_days_min, 0, 30).is_err() {
            Some("wait_days_min is from 0 to 30 in every environment")
        } else {
            None
        }
    }
}

fn without<W: Word>(all: &[W], not: &[W]) -> Vec<W> {
    all.iter().copied().filter(|w| !not.contains(w)).collect()
}

/// A node policy, version 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Names this policy in reports and receipts. At least 1.
    pub policy_version: u32,
    /// The nodes this policy is for.
    pub applies_to: Star,
    /// The longest an approval may live, 60 to 86400 seconds.
    pub max_validity: u32,
    /// Where images may come from.
    pub registries: Vec<String>,
    /// Registries whose images come from another place.
    pub mirrors: Vec<Mirror>,
    /// The most memory for one app in MiB. No limit if `None`.
    pub memory_mb_per_app: Option<u32>,
    /// The most CPU for one app. No limit if `None`.
    pub cpu_millis_per_app: Option<u32>,
    /// The most apps. `None` means [`DEFAULT_APPS_MAX`].
    pub apps_max: Option<u32>,
    /// How much of the log of one container stays, in MB. `None` means [`DEFAULT_LOG_MB`].
    pub log_mb: Option<u32>,
    /// The first host port of the range. `None` means [`old::DEFAULT_PORTS_FIRST`].
    pub app_ports_first: Option<u16>,
    /// The last host port. `None` means [`old::DEFAULT_PORTS_LAST`].
    pub app_ports_last: Option<u16>,
    /// The environment whose rules hold for what runs in Docker. `None`: Docker is not shown.
    pub docker: Option<String>,
    /// The kinds of device that may be lent.
    pub devices: Vec<DeviceKind>,
    /// More devices, by root.
    pub more_devices: Vec<Device>,
    /// The network card for an address at home. `None`: the one that leads to the internet.
    pub home_card: Option<String>,
    /// Must be `false`.
    pub power_config: bool,
    /// Must be `false`.
    pub power_self_update: bool,
    /// Root's switch for the server's own Docker.
    pub power_server_docker: bool,
    /// Root's switch for the server's own network.
    pub power_server_network: bool,
    /// Whether signers may use software keys.
    pub power_software_keys: bool,
    /// The environments.
    pub environments: Vec<Environment>,
    /// The apps that are pinned to an environment.
    pub apps: Vec<AppPin>,
    /// The people who may sign.
    pub signers: Vec<Signer>,
}

/// The registries of a new server (C3 8): the well known public ones, in their order.
pub const FIRST_REGISTRIES: [&str; 12] = [
    "codeberg.org",
    "data.forgejo.org",
    "docker.elastic.co",
    "docker.io",
    "gcr.io",
    "ghcr.io",
    "lscr.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "quay.io",
    "registry.gitlab.com",
    "registry.k8s.io",
];

impl Policy {
    /// The first policy of a server (C3 8), as `swh enrol-local` writes it for a single machine and `sw node add` for
    /// another server. With no key there is no signer, and nobody can sign until root adds one.
    #[must_use]
    pub fn first(node: &str, person: &str, key: Option<&PublicKey>) -> Policy {
        Policy {
            policy_version: 1,
            applies_to: Star::Only(vec![node.to_owned()]),
            max_validity: 3600,
            registries: FIRST_REGISTRIES.map(str::to_owned).to_vec(),
            mirrors: Vec::new(),
            memory_mb_per_app: None,
            cpu_millis_per_app: None,
            apps_max: None,
            log_mb: None,
            app_ports_first: None,
            app_ports_last: None,
            docker: None,
            devices: DeviceKind::ALL.to_vec(),
            more_devices: Vec::new(),
            home_card: None,
            power_config: false,
            power_self_update: false,
            power_server_docker: false,
            power_server_network: false,
            power_software_keys: false,
            environments: ["production", "staging"]
                .map(|name| Environment::new(name, Set::Normal))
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

    /// Reads a policy of version 2, with the rules of C3 3.1 to 3.3 that its bytes decide.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Policy, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let policy = Policy::from_document(&doc)?;
        rule(policy.broken_rule().is_none())?;
        Ok(policy)
    }

    /// Reads a policy of either version. One of version 1 keeps its limits and its people, and what it does not
    /// say is closed (C3 3.5).
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn read(bytes: &[u8]) -> Result<Policy, Refusal> {
        match Policy::parse(bytes) {
            Err(Refusal::BadVersion) => {
                old::Policy::parse(bytes).map(|policy| Policy::from(&policy))
            }
            other => other,
        }
    }

    /// The values of a document that was read under [`SCHEMA`], before the rules of C3 3.3
    /// ([`Policy::broken_rule`]).
    ///
    /// # Errors
    /// `bad_format` for a word that the format does not have, and `internal` for a document of another schema.
    pub fn from_document(doc: &Document) -> Result<Policy, Refusal> {
        let docker = text(doc, "docker")?;
        Ok(Policy {
            policy_version: uint(doc, "policy_version")?,
            applies_to: Star::from_value(doc.get("applies_to"))?,
            max_validity: uint(doc, "max_validity")?,
            registries: old::registries_of(doc)?,
            mirrors: rows(doc, "mirror")?,
            memory_mb_per_app: doc.uint("memory_mb_per_app"),
            cpu_millis_per_app: doc.uint("cpu_millis_per_app"),
            apps_max: doc.uint("apps_max"),
            log_mb: doc.uint("log_mb"),
            app_ports_first: doc.get("app_ports_first").and_then(Value::as_port),
            app_ports_last: doc.get("app_ports_last").and_then(Value::as_port),
            docker: (docker != "none").then_some(docker),
            devices: word_set(doc, "devices")?,
            more_devices: rows(doc, "device")?,
            home_card: doc.string("home_card").map(str::to_owned),
            power_config: boolean(doc, "power_config")?,
            power_self_update: boolean(doc, "power_self_update")?,
            power_server_docker: boolean(doc, "power_server_docker")?,
            power_server_network: boolean(doc, "power_server_network")?,
            power_software_keys: boolean(doc, "power_software_keys")?,
            environments: doc
                .sections("environment")
                .map(Environment::from_section)
                .collect::<Result<_, _>>()?,
            apps: old::pins_of(doc)?,
            signers: old::signers_of(doc)?,
        })
    }

    /// The host port range for apps, with the defaults filled in: `(first, last)`.
    #[must_use]
    pub fn ports(&self) -> (u16, u16) {
        (
            self.app_ports_first.unwrap_or(old::DEFAULT_PORTS_FIRST),
            self.app_ports_last.unwrap_or(old::DEFAULT_PORTS_LAST),
        )
    }

    /// The environment of this name.
    #[must_use]
    pub fn environment(&self, name: &str) -> Option<&Environment> {
        self.environments.iter().find(|e| e.name == name)
    }

    /// Whether this policy gives a click, a page or a person nothing that 0.1.0 did not have. It is so for every
    /// policy of version 1.
    #[must_use]
    pub fn opens_nothing_new(&self) -> bool {
        self.docker.is_none()
            && self.devices.is_empty()
            && self.more_devices.is_empty()
            && !self.power_server_docker
            && !self.power_server_network
            && self.environments.iter().all(|environment| {
                environment.clicks.is_empty()
                    && environment.accesses.is_empty()
                    && environment.lend.is_empty()
                    && environment.rights == Rights::None
            })
    }

    /// The first rule of C3 3.1 to 3.3 that this policy breaks, in words for the person who edits the file, or
    /// `None`. The words are fixed: none are taken from the policy.
    #[must_use]
    pub fn broken_rule(&self) -> Option<&'static str> {
        let outside = |n: Option<u32>, low: u32, high: u32| {
            n.is_some_and(|n| in_range(n, low, high).is_err())
        };
        let (first, last) = self.ports();
        let ports = (u32::from(last) + 1).saturating_sub(u32::from(first));
        let checks = [
            (self.policy_version < 1, "policy_version is at least 1"),
            (
                outside(Some(self.max_validity), 60, 86_400),
                "max_validity is from 60 to 86400",
            ),
            (
                outside(self.memory_mb_per_app, 16, 65_536),
                "memory_mb_per_app is from 16 to 65536",
            ),
            (
                outside(self.cpu_millis_per_app, 50, 64_000),
                "cpu_millis_per_app is from 50 to 64000",
            ),
            (outside(self.apps_max, 1, 500), "apps_max is from 1 to 500"),
            (outside(self.log_mb, 1, 1024), "log_mb is from 1 to 1024"),
            (first < 1024, "app_ports_first is at least 1024"),
            (
                ports < FEWEST_PORTS,
                "the port range is too small: it needs 64 ports",
            ),
            (
                self.home_card.as_ref().is_some_and(|card| card.len() > 15),
                "home_card is a name of at most 15 characters",
            ),
            (
                self.power_config || self.power_self_update,
                "power_config and power_self_update must be no in this version",
            ),
            (
                self.more_devices.iter().any(|d| never_lent_device(&d.path)),
                "a device is one that is never lent",
            ),
            (
                !all_differ(self.mirrors.iter().map(|m| &m.registry)),
                "a mirror is there twice for one registry",
            ),
            (
                !all_differ(self.more_devices.iter().map(|d| &d.name)),
                "a device name is there twice",
            ),
            (
                self.docker
                    .as_ref()
                    .is_some_and(|name| self.environment(name).is_none()),
                "docker names an environment that is not in the file",
            ),
        ];
        checks
            .into_iter()
            .find_map(|(broken, words)| broken.then_some(words))
            .or_else(|| {
                self.environments
                    .iter()
                    .find_map(|e| self.broken_environment(e))
            })
            .or_else(|| {
                (!all_differ(self.environments.iter().map(|e| &e.name)))
                    .then_some("an environment is there twice")
            })
            .or_else(|| broken_pins(&self.apps, |name| self.environment(name).is_some()))
            .or_else(|| broken_signers(&self.signers, self.power_software_keys))
    }

    fn broken_environment(&self, environment: &Environment) -> Option<&'static str> {
        let wants = |access| environment.accesses.contains(&access);
        if environment.name == "none" {
            Some("an environment is called none")
        } else if wants(Access::ServerDocker) && !self.power_server_docker {
            Some("an environment has server-docker, and power_server_docker is no")
        } else if wants(Access::ServerNetwork) && !self.power_server_network {
            Some("an environment has server-network, and power_server_network is no")
        } else if environment
            .lend
            .iter()
            .any(|folder| never_lent_folder(folder))
        {
            Some("a folder in lend is one that is never lent")
        } else {
            environment.broken_range()
        }
    }

    /// The document that holds this policy, in the form of [`SCHEMA`].
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("policy_version", Value::Uint(self.policy_version));
        doc.set("applies_to", self.applies_to.to_value());
        doc.set("max_validity", Value::Uint(self.max_validity));
        let registries = self.registries.iter().cloned().map(Value::Registry);
        doc.set("registries", Value::List(registries.collect()));
        doc.put_rows("mirror", &self.mirrors);
        for (key, number) in [
            ("memory_mb_per_app", self.memory_mb_per_app),
            ("cpu_millis_per_app", self.cpu_millis_per_app),
            ("apps_max", self.apps_max),
            ("log_mb", self.log_mb),
        ] {
            put_opt(&mut doc, key, number.map(Value::Uint));
        }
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
        let docker = self.docker.clone().unwrap_or_else(|| "none".to_owned());
        doc.set("docker", Value::Name(docker));
        doc.set("devices", words_value(&self.devices));
        doc.put_rows("device", &self.more_devices);
        put_opt(
            &mut doc,
            "home_card",
            self.home_card.clone().map(Value::Tag),
        );
        for (key, on) in [
            ("power_config", self.power_config),
            ("power_self_update", self.power_self_update),
            ("power_server_docker", self.power_server_docker),
            ("power_server_network", self.power_server_network),
            ("power_software_keys", self.power_software_keys),
        ] {
            doc.set(key, Value::Bool(on));
        }
        for environment in &self.environments {
            doc.add_section(environment.to_section());
        }
        put_people(&mut doc, &self.apps, &self.signers);
        doc
    }

    /// Writes the policy in its one canonical form: the bytes that the owner signs.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken or a value is not the canonical form of its type, and `too_large` over a
    /// limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        rule(self.broken_rule().is_none())?;
        sw_text::write(&self.to_document(), &SCHEMA)
    }
}

impl From<&old::Policy> for Policy {
    /// What a policy of version 1 means (C3 3.5): its limits and its people hold, and all that it does not say is
    /// closed. The result need not be one that can be written as version 2: a small port range of version 1 stays
    /// valid.
    fn from(policy: &old::Policy) -> Policy {
        Policy {
            policy_version: policy.policy_version,
            applies_to: policy.applies_to.clone(),
            max_validity: policy.max_validity,
            registries: policy.registries.clone(),
            mirrors: Vec::new(),
            memory_mb_per_app: Some(policy.memory_mb_per_app),
            cpu_millis_per_app: policy.cpu_millis_per_app,
            apps_max: Some(policy.apps_max),
            log_mb: None,
            app_ports_first: policy.app_ports_first,
            app_ports_last: policy.app_ports_last,
            docker: None,
            devices: Vec::new(),
            more_devices: Vec::new(),
            home_card: None,
            power_config: policy.power_config,
            power_self_update: policy.power_self_update,
            power_server_docker: false,
            power_server_network: false,
            power_software_keys: policy.power_software_keys,
            environments: policy
                .environments
                .iter()
                .map(|environment| Environment {
                    name: environment.name.clone(),
                    signers: environment.signers,
                    verify_required: environment.verify_required.unwrap_or(false),
                    clicks: Vec::new(),
                    accesses: Vec::new(),
                    rights: Rights::None,
                    lend: Vec::new(),
                    wait_days_min: 0,
                    memory_named: false,
                })
                .collect(),
            apps: policy.apps.clone(),
            signers: policy.signers.clone(),
        }
    }
}

/// The folders at the top that are the system's. Anything called `lib` and more is one too.
const SYSTEM: [&str; 9] = [
    "bin", "boot", "dev", "etc", "proc", "run", "sbin", "sys", "usr",
];

/// The folders of the system, of Docker and of Podman that are deeper down.
const DEEPER: [&str; 5] = [
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/docker",
    "/var/run",
    "/var/snap/docker",
];

/// The start of every folder of StarWalk.
const STARWALK: &str = "/var/lib/starwalk";

/// A folder that is never lent (C3 6.1), by its path as it is written. When a folder is lent, the server asks this
/// again about its real path, with every link followed.
#[must_use]
pub fn never_lent_folder(path: &str) -> bool {
    let top = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default();
    let inside = |folder: &str, of: &str| {
        folder
            .strip_prefix(of)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    top.is_empty()
        || SYSTEM.contains(&top)
        || top.starts_with("lib")
        || matches!(path, "/home" | "/root")
        || path.starts_with(STARWALK)
        || inside(STARWALK, path)
        || DEEPER
            .iter()
            .any(|closed| inside(path, closed) || inside(closed, path))
}

/// The names below `/dev/` that are never lent, with all inside them.
const CLOSED_DEVICES: [&str; 18] = [
    "block", "bsg", "bus", "char", "console", "core", "cpu", "disk", "input", "kmem", "kmsg",
    "mapper", "mem", "nvram", "port", "psaux", "ptmx", "pts",
];

/// The starts of names below `/dev/` that are never lent, however they go on.
const CLOSED_STARTS: [&str; 20] = [
    "bcache", "dm-", "drbd", "hd", "hidraw", "loop", "mmcblk", "mouse", "nbd", "nvme", "rbd", "sd",
    "tpm", "uhid", "uinput", "usbmon", "vcs", "vd", "xvd", "zram",
];

/// The names below `/dev/` that are never lent alone, or when a digit follows.
const CLOSED_NUMBERS: [&str; 10] = [
    "fd", "md", "mtd", "pmem", "ram", "sg", "sr", "tty", "usb", "zd",
];

/// A device that is never lent (C3 6.1), by its path as it is written. When a device is lent, the server looks at
/// what kind of device is really there.
#[must_use]
pub fn never_lent_device(path: &str) -> bool {
    let name = path.strip_prefix("/dev/").unwrap_or_default();
    let name = name.split('/').next().unwrap_or_default();
    name.is_empty()
        || CLOSED_DEVICES.contains(&name)
        || CLOSED_STARTS.iter().any(|start| name.starts_with(start))
        || CLOSED_NUMBERS.iter().any(|start| {
            name.strip_prefix(start).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit())
            })
        })
}
