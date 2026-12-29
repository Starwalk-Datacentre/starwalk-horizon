//! The report of contract C6 6, version 2: how a server is, what runs on it, and what its rules say.
//!
//! Format `starwalk-report`, version 2, at most 1048576 bytes and 32768 lines, up to 500 apps and 1000 containers.
//! A report of version 1 is [`crate::reports::Report`].

use std::net::SocketAddrV4;

use sw_text::{
    Cell, Document, Field, Fields, InnerPort, Order, Refusal, Scalar, Schema, Section, SectionKind,
    Source, Subnet, Type, Value, VersionLine,
};

use super::policy::{self, Device, DeviceKind, Environment};
use super::{
    Action, Add, DataCopy, Published, Row, State, Step, Version, all_differ, only_yes, opt_word,
    part_tag, part_text, part_word, ports_hold, rows, set_words, shape, tag_value, word, word_set,
    words, words_value,
};
use crate::common::{
    boolean, digest, in_range, one_of, opt_digest, put_opt, rule, text, time, uint, version,
};

/// The most bytes in a report.
pub const MAX_BYTES: usize = 1_048_576;

/// The most lines in a report.
pub const MAX_LINES: usize = 32_768;

/// The most apps in a report.
pub const MAX_APPS: usize = 500;
/// The most removed apps in a report.
pub const MAX_REMOVED: usize = 200;

/// The most containers of all apps together, and the most of Docker.
pub const MAX_CONTAINERS: usize = 1000;

words! {
    /// What this system is able to do (C6 6).
    Ability {
        /// An address at home.
        Home = "home",
        /// Lending a folder.
        Lend = "lend",
        /// The lock around apps is in place.
        Lock = "lock",
    }
}

words! {
    /// Why a registry gives trouble (C6 6).
    Trouble {
        /// It takes no more questions for now.
        Limit = "registry_limit",
        /// It no longer has what was asked for.
        Gone = "source_gone",
        /// It does not answer.
        Timeout = "timeout",
    }
}

words! {
    /// Whether Docker is on this server (C6 6).
    Docker {
        /// It is there, and the policy does not show it.
        Found = "found",
        /// It is not there.
        None = "none",
        /// It is there, and the policy shows it.
        Shown = "shown",
    }
}

words! {
    /// How an app takes new versions (C2 3.3).
    Updates {
        /// By itself, at night.
        SelfDone = "self",
        /// The page offers them and a click takes them.
        Show = "show",
        /// Only with a touch.
        Touch = "touch",
    }
}

words! {
    /// Who can reach a port that Docker opened (C6 6).
    Reach {
        /// Only the server itself.
        Local = "local",
        /// Others too.
        Open = "open",
    }
}

/// `registry`: one that gives trouble.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryTrouble {
    /// The registry.
    pub registry: String,
    /// What is wrong.
    pub trouble: Trouble,
}

impl Row for RegistryTrouble {
    fn read(parts: &[Value]) -> Option<RegistryTrouble> {
        Some(RegistryTrouble {
            registry: part_text(parts.first())?,
            trouble: part_word(parts.get(1))?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Registry(self.registry.clone()),
            Value::Code(self.trouble.as_str().to_owned()),
        ]
    }
}

/// `removed`: an app that was removed and that the server still knows. Whoever adds one of that name goes on from its generation (C2 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedApp {
    /// Its name.
    pub app: String,
    /// Its environment, which a new one keeps.
    pub environment: String,
    /// The highest generation that was accepted for it.
    pub generation: u32,
    /// When it was removed.
    pub time: u64,
}

impl Row for RemovedApp {
    fn read(parts: &[Value]) -> Option<RemovedApp> {
        Some(RemovedApp {
            app: part_text(parts.first())?,
            environment: part_text(parts.get(1))?,
            generation: parts.get(2)?.as_uint()?,
            time: parts.get(3)?.as_time()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.app.clone()),
            Value::Name(self.environment.clone()),
            Value::Uint(self.generation),
            Value::Time(self.time),
        ]
    }
}

/// `container`: one container of an app, and what it runs and uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Container {
    /// Its name.
    pub name: String,
    /// How it is.
    pub state: State,
    /// Since when.
    pub since: u64,
    /// How often it was restarted.
    pub restarts: u32,
    /// Its load in thousandths of one core.
    pub cpu_millis: u32,
    /// Its memory.
    pub memory_mb: u32,
    /// Where its image comes from.
    pub source: Source,
    /// The tag, when there is one.
    pub tag: Option<String>,
    /// The content.
    pub digest: [u8; 32],
}

impl Row for Container {
    fn read(parts: &[Value]) -> Option<Container> {
        Some(Container {
            name: part_text(parts.first())?,
            state: part_word(parts.get(1))?,
            since: parts.get(2)?.as_time()?,
            restarts: parts.get(3)?.as_uint()?,
            cpu_millis: parts.get(4)?.as_uint()?,
            memory_mb: parts.get(5)?.as_uint()?,
            source: parts.get(6)?.as_source()?.clone(),
            tag: part_tag(parts.get(7))?,
            digest: *parts.get(8)?.as_digest()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.name.clone()),
            Value::Code(self.state.as_str().to_owned()),
            Value::Time(self.since),
            Value::Uint(self.restarts),
            Value::Uint(self.cpu_millis),
            Value::Uint(self.memory_mb),
            Value::Source(self.source.clone()),
            tag_value(self.tag.as_ref()),
            Value::Digest(self.digest),
        ]
    }
}

/// `ready` and `waiting`: a version that a registry has, and when the server first saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The version.
    pub version: Version,
    /// When the server first saw this content.
    pub seen: u64,
}

impl Row for Found {
    fn read(parts: &[Value]) -> Option<Found> {
        Some(Found {
            version: Version::read(parts)?,
            seen: parts.get(3)?.as_time()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        let mut parts = self.version.parts();
        parts.push(Value::Time(self.seen));
        parts
    }
}

/// `wants_more` and `gone`: a tag of a container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tagged {
    /// The container.
    pub container: String,
    /// The tag.
    pub tag: String,
}

impl Row for Tagged {
    fn read(parts: &[Value]) -> Option<Tagged> {
        Some(Tagged {
            container: part_text(parts.first())?,
            tag: part_text(parts.get(1))?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.container.clone()),
            Value::Tag(self.tag.clone()),
        ]
    }
}

/// `next`: the next line of a container, and its highest version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextLine {
    /// The container.
    pub container: String,
    /// The line.
    pub line: VersionLine,
    /// The version.
    pub tag: String,
}

impl Row for NextLine {
    fn read(parts: &[Value]) -> Option<NextLine> {
        Some(NextLine {
            container: part_text(parts.first())?,
            line: parts.get(1)?.as_line()?.clone(),
            tag: part_text(parts.get(2))?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.container.clone()),
            Value::Line(self.line.clone()),
            Value::Tag(self.tag.clone()),
        ]
    }
}

/// `data`: a data folder, its size, and when it was counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataFolder {
    /// Its name.
    pub name: String,
    /// Its size.
    pub mb: u32,
    /// When it was counted.
    pub counted: u64,
}

impl Row for DataFolder {
    fn read(parts: &[Value]) -> Option<DataFolder> {
        Some(DataFolder {
            name: part_text(parts.first())?,
            mb: parts.get(1)?.as_uint()?,
            counted: parts.get(2)?.as_time()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Name(self.name.clone()),
            Value::Uint(self.mb),
            Value::Time(self.counted),
        ]
    }
}

/// `port` of a container in Docker: a port of the server, and who can reach it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DockerPort {
    /// The port on the server.
    pub port: InnerPort,
    /// Who can reach it.
    pub reach: Reach,
}

impl Row for DockerPort {
    fn read(parts: &[Value]) -> Option<DockerPort> {
        Some(DockerPort {
            port: parts.first()?.as_inner_port()?,
            reach: part_word(parts.get(1))?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::InnerPort(self.port),
            Value::Code(self.reach.as_str().to_owned()),
        ]
    }
}

/// What goes on in an app right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Doing {
    /// The action.
    pub action: Action,
    /// The step it is at, when the action has steps.
    pub step: Option<Step>,
    /// How much of the step is done and how much there is, in MB. Only for [`Step::Fetch`] and [`Step::Copy`].
    pub step_mb: Option<(u32, u32)>,
}

/// One `[app <name>]` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App {
    /// The app.
    pub name: String,
    /// Its environment.
    pub environment: String,
    /// The highest generation accepted for it.
    pub generation: u32,
    /// 1: 0.1.0 started it. 2: it has the form of today.
    pub form: u32,
    /// The approval in force.
    pub approval: Option<[u8; 32]>,
    /// Whether it fits today's rules.
    pub fits: bool,
    /// How it is.
    pub state: State,
    /// Since when.
    pub since: u64,
    /// What goes on right now.
    pub doing: Option<Doing>,
    /// How it takes new versions.
    pub updates: Option<Updates>,
    /// How long a new version waits.
    pub wait_days: Option<u32>,
    /// Until when one can go one step back.
    pub undo_until: Option<u64>,
    /// Until when one can go back to Docker.
    pub docker_until: Option<u64>,
    /// Its containers.
    pub containers: Vec<Container>,
    /// Its ports.
    pub ports: Vec<Published>,
    /// Where others in the same network open its page right now.
    pub open: Option<SocketAddrV4>,
    /// The versions that a click takes.
    pub ready: Vec<Found>,
    /// The versions that are too young.
    pub waiting: Vec<Found>,
    /// The versions that want a port or a folder that the approval does not have.
    pub wants_more: Vec<Tagged>,
    /// The next lines.
    pub next: Vec<NextLine>,
    /// The versions that failed here, or that somebody went back from.
    pub not_again: Vec<Version>,
    /// What runs, and is no longer in the registry.
    pub gone: Vec<Tagged>,
    /// The sizes of its folders.
    pub data: Vec<DataFolder>,
    /// The copies of its data.
    pub copies: Vec<DataCopy>,
}

/// One `[docker <n>]` section: a container that Docker has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerContainer {
    /// Its id.
    pub id: [u8; 32],
    /// Its name.
    pub name: String,
    /// Its image, as Docker names it.
    pub image: String,
    /// How it is.
    pub state: State,
    /// Since when.
    pub since: u64,
    /// The compose project it belongs to.
    pub project: Option<String>,
    /// The app that took over from it.
    pub moved_to: Option<String>,
    /// Its load in thousandths of one core.
    pub cpu_millis: u32,
    /// Its memory.
    pub memory_mb: u32,
    /// Its ports on the server.
    pub ports: Vec<DockerPort>,
}

/// A report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The node.
    pub node: String,
    /// The journal epoch.
    pub epoch: u32,
    /// The report's number in the epoch, from 1.
    pub seq: u32,
    /// When it was made.
    pub time: u64,
    /// The newest receipt's `rseq`, 0 if none.
    pub rseq: u32,
    /// The digest of that receipt, zeros if none.
    pub rdigest: [u8; 32],
    /// The helper's version, which is the agent's too.
    pub agent_version: (u16, u16, u16),
    /// The policy in force, 0 if none.
    pub policy_version: u32,
    /// The SHA-256 of the policy file in force.
    pub policy_digest: [u8; 32],
    /// `bundle`, `local` or `none`.
    pub policy_source: String,
    /// The longest life of an approval. `None` with no policy.
    pub max_validity: Option<u32>,
    /// `ok`, `quarantine`, `policy_invalid` or `no_policy`.
    pub state: String,
    /// The kernel reports a synchronised clock.
    pub clock_synced: bool,
    /// When the node's TLS certificate ends, as the agent gives it.
    pub cert_expires: u64,
    /// Seconds.
    pub uptime: u32,
    /// The operating system.
    pub os: String,
    /// The kernel.
    pub kernel: String,
    /// The machine.
    pub arch: String,
    /// The container runtime.
    pub runtime: String,
    /// 0 to 100.
    pub cpu_percent: u32,
    /// 0 to 100.
    pub memory_percent: u32,
    /// 0 to 100.
    pub disk_percent: u32,
    /// How many processors the kernel can use, at least 1.
    pub cores: u32,
    /// The memory of the server.
    pub memory_mb: u32,
    /// The free space.
    pub disk_free_mb: u32,
    /// What this system is able to do.
    pub can: Vec<Ability>,
    /// Since when no click works.
    pub locked: Option<u64>,
    /// The private address of the server on the card of `home_card`, and the size of its network.
    pub home_address: Option<Subnet>,
    /// How many clicks were refused since the server started.
    pub clicks_refused: u32,
    /// When it last looked for versions.
    pub looked: Option<u64>,
    /// The registries that give trouble.
    pub trouble: Vec<RegistryTrouble>,
    /// `registries` of the policy in force. Empty with no policy.
    pub registries: Vec<String>,
    /// `devices` of the policy in force. `None` with no policy.
    pub devices: Option<Vec<DeviceKind>>,
    /// `device` of the policy in force.
    pub more_devices: Vec<Device>,
    /// The apps that were removed and that the server still knows.
    pub removed: Vec<RemovedApp>,
    /// Whether Docker is there.
    pub docker: Docker,
    /// The environment that the policy's `docker` names.
    pub docker_environment: Option<String>,
    /// How many of Docker's containers did not fit.
    pub docker_left_out: Option<u32>,
    /// Something did not fit.
    pub cut: bool,
    /// The environments of the policy.
    pub environments: Vec<Environment>,
    /// The apps.
    pub apps: Vec<App>,
    /// The containers in Docker, in the order of their numbers.
    pub docker_containers: Vec<DockerContainer>,
}

const TROUBLE: Type = Type::Row(&[Cell::Is(Scalar::Registry), Cell::Is(Scalar::Code)]);
const REMOVED: Type = Type::Row(&[
    Cell::Is(Scalar::Name),
    Cell::Is(Scalar::Name),
    Cell::Is(Scalar::Uint),
    Cell::Is(Scalar::Time),
]);
const CONTAINER: Type = Type::Row(&[
    Cell::Is(Scalar::Name),
    Cell::Is(Scalar::Code),
    Cell::Is(Scalar::Time),
    Cell::Is(Scalar::Uint),
    Cell::Is(Scalar::Uint),
    Cell::Is(Scalar::Uint),
    Cell::Is(Scalar::Source),
    Cell::OrDash(Scalar::Tag),
    Cell::Is(Scalar::Digest),
]);
const FOUND: Type = Type::Row(&[
    Cell::Is(Scalar::Name),
    Cell::Is(Scalar::Tag),
    Cell::Is(Scalar::Digest),
    Cell::Is(Scalar::Time),
]);
const TAGGED: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::Is(Scalar::Tag)]);
const NEXT: Type = Type::Row(&[
    Cell::Is(Scalar::Name),
    Cell::Is(Scalar::Line),
    Cell::Is(Scalar::Tag),
]);
const DATA: Type = Type::Row(&[
    Cell::Is(Scalar::Name),
    Cell::Is(Scalar::Uint),
    Cell::Is(Scalar::Time),
]);
const STEP_MB: Type = Type::Row(&[Cell::Is(Scalar::Uint), Cell::Is(Scalar::Uint)]);
const DOCKER_PORT: Type = Type::Row(&[Cell::Is(Scalar::InnerPort), Cell::Is(Scalar::Code)]);

/// A key that repeats, each time with another first part.
const fn each_once(name: &'static str, ty: Type) -> Field<'static> {
    Field::optional(name, ty).repeated(Order::SortedBy(0), MAX_LINES)
}

/// A key that repeats, sorted by its whole value.
const fn sorted(name: &'static str, ty: Type) -> Field<'static> {
    Field::optional(name, ty).repeated(Order::Sorted, MAX_LINES)
}

const TOP: [Field<'static>; 39] = [
    Field::required("node", Type::NAME),
    Field::required("epoch", Type::UINT),
    Field::required("seq", Type::UINT),
    Field::required("time", Type::TIME),
    Field::required("rseq", Type::UINT),
    Field::required("rdigest", Type::DIGEST),
    Field::required("agent_version", Type::VERSION),
    Field::required("policy_version", Type::UINT),
    Field::required("policy_digest", Type::DIGEST),
    Field::required("policy_source", Type::CODE),
    Field::optional("max_validity", Type::UINT),
    Field::required("state", Type::CODE),
    Field::required("clock_synced", Type::BOOL),
    Field::required("cert_expires", Type::TIME),
    Field::required("uptime", Type::UINT),
    Field::required("os", Type::TEXT),
    Field::required("kernel", Type::TEXT),
    Field::required("arch", Type::TEXT),
    Field::required("runtime", Type::TEXT),
    Field::required("cpu_percent", Type::UINT),
    Field::required("memory_percent", Type::UINT),
    Field::required("disk_percent", Type::UINT),
    Field::required("cores", Type::UINT),
    Field::required("memory_mb", Type::UINT),
    Field::required("disk_free_mb", Type::UINT),
    Field::required("can", Type::Set(Scalar::Name)),
    Field::optional("locked", Type::TIME),
    Field::optional("home_address", Type::SUBNET),
    Field::required("clicks_refused", Type::UINT),
    Field::optional("looked", Type::TIME),
    each_once("registry", TROUBLE),
    Field::optional("registries", Type::List(Scalar::Registry)),
    Field::optional("devices", Type::Set(Scalar::Name)),
    each_once("device", policy::DEVICE),
    Field::optional("removed", REMOVED).repeated(Order::SortedBy(0), MAX_REMOVED),
    Field::required("docker", Type::CODE),
    Field::optional("docker_environment", Type::NAME),
    Field::optional("docker_left_out", Type::UINT),
    Field::optional("cut", Type::BOOL),
];
const APP: [Field<'static>; 25] = [
    Field::required("environment", Type::NAME),
    Field::required("generation", Type::UINT),
    Field::required("form", Type::UINT),
    Field::optional("approval", Type::DIGEST),
    Field::required("fits", Type::BOOL),
    Field::required("state", Type::CODE),
    Field::required("since", Type::TIME),
    Field::optional("action", Type::NAME),
    Field::optional("step", Type::CODE),
    Field::optional("step_mb", STEP_MB),
    Field::optional("updates", Type::CODE),
    Field::optional("wait_days", Type::UINT),
    Field::optional("undo_until", Type::TIME),
    Field::optional("docker_until", Type::TIME),
    each_once("container", CONTAINER),
    sorted("port", shape::PORT),
    Field::optional("open", Type::ENDPOINT),
    each_once("ready", FOUND),
    each_once("waiting", FOUND),
    sorted("wants_more", TAGGED),
    each_once("next", NEXT),
    sorted("not_again", shape::VERSION),
    sorted("gone", TAGGED),
    each_once("data", DATA),
    each_once("copy", shape::COPY),
];
const DOCKER: [Field<'static>; 10] = [
    Field::required("id", Type::DOCKERID),
    Field::required("name", Type::TAG),
    Field::required("image", Type::TEXT),
    Field::required("state", Type::CODE),
    Field::required("since", Type::TIME),
    Field::optional("project", Type::TEXT),
    Field::optional("moved_to", Type::NAME),
    Field::required("cpu_millis", Type::UINT),
    Field::required("memory_mb", Type::UINT),
    each_once("port", DOCKER_PORT),
];

const SECTIONS: [SectionKind<'static>; 3] = [
    SectionKind::new(
        "environment",
        policy::MAX_ENVIRONMENTS,
        &policy::ENVIRONMENT,
    ),
    SectionKind::new("app", MAX_APPS, &APP),
    SectionKind::new("docker", MAX_CONTAINERS, &DOCKER),
];

/// The format of a report, version 2.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-report", 2, &TOP, &SECTIONS)
    .with_max_bytes(MAX_BYTES)
    .with_max_lines(MAX_LINES);

fn doing_of(section: &Section) -> Result<Option<Doing>, Refusal> {
    let step = opt_word(section, "step")?;
    let step_mb = section.get("step_mb").and_then(Value::as_row);
    let numbers = step_mb.map(|parts| Some((parts.first()?.as_uint()?, parts.get(1)?.as_uint()?)));
    let step_mb = numbers.map(|n| n.ok_or(Refusal::Internal)).transpose()?;
    match opt_word(section, "action")? {
        Some(action) => Ok(Some(Doing {
            action,
            step,
            step_mb,
        })),
        // A step stands only beside an action.
        None => rule(step.is_none() && step_mb.is_none()).map(|()| None),
    }
}

impl App {
    fn from_section(section: &Section) -> Result<App, Refusal> {
        Ok(App {
            name: section.name().to_owned(),
            environment: text(section, "environment")?,
            generation: uint(section, "generation")?,
            form: uint(section, "form")?,
            approval: opt_digest(section, "approval"),
            fits: boolean(section, "fits")?,
            state: word(section, "state")?,
            since: time(section, "since")?,
            doing: doing_of(section)?,
            updates: opt_word(section, "updates")?,
            wait_days: section.uint("wait_days"),
            undo_until: section.time("undo_until"),
            docker_until: section.time("docker_until"),
            containers: rows(section, "container")?,
            ports: rows(section, "port")?,
            open: section.get("open").and_then(Value::as_endpoint),
            ready: rows(section, "ready")?,
            waiting: rows(section, "waiting")?,
            wants_more: rows(section, "wants_more")?,
            next: rows(section, "next")?,
            not_again: rows(section, "not_again")?,
            gone: rows(section, "gone")?,
            data: rows(section, "data")?,
            copies: rows(section, "copy")?,
        })
    }

    fn check(&self) -> Result<(), Refusal> {
        in_range(self.form, 1, 2)?;
        if self.form == 1 {
            // 0.1.0 started it: no approval of today, and one container with the name of the app.
            rule(self.approval.is_none() && self.fits)?;
            rule(
                matches!(&self.containers[..], [one] if one.name == self.name && one.tag.is_none()),
            )?;
        }
        if let Some(doing) = &self.doing
            && let Some((done, all)) = doing.step_mb
        {
            rule(matches!(doing.step, Some(Step::Fetch | Step::Copy)) && done <= all)?;
        }
        if let Some(days) = self.wait_days {
            in_range(days, 0, 30)?;
        }
        rule(ports_hold(&self.ports))
    }

    fn to_section(&self) -> Section {
        let code = |word: &str| Value::Code(word.to_owned());
        let mut section = Section::new("app", &self.name);
        section.set("environment", Value::Name(self.environment.clone()));
        section.set("generation", Value::Uint(self.generation));
        section.set("form", Value::Uint(self.form));
        put_opt(&mut section, "approval", self.approval.map(Value::Digest));
        section.set("fits", Value::Bool(self.fits));
        section.set("state", code(self.state.as_str()));
        section.set("since", Value::Time(self.since));
        if let Some(doing) = &self.doing {
            section.set("action", Value::Name(doing.action.as_str().to_owned()));
            put_opt(&mut section, "step", doing.step.map(|s| code(s.as_str())));
            let numbers = |(done, all)| Value::Row(vec![Value::Uint(done), Value::Uint(all)]);
            put_opt(&mut section, "step_mb", doing.step_mb.map(numbers));
        }
        put_opt(
            &mut section,
            "updates",
            self.updates.map(|u| code(u.as_str())),
        );
        put_opt(&mut section, "wait_days", self.wait_days.map(Value::Uint));
        put_opt(&mut section, "undo_until", self.undo_until.map(Value::Time));
        put_opt(
            &mut section,
            "docker_until",
            self.docker_until.map(Value::Time),
        );
        section.put_rows("container", &self.containers);
        section.put_rows("port", &self.ports);
        put_opt(&mut section, "open", self.open.map(Value::Endpoint));
        section.put_rows("ready", &self.ready);
        section.put_rows("waiting", &self.waiting);
        section.put_rows("wants_more", &self.wants_more);
        section.put_rows("next", &self.next);
        section.put_rows("not_again", &self.not_again);
        section.put_rows("gone", &self.gone);
        section.put_rows("data", &self.data);
        section.put_rows("copy", &self.copies);
        section
    }
}

impl DockerContainer {
    fn from_section(section: &Section) -> Result<DockerContainer, Refusal> {
        let id = section.get("id").and_then(Value::as_dockerid);
        let container = DockerContainer {
            id: *id.ok_or(Refusal::Internal)?,
            name: text(section, "name")?,
            image: text(section, "image")?,
            state: word(section, "state")?,
            since: time(section, "since")?,
            project: section.string("project").map(str::to_owned),
            moved_to: section.string("moved_to").map(str::to_owned),
            cpu_millis: uint(section, "cpu_millis")?,
            memory_mb: uint(section, "memory_mb")?,
            ports: rows(section, "port")?,
        };
        Ok(container)
    }

    fn to_section(&self, number: usize) -> Section {
        let mut section = Section::new("docker", &number.to_string());
        section.set("id", Value::Dockerid(self.id));
        section.set("name", Value::Tag(self.name.clone()));
        section.set("image", Value::Text(self.image.clone()));
        section.set("state", Value::Code(self.state.as_str().to_owned()));
        section.set("since", Value::Time(self.since));
        put_opt(
            &mut section,
            "project",
            self.project.clone().map(Value::Text),
        );
        put_opt(
            &mut section,
            "moved_to",
            self.moved_to.clone().map(Value::Name),
        );
        section.set("cpu_millis", Value::Uint(self.cpu_millis));
        section.set("memory_mb", Value::Uint(self.memory_mb));
        section.put_rows("port", &self.ports);
        section
    }
}

/// The `[docker <n>]` sections in the order of their numbers, which run from 1 without a gap. In the file they stand
/// by the bytes of their names, so `10` is before `2`.
fn docker_of(doc: &Document) -> Result<Vec<DockerContainer>, Refusal> {
    let mut numbered = doc
        .sections("docker")
        .map(|section| {
            let number = Type::UINT.parse(section.name())?.as_uint();
            Ok((
                number.ok_or(Refusal::Internal)?,
                DockerContainer::from_section(section)?,
            ))
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    numbered.sort_by_key(|(number, _)| *number);
    rule(
        (1..)
            .zip(&numbered)
            .all(|(want, (number, _))| want == *number),
    )?;
    Ok(numbered
        .into_iter()
        .map(|(_, container)| container)
        .collect())
}

impl Report {
    /// Reads a report.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Report, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let registries = doc.get("registries").and_then(Value::as_list);
        let report = Report {
            node: text(&doc, "node")?,
            epoch: uint(&doc, "epoch")?,
            seq: uint(&doc, "seq")?,
            time: time(&doc, "time")?,
            rseq: uint(&doc, "rseq")?,
            rdigest: digest(&doc, "rdigest")?,
            agent_version: version(&doc, "agent_version")?,
            policy_version: uint(&doc, "policy_version")?,
            policy_digest: digest(&doc, "policy_digest")?,
            policy_source: text(&doc, "policy_source")?,
            max_validity: doc.uint("max_validity"),
            state: text(&doc, "state")?,
            clock_synced: boolean(&doc, "clock_synced")?,
            cert_expires: time(&doc, "cert_expires")?,
            uptime: uint(&doc, "uptime")?,
            os: text(&doc, "os")?,
            kernel: text(&doc, "kernel")?,
            arch: text(&doc, "arch")?,
            runtime: text(&doc, "runtime")?,
            cpu_percent: uint(&doc, "cpu_percent")?,
            memory_percent: uint(&doc, "memory_percent")?,
            disk_percent: uint(&doc, "disk_percent")?,
            cores: uint(&doc, "cores")?,
            memory_mb: uint(&doc, "memory_mb")?,
            disk_free_mb: uint(&doc, "disk_free_mb")?,
            can: word_set(&doc, "can")?,
            locked: doc.time("locked"),
            home_address: doc.get("home_address").and_then(Value::as_subnet),
            clicks_refused: uint(&doc, "clicks_refused")?,
            looked: doc.time("looked"),
            trouble: rows(&doc, "registry")?,
            registries: registries
                .unwrap_or_default()
                .iter()
                .filter_map(|r| r.as_str().map(str::to_owned))
                .collect(),
            devices: doc.get("devices").map(set_words).transpose()?,
            more_devices: rows(&doc, "device")?,
            removed: rows(&doc, "removed")?,
            docker: word(&doc, "docker")?,
            docker_environment: doc.string("docker_environment").map(str::to_owned),
            docker_left_out: doc.uint("docker_left_out"),
            cut: only_yes(&doc, "cut")?,
            environments: doc
                .sections("environment")
                .map(Environment::from_section)
                .collect::<Result<_, _>>()?,
            apps: doc
                .sections("app")
                .map(App::from_section)
                .collect::<Result<_, _>>()?,
            docker_containers: docker_of(&doc)?,
        };
        report.check()?;
        Ok(report)
    }

    fn check(&self) -> Result<(), Refusal> {
        let containers: usize = self.apps.iter().map(|a| a.containers.len()).sum();
        if containers > MAX_CONTAINERS {
            return Err(Refusal::TooLarge);
        }
        rule(self.seq >= 1 && self.cores >= 1)?;
        one_of(&self.policy_source, &["bundle", "local", "none"])?;
        one_of(
            &self.state,
            &["ok", "quarantine", "policy_invalid", "no_policy"],
        )?;
        if let Some(longest) = self.max_validity {
            in_range(longest, 60, 86_400)?;
        }
        for percent in [self.cpu_percent, self.memory_percent, self.disk_percent] {
            in_range(percent, 0, 100)?;
        }
        rule(all_differ(self.environments.iter().map(|e| &e.name)))?;
        rule(self.environments.iter().all(|e| e.broken_range().is_none()))?;
        rule(all_differ(self.apps.iter().map(|a| &a.name)))?;
        self.apps.iter().try_for_each(App::check)?;
        // An app that is there is not removed.
        let here = |gone: &RemovedApp| self.apps.iter().any(|app| app.name == gone.app);
        rule(!self.removed.iter().any(here))?;
        // A page opens at the server's own private address, on a port that is the app's.
        rule(
            self.home_address
                .is_none_or(|home| home.address.is_private()),
        )?;
        let home = self.home_address.map(|home| home.address);
        rule(self.apps.iter().all(|app| {
            app.open.is_none_or(|at| {
                Some(*at.ip()) == home && app.ports.iter().any(|port| port.host == at.port())
            })
        }))?;
        // Docker's containers are here only when the policy shows them, and each once.
        rule(self.docker == Docker::Shown || self.docker_containers.is_empty())?;
        rule(all_differ(self.docker_containers.iter().map(|c| c.id)))?;
        // A name in Docker starts with a letter or a digit. The type `tag` allows `_` there too.
        rule(
            self.docker_containers
                .iter()
                .all(|c| !c.name.starts_with('_')),
        )
    }

    /// Writes the report in its one canonical form, which is the bytes that the node signs.
    ///
    /// # Errors
    /// `bad_format` for a value that the format does not allow or two of one name, and `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let code = |word: &str| Value::Code(word.to_owned());
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("epoch", Value::Uint(self.epoch));
        doc.set("seq", Value::Uint(self.seq));
        doc.set("time", Value::Time(self.time));
        doc.set("rseq", Value::Uint(self.rseq));
        doc.set("rdigest", Value::Digest(self.rdigest));
        let (a, b, c) = self.agent_version;
        doc.set("agent_version", Value::Version(a, b, c));
        doc.set("policy_version", Value::Uint(self.policy_version));
        doc.set("policy_digest", Value::Digest(self.policy_digest));
        doc.set("policy_source", code(&self.policy_source));
        put_opt(&mut doc, "max_validity", self.max_validity.map(Value::Uint));
        doc.set("state", code(&self.state));
        doc.set("clock_synced", Value::Bool(self.clock_synced));
        doc.set("cert_expires", Value::Time(self.cert_expires));
        doc.set("uptime", Value::Uint(self.uptime));
        for (key, words) in [
            ("os", &self.os),
            ("kernel", &self.kernel),
            ("arch", &self.arch),
            ("runtime", &self.runtime),
        ] {
            doc.set(key, Value::Text(words.clone()));
        }
        for (key, number) in [
            ("cpu_percent", self.cpu_percent),
            ("memory_percent", self.memory_percent),
            ("disk_percent", self.disk_percent),
            ("cores", self.cores),
            ("memory_mb", self.memory_mb),
            ("disk_free_mb", self.disk_free_mb),
            ("clicks_refused", self.clicks_refused),
        ] {
            doc.set(key, Value::Uint(number));
        }
        doc.set("can", words_value(&self.can));
        put_opt(&mut doc, "locked", self.locked.map(Value::Time));
        let home = self.home_address.map(Value::Subnet);
        put_opt(&mut doc, "home_address", home);
        put_opt(&mut doc, "looked", self.looked.map(Value::Time));
        doc.put_rows("registry", &self.trouble);
        if !self.registries.is_empty() {
            let registries = self.registries.iter().cloned().map(Value::Registry);
            doc.set("registries", Value::List(registries.collect()));
        }
        put_opt(
            &mut doc,
            "devices",
            self.devices.as_deref().map(words_value),
        );
        doc.put_rows("device", &self.more_devices);
        doc.put_rows("removed", &self.removed);
        doc.set("docker", code(self.docker.as_str()));
        let environment = self.docker_environment.clone().map(Value::Name);
        put_opt(&mut doc, "docker_environment", environment);
        put_opt(
            &mut doc,
            "docker_left_out",
            self.docker_left_out.map(Value::Uint),
        );
        put_opt(&mut doc, "cut", self.cut.then_some(Value::Bool(true)));
        for environment in &self.environments {
            doc.add_section(environment.to_section());
        }
        for app in &self.apps {
            doc.add_section(app.to_section());
        }
        for (number, container) in (1..).zip(&self.docker_containers) {
            doc.add_section(container.to_section(number));
        }
        sw_text::write(&doc, &SCHEMA)
    }

    /// Writes the report, and leaves out what does not fit (C6 6): the sizes of folders first, then copies, the oldest
    /// first, then Docker's containers, from the end of the list. It leaves out no more than it has to, and says so.
    ///
    /// # Errors
    /// As [`Report::to_bytes`]. It is `too_large` only when the apps alone do not fit.
    pub fn to_bytes_that_fit(mut self) -> Result<Vec<u8>, Refusal> {
        let docker = self.docker_containers.len().saturating_sub(MAX_CONTAINERS);
        if docker > 0 {
            self.leave_out_docker(docker);
        }
        self.keep_newest_removed();
        match self.to_bytes() {
            Err(Refusal::TooLarge) => {}
            other => return other,
        }
        let mut copies: Vec<u64> = self
            .apps
            .iter()
            .flat_map(|app| app.copies.iter().map(|copy| copy.time))
            .collect();
        copies.sort_unstable();
        let folders: usize = self.apps.iter().map(|app| app.data.len()).sum();
        // Leaving out one thing more never makes the report larger, so the fewest that are enough are searched for by
        // halves. The last number is everything that may be left out.
        let (mut few, mut enough) = (0, folders + copies.len() + self.docker_containers.len());
        let mut best = self.without(enough, folders, &copies).to_bytes()?;
        while enough - few > 1 {
            let middle = few + (enough - few) / 2;
            match self.without(middle, folders, &copies).to_bytes() {
                Ok(bytes) => (enough, best) = (middle, bytes),
                Err(Refusal::TooLarge) => few = middle,
                Err(other) => return Err(other),
            }
        }
        Ok(best)
    }

    /// The report without the first `count` things in the order of C6 6. `copies` are the times of all copies, sorted.
    fn without(&self, count: usize, folders: usize, copies: &[u64]) -> Report {
        let mut report = self.clone();
        report.cut = true;
        let mut left = count.min(folders);
        // From the end of the list, as with Docker's containers.
        for app in report.apps.iter_mut().rev() {
            let here = left.min(app.data.len());
            app.data.truncate(app.data.len() - here);
            left -= here;
        }
        let old = count.saturating_sub(folders).min(copies.len());
        if let Some(newest) = old.checked_sub(1).and_then(|last| copies.get(last)) {
            // Everything before this moment goes, and of those at the same moment as many as it takes.
            let mut same = old - copies.partition_point(|time| time < newest);
            for app in &mut report.apps {
                app.copies.retain(|copy| {
                    let goes = copy.time < *newest || (copy.time == *newest && same > 0);
                    if goes && copy.time == *newest {
                        same -= 1;
                    }
                    !goes
                });
            }
        }
        let docker = count.saturating_sub(folders + copies.len());
        if docker > 0 {
            report.leave_out_docker(docker);
        }
        report
    }

    /// Of the removed apps the ones that went last stay, as many as a report may hold.
    fn keep_newest_removed(&mut self) {
        if self.removed.len() > MAX_REMOVED {
            self.removed
                .sort_by(|a, b| b.time.cmp(&a.time).then_with(|| a.app.cmp(&b.app)));
            self.removed.truncate(MAX_REMOVED);
            self.removed.sort_by(|a, b| a.app.cmp(&b.app));
            self.cut = true;
        }
    }

    fn leave_out_docker(&mut self, count: usize) {
        let stay = self.docker_containers.len().saturating_sub(count);
        let gone = self.docker_containers.len() - stay;
        self.docker_containers.truncate(stay);
        let gone = u32::try_from(gone).unwrap_or(u32::MAX);
        self.docker_left_out = Some(self.docker_left_out.unwrap_or(0).saturating_add(gone));
        self.cut = true;
    }
}
