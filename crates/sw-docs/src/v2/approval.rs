//! What a person signs, contract C2 section 3: `starwalk-intent`, version 2, and the list of several
//! (`starwalk-list`, C2 4.2).
//!
//! The rules here are those that the bytes decide. What needs the server's own rules, its clock or its state is
//! C2 5, in `sw-policy`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use sw_text::{
    Cell, Document, Field, Fields, InnerPort, Order, Refusal, Scalar, Schema, Section, SectionKind,
    Source, Subnet, Type, Value, VersionLine,
};

use super::report::Updates;
use super::{
    Action, Add, Row, Version, all_differ, only_yes, opt_word, part_text, part_word, rows, shape,
    word, words,
};
use crate::common::{digest, in_range, opt_digest, put_opt, rule, text, time, uint};

/// The most bytes of an approval.
pub const MAX_BYTES: usize = 131_072;

/// The most lines, which bounds the keys that have no number of their own.
pub const MAX_LINES: usize = 4096;

/// The most of each: containers, data folders, lent folders, files, ports of the app, and lines of `left_out`.
pub const MAX_OF_EACH: usize = 64;

/// The most bytes that all files of an app have together.
pub const MAX_FILE_BYTES: u64 = 524_288;

/// The longest an approval can live.
pub const MAX_LIFE: u64 = 86_400;

const PAGE: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::Is(Scalar::Port)]);
const NEED: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::Is(Scalar::Name)]);
const ULIMIT: Type = Type::Row(&[
    Cell::Is(Scalar::Name),
    Cell::Either(Scalar::Uint, Scalar::Name),
    Cell::Either(Scalar::Uint, Scalar::Name),
]);
const POWER: Type = Type::Choice(&[
    ("all-rights", &[]),
    ("containers", &[Cell::Is(Scalar::Name)]),
    (
        "device",
        &[
            Cell::Is(Scalar::Name),
            Cell::Tight(Scalar::Device),
            Cell::Is(Scalar::Device),
        ],
    ),
    ("docker", &[]),
    ("home", &[Cell::Is(Scalar::Subnet)]),
    ("server-docker", &[]),
    ("server-network", &[]),
    ("vpn", &[]),
]);
const HEALTH: Type = Type::Choice(&[
    ("http", &[Cell::Is(Scalar::Port), Cell::Is(Scalar::Route)]),
    ("image", &[]),
    ("kept", &[]),
    ("run", &[]),
    ("running", &[]),
    ("tcp", &[Cell::Is(Scalar::Port)]),
]);
/// What a mounted folder is, a name or a number, how, and where. Each has its path at the same place.
const MOUNT: Type = Type::Choice(&[
    ("data", NAMED_MOUNT),
    ("file", NAMED_MOUNT),
    ("lent", NAMED_MOUNT),
    (
        "memory",
        &[
            Cell::Is(Scalar::Uint),
            Cell::Is(Scalar::Name),
            Cell::Is(Scalar::Inside),
        ],
    ),
]);
const NAMED_MOUNT: &[Cell] = &[
    Cell::Is(Scalar::Name),
    Cell::Is(Scalar::Name),
    Cell::Is(Scalar::Inside),
];
const PATH_OF_MOUNT: usize = 3;

/// The keys that only some actions have, in the order of the contract. The action comes before them.
const OF_AN_ACTION: [&str; 11] = [
    "wait_days",
    "updates",
    "page",
    "open",
    "memory_mb",
    "cpu_millis",
    "left_out",
    "data",
    "copy",
    "take",
    "lock",
];

const FIELDS: [Field<'static>; 23] = [
    Field::required("id", Type::ID),
    Field::required("node", Type::NAME),
    Field::optional("app", Type::NAME),
    Field::optional("docker", Type::DOCKERID),
    Field::optional("environment", Type::NAME),
    Field::optional("generation", Type::UINT),
    Field::optional("base", Type::DIGEST),
    Field::required("created", Type::TIME),
    Field::required("expires", Type::TIME),
    Field::required("proposer", Type::NAME),
    Field::required("action", Type::NAME),
    Field::optional("reason", Type::TEXT),
    Field::optional("wait_days", Type::UINT),
    Field::optional("updates", Type::CODE),
    Field::optional("page", PAGE),
    Field::optional("open", Type::CODE),
    Field::optional("memory_mb", Type::UINT),
    Field::optional("cpu_millis", Type::UINT),
    Field::optional("left_out", Type::TEXT).repeated(Order::Given, MAX_OF_EACH),
    Field::optional("data", Type::CODE),
    Field::optional("copy", Type::TIME),
    Field::optional("take", shape::VERSION).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("lock", Type::TIME),
];

const CONTAINER: [Field<'static>; 40] = [
    Field::required("image", Type::SOURCE),
    Field::optional("line", Type::LINE),
    Field::optional("version", Type::TAG),
    Field::optional("digest", Type::DIGEST),
    Field::optional("image_id", Type::DIGEST),
    Field::optional("from_docker", Type::DOCKERID),
    Field::optional("called", Type::ALIAS).repeated(Order::Sorted, MAX_LINES),
    Field::optional("hostname", Type::ALIAS),
    Field::optional("kept_start", Type::BOOL),
    Field::optional("entrypoint", Type::STRING).repeated(Order::Given, MAX_LINES),
    Field::optional("command", Type::STRING).repeated(Order::Given, MAX_LINES),
    Field::optional("user", Type::WHO),
    Field::optional("workdir", Type::WORKDIR),
    Field::required("rights", Type::Set(Scalar::Code)),
    Field::optional("access", POWER).repeated(Order::Sorted, MAX_LINES),
    Field::optional("docker_of", Type::NAME),
    Field::optional("network_of", Type::NAME),
    Field::optional("port", Type::INNER_PORT).repeated(Order::Given, MAX_OF_EACH),
    Field::optional("health", HEALTH),
    Field::optional("health_arg", Type::STRING).repeated(Order::Given, MAX_LINES),
    Field::optional("health_wait", Type::UINT),
    Field::optional("needs", NEED).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("once", Type::BOOL),
    Field::optional("memory_mb", Type::UINT),
    Field::optional("cpu_millis", Type::UINT),
    Field::optional("shm_mb", Type::UINT),
    Field::optional("stop_signal", Type::SIGNAL),
    Field::optional("stop_wait", Type::UINT),
    Field::optional("init", Type::BOOL),
    Field::optional("read_only", Type::BOOL),
    Field::optional("tty", Type::BOOL),
    Field::optional("stdin", Type::BOOL),
    Field::optional("ulimit", ULIMIT).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("sysctl", Type::Named(Scalar::Label)).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("dns", Type::HOST).repeated(Order::Given, MAX_LINES),
    Field::optional("setting", Type::Named(Scalar::Setting))
        .repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("kept", Type::SETTING).repeated(Order::Sorted, MAX_LINES),
    Field::optional("mount", MOUNT).repeated(Order::SortedBy(PATH_OF_MOUNT), MAX_LINES),
    Field::optional("label", Type::Named(Scalar::Label)).repeated(Order::SortedBy(0), MAX_LINES),
    Field::optional("kept_label", Type::LABEL).repeated(Order::Sorted, MAX_LINES),
];

const DATA: [Field<'static>; 2] = [
    Field::required("copy", Type::BOOL),
    Field::optional("from_docker", Type::STRING),
];

const FILE: [Field<'static>; 3] = [
    Field::required("digest", Type::DIGEST),
    Field::required("bytes", Type::UINT),
    Field::optional("exec", Type::BOOL),
];

const LENT: [Field<'static>; 2] = [
    Field::required("path", Type::FOLDER),
    Field::required("user", Type::WHO),
];

const SECTIONS: [SectionKind<'static>; 4] = [
    SectionKind::new("container", MAX_OF_EACH, &CONTAINER),
    SectionKind::new("data", MAX_OF_EACH, &DATA),
    SectionKind::new("file", MAX_OF_EACH, &FILE),
    SectionKind::new("lent", MAX_OF_EACH, &LENT),
];

/// The format of an approval: at most 131072 bytes, 4096 lines, and 16640 bytes a line.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-intent", 2, &FIELDS, &SECTIONS)
    .with_max_bytes(MAX_BYTES)
    .with_max_lines(MAX_LINES)
    .with_max_line(16_640);

words! {
    /// One of the rights that Podman gives a container by itself (C2 3.3). They hold inside only.
    Right {
        /// To change the owner of a file.
        Chown = "chown",
        /// To pass the permissions of files.
        DacOverride = "dac_override",
        /// To act as the owner of any file.
        Fowner = "fowner",
        /// To keep the group bit of a file.
        Fsetid = "fsetid",
        /// To end programs of others.
        Kill = "kill",
        /// To listen on a port below 1024.
        NetBindService = "net_bind_service",
        /// To give rights to a file.
        Setfcap = "setfcap",
        /// To change the group.
        Setgid = "setgid",
        /// To pass on rights.
        Setpcap = "setpcap",
        /// To change the user.
        Setuid = "setuid",
        /// To change the root folder.
        SysChroot = "sys_chroot",
    }
}

words! {
    /// What must be so before a container starts.
    Until {
        /// The other one ran once and ended well.
        Done = "done",
        /// The other one passed its check.
        Healthy = "healthy",
        /// The other one started.
        Started = "started",
    }
}

words! {
    /// Which containers the view for reading shows (C10 5.3).
    Scope {
        /// Of all apps.
        All = "all",
        /// Of the apps of its environment.
        Environment = "environment",
        /// Its own.
        Own = "own",
    }
}

words! {
    /// What a `ulimit` is about.
    Limited {
        /// Memory that is not swapped out.
        Memlock = "memlock",
        /// Open files.
        Nofile = "nofile",
        /// Programs.
        Nproc = "nproc",
    }
}

/// The rights of a container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rights {
    /// The eleven that Podman gives by itself.
    Usual,
    /// Only these, sorted. An empty list is `none`.
    Only(Vec<Right>),
}

/// One access of a container (C2 3.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Power {
    /// Every right that a program can ask for inside.
    AllRights,
    /// The view for reading.
    Containers(Scope),
    /// One device of the server.
    Device {
        /// Its kind, or the name that root gave it.
        name: String,
        /// Where it is on the server.
        path: String,
        /// Where it is inside.
        inside: String,
    },
    /// A Docker of its own.
    Docker,
    /// An address of its own at home.
    Home(Subnet),
    /// The server's own Docker.
    ServerDocker,
    /// The server's own network.
    ServerNetwork,
    /// Rights over its own network.
    Vpn,
}

impl Power {
    /// The word that the policy has for it (C3 3.2).
    #[must_use]
    pub const fn access(&self) -> super::policy::Access {
        use super::policy::Access;
        match self {
            Power::AllRights => Access::AllRights,
            Power::Containers(_) => Access::Containers,
            Power::Device { .. } => Access::Device,
            Power::Docker => Access::Docker,
            Power::Home(_) => Access::Home,
            Power::ServerDocker => Access::ServerDocker,
            Power::ServerNetwork => Access::ServerNetwork,
            Power::Vpn => Access::Vpn,
        }
    }

    fn read(parts: &[Value]) -> Option<Power> {
        use super::policy::Access;
        let (access, parts) = parts.split_first()?;
        Some(match Access::from_word(access.as_str()?)? {
            Access::AllRights => Power::AllRights,
            Access::Containers => Power::Containers(part_word(parts.first())?),
            Access::Device => Power::Device {
                name: part_text(parts.first())?,
                path: parts.get(1)?.as_any_text()?.to_owned(),
                inside: parts.get(2)?.as_any_text()?.to_owned(),
            },
            Access::Docker => Power::Docker,
            Access::Home => Power::Home(parts.first()?.as_subnet()?),
            Access::ServerDocker => Power::ServerDocker,
            Access::ServerNetwork => Power::ServerNetwork,
            Access::Vpn => Power::Vpn,
            // A page that opens at home is a key of its own.
            Access::Open => return None,
        })
    }
}

impl Row for Power {
    fn read(parts: &[Value]) -> Option<Power> {
        Power::read(parts)
    }

    fn parts(&self) -> Vec<Value> {
        let mut parts = vec![name(self.access().as_str())];
        match self {
            Power::Containers(scope) => parts.push(name(scope.as_str())),
            Power::Device {
                name: called,
                path,
                inside,
            } => parts.extend([
                name(called),
                Value::Device(path.clone()),
                Value::Device(inside.clone()),
            ]),
            Power::Home(net) => parts.push(Value::Subnet(*net)),
            _ => {}
        }
        parts
    }
}

/// How the server sees that a container is well (C2 3.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    /// It answers 200 to 399 at this port and path.
    Http(u16, String),
    /// The image's own check.
    Image,
    /// The check that Docker had.
    Kept,
    /// These words end with 0, run inside.
    Run(Vec<String>),
    /// It has run for 10 seconds without a restart.
    Running,
    /// Something takes a connection at this port and keeps it.
    Tcp(u16),
}

/// What is mounted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// A folder of the app's own.
    Data(String),
    /// A file of the approval.
    File(String),
    /// A folder of the server.
    Lent(String),
    /// A folder in memory of so many megabytes. 0 has no number of its own.
    Memory(u32),
}

/// One folder or file in a container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// What.
    pub what: What,
    /// Whether the app may write there.
    pub write: bool,
    /// Where, inside.
    pub path: String,
}

impl Row for Mount {
    fn read(parts: &[Value]) -> Option<Mount> {
        let called = parts.get(1);
        Some(Mount {
            what: match parts.first()?.as_str()? {
                "data" => What::Data(part_text(called)?),
                "file" => What::File(part_text(called)?),
                "lent" => What::Lent(part_text(called)?),
                "memory" => What::Memory(called?.as_uint()?),
                _ => return None,
            },
            write: match parts.get(2)?.as_str()? {
                "read" => false,
                "write" => true,
                _ => return None,
            },
            path: parts.get(PATH_OF_MOUNT)?.as_any_text()?.to_owned(),
        })
    }

    fn parts(&self) -> Vec<Value> {
        let (word, which) = match &self.what {
            What::Data(called) => ("data", name(called)),
            What::File(called) => ("file", name(called)),
            What::Lent(called) => ("lent", name(called)),
            What::Memory(mb) => ("memory", Value::Uint(*mb)),
        };
        vec![
            name(word),
            which,
            name(if self.write { "write" } else { "read" }),
            Value::Inside(self.path.clone()),
        ]
    }
}

/// What a container waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    /// The other container.
    pub container: String,
    /// What must be so.
    pub until: Until,
}

impl Row for Need {
    fn read(parts: &[Value]) -> Option<Need> {
        Some(Need {
            container: part_text(parts.first())?,
            until: part_word(parts.get(1))?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![name(&self.container), name(self.until.as_str())]
    }
}

/// A limit of the system for the programs of a container. `None` is `unlimited`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ulimit {
    /// Of what.
    pub of: Limited,
    /// The soft one.
    pub soft: Option<u32>,
    /// The hard one.
    pub hard: Option<u32>,
}

impl Row for Ulimit {
    fn read(parts: &[Value]) -> Option<Ulimit> {
        let limit = |part: Option<&Value>| match part? {
            Value::Uint(n) => Some(Some(*n)),
            word if word.as_str() == Some("unlimited") => Some(None),
            _ => None,
        };
        Some(Ulimit {
            of: part_word(parts.first())?,
            soft: limit(parts.get(1))?,
            hard: limit(parts.get(2))?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        let limit = |limit: Option<u32>| limit.map_or_else(|| name("unlimited"), Value::Uint);
        vec![name(self.of.as_str()), limit(self.soft), limit(self.hard)]
    }
}

/// One container of an app, as people approved it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Container {
    /// Its name in the app's own network.
    pub name: String,
    /// Where its image comes from.
    pub image: Source,
    /// Which versions it may take. Without it there are no updates.
    pub line: Option<VersionLine>,
    /// What people call the version.
    pub version: Option<String>,
    /// What to start with.
    pub digest: Option<[u8; 32]>,
    /// An image that no registry has.
    pub image_id: Option<[u8; 32]>,
    /// The container in Docker that it takes over from.
    pub from_docker: Option<[u8; 32]>,
    /// More names in the app's network.
    pub called: Vec<String>,
    /// Its own name for itself.
    pub hostname: Option<String>,
    /// It starts with the words that Docker had.
    pub kept_start: bool,
    /// Instead of the image's. One empty text means none.
    pub entrypoint: Vec<String>,
    /// Instead of the image's.
    pub command: Vec<String>,
    /// The user inside.
    pub user: Option<String>,
    /// The folder in which it starts.
    pub workdir: Option<String>,
    /// Its rights inside.
    pub rights: Rights,
    /// Its accesses, sorted by their line.
    pub access: Vec<Power>,
    /// The container whose Docker it gets.
    pub docker_of: Option<String>,
    /// The container whose network it shares.
    pub network_of: Option<String>,
    /// The ports that the server offers, by number.
    pub ports: Vec<InnerPort>,
    /// How the server sees that it is well. Only one that runs once may have none.
    pub health: Option<Health>,
    /// Seconds until it must be healthy, 1 to 3600.
    pub health_wait: Option<u32>,
    /// What it waits for.
    pub needs: Vec<Need>,
    /// It runs once and ends.
    pub once: bool,
    /// A limit of its own, in megabytes.
    pub memory_mb: Option<u32>,
    /// A limit of its own, in thousandths of a processor.
    pub cpu_millis: Option<u32>,
    /// Shared memory, in megabytes.
    pub shm_mb: Option<u32>,
    /// What tells it to stop.
    pub stop_signal: Option<String>,
    /// Seconds before it is ended by force, 1 to 1800.
    pub stop_wait: Option<u32>,
    /// A small first program inside.
    pub init: bool,
    /// Its own files cannot be changed.
    pub read_only: bool,
    /// A terminal.
    pub tty: bool,
    /// An open input.
    pub stdin: bool,
    /// Limits of the system.
    pub ulimits: Vec<Ulimit>,
    /// Settings of the app's own network, and the numbers they get.
    pub sysctls: BTreeMap<String, String>,
    /// Servers for names.
    pub dns: Vec<Ipv4Addr>,
    /// Its settings.
    pub settings: BTreeMap<String, String>,
    /// The settings whose value only the server knows.
    pub kept: Vec<String>,
    /// Its folders and files, by path.
    pub mounts: Vec<Mount>,
    /// Its labels.
    pub labels: BTreeMap<String, String>,
    /// The labels whose value only the server knows.
    pub kept_labels: Vec<String>,
}

/// A folder of the app's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    /// Whether it is copied before a new version starts.
    pub copy: bool,
    /// The volume or folder that it takes over in a move.
    pub from_docker: Option<String>,
}

/// One file. What is in it travels beside the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File {
    /// The SHA-256 of what is in it.
    pub digest: [u8; 32],
    /// Its size.
    pub bytes: u32,
    /// Everybody inside can run it.
    pub exec: bool,
}

/// A folder of the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lent {
    /// Where it is on the server.
    pub path: String,
    /// The user and the group that the app works as inside.
    pub user: (u32, u32),
}

/// The whole app, as a `deploy` says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deploy {
    /// How many days a new version waits, 0 to 30.
    pub wait_days: u32,
    /// What takes a new version.
    pub updates: Updates,
    /// The container and the port that a browser opens.
    pub page: Option<(String, u16)>,
    /// Computers in the same network as the server can open the page.
    pub open_home: bool,
    /// A limit for the whole app, in megabytes.
    pub memory_mb: Option<u32>,
    /// A limit for the whole app, in thousandths of a processor.
    pub cpu_millis: Option<u32>,
    /// What the person's file says and this app does not get. It has no effect.
    pub left_out: Vec<String>,
    /// Its containers, by name.
    pub containers: Vec<Container>,
    /// Its own folders.
    pub data: BTreeMap<String, Data>,
    /// Its files.
    pub files: BTreeMap<String, File>,
    /// The folders of the server that it gets.
    pub lent: BTreeMap<String, Lent>,
}

/// The app that an approval is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfApp {
    /// Its name.
    pub name: String,
    /// The environment that it belongs to.
    pub environment: String,
    /// At least 1, and higher than the highest that the server accepted for this app.
    pub generation: u32,
    /// The approval in force when this one was written.
    pub base: Option<[u8; 32]>,
}

/// What is done to an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// A copy of the data now.
    Backup,
    /// The app becomes this.
    Deploy(Box<Deploy>),
    /// The app ends, and Docker's copy starts again.
    MoveBack,
    /// The app ends.
    Remove {
        /// Its data and its copies are deleted. Else they stay.
        delete: bool,
    },
    /// Stop, then start.
    Restart,
    /// The data of the copy of this time comes back.
    Restore(u64),
    /// Start.
    Start,
    /// Stop, and stay off.
    Stop,
    /// One step back.
    Undo,
    /// The ready versions, or exactly these.
    Update(Vec<Version>),
}

impl Change {
    /// The word for it.
    #[must_use]
    pub const fn action(&self) -> Action {
        match self {
            Change::Backup => Action::Backup,
            Change::Deploy(_) => Action::Deploy,
            Change::MoveBack => Action::MoveBack,
            Change::Remove { .. } => Action::Remove,
            Change::Restart => Action::Restart,
            Change::Restore(_) => Action::Restore,
            Change::Start => Action::Start,
            Change::Stop => Action::Stop,
            Change::Undo => Action::Undo,
            Change::Update(_) => Action::Update,
        }
    }
}

words! {
    /// What can be done to a container in Docker.
    ForDocker {
        /// Stop, then start.
        Restart = "restart",
        /// Start.
        Start = "start",
        /// Stop.
        Stop = "stop",
    }
}

/// What an approval asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Something of an app.
    App(OfApp, Change),
    /// Something of a container in Docker.
    Docker {
        /// The container.
        container: [u8; 32],
        /// The environment that the policy gives Docker.
        environment: String,
        /// What.
        action: ForDocker,
    },
    /// The lock of this time ends.
    Unlock(u64),
}

/// What a person signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    /// Random and fresh. Its first 8 characters are the short reference.
    pub id: String,
    /// The only server that may act on it.
    pub node: String,
    /// When it was made.
    pub created: u64,
    /// Until when it is valid.
    pub expires: u64,
    /// The person who asked. For display.
    pub proposer: String,
    /// Why, for the people who sign.
    pub reason: Option<String>,
    /// What it asks for.
    pub ask: Ask,
}

fn name(text: &str) -> Value {
    Value::Name(text.to_owned())
}

fn code(text: &str) -> Value {
    Value::Code(text.to_owned())
}

/// The texts of a key that repeats.
fn texts<F: Fields>(f: &F, key: &str) -> Vec<String> {
    f.all(key)
        .filter_map(|value| value.as_any_text().or(value.as_str()))
        .map(str::to_owned)
        .collect()
}

/// The names and texts of a key such as `setting`.
fn pairs<F: Fields>(f: &F, key: &str) -> BTreeMap<String, String> {
    f.all(key)
        .filter_map(|value| match value {
            Value::Named(name, text) => Some((name.clone(), text.clone())),
            _ => None,
        })
        .collect()
}

fn opt_text<F: Fields>(f: &F, key: &str) -> Option<String> {
    texts(f, key).pop()
}

/// Two numbers with a colon: the user and the group of a lent folder.
fn user_and_group(who: &str) -> Option<(u32, u32)> {
    let (user, group) = who.split_once(':')?;
    Some((user.parse().ok()?, group.parse().ok()?))
}

fn rights_of(section: &Section) -> Result<Rights, Refusal> {
    let list = section
        .get("rights")
        .and_then(Value::as_list)
        .ok_or(Refusal::Internal)?;
    if let [one] = list
        && one.as_str() == Some("usual")
    {
        return Ok(Rights::Usual);
    }
    list.iter()
        .map(|right| right.as_str().and_then(Right::from_word))
        .collect::<Option<Vec<_>>>()
        .map(Rights::Only)
        .ok_or(Refusal::BadFormat)
}

fn health_of(section: &Section) -> Result<Option<Health>, Refusal> {
    let args = texts(section, "health_arg");
    let Some(line) = section.get("health").and_then(Value::as_row) else {
        return rule(args.is_empty()).map(|()| None);
    };
    let port = || line.get(1).and_then(Value::as_port);
    let health = match line.first().and_then(Value::as_str) {
        Some("http") => port()
            .zip(part_text(line.get(2)))
            .map(|(port, path)| Health::Http(port, path)),
        Some("image") => Some(Health::Image),
        Some("kept") => Some(Health::Kept),
        // The words of the check are with `run`, and only there.
        Some("run") => {
            rule(!args.is_empty())?;
            return Ok(Some(Health::Run(args)));
        }
        Some("running") => Some(Health::Running),
        Some("tcp") => port().map(Health::Tcp),
        _ => None,
    };
    rule(args.is_empty())?;
    health.map(Some).ok_or(Refusal::Internal)
}

impl Container {
    fn read(section: &Section) -> Result<Container, Refusal> {
        let dns = section
            .all("dns")
            .map(|server| server.as_str()?.parse().ok());
        Ok(Container {
            name: section.name().to_owned(),
            image: section
                .get("image")
                .and_then(Value::as_source)
                .cloned()
                .ok_or(Refusal::Internal)?,
            line: section.get("line").and_then(Value::as_line).cloned(),
            version: opt_text(section, "version"),
            digest: opt_digest(section, "digest"),
            image_id: opt_digest(section, "image_id"),
            from_docker: section
                .get("from_docker")
                .and_then(Value::as_dockerid)
                .copied(),
            called: texts(section, "called"),
            hostname: opt_text(section, "hostname"),
            kept_start: only_yes(section, "kept_start")?,
            entrypoint: texts(section, "entrypoint"),
            command: texts(section, "command"),
            user: opt_text(section, "user"),
            workdir: opt_text(section, "workdir"),
            rights: rights_of(section)?,
            access: rows(section, "access")?,
            docker_of: opt_text(section, "docker_of"),
            network_of: opt_text(section, "network_of"),
            ports: section
                .all("port")
                .filter_map(Value::as_inner_port)
                .collect(),
            health: health_of(section)?,
            health_wait: section.uint("health_wait"),
            needs: rows(section, "needs")?,
            once: only_yes(section, "once")?,
            memory_mb: section.uint("memory_mb"),
            cpu_millis: section.uint("cpu_millis"),
            shm_mb: section.uint("shm_mb"),
            stop_signal: opt_text(section, "stop_signal"),
            stop_wait: section.uint("stop_wait"),
            init: only_yes(section, "init")?,
            read_only: only_yes(section, "read_only")?,
            tty: only_yes(section, "tty")?,
            stdin: only_yes(section, "stdin")?,
            ulimits: rows(section, "ulimit")?,
            sysctls: pairs(section, "sysctl"),
            dns: dns.collect::<Option<Vec<_>>>().ok_or(Refusal::BadFormat)?,
            settings: pairs(section, "setting"),
            kept: texts(section, "kept"),
            mounts: rows(section, "mount")?,
            labels: pairs(section, "label"),
            kept_labels: texts(section, "kept_label"),
        })
    }

    fn section(&self) -> Section {
        let mut s = Section::new("container", &self.name);
        let yes = |on: bool| on.then_some(Value::Bool(true));
        s.set("image", Value::Source(self.image.clone()));
        put_opt(&mut s, "line", self.line.clone().map(Value::Line));
        put_opt(&mut s, "version", self.version.clone().map(Value::Tag));
        put_opt(&mut s, "digest", self.digest.map(Value::Digest));
        put_opt(&mut s, "image_id", self.image_id.map(Value::Digest));
        put_opt(&mut s, "from_docker", self.from_docker.map(Value::Dockerid));
        for called in &self.called {
            s.add("called", Value::Alias(called.clone()));
        }
        put_opt(&mut s, "hostname", self.hostname.clone().map(Value::Alias));
        put_opt(&mut s, "kept_start", yes(self.kept_start));
        for (key, words) in [("entrypoint", &self.entrypoint), ("command", &self.command)] {
            for word in words {
                s.add(key, Value::String(word.clone()));
            }
        }
        put_opt(&mut s, "user", self.user.clone().map(Value::Who));
        put_opt(&mut s, "workdir", self.workdir.clone().map(Value::Inside));
        s.set(
            "rights",
            Value::Set(match &self.rights {
                Rights::Usual => vec![code("usual")],
                Rights::Only(list) => list.iter().map(|right| code(right.as_str())).collect(),
            }),
        );
        s.put_rows("access", &self.access);
        put_opt(&mut s, "docker_of", self.docker_of.clone().map(Value::Name));
        put_opt(
            &mut s,
            "network_of",
            self.network_of.clone().map(Value::Name),
        );
        for port in &self.ports {
            s.add("port", Value::InnerPort(*port));
        }
        if let Some(health) = &self.health {
            s.set(
                "health",
                Value::Row(match health {
                    Health::Http(port, path) => {
                        vec![name("http"), Value::Port(*port), Value::Route(path.clone())]
                    }
                    Health::Image => vec![name("image")],
                    Health::Kept => vec![name("kept")],
                    Health::Run(_) => vec![name("run")],
                    Health::Running => vec![name("running")],
                    Health::Tcp(port) => vec![name("tcp"), Value::Port(*port)],
                }),
            );
        }
        if let Some(Health::Run(args)) = &self.health {
            for arg in args {
                s.add("health_arg", Value::String(arg.clone()));
            }
        }
        put_opt(&mut s, "health_wait", self.health_wait.map(Value::Uint));
        s.put_rows("needs", &self.needs);
        put_opt(&mut s, "once", yes(self.once));
        put_opt(&mut s, "memory_mb", self.memory_mb.map(Value::Uint));
        put_opt(&mut s, "cpu_millis", self.cpu_millis.map(Value::Uint));
        put_opt(&mut s, "shm_mb", self.shm_mb.map(Value::Uint));
        let signal = self.stop_signal.clone().map(Value::Signal);
        put_opt(&mut s, "stop_signal", signal);
        put_opt(&mut s, "stop_wait", self.stop_wait.map(Value::Uint));
        put_opt(&mut s, "init", yes(self.init));
        put_opt(&mut s, "read_only", yes(self.read_only));
        put_opt(&mut s, "tty", yes(self.tty));
        put_opt(&mut s, "stdin", yes(self.stdin));
        s.put_rows("ulimit", &self.ulimits);
        put_pairs(&mut s, "sysctl", &self.sysctls);
        for server in &self.dns {
            s.add("dns", Value::Host(server.to_string()));
        }
        put_pairs(&mut s, "setting", &self.settings);
        for kept in &self.kept {
            s.add("kept", Value::Setting(kept.clone()));
        }
        s.put_rows("mount", &self.mounts);
        put_pairs(&mut s, "label", &self.labels);
        for label in &self.kept_labels {
            s.add("kept_label", Value::Label(label.clone()));
        }
        s
    }

    /// Whether it has an access that the policy calls so.
    #[must_use]
    pub fn has(&self, access: super::policy::Access) -> bool {
        self.access.iter().any(|power| power.access() == access)
    }

    /// The containers that must be there before this one can start.
    fn waits_for(&self) -> impl Iterator<Item = &str> {
        self.needs
            .iter()
            .map(|need| need.container.as_str())
            .chain(self.docker_of.as_deref())
            .chain(self.network_of.as_deref())
    }

    /// The rules that one container decides by itself (C2 3.3, 3.5).
    fn check(&self) -> Result<(), Refusal> {
        // What it runs has a name in a registry, or it is an image that no registry has.
        rule(self.line.is_some() || self.digest.is_some() || self.image_id.is_some())?;
        rule(self.image_id.is_none() || (self.line.is_none() && self.digest.is_none()))?;
        rule(self.version.is_none() || self.digest.is_some() || self.image_id.is_some())?;
        if let (Some(line), Some(version)) = (&self.line, &self.version) {
            rule(line.holds(version))?;
        }
        rule(!self.kept_start || (self.entrypoint.is_empty() && self.command.is_empty()))?;
        // By number, the one of TCP first, and each once.
        rule(self.ports.windows(2).all(|two| match two {
            [a, b] => a < b,
            _ => true,
        }))?;
        rule(self.health.is_some() || self.once)?;
        for (number, high) in [
            (self.health_wait, 3600),
            (self.stop_wait, 1800),
            (self.memory_mb, u32::MAX),
            (self.cpu_millis, u32::MAX),
            (self.shm_mb, u32::MAX),
        ] {
            in_range(number.unwrap_or(1), 1, high)?;
        }
        rule(
            self.sysctls
                .iter()
                .all(|(name, numbers)| is_own_network_setting(name) && are_numbers(numbers)),
        )?;
        rule(
            self.kept
                .iter()
                .all(|name| !self.settings.contains_key(name)),
        )?;
        rule(
            self.kept_labels
                .iter()
                .all(|name| !self.labels.contains_key(name)),
        )?;
        // The Docker of an app's own is this image and no other (C2 3.7).
        rule(
            !self.has(super::policy::Access::Docker)
                || (self.image.registry == "docker.io" && self.image.path == "library/docker"),
        )
    }
}

fn put_pairs(section: &mut Section, key: &str, pairs: &BTreeMap<String, String>) {
    for (name, text) in pairs {
        section.add(key, Value::Named(name.clone(), text.clone()));
    }
}

/// A setting below `net.`, as words with one dot between them. The programs that set it turn dots into slashes, and
/// some turn slashes into dots, so a slash or an empty word could lead out of there.
fn is_own_network_setting(name: &str) -> bool {
    let word = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    };
    name.strip_prefix("net.")
        .is_some_and(|rest| rest.split('.').all(word))
}

/// Numbers with one space between them.
fn are_numbers(text: &str) -> bool {
    text.split(' ').all(|n| Scalar::Uint.parse(n).is_ok())
}

impl Deploy {
    fn read(doc: &Document) -> Result<Deploy, Refusal> {
        let page = match doc.get("page").and_then(Value::as_row) {
            None => None,
            Some(parts) => Some(
                part_text(parts.first())
                    .zip(parts.get(1).and_then(Value::as_port))
                    .ok_or(Refusal::Internal)?,
            ),
        };
        let mut lent = BTreeMap::new();
        for section in doc.sections("lent") {
            let user = user_and_group(&text(section, "user")?).ok_or(Refusal::BadFormat)?;
            let path = opt_text(section, "path").ok_or(Refusal::Internal)?;
            lent.insert(section.name().to_owned(), Lent { path, user });
        }
        let mut data = BTreeMap::new();
        for section in doc.sections("data") {
            let folder = Data {
                copy: crate::common::boolean(section, "copy")?,
                from_docker: opt_text(section, "from_docker"),
            };
            data.insert(section.name().to_owned(), folder);
        }
        let mut files = BTreeMap::new();
        for section in doc.sections("file") {
            let file = File {
                digest: digest(section, "digest")?,
                bytes: uint(section, "bytes")?,
                exec: only_yes(section, "exec")?,
            };
            files.insert(section.name().to_owned(), file);
        }
        Ok(Deploy {
            wait_days: doc.uint("wait_days").ok_or(Refusal::BadFormat)?,
            updates: opt_word(doc, "updates")?.ok_or(Refusal::BadFormat)?,
            page,
            open_home: match doc.string("open") {
                None => false,
                Some("home") => true,
                Some(_) => return Err(Refusal::BadFormat),
            },
            memory_mb: doc.uint("memory_mb"),
            cpu_millis: doc.uint("cpu_millis"),
            left_out: texts(doc, "left_out"),
            containers: doc
                .sections("container")
                .map(Container::read)
                .collect::<Result<_, _>>()?,
            data,
            files,
            lent,
        })
    }

    fn write(&self, doc: &mut Document) {
        doc.set("wait_days", Value::Uint(self.wait_days));
        doc.set("updates", code(self.updates.as_str()));
        if let Some((container, port)) = &self.page {
            doc.set(
                "page",
                Value::Row(vec![name(container), Value::Port(*port)]),
            );
        }
        put_opt(doc, "open", self.open_home.then(|| code("home")));
        put_opt(doc, "memory_mb", self.memory_mb.map(Value::Uint));
        put_opt(doc, "cpu_millis", self.cpu_millis.map(Value::Uint));
        for line in &self.left_out {
            doc.add("left_out", Value::Text(line.clone()));
        }
        for container in &self.containers {
            doc.add_section(container.section());
        }
        for (called, folder) in &self.data {
            let mut s = Section::new("data", called);
            s.set("copy", Value::Bool(folder.copy));
            let from = folder.from_docker.clone().map(Value::String);
            put_opt(&mut s, "from_docker", from);
            doc.add_section(s);
        }
        for (called, file) in &self.files {
            let mut s = Section::new("file", called);
            s.set("digest", Value::Digest(file.digest));
            s.set("bytes", Value::Uint(file.bytes));
            put_opt(&mut s, "exec", file.exec.then_some(Value::Bool(true)));
            doc.add_section(s);
        }
        for (called, folder) in &self.lent {
            let mut s = Section::new("lent", called);
            s.set("path", Value::Folder(folder.path.clone()));
            let (user, group) = folder.user;
            s.set("user", Value::Who(format!("{user}:{group}")));
            doc.add_section(s);
        }
    }

    /// The container of this name.
    #[must_use]
    pub fn container(&self, called: &str) -> Option<&Container> {
        self.containers.iter().find(|c| c.name == called)
    }

    /// The containers in an order in which they can start: each after everything that it waits for, and else by
    /// name. `None` when they wait for each other in a circle.
    #[must_use]
    pub fn start_order(&self) -> Option<Vec<&Container>> {
        let mut left: Vec<&Container> = self.containers.iter().collect();
        left.sort_by(|a, b| a.name.cmp(&b.name));
        let mut ready: BTreeSet<&str> = BTreeSet::new();
        let mut order = Vec::with_capacity(left.len());
        while !left.is_empty() {
            let next = left
                .iter()
                .position(|c| c.waits_for().all(|other| ready.contains(other)))?;
            let container = left.remove(next);
            ready.insert(&container.name);
            order.push(container);
        }
        Some(order)
    }

    /// What is over a limit that no single line shows.
    fn check_limits(&self) -> Result<(), Refusal> {
        let ports = self.containers.iter().map(|c| c.ports.len());
        let bytes = self.files.values().map(|file| u64::from(file.bytes));
        if ports.sum::<usize>() > MAX_OF_EACH || bytes.sum::<u64>() > MAX_FILE_BYTES {
            return Err(Refusal::TooLarge);
        }
        Ok(())
    }

    fn check(&self) -> Result<(), Refusal> {
        in_range(self.wait_days, 0, 30)?;
        in_range(self.memory_mb.unwrap_or(1), 1, u32::MAX)?;
        in_range(self.cpu_millis.unwrap_or(1), 1, u32::MAX)?;
        rule(!self.containers.is_empty())?;
        rule(all_differ(self.containers.iter().map(|c| &c.name)))?;
        for container in &self.containers {
            container.check()?;
            self.check_names(container)?;
        }
        // Each folder and file that is there is mounted somewhere.
        let mounts = || self.containers.iter().flat_map(|c| &c.mounts);
        let data = |called| mounts().any(|m| matches!(&m.what, What::Data(n) if n == called));
        let file = |called| mounts().any(|m| matches!(&m.what, What::File(n) if n == called));
        let lent = |called| mounts().any(|m| matches!(&m.what, What::Lent(n) if n == called));
        rule(self.data.keys().all(data) && self.files.keys().all(file))?;
        rule(self.lent.keys().all(lent))?;
        rule(self.start_order().is_some())?;
        if let Some((called, port)) = &self.page {
            let container = self.container(called).ok_or(Refusal::BadFormat)?;
            let port = InnerPort {
                port: *port,
                udp: false,
            };
            rule(container.ports.contains(&port))?;
            let of_the_server = container.has(super::policy::Access::ServerNetwork);
            rule(!(self.open_home && of_the_server))?;
        }
        rule(!self.open_home || self.page.is_some())
    }

    /// Every name that a container uses is there, and is what it is used as.
    fn check_names(&self, container: &Container) -> Result<(), Refusal> {
        for need in &container.needs {
            let other = self.container(&need.container).ok_or(Refusal::BadFormat)?;
            rule(other.once == (need.until == Until::Done))?;
        }
        if let Some(other) = &container.docker_of {
            let other = self.container(other).ok_or(Refusal::BadFormat)?;
            rule(other.has(super::policy::Access::Docker))?;
        }
        if let Some(other) = &container.network_of {
            rule(self.container(other).is_some())?;
        }
        rule(container.mounts.iter().all(|mount| match &mount.what {
            What::Data(called) => self.data.contains_key(called),
            What::File(called) => self.files.contains_key(called),
            What::Lent(called) => self.lent.contains_key(called),
            What::Memory(_) => true,
        }))
    }
}

impl Approval {
    /// Reads an approval. Its signatures are checked over the bytes before this (C2 5).
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Approval, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let approval = Approval {
            id: text(&doc, "id")?,
            node: text(&doc, "node")?,
            created: time(&doc, "created")?,
            expires: time(&doc, "expires")?,
            proposer: text(&doc, "proposer")?,
            reason: opt_text(&doc, "reason"),
            ask: ask_of(&doc)?,
        };
        approval.check()?;
        Ok(approval)
    }

    fn check(&self) -> Result<(), Refusal> {
        let life = self.expires.checked_sub(self.created);
        let deploy = match &self.ask {
            Ask::App(_, Change::Deploy(deploy)) => Some(deploy),
            _ => None,
        };
        deploy.map_or(Ok(()), |deploy| deploy.check_limits())?;
        rule(life.is_some_and(|life| (1..=MAX_LIFE).contains(&life)))?;
        if let Ask::App(app, _) = &self.ask {
            rule(app.generation >= 1)?;
        }
        deploy.map_or(Ok(()), |deploy| deploy.check())
    }

    /// The word for what it does.
    #[must_use]
    pub const fn action(&self) -> Action {
        match &self.ask {
            Ask::App(_, change) => change.action(),
            Ask::Docker { action, .. } => match action {
                ForDocker::Restart => Action::Restart,
                ForDocker::Start => Action::Start,
                ForDocker::Stop => Action::Stop,
            },
            Ask::Unlock(_) => Action::Unlock,
        }
    }

    /// The app, unless it is about Docker or about the server's lock.
    #[must_use]
    pub const fn app(&self) -> Option<&OfApp> {
        match &self.ask {
            Ask::App(app, _) => Some(app),
            _ => None,
        }
    }

    /// The environment that it names. Only `unlock` names none.
    #[must_use]
    pub fn environment(&self) -> Option<&str> {
        match &self.ask {
            Ask::App(app, _) => Some(&app.environment),
            Ask::Docker { environment, .. } => Some(environment),
            Ask::Unlock(_) => None,
        }
    }

    /// Writes the approval in its one canonical form, which is what gets signed.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken, and `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("node", name(&self.node));
        doc.set("created", Value::Time(self.created));
        doc.set("expires", Value::Time(self.expires));
        doc.set("proposer", name(&self.proposer));
        doc.set("action", name(self.action().as_str()));
        put_opt(&mut doc, "reason", self.reason.clone().map(Value::Text));
        match &self.ask {
            Ask::App(app, change) => {
                doc.set("app", name(&app.name));
                doc.set("environment", name(&app.environment));
                doc.set("generation", Value::Uint(app.generation));
                put_opt(&mut doc, "base", app.base.map(Value::Digest));
                match change {
                    Change::Deploy(deploy) => deploy.write(&mut doc),
                    Change::Remove { delete } => {
                        doc.set("data", code(if *delete { "delete" } else { "keep" }));
                    }
                    Change::Restore(copy) => doc.set("copy", Value::Time(*copy)),
                    Change::Update(take) => doc.put_rows("take", take),
                    _ => {}
                }
            }
            Ask::Docker {
                container,
                environment,
                ..
            } => {
                doc.set("docker", Value::Dockerid(*container));
                doc.set("environment", name(environment));
            }
            Ask::Unlock(lock) => doc.set("lock", Value::Time(*lock)),
        }
        sw_text::write(&doc, &SCHEMA)
    }
}

/// The keys of an action beside those that every action has (C2 3).
const fn keys_of(action: Action) -> &'static [&'static str] {
    match action {
        Action::Deploy => &[
            "wait_days",
            "updates",
            "page",
            "open",
            "memory_mb",
            "cpu_millis",
            "left_out",
        ],
        Action::Remove => &["data"],
        Action::Restore => &["copy"],
        Action::Update => &["take"],
        Action::Unlock => &["lock"],
        _ => &[],
    }
}

fn ask_of(doc: &Document) -> Result<Ask, Refusal> {
    let action: Action = word(doc, "action")?;
    let theirs = keys_of(action);
    let there = |key: &str| doc.get(key).is_some();
    rule(
        OF_AN_ACTION
            .iter()
            .all(|key| theirs.contains(key) || !there(key)),
    )?;
    rule(action == Action::Deploy || doc.all_sections().is_empty())?;
    let of_app = ["app", "generation", "base"].into_iter().any(there);

    if action == Action::Unlock {
        rule(!of_app && !there("docker") && !there("environment"))?;
        return doc.time("lock").map(Ask::Unlock).ok_or(Refusal::BadFormat);
    }
    let environment = opt_text(doc, "environment").ok_or(Refusal::BadFormat)?;
    if let Some(container) = doc.get("docker").and_then(Value::as_dockerid) {
        rule(!of_app)?;
        return Ok(Ask::Docker {
            container: *container,
            environment,
            action: ForDocker::from_word(action.as_str()).ok_or(Refusal::BadFormat)?,
        });
    }
    let app = OfApp {
        name: opt_text(doc, "app").ok_or(Refusal::BadFormat)?,
        environment,
        generation: doc.uint("generation").ok_or(Refusal::BadFormat)?,
        base: opt_digest(doc, "base"),
    };
    let change = match action {
        Action::Backup => Change::Backup,
        Action::Deploy => Change::Deploy(Box::new(Deploy::read(doc)?)),
        Action::MoveBack => Change::MoveBack,
        Action::Remove => match doc.string("data") {
            Some("delete") => Change::Remove { delete: true },
            Some("keep") => Change::Remove { delete: false },
            _ => return Err(Refusal::BadFormat),
        },
        Action::Restart => Change::Restart,
        Action::Restore => Change::Restore(doc.time("copy").ok_or(Refusal::BadFormat)?),
        Action::Start => Change::Start,
        Action::Stop => Change::Stop,
        Action::Undo => Change::Undo,
        Action::Update => Change::Update(rows(doc, "take")?),
        // Only a click has these two (C2 9.2), and `unlock` is above.
        Action::Lock | Action::SelfOff | Action::Unlock => return Err(Refusal::BadFormat),
    };
    Ok(Ask::App(app, change))
}

/// The most approvals of one list, and the most lines of the key.
pub const MAX_LISTED: usize = 24;

const LIST_FIELDS: [Field<'static>; 1] =
    [Field::required("approval", Type::DIGEST).repeated(Order::Sorted, MAX_LISTED)];

/// The format of a list: at most 2048 bytes and 32 lines.
pub const LIST_SCHEMA: Schema<'static> = Schema::new("starwalk-list", 1, &LIST_FIELDS, &[])
    .with_max_bytes(2048)
    .with_max_lines(32);

/// Several approvals that are signed with one touch (C2 4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// The SHA-256 of each, 2 to 24.
    pub approvals: BTreeSet<[u8; 32]>,
}

impl List {
    /// Reads a list. Its signature is checked over the bytes before this (C2 5).
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<List, Refusal> {
        let doc = sw_text::parse(bytes, &LIST_SCHEMA)?;
        let digests = doc.all("approval").filter_map(Value::as_digest);
        let list = List {
            approvals: digests.copied().collect(),
        };
        rule(list.approvals.len() > 1)?;
        Ok(list)
    }

    /// Whether it names an approval with this digest.
    #[must_use]
    pub fn names(&self, approval: &[u8; 32]) -> bool {
        self.approvals.contains(approval)
    }

    /// Writes the list in its one canonical form, which is what gets signed.
    ///
    /// # Errors
    /// `bad_format` for a list of one, and `too_large` for one of more than 24.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        rule(self.approvals.len() > 1)?;
        let mut doc = Document::new();
        for approval in &self.approvals {
            doc.add("approval", Value::Digest(*approval));
        }
        sw_text::write(&doc, &LIST_SCHEMA)
    }
}
