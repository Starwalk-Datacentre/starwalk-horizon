//! From a container that people approved to the unit that starts it (contracts C2 3.3 and C9 9.2).
//!
//! An approval holds text of any kind: a command, a label, a path. Here it becomes words of a program that the app's
//! user runs, so this is the place where one word could turn into two, or into an option. Each word that comes from
//! outside is written in quotes with [`word`], and it always follows an `=` or stands after the image, where Podman
//! reads no options. The values of settings do not stand in a unit at all: they are Podman's secrets.
//!
//! What an approval asks for and is not built yet is refused here by name, and never left out in silence.

use std::fmt::Write as _;

use sw_docs::v2::Published;
pub(crate) use sw_docs::v2::approval::What;
use sw_docs::v2::approval::{Container, Deploy, Health, Mount, Rights, Ulimit, Until};
use sw_docs::v2::policy::Policy;
use sw_text::{InnerPort, Refusal};

use crate::home::OPEN;
use crate::plan;

/// The template of a container's unit, installed as `templates/container.service`.
pub const TEMPLATE: &str = include_str!("../../../packaging/node/templates/container.service");

/// The network that the containers of an app share.
pub const NETWORK: &str = "starwalk";

/// The network of a first check, beside the other one.
pub const TRIAL_NETWORK: &str = "starwalk-check";

/// How long a container may take until it is healthy, when the approval does not say it (C2 3.3).
pub(crate) const HEALTH_WAIT: u32 = 300;

/// How long a container has to end by itself, when the approval does not say it.
const STOP_WAIT: u32 = 10;

/// The time of an action (C10 3). A container that runs once, and a first check, never take longer.
const ACTION: u32 = 1800;

/// What Podman and systemd get on top of the time that a container has to end.
const STOP_MORE: u32 = 30;

/// How many programs a container may have at once.
const PROGRAMS: u32 = 2048;

/// The kernel ends these last when the apps are out of memory (C9 9.3).
const NEEDED: u32 = 200;
const NOT_NEEDED: u32 = 1000;

/// Why there is no unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cannot {
    /// The approval asks for something that no unit can say.
    Refused(Refusal),
    /// The approval asks for something that this version does not do yet.
    NotBuilt(&'static str),
    /// Something is missing that the helper had to put there before.
    Missing(&'static str),
}

/// What the server knows and the approval does not say.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    /// The app's name.
    pub app: &'a str,
    /// Its user.
    pub user: &'a str,
    /// The number of the approval in force. The secrets of two approvals stand beside each other.
    pub generation: u32,
    /// The rules of the server.
    pub policy: &'a Policy,
    /// The ports on `127.0.0.1`: the app's own, or those for the moment in a first check.
    pub ports: &'a [Published],
    /// A first check, beside the containers that run (C2 3.1).
    pub trial: bool,
}

/// One text as one word of a unit's command line. Everything but plain ASCII is written with its bytes, so a unit holds
/// no line break and no letter that systemd could read in its own way.
#[must_use]
pub fn word(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for byte in text.bytes() {
        match byte {
            b'"' | b'\\' => out.extend(['\\', char::from(byte)]),
            // Two of them are one. A single one begins a word of systemd's, or a variable.
            b'%' | b'$' => out.extend([char::from(byte); 2]),
            b' '..=b'~' => out.push(char::from(byte)),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    out.push('"');
    out
}

/// The name of a container's unit, without `.service`.
#[must_use]
pub fn unit_name(app: &str, container: &str, trial: bool) -> String {
    let check = if trial { ".check" } else { "" };
    format!("starwalk-{app}.{container}{check}")
}

/// The secrets of a container: the name of each in Podman, the setting that gets it, and its value. An empty value is
/// none: Podman has no empty secret, and there is nothing to hide. The name has the number of the setting in the
/// approval and not its name, which is too long for Podman 4.3: it takes less than 64 characters.
pub fn secrets(
    generation: u32,
    container: &Container,
) -> impl Iterator<Item = (String, &str, &str)> {
    let settings = container.settings.iter();
    settings
        .enumerate()
        .filter(|(_, (_, value))| !value.is_empty())
        .map(move |(at, (setting, value))| {
            let name = format!("{}.{generation}.{at}", container.name);
            (name, setting.as_str(), value.as_str())
        })
}

/// Writes the unit of one container. `digest` is the content that it starts, or the id of an image without a registry.
///
/// # Errors
/// Why there can be none.
pub fn unit(
    place: &Place<'_>,
    deploy: &Deploy,
    container: &Container,
    digest: &[u8; 32],
) -> Result<String, Cannot> {
    not_built(container)?;
    let texts = container.command.iter().chain(&container.entrypoint);
    let mut texts = texts
        .chain(&container.workdir)
        .chain(container.labels.values());
    if texts.any(|text| !can_be_told(text)) {
        return Err(Cannot::Refused(Refusal::BadFormat));
    }
    // Names have a type that allows none of this. This is the second fence.
    let plain = |text: &str| {
        let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        !text.is_empty() && text.bytes().all(good)
    };
    if !(plain(place.app) && plain(place.user) && plain(&container.name)) {
        return Err(Cannot::Refused(Refusal::BadFormat));
    }
    let wait = container.health_wait.unwrap_or(HEALTH_WAIT);
    let life = match (container.once, place.trial) {
        // Podman stays, and what it ends with is the answer. What the container says goes to its log.
        (true, _) => format!(
            "Type=oneshot\nStandardOutput=null\nStandardError=null\nTimeoutStartSec={}",
            container.health_wait.unwrap_or(ACTION)
        ),
        // A helper that stops in a first check leaves nothing on the ports.
        (false, true) => format!(
            "Type=notify\nTimeoutStartSec=300\nRestart=no\nRuntimeMaxSec={}",
            wait.saturating_add(ACTION)
        ),
        (false, false) => {
            "Type=notify\nTimeoutStartSec=300\nRestart=always\nRestartSec=2".to_owned()
        }
    };
    let install = if container.once || place.trial {
        ""
    } else {
        "\n[Install]\nWantedBy=default.target\n"
    };
    let stop = container.stop_wait.unwrap_or(STOP_WAIT);
    let flags = flags(place, deploy, container, digest)?;
    // Podman removes no container whose network another one is in. One that dies would stay behind, and so would all of
    // them after a power cut, and the next start would find its name taken.
    let owns = sharers(deploy, container).next().is_some();
    let before = if owns {
        let name = name_of(container, place.trial);
        format!("ExecStartPre=-/usr/bin/podman rm -v -f -i --depend {name}\n")
    } else {
        String::new()
    };
    fill(
        TEMPLATE,
        &[
            ("app", place.app),
            ("container", &container.name),
            ("trial", if place.trial { ", first check" } else { "" }),
            ("user", place.user),
            ("order", &order(place, deploy, container)),
            ("before", &before),
            ("life", &life),
            ("sharers", if owns { " --depend" } else { "" }),
            ("stop", &stop.saturating_add(STOP_MORE).to_string()),
            ("open", &open(place, deploy, container)?),
            ("flags", &flags),
            ("install", install),
        ],
    )
    .ok_or(Cannot::Missing("a word of the template"))
}

/// Whether systemd can say it again. It starts a unit with one of the 66 numbers that Unicode keeps free of any
/// letter, and then answers no question about it, so nobody could see how the container is.
fn can_be_told(text: &str) -> bool {
    let free = |c: char| matches!(c, '\u{fdd0}'..='\u{fdef}') || u32::from(c) & 0xfffe == 0xfffe;
    !text.contains(free)
}

/// What comes with a later part of this version. It is refused by name.
pub(crate) fn not_built(container: &Container) -> Result<(), Cannot> {
    let kept = container.kept_start
        || !container.kept.is_empty()
        || !container.kept_labels.is_empty()
        || container.health == Some(Health::Kept);
    let later = [
        (!container.access.is_empty(), "access"),
        (container.docker_of.is_some(), "docker_of"),
        (kept, "kept"),
    ];
    match later.iter().find(|(asked, _)| *asked) {
        Some((_, what)) => Err(Cannot::NotBuilt(what)),
        None => Ok(()),
    }
}

/// Fills a template in one pass. What was filled in is not read again, so a value may hold the word of another one.
fn fill(template: &str, words: &[(&str, &str)]) -> Option<String> {
    let mut out = String::new();
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('{') {
        let (name, after) = after.split_once('}')?;
        let (_, value) = words.iter().find(|(word, _)| *word == name)?;
        out.push_str(before);
        out.push_str(value);
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

/// What starts before it, in the words of systemd. One that runs once is started by the helper, and not with the
/// server, so nothing here waits for it.
fn order(place: &Place<'_>, deploy: &Deploy, container: &Container) -> String {
    let unit = |other: &str| format!("{}.service", unit_name(place.app, other, place.trial));
    let mut lines = String::new();
    for need in container
        .needs
        .iter()
        .filter(|need| need.until != Until::Done)
    {
        let _ = writeln!(lines, "After={}", unit(&need.container));
    }
    // Without the other one there is no network, and one that was made anew is another network.
    if let Some(owner) = owner_of(deploy, container).filter(|owner| owner.name != container.name) {
        let owner = unit(&owner.name);
        let _ = writeln!(lines, "BindsTo={owner}\nAfter={owner}");
    }
    // They end with it, and nothing else would start them again when it is back.
    for other in sharers(deploy, container).filter(|other| !other.once && !place.trial) {
        let _ = writeln!(lines, "Upholds={}", unit(&other.name));
    }
    lines
}

/// The container whose network this one is in: itself, or the one at the end of `network_of`.
pub(crate) fn owner_of<'a>(deploy: &'a Deploy, container: &'a Container) -> Option<&'a Container> {
    let mut owner = container;
    // The format allows no circle. The count is for a caller that did not read one.
    for _ in 0..=deploy.containers.len() {
        match &owner.network_of {
            Some(next) => owner = deploy.container(next)?,
            None => return Some(owner),
        }
    }
    None
}

/// Those that are in the network of this one.
fn sharers<'a>(
    deploy: &'a Deploy,
    container: &'a Container,
) -> impl Iterator<Item = &'a Container> {
    deploy.containers.iter().filter(move |other| {
        let owner = owner_of(deploy, other);
        other.name != container.name && owner.is_some_and(|owner| owner.name == container.name)
    })
}

/// The name of a container in Podman.
pub(crate) fn name_of(container: &Container, trial: bool) -> String {
    format!("{}{}", container.name, if trial { ".check" } else { "" })
}

/// What stands before Podman in the unit that opens the page in the home network (C9 9.4): the program that finds the
/// address at each start. A first check opens nothing there.
fn open(place: &Place<'_>, deploy: &Deploy, container: &Container) -> Result<String, Cannot> {
    let Some((page, port)) = deploy.page.as_ref().filter(|_| deploy.open_home) else {
        return Ok(String::new());
    };
    let owner = deploy.container(page).and_then(|c| owner_of(deploy, c));
    if place.trial || owner.is_none_or(|owner| owner.name != container.name) {
        return Ok(String::new());
    }
    let host = plan::page_at_home(deploy, place.ports);
    let host = host.ok_or(Cannot::Missing("a port on the server"))?;
    // The name of a card is a tag, which has nothing that systemd reads.
    let card = place.policy.home_card.as_deref().unwrap_or("-");
    Ok(format!("{OPEN} {host} {port} {card} "))
}

/// The words after `podman run`, one on each line.
struct Flags(Vec<String>);

impl Flags {
    /// An option whose words are all ours.
    fn ours(&mut self, option: &str) {
        self.0.push(option.to_owned());
    }

    /// An option with a value from outside. It is one word with its value, so the value is never an option.
    fn set(&mut self, option: &str, value: &str) {
        self.0.push(word(&format!("--{option}={value}")));
    }

    fn when(&mut self, asked: bool, option: &str) {
        if asked {
            self.ours(option);
        }
    }
}

fn flags(
    place: &Place<'_>,
    deploy: &Deploy,
    container: &Container,
    digest: &[u8; 32],
) -> Result<String, Cannot> {
    let suffix = if place.trial { ".check" } else { "" };
    let mut f = Flags(Vec::new());
    f.set("name", &format!("{}{suffix}", container.name));
    f.ours("--cidfile=%t/%N.cid");
    f.ours("--replace --rm --cgroups=split");
    f.ours(if container.once {
        "--sdnotify=ignore"
    } else {
        "--sdnotify=conmon -d"
    });
    f.ours("--pull never");
    f.ours("--security-opt=no-new-privileges");
    f.ours("--cap-drop all");
    match &container.rights {
        Rights::Usual => USUAL.iter().for_each(|right| f.set("cap-add", right)),
        Rights::Only(rights) => {
            for right in rights {
                f.set("cap-add", right.as_str());
            }
        }
    }
    f.ours(&format!("--pids-limit {PROGRAMS}"));
    limits(&mut f, place, deploy, container);
    network(&mut f, place, deploy, container)?;
    let log = format!(
        "/var/lib/starwalk-apps/{}/logs/{}{suffix}",
        place.user, container.name
    );
    f.ours("--log-driver k8s-file");
    f.set("log-opt", &format!("path={log}"));
    // Two files of half the size.
    let kib = place.policy.log_mb.unwrap_or(LOG_MB).saturating_mul(512);
    f.set("log-opt", &format!("max-size={kib}k"));
    inside(&mut f, place.generation, container);
    for mount in &container.mounts {
        self::mount(&mut f, place, mount)?;
    }
    // From here on Podman reads no options.
    let hex = digest.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    });
    f.0.push(word(&match container.image_id {
        Some(_) => hex,
        None => format!("{}@sha256:{hex}", container.image),
    }));
    f.0.extend(container.command.iter().map(|text| word(text)));
    Ok(f.0.join(" \\\n    "))
}

/// How much of a log the server keeps, when its rules do not say it (C3 3.1).
const LOG_MB: u32 = 10;

/// The rights that Podman gives by itself, in the words of C2 3.3.
const USUAL: [&str; 11] = [
    "chown",
    "dac_override",
    "fowner",
    "fsetid",
    "kill",
    "net_bind_service",
    "setfcap",
    "setgid",
    "setpcap",
    "setuid",
    "sys_chroot",
];

/// Memory, processors, and who is ended first when there is not enough.
fn limits(f: &mut Flags, place: &Place<'_>, deploy: &Deploy, container: &Container) {
    // The limit of a whole app is that of its only container. With several, the app's user has it (C9 9.3).
    let alone = deploy.containers.len() == 1;
    let least = |own: Option<u32>, app: Option<u32>, rules: Option<u32>| {
        let app = app.into_iter().chain(rules).filter(|_| alone);
        own.into_iter().chain(app).min()
    };
    let memory = least(
        container.memory_mb,
        deploy.memory_mb,
        place.policy.memory_mb_per_app,
    );
    if let Some(mb) = memory {
        f.ours(&format!("--memory={mb}m --memory-swap={mb}m"));
    }
    let cpu = least(
        container.cpu_millis,
        deploy.cpu_millis,
        place.policy.cpu_millis_per_app,
    );
    if let Some(millis) = cpu {
        f.ours(&format!("--cpus={}.{:03}", millis / 1000, millis % 1000));
    }
    let others = deploy.containers.iter();
    let mut others = others.filter(|other| other.name != container.name);
    let needed = others.any(|other| {
        let needs = other
            .needs
            .iter()
            .any(|need| need.container == container.name);
        needs || owner_of(deploy, other).is_some_and(|owner| owner.name == container.name)
    });
    let score = if needed && !place.trial {
        NEEDED
    } else {
        NOT_NEEDED
    };
    f.ours(&format!("--oom-score-adj {score}"));
    if let Some(mb) = container.shm_mb {
        f.ours(&format!("--shm-size={mb}m"));
    }
    for Ulimit { of, soft, hard } in &container.ulimits {
        let number = |limit: &Option<u32>| limit.map_or_else(|| "-1".to_owned(), |n| n.to_string());
        let (soft, hard) = (number(soft), number(hard));
        f.set("ulimit", &format!("{}={soft}:{hard}", of.as_str()));
    }
}

/// The app's own network, or that of another container.
fn network(
    f: &mut Flags,
    place: &Place<'_>,
    deploy: &Deploy,
    container: &Container,
) -> Result<(), Cannot> {
    let suffix = if place.trial { ".check" } else { "" };
    let owner = owner_of(deploy, container).ok_or(Cannot::Refused(Refusal::BadFormat))?;
    if owner.name != container.name {
        // Whose network it is says these. Podman refuses them here, and nobody should think that they hold.
        let own = container.hostname.is_some()
            || !container.called.is_empty()
            || !container.dns.is_empty()
            || !container.sysctls.is_empty();
        if own {
            return Err(Cannot::Refused(Refusal::BadFormat));
        }
        f.set("network", &format!("container:{}{suffix}", owner.name));
        return Ok(());
    }
    f.set("network", if place.trial { TRIAL_NETWORK } else { NETWORK });
    f.set("network-alias", &container.name);
    for called in &container.called {
        f.set("network-alias", called);
    }
    if let Some(hostname) = &container.hostname {
        f.set("hostname", hostname);
    }
    for server in &container.dns {
        f.set("dns", &server.to_string());
    }
    // A program inside may listen below 1024 without a right. The approval can say it differently.
    f.ours("--sysctl net.ipv4.ip_unprivileged_port_start=0");
    for (name, numbers) in &container.sysctls {
        f.set("sysctl", &format!("{name}={numbers}"));
    }
    // The ports of all that are in this network. Only the one that owns it can open them.
    for inside in &deploy.containers {
        let here = owner_of(deploy, inside).is_some_and(|owner| owner.name == container.name);
        for port in inside.ports.iter().filter(|_| here) {
            let mut ports = place.ports.iter();
            let given = ports.find(|p| p.container == inside.name && p.inner == *port);
            let host = given.ok_or(Cannot::Missing("a port on the server"))?.host;
            let InnerPort { port, udp } = port;
            let udp = if *udp { "/udp" } else { "" };
            f.set("publish", &format!("127.0.0.1:{host}:{port}{udp}"));
        }
    }
    Ok(())
}

/// What the program inside starts with.
fn inside(f: &mut Flags, generation: u32, container: &Container) {
    if let Some(user) = &container.user {
        f.set("user", user);
    }
    if let Some(folder) = &container.workdir {
        f.set("workdir", folder);
    }
    match container.entrypoint.as_slice() {
        [] => {}
        [none] if none.is_empty() => f.set("entrypoint", ""),
        words => f.set("entrypoint", &list_of(words)),
    }
    for (name, setting, _) in secrets(generation, container) {
        f.set("secret", &format!("{name},type=env,target={setting}"));
    }
    for (setting, _) in container.settings.iter().filter(|(_, v)| v.is_empty()) {
        f.set("env", &format!("{setting}="));
    }
    for (name, value) in &container.labels {
        f.set("label", &format!("{name}={value}"));
    }
    if let Some(signal) = &container.stop_signal {
        f.set("stop-signal", signal);
    }
    let stop = container.stop_wait.unwrap_or(STOP_WAIT);
    f.ours(&format!("--stop-timeout={stop}"));
    f.when(container.init, "--init");
    // As in Docker: a folder in memory only where the approval has one.
    f.when(container.read_only, "--read-only --read-only-tmpfs=false");
    f.when(container.tty, "--tty");
    f.when(container.stdin, "--interactive");
    // The helper asks, and nobody else. The image's own check stays known, and Podman's clock for it stays off.
    f.ours(match container.health {
        Some(Health::Image) => "--health-interval=disable",
        _ => "--no-healthcheck",
    });
}

/// A list of texts as Podman reads an entrypoint: JSON.
fn list_of(words: &[String]) -> String {
    let mut out = String::from("[");
    for (at, text) in words.iter().enumerate() {
        out.push_str(if at == 0 { "\"" } else { ",\"" });
        for c in text.chars() {
            match c {
                '"' | '\\' => out.extend(['\\', c]),
                '\0'..='\x1f' => {
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
                _ => out.push(c),
            }
        }
        out.push('"');
    }
    out.push(']');
    out
}

fn mount(f: &mut Flags, place: &Place<'_>, mount: &Mount) -> Result<(), Cannot> {
    // The type of the path allows no `:` and no `,`, which Podman would read. A line break is refused here (C1 3.4.1).
    if mount
        .path
        .contains(|c: char| c.is_control() || ":,".contains(c))
        || !can_be_told(&mount.path)
    {
        return Err(Cannot::Refused(Refusal::BadFormat));
    }
    let how = if mount.write { "rw" } else { "ro" };
    let (user, path) = (place.user, &mount.path);
    let from = match &mount.what {
        What::Data(name) => format!("/var/lib/starwalk-apps/{user}/data/{name}"),
        What::File(name) => format!("/var/lib/starwalk-apps/{user}/files/{name}"),
        What::Lent(name) => format!("/var/lib/starwalk-lent/{user}/{name}"),
        What::Memory(mb) => {
            let size = match mb {
                0 => String::new(),
                mb => format!(",size={mb}m"),
            };
            f.set("tmpfs", &format!("{path}:{how}{size}"));
            return Ok(());
        }
    };
    f.set("volume", &format!("{from}:{path}:{how}"));
    Ok(())
}
