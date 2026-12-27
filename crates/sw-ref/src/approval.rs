//! What a person signs (C2 3), version 2, and the list of several (C2 4.2), as this reader understands them.
//!
//! The keys and their types are tables. What they say about each other is asked of the lines as they stand: this
//! reader builds no app out of them.

use std::collections::{BTreeMap, BTreeSet};

use crate::text::{Doc, Key, Order, Refuse, Schema, Section, many, opt, req};
use crate::types::{self, Part, Ty, uint_value};
use crate::v2::{VERSION, YES, kind, must, parts, schema};

use Order::{By, Given, Sorted};
use Part::{Is, Or, Tight};

const FROM_1: Ty = Ty::Range(1, 4_294_967_295);
const LINES: usize = 4096;

/// The keys that belong to one action, or to a few (C2 3). A key that no line names belongs to all of them.
const BELONGS: [(&str, &[&str]); 11] = [
    ("wait_days", &["deploy"]),
    ("updates", &["deploy"]),
    ("page", &["deploy"]),
    ("open", &["deploy"]),
    ("memory_mb", &["deploy"]),
    ("cpu_millis", &["deploy"]),
    ("left_out", &["deploy"]),
    ("data", &["remove"]),
    ("copy", &["restore"]),
    ("take", &["update"]),
    ("lock", &["unlock"]),
];
/// Of those, the ones that must be there with their action.
const MUST_BE: [&str; 5] = ["wait_days", "updates", "data", "copy", "lock"];

const LIMIT: Ty = Ty::Named(&["unlimited"]);
const ACCESS: Ty = Ty::Choice(&[
    (
        "containers",
        &[Is(Ty::Named(&["own", "environment", "all"]))],
    ),
    ("docker", &[]),
    ("vpn", &[]),
    ("home", &[Is(Ty::Subnet)]),
    ("device", &[Is(Ty::Name), Tight(Ty::Device), Is(Ty::Device)]),
    ("all-rights", &[]),
    ("server-docker", &[]),
    ("server-network", &[]),
]);
const HEALTH: Ty = Ty::Choice(&[
    ("image", &[]),
    ("kept", &[]),
    ("run", &[]),
    ("tcp", &[Is(Ty::Port)]),
    ("http", &[Is(Ty::Port), Is(Ty::Route)]),
    ("running", &[]),
]);
const HOW: Ty = Ty::Named(&["read", "write"]);
const MOUNT: Ty = Ty::Choice(&[
    ("data", &[Is(Ty::Name), Is(HOW), Is(Ty::Inside)]),
    ("lent", &[Is(Ty::Name), Is(HOW), Is(Ty::Inside)]),
    ("file", &[Is(Ty::Name), Is(HOW), Is(Ty::Inside)]),
    ("memory", &[Is(Ty::Uint), Is(HOW), Is(Ty::Inside)]),
]);
const RIGHTS: Ty = Ty::Codes(&[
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
    "usual",
]);

const CONTAINER: &[Key] = &[
    req("image", Ty::Source),
    opt("line", Ty::Line),
    opt("version", Ty::Tag),
    opt("digest", Ty::Digest),
    opt("image_id", Ty::Digest),
    opt("from_docker", Ty::Dockerid),
    many("called", Ty::Alias, Sorted, LINES),
    opt("hostname", Ty::Alias),
    opt("kept_start", YES),
    many("entrypoint", Ty::Str, Given, LINES),
    many("command", Ty::Str, Given, LINES),
    opt("user", Ty::Who),
    opt("workdir", Ty::Workdir),
    req("rights", RIGHTS),
    many("access", ACCESS, Sorted, LINES),
    opt("docker_of", Ty::Name),
    opt("network_of", Ty::Name),
    many("port", Ty::InnerPort, Given, 64),
    opt("health", HEALTH),
    many("health_arg", Ty::Str, Given, LINES),
    opt("health_wait", Ty::Range(1, 3600)),
    many(
        "needs",
        Ty::Row(&[Is(Ty::Name), Is(Ty::Named(&["started", "healthy", "done"]))]),
        By(0),
        LINES,
    ),
    opt("once", YES),
    opt("memory_mb", FROM_1),
    opt("cpu_millis", FROM_1),
    opt("shm_mb", FROM_1),
    opt("stop_signal", Ty::Signal),
    opt("stop_wait", Ty::Range(1, 1800)),
    opt("init", YES),
    opt("read_only", YES),
    opt("tty", YES),
    opt("stdin", YES),
    many(
        "ulimit",
        Ty::Row(&[
            Is(Ty::Named(&["nofile", "nproc", "memlock"])),
            Or(Ty::Uint, LIMIT),
            Or(Ty::Uint, LIMIT),
        ]),
        By(0),
        LINES,
    ),
    many("sysctl", Ty::Labelled, By(0), LINES),
    many("dns", Ty::Host, Given, LINES),
    many("setting", Ty::Assigned, By(0), LINES),
    many("kept", Ty::Setting, Sorted, LINES),
    many("mount", MOUNT, By(3), LINES),
    many("label", Ty::Labelled, By(0), LINES),
    many("kept_label", Ty::Label, Sorted, LINES),
];

/// C2 3: the approval, version 2.
pub static APPROVAL: Schema = Schema {
    max_line: 16_640,
    ..schema(
        "starwalk-intent",
        &[2],
        (131_072, LINES),
        &[
            req("id", Ty::Id),
            req("node", Ty::Name),
            opt("app", Ty::Name),
            opt("docker", Ty::Dockerid),
            opt("environment", Ty::Name),
            opt("generation", FROM_1),
            opt("base", Ty::Digest),
            req("created", Ty::Time),
            req("expires", Ty::Time),
            req("proposer", Ty::Name),
            req("action", Ty::Named(&crate::v2::ACTIONS)),
            opt("reason", Ty::Text),
            opt("wait_days", Ty::Range(0, 30)),
            opt("updates", Ty::Enum(&["touch", "show", "self"])),
            opt("page", Ty::Row(&[Is(Ty::Name), Is(Ty::Port)])),
            opt("open", Ty::Enum(&["home"])),
            opt("memory_mb", FROM_1),
            opt("cpu_millis", FROM_1),
            many("left_out", Ty::Text, Given, 64),
            opt("data", Ty::Enum(&["keep", "delete"])),
            opt("copy", Ty::Time),
            many("take", VERSION, By(0), LINES),
            opt("lock", Ty::Time),
        ],
        &[
            kind("container", 64, CONTAINER),
            kind(
                "data",
                64,
                &[req("copy", Ty::Bool), opt("from_docker", Ty::Str)],
            ),
            kind(
                "file",
                64,
                &[
                    req("digest", Ty::Digest),
                    req("bytes", Ty::Uint),
                    opt("exec", YES),
                ],
            ),
            kind("lent", 64, &[req("path", Ty::Folder), req("user", Ty::Who)]),
        ],
    )
};

/// C2 4.2: several with one touch.
pub static LIST: Schema = schema(
    "starwalk-list",
    &[1],
    (2048, 32),
    &[Key {
        required: true,
        ..many("approval", Ty::Digest, Sorted, 24)
    }],
    &[],
);

/// What is over a limit that no line and no section shows by itself.
///
/// # Errors
///
/// `too_large`.
pub fn limits(doc: &Doc) -> Result<(), Refuse> {
    let ports = doc.sections_of("container").flat_map(|c| c.all("port"));
    if ports.count() > 64 {
        return Err(Refuse::large("more than 64 ports of an app"));
    }
    let bytes = doc.sections_of("file").filter_map(|f| f.get("bytes"));
    if bytes.filter_map(uint_value).sum::<u64>() > 524_288 {
        return Err(Refuse::large("files over their limit"));
    }
    Ok(())
}

/// The rules of an approval.
///
/// # Errors
///
/// In fixed words, what does not fit.
pub fn approval_rules(doc: &Doc) -> Result<(), &'static str> {
    let action = doc.get("action").unwrap_or("");
    for (key, actions) in BELONGS {
        let theirs = actions.contains(&action);
        must(theirs || !doc.has(key), "a key of another action")?;
        must(
            !theirs || !MUST_BE.contains(&key) || doc.has(key),
            "a key that the action needs",
        )?;
    }
    must(
        doc.has("environment") == (action != "unlock"),
        "environment, except with unlock",
    )?;
    let docker = doc.has("docker");
    must(
        !docker || ["start", "stop", "restart"].contains(&action),
        "docker with another action",
    )?;
    let of_an_app = !docker && action != "unlock";
    must(
        doc.has("app") == of_an_app && doc.has("generation") == of_an_app,
        "app and generation, except with docker and unlock",
    )?;
    must(of_an_app || !doc.has("base"), "base without an app")?;
    let time = |key: &str| doc.get(key).and_then(types::time_value).unwrap_or(0);
    let (from, to) = (time("created"), time("expires"));
    must(
        to > from && to - from <= 86400,
        "expires in the day after created",
    )?;
    must(
        doc.sections.is_empty() == (action != "deploy"),
        "sections with deploy, and only then",
    )?;
    if action == "deploy" {
        app_rules(doc)?;
    }
    Ok(())
}

/// Whether a container has this access.
fn has(container: &Section, access: &str) -> bool {
    container
        .all("access")
        .any(|line| line.split(' ').next() == Some(access))
}

fn app_rules(doc: &Doc) -> Result<(), &'static str> {
    let containers: BTreeMap<&str, &Section> = doc
        .sections_of("container")
        .map(|c| (c.name.as_str(), c))
        .collect();
    must(!containers.is_empty(), "an app without a container")?;
    for container in containers.values() {
        container_rules(container)?;
        for need in container.all("needs") {
            let (other, until) = need.split_once(' ').unwrap_or((need, ""));
            let other = containers
                .get(other)
                .ok_or("a container that is not there")?;
            must(
                other.get("once").is_some() == (until == "done"),
                "done for one that runs once, and only then",
            )?;
        }
        if let Some(other) = container.get("docker_of") {
            let other = containers.get(other);
            must(
                other.is_some_and(|c| has(c, "docker")),
                "docker_of a container without docker",
            )?;
        }
        if let Some(other) = container.get("network_of") {
            must(containers.contains_key(other), "network_of nobody")?;
        }
    }
    circle(&containers)?;

    // Every folder and file that is there is mounted, and every one that is mounted is there.
    let mounted: BTreeSet<(&str, &str)> = containers
        .values()
        .flat_map(|c| c.all("mount"))
        .filter(|line| !line.starts_with("memory "))
        .filter_map(|line| {
            let mut words = line.split(' ');
            words.next().zip(words.next())
        })
        .collect();
    let there: BTreeSet<(&str, &str)> = doc
        .sections
        .iter()
        .filter(|s| s.kind != "container")
        .map(|s| (s.kind, s.name.as_str()))
        .collect();
    must(mounted == there, "mounted and there are not the same")?;
    let numbers = |who: &str| {
        who.split_once(':')
            .is_some_and(|(user, group)| uint_value(user).and(uint_value(group)).is_some())
    };
    must(
        doc.sections_of("lent")
            .all(|l| l.get("user").is_some_and(numbers)),
        "the user of a lent folder is two numbers",
    )?;

    let page = doc.get("page").and_then(|page| page.split_once(' '));
    must(page.is_some() || !doc.has("open"), "open without a page")?;
    if let Some((container, port)) = page {
        let container = containers.get(container).ok_or("the page of nobody")?;
        must(container.all("port").any(|p| p == port), "the page's port")?;
        must(
            !doc.has("open") || !has(container, "server-network"),
            "open with the server's network",
        )?;
    }
    Ok(())
}

/// Takes away each container that waits for nobody who is left, until none is. In a circle some stay.
fn circle(containers: &BTreeMap<&str, &Section>) -> Result<(), &'static str> {
    let mut waits: BTreeMap<&str, BTreeSet<&str>> = containers
        .iter()
        .map(|(name, c)| {
            let needs = c.all("needs").filter_map(|n| n.split(' ').next());
            let more = ["docker_of", "network_of"]
                .into_iter()
                .filter_map(|key| c.get(key));
            (*name, needs.chain(more).collect())
        })
        .collect();
    loop {
        let before = waits.len();
        let left: BTreeSet<&str> = waits.keys().copied().collect();
        waits.retain(|_, others| others.iter().any(|other| left.contains(other)));
        if waits.is_empty() {
            return Ok(());
        }
        must(waits.len() < before, "containers that wait in a circle")?;
    }
}

fn container_rules(c: &Section) -> Result<(), &'static str> {
    let is = |key: &str| c.get(key).is_some();
    let only_id = !is("line") && !is("digest");
    must(
        only_id == is("image_id"),
        "a line or a digest, or else an image_id",
    )?;
    must(
        !is("version") || is("digest") || is("image_id"),
        "a version without what it is",
    )?;
    if let (Some(line), Some(version)) = (c.get("line"), c.get("version")) {
        must(
            types::higher_in_line(line, version, version).is_some(),
            "a version that is not in its line",
        )?;
    }
    must(
        !is("kept_start") || !(is("entrypoint") || is("command")),
        "the words of Docker and others",
    )?;
    let rights = c.get("rights").unwrap_or("");
    must(
        rights == "usual" || rights.split(',').all(|right| right != "usual"),
        "usual beside other rights",
    )?;
    // By number, and of the two with one number the one without a word after it first.
    let port = |p: &str| {
        let number = p.split('/').next().and_then(uint_value).unwrap_or(0);
        (number, p.ends_with("/udp"))
    };
    let ports: Vec<(u64, bool)> = c.all("port").map(port).collect();
    must(
        ports.windows(2).all(|two| matches!(two, [a, b] if a < b)),
        "ports by number, each once",
    )?;
    must(is("health") || is("once"), "no health")?;
    must(
        (c.get("health") == Some("run")) == is("health_arg"),
        "the words of the check with run, and only then",
    )?;
    let sysctl = |line: &str| {
        let (name, numbers) = line.split_once('=').unwrap_or((line, ""));
        let words: Vec<&str> = name.split('.').collect();
        let good = |word: &&str| !word.is_empty() && !word.contains(['/', '[', ']']);
        words.len() > 1
            && words.first() == Some(&"net")
            && words.iter().all(good)
            && parts(numbers).into_iter().all(|n| uint_value(n).is_some())
    };
    must(c.all("sysctl").all(sysctl), "a setting outside net.")?;
    let is_address = |v: &str| v.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    must(c.all("dns").all(is_address), "a name as a server for names")?;
    for (given, kept) in [("setting", "kept"), ("label", "kept_label")] {
        let names: BTreeSet<&str> = c.all(given).filter_map(|s| s.split('=').next()).collect();
        must(
            !c.all(kept).any(|name| names.contains(name)),
            "a value that is given and kept",
        )?;
    }
    must(
        !has(c, "docker") || c.get("image") == Some("docker.io/library/docker"),
        "a Docker of its own with another image",
    )
}
