//! What an approval says, in sentences (C2 7). They are made from the bytes that get signed, never from what Horizon or
//! a page said. `sw` shows them in the window and in the terminal, before the document in full.
//!
//! What is new comes from the lines of the two documents, one key after the other. So a key that this file has no words
//! for is shown by its own name, and none is left out.

use std::collections::{BTreeMap, BTreeSet};

use sw_docs::v2::allowed::{official, publisher};
use sw_docs::v2::approval::{
    Approval, Ask, Change, Container, Deploy, ForDocker, Power, Scope, What,
};
use sw_docs::v2::report::Updates;
use sw_sig::sha256;

use crate::Code;

/// A sentence. A text of a person in it stands in its written form (C1 3.4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sentence {
    /// What it does or may do.
    pub text: String,
    /// More about it.
    pub note: Option<String>,
    /// Whether a person should stop at it.
    pub care: bool,
}

/// Something that is not as it was in the approval in force. The values stand as they do in the documents, with a line
/// for each word of a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The container, or nothing when it is about the whole app.
    pub of: Option<String>,
    /// What it is.
    pub what: String,
    /// Nothing when it was not there.
    pub before: Option<String>,
    /// Nothing when it is gone.
    pub after: Option<String>,
}

/// The approval that this one takes the place of. Its digest is in the bytes that get signed, and a server refuses the
/// new one when another is in force (C2 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base<'a> {
    /// The approval names none.
    Nothing,
    /// Its bytes.
    Text(&'a [u8]),
    /// The approval names one, and nobody has its text any more.
    Gone,
}

/// What this computer knows besides.
#[derive(Clone, Copy, Debug)]
pub struct Known<'a> {
    /// The approval that this one takes the place of.
    pub base: Base<'a>,
    /// The publishers that this person allowed before.
    pub allowed: &'a BTreeSet<String>,
    /// A time as a person reads it.
    pub when: fn(u64) -> String,
}

/// Everything that is said about one approval.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Said {
    /// What is new, for a change of an app.
    pub changes: Vec<Row>,
    /// What it does, and everything that gives power.
    pub sentences: Vec<Sentence>,
    /// What the person's file says and this app does not get.
    pub left_out: Vec<String>,
}

impl Said {
    fn plain(&mut self, text: impl Into<String>) {
        self.add(text, None, false);
    }

    fn noted(&mut self, text: impl Into<String>, note: impl Into<String>) {
        self.add(text, Some(note.into()), false);
    }

    fn care(&mut self, text: impl Into<String>, note: impl Into<String>) {
        self.add(text, Some(note.into()), true);
    }

    fn add(&mut self, text: impl Into<String>, note: Option<String>, care: bool) {
        self.sentences.push(Sentence {
            text: text.into(),
            note,
            care,
        });
    }
}

fn count(n: usize, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}

/// Until secrets can be sealed (C2 3.13), what an app gets goes through Horizon.
fn horizon_reads(n: usize) -> &'static str {
    if n == 1 {
        "Horizon can read it."
    } else {
        "Horizon can read them."
    }
}

/// The first digits of a digest. All of it stands in the document.
fn short(digest: &str) -> String {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    format!("sha256:{}", hex.get(..12).unwrap_or(hex))
}

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The lines of a document in its canonical form, by section. The first section is the head, with no name.
struct Lines<'a> {
    sections: BTreeMap<(&'a str, &'a str), Vec<(&'a str, &'a str)>>,
}

impl<'a> Lines<'a> {
    fn of(bytes: &'a [u8]) -> Result<Lines<'a>, Code> {
        let text = std::str::from_utf8(bytes).map_err(|_| Code::BadFormat)?;
        let mut sections: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut at = ("", "");
        for line in text.lines().filter(|line| !line.is_empty()) {
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                at = name.split_once(' ').ok_or(Code::BadFormat)?;
                sections.entry(at).or_default();
            } else {
                let pair = line.split_once(" = ").ok_or(Code::BadFormat)?;
                sections.entry(at).or_default().push(pair);
            }
        }
        Ok(Lines { sections })
    }

    fn section(&self, kind: &str, name: &str) -> &[(&'a str, &'a str)] {
        let mut all = self.sections.iter();
        let found = all.find(|((k, n), _)| *k == kind && *n == name);
        found.map_or(&[], |(_, lines)| lines.as_slice())
    }

    fn get(&self, kind: &str, name: &str, key: &str) -> Option<&'a str> {
        let mut lines = self.section(kind, name).iter();
        lines.find(|(k, _)| *k == key).map(|(_, value)| *value)
    }

    fn names(&self, kind: &str) -> BTreeSet<&'a str> {
        let all = self.sections.keys().filter(|(k, _)| *k == kind);
        all.map(|(_, name)| *name).collect()
    }
}

/// What one says for a key of the head or of a container.
fn words(key: &str) -> &str {
    match key {
        "access" => "Access",
        "called" => "Another name",
        "command" => "Command",
        "cpu_millis" => "CPU limit, in thousandths",
        "dns" => "Name servers",
        "docker_of" => "Uses the Docker of",
        "entrypoint" => "Entrypoint",
        "environment" => "Environment",
        "from_docker" => "Comes from Docker",
        "health" => "Health check",
        "health_arg" => "Command of the health check",
        "health_wait" => "Seconds to get healthy",
        "hostname" => "Host name",
        "image" => "Image",
        "init" => "Init process",
        "kept" => "Value that only the server knows",
        "kept_label" => "Label that only the server knows",
        "kept_start" => "Starts with the words of Docker",
        "label" => "Label",
        "line" => "Versions it may take",
        "memory_mb" => "Memory limit, in MB",
        "mount" => "Folder",
        "needs" => "Starts after",
        "network_of" => "Shares the network of",
        "once" => "Runs once and ends",
        "open" => "Opens in the network of the server",
        "page" => "Page",
        "port" => "Port",
        "read_only" => "Read only",
        "rights" => "Rights",
        "setting" => "Setting",
        "shm_mb" => "Shared memory, in MB",
        "stdin" => "Keeps its input open",
        "stop_signal" => "Stop signal",
        "stop_wait" => "Seconds to stop",
        "sysctl" => "Network setting",
        "tty" => "Terminal",
        "ulimit" => "Limit",
        "updates" => "Updates",
        "user" => "User inside",
        "wait_days" => "Days that a new version waits",
        "workdir" => "Working folder",
        other => other,
    }
}

/// What a line of a key that repeats is about, and what it says about that. Of a list without names, each line is about
/// itself.
fn about<'a>(key: &str, value: &'a str) -> (&'a str, &'a str) {
    match key {
        "setting" | "label" | "sysctl" => value.split_once('=').unwrap_or((value, "")),
        "needs" | "ulimit" => value.split_once(' ').unwrap_or((value, "")),
        // `<what> <which> <read or write> <path>`, and a path may hold spaces.
        "mount" => value
            .match_indices(' ')
            .nth(2)
            .and_then(|(at, _)| Some((value.get(at + 1..)?, value.get(..at)?)))
            .unwrap_or((value, "")),
        _ => (value, value),
    }
}

/// A part of a container that two documents are compared by: what it is, and its value.
type Parts = BTreeMap<String, String>;

/// The part that a version and its digest are.
const VERSION: &str = "Version";

/// Two values that differ, with their digests cut to the first digits. Whether they differ was decided over all of them,
/// and when what is left looks the same, they are shown in full.
fn brief(was: Option<String>, is: Option<String>) -> (Option<String>, Option<String>) {
    let cut = |value: &Option<String>| {
        value.as_ref().map(|value| {
            let words = value.split(", ").map(|word| {
                if word.starts_with("sha256:") {
                    short(word)
                } else {
                    word.to_owned()
                }
            });
            words.collect::<Vec<_>>().join(", ")
        })
    };
    match (cut(&was), cut(&is)) {
        (a, b) if a == b => (was, is),
        cut => cut,
    }
}

/// The lines of one section as parts. A version and its digest are one.
fn parts(lines: &[(&str, &str)], skip: &[&str]) -> Parts {
    let mut parts = Parts::new();
    for (key, value) in lines.iter().filter(|(key, _)| !skip.contains(key)) {
        match *key {
            "version" | "digest" | "image_id" => {
                let so_far = parts.entry(VERSION.to_owned()).or_default();
                if !so_far.is_empty() {
                    so_far.push_str(", ");
                }
                so_far.push_str(value);
            }
            // Their order counts, so they stay together.
            "entrypoint" | "command" | "health_arg" | "dns" => {
                let so_far = parts.entry(words(key).to_owned()).or_default();
                if !so_far.is_empty() {
                    so_far.push('\n');
                }
                so_far.push_str(value);
            }
            "access" | "called" | "port" | "kept" | "kept_label" => {
                parts.insert(format!("{} {value}", words(key)), String::new());
            }
            "setting" | "label" | "sysctl" | "needs" | "ulimit" | "mount" => {
                let (name, says) = about(key, value);
                parts.insert(format!("{} {name}", words(key)), says.to_owned());
            }
            "updates" => {
                let how = match *value {
                    "self" => "by itself, at night",
                    "show" => "by a click",
                    "touch" => "by a touch",
                    other => other,
                };
                parts.insert(words(key).to_owned(), how.to_owned());
            }
            _ => {
                parts.insert(words(key).to_owned(), (*value).to_owned());
            }
        }
    }
    parts
}

/// What of `now` is not as it was `before`.
fn differ(of: Option<&str>, before: &Parts, now: &Parts, out: &mut Vec<Row>) {
    let all: BTreeSet<&String> = before.keys().chain(now.keys()).collect();
    for what in all {
        let (was, is) = (before.get(what), now.get(what));
        if was == is {
            continue;
        }
        // Something that is only there or not there has no value to show.
        let shown = |value: Option<&String>| {
            value.map(|value| match value.as_str() {
                "" if what.starts_with("Setting ") || what.starts_with("Label ") => {
                    "empty".to_owned()
                }
                "" => "yes".to_owned(),
                _ => value.clone(),
            })
        };
        let (mut before, mut after) = (shown(was), shown(is));
        if what == VERSION {
            (before, after) = brief(before, after);
            // An approval that names no content leaves what runs (C2 3.3), so nothing is new. A sentence says it.
            if after.is_none() {
                continue;
            }
        }
        out.push(Row {
            of: of.map(str::to_owned),
            what: what.clone(),
            before,
            after,
        });
    }
}

/// A folder, a file or a container as a whole, for the row of one that is new or gone.
fn whole(lines: &Lines<'_>, kind: &str, name: &str) -> Option<String> {
    let get = |key| lines.get(kind, name, key);
    if !lines.names(kind).contains(name) {
        return None;
    }
    Some(match kind {
        "container" => get("image").unwrap_or_default().to_owned(),
        "data" => {
            let copied = match get("copy") {
                Some("yes") => "copied before a new version",
                _ => "never copied",
            };
            match get("from_docker") {
                Some(from) => format!("{copied}, from Docker's {from}"),
                None => copied.to_owned(),
            }
        }
        "file" => {
            let digest = get("digest").unwrap_or_default();
            let runs = get("exec").map_or("", |_| ", can be run");
            format!("{} bytes, {digest}{runs}", get("bytes").unwrap_or_default())
        }
        _ => {
            let user = get("user").unwrap_or_default();
            format!("{}, as {user}", get("path").unwrap_or_default())
        }
    })
}

/// What is about this one approval and not about the app, and what is said in other words.
const HEAD: [&str; 12] = [
    "format",
    "version",
    "id",
    "node",
    "app",
    "generation",
    "base",
    "created",
    "expires",
    "proposer",
    "reason",
    "left_out",
];

fn changes(before: &Lines<'_>, now: &Lines<'_>) -> Vec<Row> {
    let mut rows = Vec::new();
    let head = |lines: &Lines<'_>| parts(lines.section("", ""), &HEAD);
    differ(None, &head(before), &head(now), &mut rows);
    for (kind, what) in [
        ("container", "Container"),
        ("data", "Data folder"),
        ("lent", "Folder of the server"),
        ("file", "File"),
    ] {
        let (was, is) = (before.names(kind), now.names(kind));
        for name in was.union(&is) {
            if kind == "container" && was.contains(name) && is.contains(name) {
                let of = |lines: &Lines<'_>| parts(lines.section(kind, name), &[]);
                differ(Some(name), &of(before), &of(now), &mut rows);
                continue;
            }
            let (was, is) = (whole(before, kind, name), whole(now, kind, name));
            if was != is {
                let (was, is) = if kind == "file" {
                    brief(was, is)
                } else {
                    (was, is)
                };
                rows.push(Row {
                    of: None,
                    what: format!("{what} {name}"),
                    before: was,
                    after: is,
                });
            }
        }
    }
    rows
}

/// What a container runs.
fn image(node: &str, it: &Container, out: &mut Said) {
    let (name, image) = (&it.name, &it.image);
    let mut notes = Vec::new();
    if official(image) {
        notes.push("Official image.".to_owned());
    }
    let first = match (&it.version, &it.digest) {
        (Some(version), Some(_)) => Some(version.clone()),
        (None, Some(digest)) => Some(short(&hex(digest))),
        _ => None,
    };
    let text = match (&it.line, &it.image_id) {
        (Some(line), _) => {
            notes.push(match first {
                Some(first) => format!("It starts with {first}."),
                None => "The version that runs now stays.".to_owned(),
            });
            format!("{name} runs {image}, versions {line}.")
        }
        (None, None) => {
            notes.push("It gets no updates.".to_owned());
            let only = first.unwrap_or_default();
            format!("{name} runs {image}, only {only}.")
        }
        (None, Some(id)) => {
            let text = format!(
                "{name} runs an image that no registry has, {}.",
                short(&hex(id))
            );
            let note = format!("It comes from Docker on {node}. Nobody else knows who made it.");
            return out.care(text, note);
        }
    };
    out.add(text, (!notes.is_empty()).then(|| notes.join(" ")), false);
}

fn power(node: &str, environment: &str, name: &str, power: &Power, out: &mut Said) {
    match power {
        Power::AllRights => out.care(
            format!("{name} has all rights inside its container."),
            format!("On {node} it stays an ordinary user."),
        ),
        Power::Containers(scope) => {
            let which = match scope {
                Scope::Own => "the containers of this app".to_owned(),
                Scope::Environment => format!("the containers of every app in {environment}"),
                Scope::All => format!("the containers of every app on {node}"),
            };
            out.noted(format!("{name} sees {which}."), "It can only read.");
        }
        Power::Device {
            name: kind, path, ..
        } => {
            out.plain(format!("{name} uses the device {kind} of {node}, {path}."));
        }
        Power::Docker => out.care(
            format!("{name} runs a Docker of its own."),
            "It has all rights inside, and can start any image there.",
        ),
        Power::Home(net) => out.care(
            format!("{name} has an address of its own in the network of {node}, {net}."),
            "Everyone in that network can reach it.",
        ),
        Power::ServerDocker => out.care(
            format!("{name} controls Docker on {node}."),
            format!("Whoever controls that owns {node}, with everything on it."),
        ),
        Power::ServerNetwork => out.care(
            format!("{name} uses the network of {node} itself."),
            format!("It can reach what {node} keeps for itself, and open ports there."),
        ),
        Power::Vpn => out.plain(format!("{name} can change its own network, for a VPN.")),
    }
}

/// How the app gets new versions.
fn updates(node: &str, deploy: &Deploy, out: &mut Said) {
    if deploy.containers.iter().all(|it| it.line.is_none()) {
        return;
    }
    let waits = match deploy.wait_days {
        0 => format!("A new version does not wait: {node} takes it as soon as it sees it."),
        1 => format!("A new version waits until {node} has known it for 1 day."),
        days => format!("A new version waits until {node} has known it for {days} days."),
    };
    match deploy.updates {
        Updates::SelfDone => out.noted(
            "It updates by itself at night, within these versions.",
            waits,
        ),
        Updates::Show => out.noted(
            "A click in Horizon updates it, within these versions.",
            waits,
        ),
        Updates::Touch => out.plain("Every update needs a touch."),
    }
}

/// Folders of the server, and the app's own.
fn folders(node: &str, lines: &Lines<'_>, deploy: &Deploy, out: &mut Said) {
    for name in deploy.lent.keys() {
        let writes = deploy.containers.iter().any(|it| {
            let mut mounts = it.mounts.iter();
            mounts.any(|mount| mount.write && mount.what == What::Lent(name.clone()))
        });
        let path = lines.get("lent", name, "path").unwrap_or_default();
        out.plain(if writes {
            format!("It reads and changes the folder {path} of {node}.")
        } else {
            format!("It reads the folder {path} of {node}, and cannot change it.")
        });
    }
    let copied = deploy.data.values().filter(|data| data.copy).count();
    if copied > 0 {
        let folders = count(copied, "folder");
        out.plain(format!(
            "It keeps data in {folders}, copied before each new version."
        ));
    }
    for (name, _) in deploy.data.iter().filter(|(_, data)| !data.copy) {
        out.care(
            format!("The folder {name} is never copied."),
            "What a new version does to it cannot be undone.",
        );
    }
}

fn deploy(
    node: &str,
    environment: &str,
    lines: &Lines<'_>,
    it: &Deploy,
    known: &Known<'_>,
    out: &mut Said,
) {
    let new: BTreeSet<String> = it
        .containers
        .iter()
        .filter(|it| it.image_id.is_none())
        .filter_map(|it| publisher(&it.image))
        .filter(|publisher| !known.allowed.contains(publisher))
        .collect();
    for publisher in new {
        out.care(
            format!("You never allowed images of {publisher} before."),
            "Check that this is the publisher you mean.",
        );
    }
    let moved = it.containers.iter().filter(|it| it.from_docker.is_some());
    let moved = moved.count();
    if moved > 0 {
        out.noted(
            format!(
                "It takes over {} from Docker on {node}.",
                count(moved, "container")
            ),
            "They stop there, and their data is copied. Docker's copy stays, switched off.",
        );
    }
    for container in &it.containers {
        image(node, container, out);
    }
    updates(node, it, out);
    if it.open_home {
        out.care(
            "Everyone in your network can open it.",
            "The app's own login protects it. The connection is not encrypted.",
        );
    } else if it.page.is_some() {
        out.plain(format!("Its page opens on {node} only."));
    }
    for container in &it.containers {
        for one in &container.access {
            power(node, environment, &container.name, one, out);
        }
        if let Some(of) = &container.docker_of {
            out.plain(format!("{} uses the Docker of {of}.", container.name));
        }
    }
    folders(node, lines, it, out);
    let settings: usize = it.containers.iter().map(|it| it.settings.len()).sum();
    let kept: usize = it.containers.iter().map(|it| it.kept.len()).sum();
    if settings > 0 {
        out.noted(
            format!("It gets {}.", count(settings, "setting")),
            horizon_reads(settings),
        );
    }
    if kept > 0 {
        out.plain(format!(
            "It gets {} that only {node} knows.",
            count(kept, "value")
        ));
    }
    if !it.files.is_empty() {
        out.noted(
            format!("It gets {}.", count(it.files.len(), "file")),
            horizon_reads(it.files.len()),
        );
    }
    out.left_out.clone_from(&it.left_out);
}

fn other(node: &str, app: &str, change: &Change, known: &Known<'_>, out: &mut Said) {
    match change {
        // Said by its own function.
        Change::Deploy(_) => {}
        Change::Backup => out.noted(
            format!("Copies the data of {app}."),
            "The app stands still for as long as that takes. The copy stays for 7 days.",
        ),
        Change::MoveBack => out.care(
            format!("Ends {app} here, and starts Docker's copy of it again."),
            format!("What the app wrote since it came from Docker stays on {node}, and is not in Docker's copy."),
        ),
        Change::Remove { delete: true } => out.care(
            format!("Deletes {app} with all its data and every copy of it."),
            "This cannot be undone. A folder of the server that it was lent stays as it is.",
        ),
        Change::Remove { delete: false } => out.noted(
            format!("Removes the containers and the images of {app}."),
            format!("Its data stays on {node}."),
        ),
        Change::Restart => out.plain(format!("Stops {app} and starts it again.")),
        Change::Restore(copy) => out.care(
            format!("Puts back the data of {app} from {}.", (known.when)(*copy)),
            "With the versions and the approval of that time. The data of today is copied first.",
        ),
        Change::Start => out.plain(format!("Starts {app}.")),
        Change::Stop => out.plain(format!("Stops {app}.")),
        Change::Undo => out.noted(
            format!("Goes back to the version of {app} before the last update."),
            "The data of today is copied first, and that version starts on it.",
        ),
        Change::Update(take) if take.is_empty() => {
            out.plain(format!("Updates {app} to the newest version that is ready."));
        }
        Change::Update(take) => {
            for one in take {
                out.noted(
                    format!("{} takes version {} now, {}.", one.container, one.tag, short(&hex(&one.digest))),
                    "Without the days that a new version waits, and also if it failed before.",
                );
            }
        }
    }
}

/// The text of the approval before, when it is what the new one says it is.
fn checked<'a>(named: Option<&[u8; 32]>, base: Base<'a>) -> Result<Option<&'a [u8]>, Code> {
    match (named, base) {
        (None, Base::Nothing) | (Some(_), Base::Gone) => Ok(None),
        (Some(named), Base::Text(text)) if sha256(text)? == *named => Ok(Some(text)),
        _ => Err(Code::DigestMismatch),
    }
}

/// What one approval says.
///
/// # Errors
/// The refusal of an approval whose bytes are not the canonical form. `digest_mismatch` when the approval before is not
/// the one that it names, or is for another app.
pub fn says(bytes: &[u8], known: &Known<'_>) -> Result<Said, Code> {
    let it = Approval::parse(bytes)?;
    let node = &it.node;
    let mut out = Said::default();
    match &it.ask {
        Ask::App(app, change) => {
            let before = checked(app.base.as_ref(), known.base)?;
            let read = before.map(Approval::parse).transpose()?;
            if let Some(read) = &read {
                let same = matches!(&read.ask, Ask::App(of, Change::Deploy(_)) if of.name == app.name);
                if !same || read.node != *node {
                    return Err(Code::DigestMismatch);
                }
            }
            let Change::Deploy(what) = change else {
                let had = read.as_ref().map(|read| &read.ask);
                let no_data = matches!(had, Some(Ask::App(_, Change::Deploy(was))) if was.data.is_empty());
                if no_data && matches!(change, Change::Remove { delete: false }) {
                    out.plain(format!("Removes the containers and the images of {}.", app.name));
                    return Ok(out);
                }
                other(node, &app.name, change, known, &mut out);
                return Ok(out);
            };
            let lines = Lines::of(bytes)?;
            match (known.base, before) {
                (_, Some(before)) => {
                    out.changes = changes(&Lines::of(before)?, &lines);
                    if out.changes.is_empty() {
                        out.plain("Nothing is new. The app starts again as it is.");
                    }
                }
                (Base::Gone, None) => out.care(
                    "What is new cannot be shown.",
                    "Horizon no longer has the approval that this one takes the place of. Read all of this as if it were new.",
                ),
                _ => {}
            }
            deploy(node, &app.environment, &lines, what, known, &mut out);
            // What a person should stop at comes first. The rest keeps its order.
            out.sentences.sort_by_key(|one| !one.care);
        }
        Ask::Docker { action, .. } => {
            let does = match action {
                ForDocker::Restart => "Restarts",
                ForDocker::Start => "Starts",
                ForDocker::Stop => "Stops",
            };
            out.plain(format!(
                "{does} a container that Docker runs on {node}, and changes nothing else about it."
            ));
        }
        Ask::Unlock(lock) => out.noted(
            format!("Ends the lock of {}.", (known.when)(*lock)),
            format!("Clicks in Horizon can start, stop, restart, update, undo and back up the apps on {node} again."),
        ),
    }
    Ok(out)
}

/// The publishers whose images these approvals allow.
#[must_use]
pub fn publishers<'a>(approvals: impl IntoIterator<Item = &'a Approval>) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    for approval in approvals {
        if let Ask::App(_, Change::Deploy(deploy)) = &approval.ask {
            let with_one = deploy.containers.iter().filter(|it| it.image_id.is_none());
            all.extend(with_one.filter_map(|it| publisher(&it.image)));
        }
    }
    all
}
