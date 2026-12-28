//! The formats that revisions 23 and 24 changed or added, as this reader understands their tables: version 2 of the
//! policy, the receipt, the report, the logs header, `work`, `workack`, `read`, the helper's call and the server's
//! state, and version 1 of the click and of an app's state.
//!
//! A word from a fixed list and a number in a range are types here. What two keys say about each other is a rule,
//! written once below as a short table for each format wherever the contract gives a table.

use std::collections::{BTreeMap, BTreeSet};

use crate::approval;
use crate::caps::is_refusal_of_version_1;
use crate::changes;
use crate::facts;
use crate::internal::user_of;
use crate::lookup;
use crate::schemas::{POLICY_APP, POLICY_SIGNER};
use crate::text::{
    self, Doc, Key, Kind, MAX_LINE_BYTES, Order, Refuse, Schema, Section, many, opt, req,
};
use crate::types::{Item, Part, Ty, uint_value};

use Order::{By, Given, Sorted};
use Part::{Dash, Is, Or};

pub(crate) const YES: Ty = Ty::Enum(&["yes"]);
const NO: Ty = Ty::Enum(&["no"]);
const PERCENT: Ty = Ty::Range(0, 100);
const FORM: Ty = Ty::Range(1, 2);
const STATE: Ty = Ty::Enum(&[
    "done",
    "failed",
    "running",
    "starting",
    "stopped",
    "unhealthy",
]);
const WHY: Ty = Ty::Enum(&["backup", "deploy", "move", "restore", "undo", "update"]);
const STEP: Ty = Ty::Enum(&["back", "check", "copy", "fetch", "start"]);
const CLICKS: &[&str] = &["backup", "restart", "start", "stop", "undo", "update"];

/// C2 3.1: what an approval can ask for. C2 9.2 has two more, which only a click has.
pub(crate) const ACTIONS: [&str; 11] = [
    "deploy",
    "update",
    "undo",
    "backup",
    "start",
    "stop",
    "restart",
    "restore",
    "remove",
    "move-back",
    "unlock",
];
const ACTION: Ty = Ty::Named(&[
    "deploy",
    "update",
    "undo",
    "backup",
    "start",
    "stop",
    "restart",
    "restore",
    "remove",
    "move-back",
    "unlock",
    "self-off",
    "lock",
]);
/// C2 9.2.
const VERB: Ty = Ty::Named(&[
    "start", "stop", "restart", "update", "undo", "backup", "self-off", "lock",
]);
const FOR_DOCKER: [&str; 3] = ["start", "stop", "restart"];

const RUNNING: Ty = Ty::Row(&[
    Is(Ty::Name),
    Is(Ty::Source),
    Dash(Ty::Tag),
    Is(Ty::Digest),
    Is(Ty::Time),
]);
const PORT: Ty = Ty::Row(&[Is(Ty::Name), Is(Ty::InnerPort), Is(Ty::Port)]);
pub(crate) const VERSION: Ty = Ty::Row(&[Is(Ty::Name), Is(Ty::Tag), Is(Ty::Digest)]);
const COPY: Ty = Ty::Row(&[Is(Ty::Time), Is(WHY), Is(Ty::Uint), Is(Ty::Digest)]);
const USED: Ty = Ty::Row(&[Is(Ty::Id), Is(Ty::Time)]);
const PLACE: Ty = Ty::Row(&[Is(Ty::Moment), Is(Ty::Uint)]);
const TWO: Ty = Ty::Row(&[Is(Ty::Uint), Is(Ty::Uint)]);
const DEVICE: Ty = Ty::Row(&[Is(Ty::Name), Is(Ty::Device)]);
const DEVICES: Ty = Ty::Words(&["graphics", "serial", "tuner"]);

pub(crate) const fn schema(
    format: &'static str,
    version: &'static [u32],
    (max_bytes, max_lines): (usize, usize),
    top: &'static [Key],
    sections: &'static [Kind],
) -> Schema {
    Schema {
        format,
        versions: version,
        max_bytes,
        max_lines,
        max_line: MAX_LINE_BYTES,
        top,
        tails: &[],
        sections,
    }
}

pub(crate) const fn kind(name: &'static str, max: usize, keys: &'static [Key]) -> Kind {
    Kind { name, keys, max }
}

// ------------------------------------------------------------------ C3

const ENVIRONMENT: &[Key] = &[
    req("signers", Ty::Range(1, 8)),
    req("verify_required", Ty::Bool),
    req("clicks", Ty::Words(CLICKS)),
    req(
        "accesses",
        Ty::Words(&[
            "all-rights",
            "containers",
            "device",
            "docker",
            "home",
            "open",
            "server-docker",
            "server-network",
            "vpn",
        ]),
    ),
    req("rights", Ty::Enum(&["usual", "none"])),
    req("lend", Ty::Set(Item::Folder)),
    req("wait_days_min", Ty::Range(0, 30)),
    req("memory_named", Ty::Bool),
];

/// C3 3: the policy, version 2.
pub static POLICY: Schema = schema(
    "starwalk-policy",
    &[2],
    (131_072, 4096),
    &[
        req("policy_version", Ty::Range(1, 4_294_967_295)),
        req("applies_to", Ty::List(Item::Name, true)),
        req("max_validity", Ty::Range(60, 86400)),
        req("registries", Ty::List(Item::Registry, false)),
        many(
            "mirror",
            Ty::Row(&[Is(Ty::Registry), Or(Ty::Registry, Ty::Source)]),
            By(0),
            4096,
        ),
        opt("memory_mb_per_app", Ty::Range(16, 65536)),
        opt("cpu_millis_per_app", Ty::Range(50, 64000)),
        opt("apps_max", Ty::Range(1, 500)),
        opt("log_mb", Ty::Range(1, 1024)),
        opt("app_ports_first", Ty::Port),
        opt("app_ports_last", Ty::Port),
        req("docker", Ty::Name),
        req("devices", DEVICES),
        many("device", DEVICE, By(0), 4096),
        opt("home_card", Ty::Tag),
        req("power_config", NO),
        req("power_self_update", NO),
        req("power_server_docker", Ty::Bool),
        req("power_server_network", Ty::Bool),
        req("power_software_keys", Ty::Bool),
    ],
    &[
        kind("environment", 16, ENVIRONMENT),
        kind("app", 256, POLICY_APP),
        kind("signer", 64, POLICY_SIGNER),
    ],
);

/// C3 6.1: what is never lent, piece by piece of the path. A `*` at the end of a piece stands for anything, a `#`
/// for nothing, or for a digit and anything after it.
const CLOSED_FOLDERS: [&str; 16] = [
    "bin",
    "boot",
    "dev",
    "etc",
    "lib*",
    "proc",
    "run",
    "sbin",
    "sys",
    "usr",
    "var/run",
    "var/lib/containerd",
    "var/lib/containers",
    "var/lib/docker",
    "var/lib/starwalk*",
    "var/snap/docker",
];
/// These two as a whole. What is in them may be lent.
const CLOSED_WHOLE: [&str; 2] = ["/home", "/root"];
/// Below `/dev/`, by their first piece.
const CLOSED_DEVICES: [(&str, &str); 7] = [
    (
        "disks and their parts",
        "block bcache* disk dm-* drbd* hd* loop* mapper md# mmcblk* mtd# nbd* nvme* pmem# ram# rbd* sd* sr# vd* xvd* zd# zram*",
    ),
    ("memory", "core cpu kmem kmsg mem nvram port"),
    ("consoles", "console fd# ptmx pts tty# vcs*"),
    (
        "keyboards and mice",
        "hidraw* input mouse* psaux uhid* uinput*",
    ),
    ("raw USB", "bus usb# usbmon*"),
    ("raw disk access", "bsg char sg#"),
    ("the security chip", "tpm*"),
];

fn piece_is(pattern: &str, piece: &str) -> bool {
    if let Some(start) = pattern.strip_suffix('*') {
        return piece.starts_with(start);
    }
    match pattern.strip_suffix('#') {
        Some(start) => piece.strip_prefix(start).is_some_and(|rest| {
            rest.chars()
                .next()
                .is_none_or(|first| first.is_ascii_digit())
        }),
        None => pattern == piece,
    }
}

/// A folder in or above a closed one: as far as both go, every piece is the same.
fn is_closed_folder(path: &str) -> bool {
    CLOSED_WHOLE.contains(&path)
        || CLOSED_FOLDERS.iter().any(|closed| {
            closed
                .split('/')
                .zip(path.split('/').skip(1))
                .all(|(pattern, piece)| piece_is(pattern, piece))
        })
}

fn is_closed_device(path: &str) -> bool {
    let first = path.split('/').nth(2).unwrap_or("");
    CLOSED_DEVICES
        .iter()
        .flat_map(|(_, names)| names.split(' '))
        .any(|pattern| piece_is(pattern, first))
}

fn policy_rules(doc: &Doc) -> Result<(), &'static str> {
    let port = |key: &str, default: u64| doc.get(key).and_then(uint_value).unwrap_or(default);
    let (first, last) = (
        port("app_ports_first", 20000),
        port("app_ports_last", 20999),
    );
    must(first >= 1024 && last >= first + 63, "the port range")?;
    must(
        doc.get("home_card").is_none_or(|c| c.len() <= 15),
        "home_card",
    )?;
    let environments: BTreeSet<&str> = doc
        .sections_of("environment")
        .map(|e| e.name.as_str())
        .collect();
    must(!environments.contains("none"), "an environment called none")?;
    let docker = doc.get("docker").unwrap_or("");
    must(
        docker == "none" || environments.contains(docker),
        "docker names no environment",
    )?;
    must(
        doc.sections_of("app").all(|a| {
            a.get("environment")
                .is_some_and(|e| environments.contains(e))
        }),
        "an app names no environment",
    )?;
    for environment in doc.sections_of("environment") {
        for (access, power) in [
            ("server-docker", "power_server_docker"),
            ("server-network", "power_server_network"),
        ] {
            let has = environment
                .get("accesses")
                .is_some_and(|a| a.split(',').any(|a| a == access));
            must(
                !has || doc.get(power) == Some("yes"),
                "an access without its power",
            )?;
        }
        let lend = environment.get("lend").unwrap_or("none");
        must(
            lend == "none" || !lend.split(',').any(is_closed_folder),
            "a folder that is never lent",
        )?;
    }
    let device = |line: &str| {
        line.split_once(' ')
            .is_some_and(|(_, path)| is_closed_device(path))
    };
    must(
        !doc.all("device").any(device),
        "a device that is never lent",
    )?;
    crate::policy::signers_hold(doc).map_err(|_| "a signer")
}

// ------------------------------------------------------------------ C2 9, C5

/// C2 9.1: the click.
pub static CLICK: Schema = schema(
    "starwalk-click",
    &[1],
    (512, 16),
    &[
        req("id", Ty::Id),
        req("node", Ty::Name),
        req("created", Ty::Time),
        req("verb", VERB),
        opt("app", Ty::Name),
        opt("docker", Ty::Dockerid),
        req("by", Ty::Name),
    ],
    &[],
);

fn click_rules(doc: &Doc) -> Result<(), &'static str> {
    let verb = doc.get("verb").unwrap_or("");
    let fits = match (doc.has("app"), doc.has("docker")) {
        (true, true) => false,
        (true, false) => verb != "lock",
        (false, true) => FOR_DOCKER.contains(&verb),
        (false, false) => verb == "lock",
    };
    must(fits, "a verb and what it is for")
}

/// C8 5: what `sw` asks Horizon to click.
pub static ASK: Schema = schema(
    "starwalk-ask",
    &[1],
    (65_536, text::MAX_LINES),
    &[
        req("verb", VERB),
        opt("app", Ty::Name),
        opt("docker", Ty::Dockerid),
    ],
    &[],
);

/// C8 4: what signing in with a key gives, or the code of a link.
pub static SESSION: Schema = schema(
    "starwalk-session",
    &[2],
    (65_536, text::MAX_LINES),
    &[
        req("person", Ty::Name),
        req("token", Ty::Id),
        req("expires", Ty::Time),
        opt("about", Ty::Text),
    ],
    &[],
);

/// C8 4.1: the code of a link.
pub static OPEN: Schema = schema(
    "starwalk-open",
    &[1],
    (65_536, text::MAX_LINES),
    &[req("code", Ty::Id)],
    &[],
);

/// C8 3.1: the publishers that a person allowed before.
pub static ALLOWED: Schema = schema(
    "starwalk-allowed",
    &[1],
    (65_536, 1024),
    &[many("publisher", Ty::Source, Sorted, 1022)],
    &[],
);

/// C10 3.4: what the window on a person's computer says first.
pub static WINDOW: Schema = schema(
    "starwalk-window",
    &[1],
    (256, text::MAX_LINES),
    &[req("release", Ty::Text)],
    &[],
);

/// C8 4.1: the table of `about`, row by row. The last part of an action is an app or a container in Docker, and the
/// two have no text in common.
fn session_rules(doc: &Doc) -> Result<(), &'static str> {
    let Some(about) = doc.get("about") else {
        return Ok(());
    };
    let is = crate::types::check;
    let (what, rest) = about.split_once(' ').unwrap_or((about, ""));
    let good = match (what, rest.split_once(' ')) {
        ("approve", None) => is(Ty::Id, rest),
        ("change", Some((node, app))) => is(Ty::Name, node) && is(Ty::Name, app),
        ("deploy" | "unlock", None) => is(Ty::Name, rest),
        (_, Some((node, container))) if is(Ty::Dockerid, container) => {
            is(Ty::Name, node) && ["deploy", "start", "stop", "restart"].contains(&what)
        }
        (_, Some((node, app))) => {
            is(Ty::Name, node) && is(Ty::Name, app) && what != "unlock" && ACTIONS.contains(&what)
        }
        _ => false,
    };
    must(good, "about in none of its forms")
}

/// C8 5: what follows when `sw` sends approvals.
pub static SENDING: Schema = schema(
    "starwalk-sending",
    &[1],
    (65_536, text::MAX_LINES),
    &[
        req("approvals", Ty::Range(1, 24)),
        opt("files", Ty::Enum(&["yes"])),
        opt("list", Ty::Enum(&["yes"])),
        opt("signature", Ty::Enum(&["yes"])),
        opt("draft", Ty::Enum(&["yes"])),
        opt("changes", Ty::Digest),
    ],
    &[],
);

/// C8 5: the list goes with two approvals or more, the draft and the changes with one.
fn sending_rules(doc: &Doc) -> Result<(), &'static str> {
    let alone = doc.get("approvals") == Some("1");
    must(
        doc.has("list") != alone,
        "a list with two or more, and with no less",
    )?;
    must(
        alone || !(doc.has("draft") || doc.has("changes")),
        "a draft or changes of more than one",
    )
}

/// C8 5: what waits for people.
pub static PROPOSALS: Schema = schema(
    "starwalk-proposals",
    &[2],
    (65_536, text::MAX_LINES),
    &[req("time", Ty::Time)],
    &[Kind {
        name: "proposal",
        max: usize::MAX,
        keys: &[
            req("id", Ty::Id),
            req("node", Ty::Name),
            opt("app", Ty::Name),
            opt("docker", Ty::Dockerid),
            opt("environment", Ty::Name),
            req("action", Ty::Named(&ACTIONS)),
            req("proposer", Ty::Name),
            req("created", Ty::Time),
            req("expires", Ty::Time),
            req("digest", Ty::Digest),
            opt("list", Ty::Digest),
            req("signatures", Ty::Uint),
        ],
    }],
);

/// C8 5 and C2 3.1: each row is what an entry names, and what can be asked of it.
fn proposals_rules(doc: &Doc) -> Result<(), &'static str> {
    for one in doc.sections_of("proposal") {
        let named = ["app", "docker", "environment"].map(|key| one.get(key).is_some());
        let action = one.get("action").unwrap_or("");
        let good = match named {
            [true, false, true] => action != "unlock",
            [false, true, true] => FOR_DOCKER.contains(&action),
            [false, false, false] => action == "unlock",
            _ => false,
        };
        must(good, "an action of something else")?;
    }
    Ok(())
}

/// C8 5: the keys of [`WORK`], and nobody has to have signed the list yet.
pub static HELD: Schema = schema(
    "starwalk-work",
    &[2],
    (4096, text::MAX_LINES),
    &[
        req("kind", Ty::Enum(&["intent"])),
        req("id", Ty::Id),
        req("digest", Ty::Digest),
        FILES,
        opt("list", Ty::Digest),
        req("signatures", Ty::Range(0, 8)),
        opt("list_signatures", Ty::Range(0, 8)),
    ],
    &[],
);

/// C8 5: the header of a request as Horizon holds it.
fn held_rules(doc: &Doc) -> Result<(), &'static str> {
    must(
        doc.has("list") == doc.has("list_signatures"),
        "a list and its signatures",
    )?;
    let number = |key| doc.get(key).and_then(uint_value).unwrap_or(0);
    let all = number("signatures") + number("list_signatures");
    must(all <= 8, "at most 8 signatures in all")
}

/// C8 5: what the server said to the click. The codes are the table of C2 9.3, row by row.
pub static ANSWER: Schema = schema(
    "starwalk-answer",
    &[1],
    (65_536, text::MAX_LINES),
    &[
        req("id", Ty::Id),
        req("status", Ty::Enum(&["received", "refused"])),
        opt(
            "code",
            Ty::Enum(&[
                "too_large",
                "bad_format",
                "bad_version",
                "wrong_node",
                "expired",
                "not_yet",
                "replayed",
                "locked",
                "rate",
                "unknown_app",
                "click_denied",
                "policy_denied",
                "no_filter",
                "nothing_ready",
                "nothing_to_undo",
                "nothing_to_do",
                "no_space",
                "copies_full",
                "busy",
            ]),
        ),
    ],
    &[],
);

const LIST_SIGNATURES: Key = opt("list_signatures", Ty::Range(1, 8));
const FILES: Key = opt("files", Ty::Range(1, 524_288));

/// C5 5: the header of `WORK`.
pub static WORK: Schema = schema(
    "starwalk-work",
    &[2],
    (4096, text::MAX_LINES),
    &[
        req("kind", Ty::Enum(&["intent", "bundle"])),
        req("id", Ty::Id),
        req("digest", Ty::Digest),
        FILES,
        opt("list", Ty::Digest),
        req("signatures", Ty::Range(0, 8)),
        LIST_SIGNATURES,
    ],
    &[],
);

fn work_rules(doc: &Doc) -> Result<(), &'static str> {
    must(
        doc.has("list") == doc.has("list_signatures"),
        "a list and its signatures",
    )?;
    must(
        doc.get("kind") != Some("bundle") || !(doc.has("files") || doc.has("list")),
        "a bundle has neither files nor a list",
    )?;
    let number = |key| doc.get(key).and_then(uint_value).unwrap_or(0);
    let all = number("signatures") + number("list_signatures");
    must((1..=8).contains(&all), "1 to 8 signatures in all")
}

/// C5 5: the answer to `WORK` and to `CLICK`. The codes are those of C2 9.3, and `internal`.
pub static WORKACK: Schema = schema(
    "starwalk-workack",
    &[2],
    (4096, text::MAX_LINES),
    &[
        req("id", Ty::Id),
        req("status", Ty::Enum(&["received", "duplicate", "refused"])),
        opt(
            "code",
            Ty::Enum(&[
                // work
                "too_large",
                "bad_format",
                "busy",
                "internal",
                // the checks of a click, one line for each row that has a code
                "bad_version",
                "wrong_node",
                "expired",
                "not_yet",
                "replayed",
                "locked",
                "rate",
                "unknown_app",
                "click_denied",
                "policy_denied",
                "no_filter",
                "nothing_ready",
                "nothing_to_undo",
                "nothing_to_do",
                "no_space",
                "copies_full",
            ]),
        ),
    ],
    &[],
);

/// The keys that say which lines of a log, in `read` and in the helper's call.
const LINES: Key = opt("lines", Ty::Range(1, 1000));
const SINCE: Key = opt("since", Ty::Time);
const BEFORE: Key = opt("before", PLACE);
const FIND: Key = opt("find", Ty::Text);
const MARK: Key = many("mark", Ty::Text, Sorted, 8);
const MARKED: Key = opt("marked", YES);
const SLOTS: Key = opt("slots", Ty::Range(1, 96));
const FAILED: Key = opt("failed", YES);

/// C5 5: `starwalk-read`.
pub static READ: Schema = schema(
    "starwalk-read",
    &[2],
    (4096, text::MAX_LINES),
    &[
        req("id", Ty::Id),
        req(
            "kind",
            Ty::Enum(&["report", "logs", "image", "docker", "writes", "look"]),
        ),
        opt("app", Ty::Name),
        opt("container", Ty::Name),
        many("docker", Ty::Dockerid, Sorted, 24),
        opt("source", Ty::Source),
        opt("tag", Ty::Tag),
        LINES,
        SINCE,
        BEFORE,
        FIND,
        MARK,
        MARKED,
        SLOTS,
        FAILED,
    ],
    &[],
);

/// What a document may have beside its fixed keys: each row is one way to ask. A document is good when its keys are
/// all the ones that a row needs, and otherwise only ones that the row allows.
type Way = (&'static [&'static str], &'static [&'static str]);

/// C5 5, the table of kinds, for `logs`: an app's log, the try that failed, or a container in Docker.
const LOG_WAYS: [Way; 3] = [
    (
        &["app"],
        &[
            "container",
            "lines",
            "since",
            "before",
            "find",
            "mark",
            "marked",
            "slots",
        ],
    ),
    (&["app", "failed"], &["container"]),
    (&["docker"], &["lines", "since", "before"]),
];

fn one_way(doc: &Doc, fixed: &[&str], ways: &[Way]) -> bool {
    let keys: BTreeSet<&str> = doc.top_keys().filter(|k| !fixed.contains(k)).collect();
    ways.iter().any(|(needs, may)| {
        needs.iter().all(|k| keys.contains(k))
            && keys.iter().all(|k| needs.contains(k) || may.contains(k))
    })
}

fn read_rules(doc: &Doc) -> Result<(), &'static str> {
    let ways: &[Way] = match doc.get("kind") {
        Some("logs") => &LOG_WAYS,
        Some("image") => &[(&["source", "tag"], &[])],
        Some("docker") => &[(&["docker"], &[])],
        Some("writes") => &[(&["app"], &[])],
        _ => &[(&[], &[])],
    };
    must(one_way(doc, &["id", "kind"], ways), "the keys of the kind")?;
    must(
        doc.get("kind") != Some("logs") || doc.all("docker").count() <= 1,
        "logs of one container",
    )?;
    must(!doc.has("marked") || doc.has("mark"), "marked needs a mark")
}

// ------------------------------------------------------------------ C6

/// C1 7, the codes that came with revision 23, row by row.
const NEW_REFUSALS: [&str; 5] = [
    "not_in_list base_changed unknown_app",
    "locked click_denied rate",
    "nothing_ready nothing_to_undo nothing_to_do copy_gone copies_full",
    "no_space no_port no_value device_missing address_taken cannot_lend loan_failed no_filter",
    "source_gone source_changed registry_limit",
];

fn is_refusal(code: &str) -> bool {
    is_refusal_of_version_1(code)
        || NEW_REFUSALS
            .iter()
            .any(|row| row.split(' ').any(|c| c == code))
}

/// C6 5: `code`, the ones that are not a refusal.
const ENDINGS: &str = "ok health_failed pull_failed digest_mismatch start_failed journal_reset policy_changed \
     interrupted source_gone loan_failed no_space registry_limit";

/// C6 5: the receipt, version 2.
pub static RECEIPT: Schema = schema(
    "starwalk-receipt",
    &[2],
    (65536, 512),
    &[
        req("node", Ty::Name),
        req("epoch", Ty::Uint),
        req("rseq", Ty::Range(1, 4_294_967_295)),
        req("prev", Ty::Digest),
        req("time", Ty::Time),
        req(
            "kind",
            Ty::Enum(&["intent", "click", "self", "bundle", "local"]),
        ),
        req("digest", Ty::Digest),
        opt("ref", Ty::Id),
        opt("action", ACTION),
        opt("by", Ty::Name),
        req(
            "result",
            Ty::Enum(&[
                "applied",
                "refused",
                "rolled_back",
                "failed",
                "installed",
                "changed",
            ]),
        ),
        req("code", Ty::Code),
        req("policy_version", Ty::Uint),
        opt("app", Ty::Name),
        opt("docker", Ty::Dockerid),
        opt("generation", Ty::Uint),
        opt("approval", Ty::Digest),
        opt("container", Ty::Name),
        opt("missing_mb", Ty::Uint),
        many("image", RUNNING, By(0), 512),
        opt("copy", Ty::Time),
        opt("undo_until", Ty::Time),
    ],
    &[kind(
        "signature",
        8,
        &[
            opt("key", Ty::Keyfp),
            opt("person", Ty::Name),
            opt("flags", Ty::Uint),
            opt("counter", Ty::Uint),
            opt("list", Ty::Digest),
            req("result", Ty::Code),
        ],
    )],
);

fn receipt_rules(doc: &Doc) -> Result<(), &'static str> {
    let code = doc.get("code").unwrap_or("");
    must(
        is_refusal(code) || ENDINGS.split(' ').any(|c| c == code),
        "a code",
    )?;
    // which kinds a key goes with
    let kind = doc.get("kind").unwrap_or("");
    for (key, kinds) in [
        ("ref", &["intent", "click"][..]),
        ("by", &["click"][..]),
        ("generation", &["intent"][..]),
    ] {
        must(
            !doc.has(key) || kinds.contains(&kind),
            "a key of another kind",
        )?;
    }
    must(
        !(doc.has("app") && doc.has("docker")),
        "an app or a container in Docker",
    )?;
    must(
        !doc.has("generation") || doc.has("app"),
        "a generation without an app",
    )?;
    must(!doc.has("missing_mb") || code == "no_space", "missing_mb")?;
    let action = doc.get("action").unwrap_or("");
    let not_a_verb = ACTIONS.contains(&action) && !(CLICKS.contains(&action));
    must(
        kind != "click" || !not_a_verb,
        "a click with an action that is no verb",
    )?;
    let signatures: Vec<&Section> = doc.sections_of("signature").collect();
    must(
        signatures.is_empty() || kind == "intent" || kind == "bundle",
        "signatures of something that nobody signed",
    )?;
    numbered(&signatures)?;
    let counted = |s: &&Section| {
        s.get("result")
            .is_some_and(|r| r == "counted" || r == "verified" || is_refusal(r))
    };
    must(signatures.iter().all(counted), "a result of a signature")
}

/// C6 6: the report, version 2.
pub static REPORT: Schema = schema(
    "starwalk-report",
    &[2],
    (1_048_576, 32768),
    &[
        req("node", Ty::Name),
        req("epoch", Ty::Uint),
        req("seq", Ty::Range(1, 4_294_967_295)),
        req("time", Ty::Time),
        req("rseq", Ty::Uint),
        req("rdigest", Ty::Digest),
        req("agent_version", Ty::Version),
        req("policy_version", Ty::Uint),
        req("policy_digest", Ty::Digest),
        req("policy_source", Ty::Enum(&["bundle", "local", "none"])),
        opt("max_validity", Ty::Range(60, 86400)),
        req(
            "state",
            Ty::Enum(&["ok", "quarantine", "policy_invalid", "no_policy"]),
        ),
        req("clock_synced", Ty::Bool),
        req("cert_expires", Ty::Time),
        req("uptime", Ty::Uint),
        req("os", Ty::Text),
        req("kernel", Ty::Text),
        req("arch", Ty::Text),
        req("runtime", Ty::Text),
        req("cpu_percent", PERCENT),
        req("memory_percent", PERCENT),
        req("disk_percent", PERCENT),
        req("cores", Ty::Range(1, 4_294_967_295)),
        req("memory_mb", Ty::Uint),
        req("disk_free_mb", Ty::Uint),
        req("can", Ty::Words(&["home", "lend", "lock"])),
        opt("locked", Ty::Time),
        opt("home_address", Ty::Subnet),
        req("clicks_refused", Ty::Uint),
        opt("looked", Ty::Time),
        many(
            "registry",
            Ty::Row(&[
                Is(Ty::Registry),
                Is(Ty::Enum(&["registry_limit", "source_gone", "timeout"])),
            ]),
            By(0),
            32768,
        ),
        opt("registries", Ty::List(Item::Registry, false)),
        opt("devices", DEVICES),
        many("device", DEVICE, By(0), 32768),
        many(
            "removed",
            Ty::Row(&[Is(Ty::Name), Is(Ty::Name), Is(Ty::Uint), Is(Ty::Time)]),
            By(0),
            200,
        ),
        req("docker", Ty::Enum(&["none", "found", "shown"])),
        opt("docker_environment", Ty::Name),
        opt("docker_left_out", Ty::Uint),
        opt("cut", YES),
    ],
    &[
        kind("environment", 16, ENVIRONMENT),
        kind("app", 500, REPORT_APP),
        kind("docker", 1000, REPORT_DOCKER),
    ],
);

const SEEN: Ty = Ty::Row(&[Is(Ty::Name), Is(Ty::Tag), Is(Ty::Digest), Is(Ty::Time)]);
const TAGGED: Ty = Ty::Row(&[Is(Ty::Name), Is(Ty::Tag)]);

const REPORT_APP: &[Key] = &[
    req("environment", Ty::Name),
    req("generation", Ty::Uint),
    req("form", FORM),
    opt("approval", Ty::Digest),
    req("fits", Ty::Bool),
    req("state", STATE),
    req("since", Ty::Time),
    opt("action", ACTION),
    opt("step", STEP),
    opt("step_mb", TWO),
    opt("updates", Ty::Enum(&["touch", "show", "self"])),
    opt("wait_days", Ty::Range(0, 30)),
    opt("undo_until", Ty::Time),
    opt("docker_until", Ty::Time),
    many(
        "container",
        Ty::Row(&[
            Is(Ty::Name),
            Is(STATE),
            Is(Ty::Time),
            Is(Ty::Uint),
            Is(Ty::Uint),
            Is(Ty::Uint),
            Is(Ty::Source),
            Dash(Ty::Tag),
            Is(Ty::Digest),
        ]),
        By(0),
        32768,
    ),
    many("port", PORT, Sorted, 32768),
    opt("open", Ty::Endpoint),
    many("ready", SEEN, By(0), 32768),
    many("waiting", SEEN, By(0), 32768),
    many("wants_more", TAGGED, Sorted, 32768),
    many(
        "next",
        Ty::Row(&[Is(Ty::Name), Is(Ty::Line), Is(Ty::Tag)]),
        By(0),
        32768,
    ),
    many("not_again", VERSION, Sorted, 32768),
    many("gone", TAGGED, Sorted, 32768),
    many(
        "data",
        Ty::Row(&[Is(Ty::Name), Is(Ty::Uint), Is(Ty::Time)]),
        By(0),
        32768,
    ),
    many("copy", COPY, By(0), 32768),
];

const REPORT_DOCKER: &[Key] = &[
    req("id", Ty::Dockerid),
    req("name", Ty::Tag),
    req("image", Ty::Text),
    req("state", STATE),
    req("since", Ty::Time),
    opt("project", Ty::Text),
    opt("moved_to", Ty::Name),
    req("cpu_millis", Ty::Uint),
    req("memory_mb", Ty::Uint),
    many(
        "port",
        Ty::Row(&[Is(Ty::InnerPort), Is(Ty::Enum(&["open", "local"]))]),
        By(0),
        32768,
    ),
];

/// The parts of a line, which are apart by one space.
pub(crate) fn parts(line: &str) -> Vec<&str> {
    line.split(' ').collect()
}

fn report_app_rules(app: &Section) -> Result<(), &'static str> {
    if app.get("form") == Some("1") {
        must(app.get("approval").is_none(), "form 1 has no approval")?;
        must(app.get("fits") == Some("yes"), "form 1 fits")?;
        let mine: Vec<Vec<&str>> = app.all("container").map(parts).collect();
        let good = matches!(&mine[..], [one] if one.first() == Some(&app.name.as_str()) && one.get(7) == Some(&"-"));
        must(
            good,
            "form 1 has one container, with the name of the app and no tag",
        )?;
    }
    must(
        app.get("step").is_none() || app.get("action").is_some(),
        "a step beside an action",
    )?;
    if let Some(mb) = app.get("step_mb") {
        must(
            matches!(app.get("step"), Some("fetch" | "copy")),
            "step_mb beside its step",
        )?;
        let mb: Vec<u64> = parts(mb).into_iter().filter_map(uint_value).collect();
        must(mb.is_sorted(), "more done than there is")?;
    }
    ports_once(app.all("port"))
}

/// A port of a container is there once, and a port of the server is.
fn ports_once<'a>(lines: impl Iterator<Item = &'a str>) -> Result<(), &'static str> {
    let (mut inside, mut outside) = (BTreeSet::new(), BTreeSet::new());
    for line in lines {
        let Some((inner, host)) = line.rsplit_once(' ') else {
            return Err("a port");
        };
        must(inside.insert(inner) && outside.insert(host), "a port twice")?;
    }
    Ok(())
}

/// The names of the sections are 1, 2, 3 and so on. They stand by their bytes, so `10` is before `2`.
fn numbered(sections: &[&Section]) -> Result<(), &'static str> {
    let names: BTreeSet<&str> = sections.iter().map(|s| s.name.as_str()).collect();
    must(
        (1..=sections.len()).all(|n| names.contains(n.to_string().as_str())),
        "sections that do not count from 1",
    )
}

/// An address of `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`.
fn is_private(address: &str) -> bool {
    let bytes: Vec<u64> = address.split('.').filter_map(uint_value).collect();
    matches!(bytes[..], [10, ..] | [172, 16..=31, ..] | [192, 168, ..])
}

fn report_rules(doc: &Doc) -> Result<(), &'static str> {
    doc.sections_of("app").try_for_each(report_app_rules)?;
    let home = doc
        .get("home_address")
        .and_then(|net| net.split('/').next());
    must(
        home.is_none_or(is_private),
        "home_address outside the private networks",
    )?;
    for app in doc.sections_of("app") {
        let Some((address, port)) = app.get("open").and_then(|open| open.split_once(':')) else {
            continue;
        };
        must(home == Some(address), "a page open at another address")?;
        let mut ports = app.all("port").filter_map(|line| line.rsplit(' ').next());
        must(
            ports.any(|own| own == port),
            "a page open at a port of nobody",
        )?;
    }
    let here: BTreeSet<&str> = doc
        .sections_of("app")
        .map(|app| app.name.as_str())
        .collect();
    let mut gone = doc.all("removed").filter_map(|line| line.split(' ').next());
    must(
        !gone.any(|app| here.contains(app)),
        "an app that is there and removed",
    )?;
    let docker: Vec<&Section> = doc.sections_of("docker").collect();
    must(
        docker.is_empty() || doc.get("docker") == Some("shown"),
        "containers of Docker that the policy does not show",
    )?;
    numbered(&docker)?;
    let ids: BTreeSet<Option<&str>> = docker.iter().map(|d| d.get("id")).collect();
    must(ids.len() == docker.len(), "a container of Docker twice")?;
    must(
        docker
            .iter()
            .all(|d| d.get("name").is_some_and(|n| !n.starts_with('_'))),
        "a name that Docker does not give",
    )
}

/// C6 7.1: the header of a logs answer, version 2.
pub static LOGS: Schema = schema(
    "starwalk-logs",
    &[2],
    (text::MAX_DOC_BYTES, text::MAX_LINES),
    &[
        req("node", Ty::Name),
        req("id", Ty::Id),
        opt("app", Ty::Name),
        opt("container", Ty::Name),
        opt("docker", Ty::Dockerid),
        req("failed", Ty::Bool),
        req("time", Ty::Time),
        req("lines", Ty::Range(0, 1000)),
        req("bytes", Ty::Range(1, 131_072)),
        req("truncated", Ty::Bool),
        opt("next", PLACE),
        opt("oldest", Ty::Moment),
        opt("counted", Ty::Moment),
        many("slot", TWO, Given, 96),
        req("body", Ty::Digest),
    ],
    &[],
);

fn logs_rules(doc: &Doc) -> Result<(), &'static str> {
    let no = |key: &str| !doc.has(key);
    must(
        doc.has("app") != doc.has("docker"),
        "an app or a container in Docker",
    )?;
    must(no("container") || doc.has("app"), "a container of no app")?;
    must(
        doc.get("failed") == Some("no") || (doc.has("app") && no("slot")),
        "the try that failed is an app's, and is not counted",
    )?;
    must(
        (doc.get("truncated") == Some("yes")) == doc.has("next"),
        "next",
    )?;
    must(no("slot") || doc.has("app"), "Docker's log is not counted")?;
    must(no("counted") || doc.has("slot"), "counted without counts")?;
    let more_marked = |slot: &str| {
        let numbers: Vec<Option<u64>> = parts(slot).into_iter().map(uint_value).collect();
        matches!(&numbers[..], [Some(lines), Some(marked)] if marked > lines)
    };
    must(
        !doc.all("slot").any(more_marked),
        "more marked lines than lines",
    )
}

// ------------------------------------------------------------------ C10

/// C10 4.3: the call to the helper, version 2.
pub static HCALL: Schema = schema(
    "starwalk-hcall",
    &[2],
    (4096, 32),
    &[
        opt("kind", Ty::Enum(&["intent", "bundle"])),
        FILES,
        opt("list", Ty::Digest),
        opt("signatures", Ty::Range(0, 8)),
        LIST_SIGNATURES,
        opt("id", Ty::Id),
        opt(
            "verb",
            Ty::Named(&["start", "stop", "restart", "lock", "unlock"]),
        ),
        opt("app", Ty::Name),
        opt("container", Ty::Name),
        opt("docker", Ty::Dockerid),
        LINES,
        SINCE,
        BEFORE,
        FIND,
        MARK,
        MARKED,
        SLOTS,
        FAILED,
        opt("digest", Ty::Digest),
        opt("epoch", Ty::Uint),
        opt("rseq", Ty::Uint),
        opt("cert_expires", Ty::Time),
        opt("node", Ty::Name),
        opt("replace", Ty::Bool),
        opt("owner", Ty::Bool),
        opt("rule", Ty::Str),
        opt("invalid", Ty::Text),
    ],
    &[],
);

/// C10 4.2: the calls of the two doors, each with the ways to make it. `see` is not here, because the contract has
/// no keys for its question yet.
pub static VERBS: [(&str, &[Way]); 17] = [
    (
        "decide",
        &[
            (&["kind", "signatures"], &["files"]),
            (
                &["kind", "signatures", "list", "list_signatures"],
                &["files"],
            ),
        ],
    ),
    ("find", &[(&["digest"], &[])]),
    ("receipts", &[(&["epoch", "rseq"], &[])]),
    ("report", &[(&["cert_expires"], &[])]),
    ("logs", &LOG_WAYS),
    ("click", &[(&[], &[])]),
    ("facts", &[(&[], &[])]),
    ("look", &[(&[], &[])]),
    ("enrol-begin", &[(&["node"], &["replace"])]),
    ("enrol-finish", &[(&["owner"], &[])]),
    ("install-bundle", &[(&[], &[])]),
    ("reload", &[(&[], &[])]),
    ("key", &[(&[], &[])]),
    ("apps", &[(&[], &[])]),
    (
        "act",
        &[
            (&["verb"], &[]),
            (&["verb", "app"], &[]),
            (&["verb", "docker"], &[]),
        ],
    ),
    ("export", &[(&["app"], &[])]),
    ("rules", &[(&["rule"], &[])]),
];

fn hcall_rules(doc: &Doc, name: &str) -> Result<(), &'static str> {
    let ways = VERBS.iter().find(|(verb, _)| *verb == name);
    let (_, ways) = ways.ok_or("a verb that does not exist")?;
    match name {
        "logs" => {
            must(doc.has("id"), "the id of the read")?;
            must(one_way(doc, &["id"], ways), "the keys of the verb")?;
            must(!doc.has("marked") || doc.has("mark"), "marked needs a mark")
        }
        "act" => {
            must(one_way(doc, &[], ways), "the keys of the verb")?;
            let about_the_server = matches!(doc.get("verb"), Some("lock" | "unlock"));
            must(
                about_the_server != (doc.has("app") || doc.has("docker")),
                "a lock is about the server, the rest is not",
            )
        }
        "decide" => {
            must(one_way(doc, &[], ways), "the keys of the verb")?;
            work_rules(doc)
        }
        _ => must(one_way(doc, &[], ways), "the keys of the verb"),
    }
}

/// The first part of an `OK` answer: two verbs have keys in it.
fn answer_rules(doc: &Doc, name: &str) -> Result<(), &'static str> {
    must(
        VERBS.iter().any(|(verb, _)| *verb == name),
        "a verb that does not exist",
    )?;
    let way: Way = match name {
        "receipts" => (&["epoch", "rseq"], &[]),
        "reload" => (&[], &["invalid"]),
        _ => (&[], &[]),
    };
    must(one_way(doc, &[], &[way]), "the keys of the answer")
}

/// C10 6.1: what a server keeps about itself, version 2.
pub static NODESTATE: Schema = schema(
    "starwalk-nodestate",
    &[2],
    (131_072, 2048),
    &[
        req("node", Ty::Name),
        req("epoch", Ty::Uint),
        req("seq", Ty::Uint),
        opt("bundle_version", Ty::Uint),
        opt("bundle_digest", Ty::Digest),
        opt("quarantine_until", Ty::Time),
        req("created", Ty::Time),
        opt("locked", Ty::Time),
        opt("clicks", TWO),
        many("used", USED, By(0), 1000),
    ],
    &[],
);

/// C10 6.1: what a server keeps about one app.
pub static APPSTATE: Schema = schema(
    "starwalk-appstate",
    &[1],
    (131_072, 1024),
    &[
        req("app", Ty::Name),
        req("environment", Ty::Name),
        req("generation", Ty::Uint),
        req("user", Ty::Name),
        req("form", FORM),
        opt("approval", Ty::Digest),
        opt("removed", Ty::Time),
        opt("data_kept", YES),
        req("stopped", Ty::Bool),
        opt("self_off", YES),
        opt("undo_until", Ty::Time),
        opt("docker_until", Ty::Time),
        opt("open_id", Ty::Id),
        opt("open_digest", Ty::Digest),
        opt("open_action", ACTION),
        opt("open_step", STEP),
        opt("open_rseq", Ty::Uint),
        opt("open_copy", Ty::Time),
        many("port", PORT, Sorted, 1024),
        many("runs", RUNNING, By(0), 1024),
        many("before", RUNNING, By(0), 1024),
        many("not_again", VERSION, Sorted, 64),
        many("copy", COPY, By(0), 20),
        many("clicked", Ty::Time, Sorted, 60),
        many("used", USED, By(0), 250),
    ],
    &[],
);

fn appstate_rules(doc: &Doc) -> Result<(), &'static str> {
    must(
        doc.get("app").map(user_of).as_deref() == doc.get("user"),
        "a user that the app's name does not give",
    )?;
    must(
        doc.get("form") != Some("1") || !doc.has("approval"),
        "form 1 has no approval",
    )?;
    let open: BTreeSet<&str> = doc.top_keys().filter(|k| k.starts_with("open_")).collect();
    let whole = ["open_digest", "open_action", "open_step", "open_rseq"]
        .iter()
        .all(|k| open.contains(k));
    must(open.is_empty() || whole, "an open record that is not whole")?;
    must(
        !matches!(doc.get("open_action"), Some("lock" | "unlock")),
        "a lock is not about an app",
    )?;
    ports_once(doc.all("port"))?;
    let low = |line: &str| {
        let host = line.rsplit(' ').next().and_then(uint_value);
        host.is_none_or(|port| port < 1024)
    };
    must(!doc.all("port").any(low), "a port under 1024")?;
    must(
        !doc.has("removed") || (open.is_empty() && !doc.has("port")),
        "a removed app with a port or an open record",
    )?;
    must(
        !doc.has("data_kept") || doc.has("removed"),
        "data_kept of an app that is there",
    )
}

// ------------------------------------------------------------------ all of them

pub(crate) fn must(holds: bool, why: &'static str) -> Result<(), &'static str> {
    if holds { Ok(()) } else { Err(why) }
}

/// The groups of cases, each with its schema. The cases of `hcall-2` and `hcall-2-answer` name a verb.
pub static GROUPS: [(&str, &Schema); 28] = [
    ("policy-2", &POLICY),
    ("click", &CLICK),
    ("ask", &ASK),
    ("answer", &ANSWER),
    ("session", &SESSION),
    ("open", &OPEN),
    ("window", &WINDOW),
    ("allowed", &ALLOWED),
    ("sending", &SENDING),
    ("proposals", &PROPOSALS),
    ("held", &HELD),
    ("work-2", &WORK),
    ("workack-2", &WORKACK),
    ("read-2", &READ),
    ("receipt-2", &RECEIPT),
    ("report-2", &REPORT),
    ("logs-2", &LOGS),
    ("hcall-2", &HCALL),
    ("hcall-2-answer", &HCALL),
    ("nodestate-2", &NODESTATE),
    ("appstate", &APPSTATE),
    ("intent-2", &approval::APPROVAL),
    ("list", &approval::LIST),
    ("lookup", &lookup::LOOKUP),
    ("found", &lookup::FOUND),
    ("versions", &lookup::VERSIONS),
    ("facts", &facts::FACTS),
    ("changes", &changes::CHANGES),
];

/// The schema of a group of this file.
#[must_use]
pub fn schema_of(group: &str) -> Option<&'static Schema> {
    let by_name: BTreeMap<&str, &Schema> = GROUPS.into_iter().collect();
    by_name.get(group).copied()
}

/// Reads a document of one of [`GROUPS`]. `verb` is the call that a document of `hcall-2` or its answer is for.
///
/// # Errors
///
/// `too_large`, `bad_format`, `bad_version`.
pub fn check(group: &str, raw: &[u8], verb: Option<&str>) -> Result<Doc, Refuse> {
    let schema = schema_of(group).ok_or(Refuse::bad("no such group"))?;
    let doc = text::check(raw, schema)?;
    if group == "report-2" {
        let containers = doc
            .sections_of("app")
            .flat_map(|app| app.all("container"))
            .count();
        if containers > 1000 {
            return Err(Refuse::large("more than 1000 containers"));
        }
    }
    if group == "intent-2" {
        approval::limits(&doc)?;
    }
    let verb = verb.unwrap_or("");
    match group {
        "policy-2" => policy_rules(&doc),
        "click" | "ask" => click_rules(&doc),
        "session" => session_rules(&doc),
        "allowed" => must(
            doc.has("publisher")
                && doc
                    .all("publisher")
                    .all(|one| one.matches('/').count() == 1),
            "at least one publisher, each a registry and the first part of a path",
        ),
        "sending" => sending_rules(&doc),
        "proposals" => proposals_rules(&doc),
        "held" => held_rules(&doc),
        "work-2" => work_rules(&doc),
        "workack-2" | "answer" => must(
            (doc.get("status") == Some("refused")) == doc.has("code"),
            "a code with refused, and only then",
        ),
        "read-2" => read_rules(&doc),
        "receipt-2" => receipt_rules(&doc),
        "report-2" => report_rules(&doc),
        "logs-2" => logs_rules(&doc),
        "hcall-2" => hcall_rules(&doc, verb),
        "hcall-2-answer" => answer_rules(&doc, verb),
        "nodestate-2" => must(
            doc.has("bundle_version") == doc.has("bundle_digest"),
            "bundle_version and bundle_digest go together",
        ),
        "appstate" => appstate_rules(&doc),
        "intent-2" => approval::approval_rules(&doc),
        "list" => must(doc.all("approval").count() > 1, "a list of one"),
        "lookup" => lookup::question_rules(&doc),
        "found" => lookup::answer_rules(&doc),
        "versions" => lookup::versions_rules(&doc),
        "facts" => facts::rules(&doc),
        "changes" => changes::rules(&doc),
        _ => Ok(()),
    }
    .map_err(Refuse::bad)?;
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONLY_CLICKS: [&str; 2] = ["self-off", "lock"];

    #[test]
    fn a_verb_is_an_action_or_one_of_the_two_that_only_a_click_has() {
        let (Ty::Named(all), Ty::Named(verbs)) = (ACTION, VERB) else {
            panic!("both are words");
        };
        let both: Vec<&str> = ACTIONS.into_iter().chain(ONLY_CLICKS).collect();
        assert_eq!(all, both);
        let clicks: BTreeSet<&str> = CLICKS.iter().copied().chain(ONLY_CLICKS).collect();
        assert_eq!(verbs.iter().copied().collect::<BTreeSet<_>>(), clicks);
    }

    /// C1 3: a key stands once, and the first two lines of a document take these two names.
    #[test]
    fn no_format_has_a_second_version() {
        for (group, schema) in GROUPS {
            for key in schema.top {
                assert!(!["format", "version"].contains(&key.name), "{group}");
            }
        }
    }

    #[test]
    fn what_is_never_lent() {
        for closed in [
            "/usr/share",
            "/lib64/x",
            "/var",
            "/var/lib",
            "/var/lib/docker/volumes",
            "/var/lib/starwalk-node",
            "/home",
            "/root",
            "/run/user",
        ] {
            assert!(is_closed_folder(closed), "{closed}");
        }
        for open in [
            "/home/ana",
            "/mnt",
            "/srv",
            "/var/www",
            "/var/lib/dockers",
            "/usrlocal",
            "/data/usr",
        ] {
            assert!(!is_closed_folder(open), "{open}");
        }
        for closed in [
            "/dev/sda1",
            "/dev/tty",
            "/dev/tty1",
            "/dev/mem",
            "/dev/input/event0",
            "/dev/bus/usb/001/002",
            "/dev/tpm0",
            "/dev/sg0",
            "/dev/md/0",
            "/dev/disk/by-id/x",
        ] {
            assert!(is_closed_device(closed), "{closed}");
        }
        for open in [
            "/dev/ttyUSB0",
            "/dev/ttyS0",
            "/dev/dri/card0",
            "/dev/video0",
            "/dev/serial/by-id/x",
            "/dev/kfd",
            "/dev/net/tun",
        ] {
            assert!(!is_closed_device(open), "{open}");
        }
    }
}
