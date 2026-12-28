//! The groups of the formats that revisions 23 and 24 changed or added ([`crate::v2`]). Each group has a few good
//! documents that use every key. Then come those documents with one required key gone, with one thing changed that
//! a rule of the contract is about, and with one byte changed.

use super::Set;
use super::docs::Group;
use super::mutations::mutate_once;
use super::{approval_cases, changes_cases, facts_cases, lookup_cases};
use crate::examples::Built;
use crate::internal::user_of;
use crate::rng::Rng;
use crate::text::{Code, Key};
use crate::v2::{self, GROUPS, VERBS};

/// What a case must come out as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Want {
    Good,
    Bad,
    Large,
}

use Want::{Bad, Good, Large};

/// A good document: its group, the verb if the group has one, the name of its cases, and its text.
type Base = (&'static str, Option<&'static str>, &'static str, String);

/// A change of a base: the base, the name of the case, what is replaced by what, and what comes out.
pub(super) type Case = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
    Want,
);

const HW: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=";
/// A hardware key on P-256.
const CHIP: &str = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBFs2iQ2svXyalrt0oe4os9LXW3LgmiDvJc+Ob9ip8DUNDhS+2NRoKjTYNTi9/1uW6JpmZuwNtXRdAvoSEAct91oAAAAEc3NoOg==";
const SW: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILuzMYltmBY1OIbmW8lqVJZ5ffUDnWEGXHCWigqCHfIX";

/// `<a>` is a digest of 64 `a`, `{a}` a container in Docker with an id of 64 `a`.
fn fill(text: &str) -> String {
    let mut out = text.to_string();
    for c in ["a", "b", "c", "d"] {
        out = out
            .replace(&format!("<{c}>"), &format!("sha256:{}", c.repeat(64)))
            .replace(&format!("{{{c}}}"), &c.repeat(64));
    }
    out.replace("<hw>", HW)
        .replace("<sw>", SW)
        .replace("<chip>", CHIP)
}

const POLICY: &str = "format = starwalk-policy
version = 2
policy_version = 3
applies_to = app-1,app-2
max_validity = 3600
registries = docker.io,ghcr.io
mirror = docker.io mirror.example.com/hub
mirror = ghcr.io mirror.example.com:5000
memory_mb_per_app = 512
cpu_millis_per_app = 2000
apps_max = 40
log_mb = 20
app_ports_first = 21000
app_ports_last = 21063
docker = lab
devices = graphics,serial
device = clock /dev/ttyS0
device = radio /dev/ttyUSB0
home_card = eth0
power_config = no
power_self_update = no
power_server_docker = yes
power_server_network = no
power_software_keys = no

[environment lab]
signers = 1
verify_required = no
clicks = backup,restart,start,stop,undo,update
accesses = all-rights,containers,device,docker,home,server-docker,vpn
rights = usual
lend = /media,/mnt,/srv
wait_days_min = 0
memory_named = no

[environment live]
signers = 8
verify_required = yes
clicks = none
accesses = none
rights = none
lend = none
wait_days_min = 30
memory_named = yes

[app shop]
environment = live

[signer admin-lead]
key_1 = <hw>
apps = *
actions = deploy,remove
";

const RECEIPT_SIGNED: &str = "format = starwalk-receipt
version = 2
node = app-1
epoch = 1798100000
rseq = 2
prev = <a>
time = 1798106600
kind = intent
digest = <b>
ref = 5q2w8r4t6y1p9a3s7d0f5g2h4j
action = deploy
result = rolled_back
code = start_failed
policy_version = 1
app = photos
generation = 4
approval = <b>
container = server
image = database docker.io/library/postgres - <c> 1798106471
image = server registry.example.com/photos/server 2.4.1 <d> 1798106471
copy = 1798106500

[signature 1]
key = SHA256:dsPLrVhK3zxfg9VzmwfAenAv8vV8B7YG+VmMUoyQ9bc
person = admin-lead
flags = 1
counter = 12
list = <c>
result = counted

[signature 2]
result = bad_signature
";

const RECEIPT_DOCKER: &str = "format = starwalk-receipt
version = 2
node = app-1
epoch = 1798100000
rseq = 3
prev = <a>
time = 1798106600
kind = click
digest = <b>
ref = 5q2w8r4t6y1p9a3s7d0f5g2h4j
action = stop
by = admin-lead
result = applied
code = ok
policy_version = 1
docker = {a}
";

const REPORT: &str = "format = starwalk-report
version = 2
node = app-1
epoch = 1798100000
seq = 30112
time = 1799006460
rseq = 18
rdigest = <a>
agent_version = 0.2.0
policy_version = 1
policy_digest = <b>
policy_source = local
max_validity = 3600
state = ok
clock_synced = yes
cert_expires = 1803106400
uptime = 903211
os = Debian GNU/Linux 13 (trixie)
kernel = 6.12.63
arch = x86_64
runtime = Podman 5.4.2, rootless
cpu_percent = 4
memory_percent = 31
disk_percent = 22
cores = 8
memory_mb = 16384
disk_free_mb = 388120
can = home,lend,lock
locked = 1799006000
clicks_refused = 2
looked = 1798999400
registry = docker.io registry_limit
registry = ghcr.io timeout
registries = docker.io,ghcr.io
devices = graphics
device = radio /dev/ttyUSB0
docker = shown
docker_environment = lab
docker_left_out = 1
cut = yes

[environment lab]
signers = 1
verify_required = no
clicks = backup,restart,start,stop,undo,update
accesses = containers,home
rights = usual
lend = /srv
wait_days_min = 0
memory_named = no

[app photos]
environment = lab
generation = 4
form = 2
approval = <b>
fits = no
state = running
since = 1799006442
action = update
step = fetch
step_mb = 12 940
updates = self
wait_days = 3
undo_until = 1799611242
docker_until = 1798700000
container = database running 1799006420 0 35 210 docker.io/library/postgres 16.9-alpine <c>
container = server starting 1799006431 2 1200 602 registry.example.com/photos/server - <d>
port = server 3001 20001
port = server 3001/udp 20002
ready = server 2.5.1 <a> 1798900000
waiting = database 16.10-alpine <b> 1798906400
wants_more = server 2.6.0
next = database 17.*-alpine 17.5-alpine
not_again = server 2.4.9 <c>
gone = server 2.5.0
data = library 1410 1799000000
data = thumbs 0 1799000000
copy = 1798106412 deploy 1390 <a>
copy = 1799006412 update 1410 <b>

[app shop]
environment = lab
generation = 42
form = 1
fits = yes
state = stopped
since = 1799006442
container = shop stopped 1799006420 0 0 0 registry.example.com/shop - <c>
port = shop 8080 20003

[docker 1]
id = {a}
name = photos_db.1
image = postgres:16-alpine
state = done
since = 1798106590
project = photos
moved_to = photos
cpu_millis = 0
memory_mb = 0

[docker 2]
id = {b}
name = Jenkins
image = jenkins/jenkins:lts
state = unhealthy
since = 1789466400
cpu_millis = 120
memory_mb = 940
port = 50000/udp local
port = 8080 open
";

const LOGS: &str = "format = starwalk-logs
version = 2
node = app-1
id = 3q8d5n1w7r2t4y6b9c0e2f4g6h
app = photos
container = server
failed = no
time = 1799006460
lines = 1000
bytes = 131072
truncated = yes
next = 1799006001.250 2
oldest = 1798106590.001
counted = 1799000000.000
slot = 0 0
slot = 340 12
slot = 340 12
slot = 9 9
body = <a>
";

const LOGS_DOCKER: &str = "format = starwalk-logs
version = 2
node = app-1
id = 3q8d5n1w7r2t4y6b9c0e2f4g6h
docker = {a}
failed = no
time = 1799006460
lines = 0
bytes = 1
truncated = no
body = <a>
";

const WORK: &str = "format = starwalk-work
version = 2
kind = intent
id = 5q2w8r4t6y1p9a3s7d0f5g2h4j
digest = <a>
files = 524288
list = <b>
signatures = 7
list_signatures = 1
";

const READ_LOGS: &str = "format = starwalk-read
version = 2
id = 3q8d5n1w7r2t4y6b9c0e2f4g6h
kind = logs
app = photos
container = server
lines = 1000
since = 1798999400
before = 1799006001.250 2
find = Timeout after 5 s
mark = error
mark = panic
marked = yes
slots = 96
";

const READ_DOCKER: &str = "format = starwalk-read
version = 2
id = 3q8d5n1w7r2t4y6b9c0e2f4g6h
kind = docker
docker = {a}
docker = {b}
";

const NODESTATE: &str = "format = starwalk-nodestate
version = 2
node = app-1
epoch = 1798100000
seq = 30200
bundle_version = 3
bundle_digest = <a>
quarantine_until = 1798186400
created = 1798100000
locked = 1799006000
clicks = 20821 14
used = 3q8d5n1w7r2t4y6b9c0e2f4g6h 1799006520
used = 7a4c2e9g1j5m8p3r6t0v4x7z2b 1799006520
";

const APPSTATE: &str = "format = starwalk-appstate
version = 1
app = photos
environment = lab
generation = 4
user = <user>
form = 2
approval = <a>
stopped = no
self_off = yes
undo_until = 1799611242
docker_until = 1798700000
open_id = 7a4c2e9g1j5m8p3r6t0v4x7z2b
open_digest = <b>
open_action = update
open_step = copy
open_rseq = 17
open_copy = 1799006412
port = server 3001 20001
port = server 3001/udp 20002
runs = database docker.io/library/postgres 16.9-alpine <c> 1798106471
runs = server registry.example.com/photos/server - <d> 1798706400
before = server registry.example.com/photos/server 2.4.1 <b> 1798106471
not_again = server 2.4.9 <c>
not_again = server 2.4.9-1 <c>
copy = 1798106412 deploy 1390 <a>
copy = 1799006412 update 1410 <a>
clicked = 1799000000
clicked = 1799006400
used = 5q2w8r4t6y1p9a3s7d0f5g2h4j 1798110000
";

fn bases(built: &Built) -> Vec<Base> {
    let file = |path| String::from_utf8_lossy(built.get(path).unwrap_or_default()).into_owned();
    let read = |keys: &str| {
        format!("format = starwalk-read\nversion = 2\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\n{keys}\n")
    };
    let call = |keys: &str| fill(&format!("format = starwalk-hcall\nversion = 2\n{keys}"));
    let mut out = vec![
        ("policy-2", None, "new", file("policy-2")),
        ("policy-2", None, "policy", fill(POLICY)),
        ("click", None, "click", file("wire/click")),
        ("receipt-2", None, "click", file("wire/receipt-click")),
        ("receipt-2", None, "signed", fill(RECEIPT_SIGNED)),
        ("receipt-2", None, "docker", fill(RECEIPT_DOCKER)),
        ("report-2", None, "report", fill(REPORT)),
        ("logs-2", None, "logs", fill(LOGS)),
        ("logs-2", None, "logs-docker", fill(LOGS_DOCKER)),
        ("work-2", None, "work", fill(WORK)),
        (
            "workack-2",
            None,
            "workack",
            "format = starwalk-workack\nversion = 2\nid = 5q2w8r4t6y1p9a3s7d0f5g2h4j\nstatus = refused\ncode = locked\n"
                .to_string(),
        ),
        ("read-2", None, "read-logs", fill(READ_LOGS)),
        ("read-2", None, "read-docker", fill(READ_DOCKER)),
        ("read-2", None, "read-report", read("kind = report")),
        ("read-2", None, "read-look", read("kind = look")),
        ("read-2", None, "read-writes", read("kind = writes\napp = photos")),
        (
            "read-2",
            None,
            "read-image",
            read("kind = image\nsource = docker.io/library/postgres\ntag = 16-alpine"),
        ),
        ("nodestate-2", None, "nodestate", fill(NODESTATE)),
        (
            "appstate",
            None,
            "appstate",
            fill(APPSTATE).replace("<user>", &user_of("photos")),
        ),
    ];
    let after = |doc: &str, from: &str| {
        doc.split_once(from)
            .map_or("", |(_, rest)| rest)
            .to_string()
    };
    let logs = READ_LOGS.replace("kind = logs\n", "");
    for (verb, keys) in [
        (
            "decide",
            after(WORK, "version = 2\n")
                .replace("id = 5q2w8r4t6y1p9a3s7d0f5g2h4j\ndigest = <a>\n", ""),
        ),
        ("find", "digest = <a>\n".to_string()),
        ("receipts", "epoch = 0\nrseq = 0\n".to_string()),
        ("report", "cert_expires = 1803106400\n".to_string()),
        ("logs", after(&logs, "version = 2\n")),
        ("click", String::new()),
        ("facts", String::new()),
        ("look", String::new()),
        ("enrol-begin", "node = app-1\nreplace = yes\n".to_string()),
        ("enrol-finish", "owner = no\n".to_string()),
        ("install-bundle", String::new()),
        ("reload", String::new()),
        ("key", String::new()),
        ("apps", String::new()),
        ("act", "verb = restart\napp = photos\n".to_string()),
        ("export", "app = photos\n".to_string()),
        ("rules", "rule = lend /srv\n".to_string()),
    ] {
        out.push(("hcall-2", Some(verb), verb, call(&keys)));
    }
    for (verb, keys) in [
        ("receipts", "epoch = 1798100000\nrseq = 18\n"),
        ("reload", "invalid = Line 4: this value is not known\n"),
        ("decide", ""),
        ("rules", ""),
    ] {
        out.push(("hcall-2-answer", Some(verb), verb, call(keys)));
    }
    // Last, because each base takes its random changes from one row of numbers.
    out.push(("ask", None, "ask", file("api/ask")));
    out.push(("answer", None, "answer", file("api/answer")));
    for (group, name, text) in approval_cases::BASES.iter().chain(lookup_cases::BASES) {
        out.push((group, None, name, fill(text)));
    }
    out.push(("session", None, "session", file("api/session")));
    out.push(("session", None, "session-link", file("api/session-link")));
    out.push(("open", None, "open", file("api/open")));
    out.push(("sending", None, "sending", file("api/sending")));
    out.push(("proposals", None, "proposals", file("api/proposals")));
    out.push(("held", None, "held", file("api/held")));
    for (group, name, text) in facts_cases::BASES {
        out.push((group, None, name, fill(text)));
    }
    out.push(("changes", None, "changes", file("api/changes")));
    for (group, name, text) in changes_cases::BASES {
        out.push((group, None, name, fill(text)));
    }
    out.push(("window", None, "window", file("internal/window")));
    out.push(("allowed", None, "allowed", file("api/allowed")));
    out
}

/// The cases of the rules. A base is named as in [`bases`], with its group where two have the same name.
const CASES: &[Case] = &[
    // C3 3.1: the top of the policy
    (
        "policy",
        "policy-version-0",
        &[("policy_version = 3", "policy_version = 0")],
        Bad,
    ),
    (
        "policy",
        "max-validity-60",
        &[("max_validity = 3600", "max_validity = 60")],
        Good,
    ),
    (
        "policy",
        "max-validity-59",
        &[("max_validity = 3600", "max_validity = 59")],
        Bad,
    ),
    (
        "policy",
        "max-validity-86400",
        &[("max_validity = 3600", "max_validity = 86400")],
        Good,
    ),
    (
        "policy",
        "max-validity-86401",
        &[("max_validity = 3600", "max_validity = 86401")],
        Bad,
    ),
    (
        "policy",
        "memory-15",
        &[("memory_mb_per_app = 512", "memory_mb_per_app = 15")],
        Bad,
    ),
    (
        "policy",
        "memory-65536",
        &[("memory_mb_per_app = 512", "memory_mb_per_app = 65536")],
        Good,
    ),
    (
        "policy",
        "memory-65537",
        &[("memory_mb_per_app = 512", "memory_mb_per_app = 65537")],
        Bad,
    ),
    (
        "policy",
        "cpu-49",
        &[("cpu_millis_per_app = 2000", "cpu_millis_per_app = 49")],
        Bad,
    ),
    (
        "policy",
        "cpu-64000",
        &[("cpu_millis_per_app = 2000", "cpu_millis_per_app = 64000")],
        Good,
    ),
    (
        "policy",
        "cpu-64001",
        &[("cpu_millis_per_app = 2000", "cpu_millis_per_app = 64001")],
        Bad,
    ),
    (
        "policy",
        "apps-max-0",
        &[("apps_max = 40", "apps_max = 0")],
        Bad,
    ),
    (
        "policy",
        "apps-max-500",
        &[("apps_max = 40", "apps_max = 500")],
        Good,
    ),
    (
        "policy",
        "apps-max-501",
        &[("apps_max = 40", "apps_max = 501")],
        Bad,
    ),
    ("policy", "log-mb-0", &[("log_mb = 20", "log_mb = 0")], Bad),
    (
        "policy",
        "log-mb-1024",
        &[("log_mb = 20", "log_mb = 1024")],
        Good,
    ),
    (
        "policy",
        "log-mb-1025",
        &[("log_mb = 20", "log_mb = 1025")],
        Bad,
    ),
    (
        "policy",
        "ports-63",
        &[("app_ports_last = 21063", "app_ports_last = 21062")],
        Bad,
    ),
    (
        "policy",
        "ports-from-1024",
        &[("app_ports_first = 21000", "app_ports_first = 1024")],
        Good,
    ),
    (
        "policy",
        "ports-from-1023",
        &[("app_ports_first = 21000", "app_ports_first = 1023")],
        Bad,
    ),
    (
        "policy",
        "ports-first-alone",
        &[
            ("app_ports_first = 21000\n", "app_ports_first = 20936\n"),
            ("app_ports_last = 21063\n", ""),
        ],
        Good,
    ),
    (
        "policy",
        "ports-first-alone-too-high",
        &[
            ("app_ports_first = 21000\n", "app_ports_first = 20937\n"),
            ("app_ports_last = 21063\n", ""),
        ],
        Bad,
    ),
    (
        "policy",
        "ports-last-alone",
        &[
            ("app_ports_first = 21000\n", ""),
            ("app_ports_last = 21063\n", "app_ports_last = 20063\n"),
        ],
        Good,
    ),
    (
        "policy",
        "ports-last-alone-too-low",
        &[
            ("app_ports_first = 21000\n", ""),
            ("app_ports_last = 21063\n", "app_ports_last = 20062\n"),
        ],
        Bad,
    ),
    (
        "policy",
        "mirror-twice-for-one",
        &[(
            "mirror = ghcr.io mirror.example.com:5000",
            "mirror = docker.io mirror.example.com:5000",
        )],
        Bad,
    ),
    (
        "policy",
        "mirror-not-sorted",
        &[(
            "mirror = ghcr.io mirror.example.com:5000",
            "mirror = a.example.com mirror.example.com:5000",
        )],
        Bad,
    ),
    (
        "policy",
        "mirror-with-a-tag",
        &[("mirror.example.com/hub", "mirror.example.com/hub:1")],
        Bad,
    ),
    (
        "policy",
        "device-twice",
        &[("device = radio /dev/ttyUSB0", "device = clock /dev/ttyUSB0")],
        Bad,
    ),
    (
        "policy",
        "device-outside-dev",
        &[("radio /dev/ttyUSB0", "radio /srv/ttyUSB0")],
        Bad,
    ),
    (
        "policy",
        "device-a-disk",
        &[("radio /dev/ttyUSB0", "radio /dev/sda1")],
        Bad,
    ),
    (
        "policy",
        "device-a-disk-by-name",
        &[("radio /dev/ttyUSB0", "radio /dev/disk/by-id/usb-1")],
        Bad,
    ),
    (
        "policy",
        "device-a-disc",
        &[("radio /dev/ttyUSB0", "radio /dev/sr0")],
        Bad,
    ),
    (
        "policy",
        "device-memory",
        &[("radio /dev/ttyUSB0", "radio /dev/mem")],
        Bad,
    ),
    (
        "policy",
        "device-a-console",
        &[("radio /dev/ttyUSB0", "radio /dev/tty1")],
        Bad,
    ),
    (
        "policy",
        "device-the-console",
        &[("radio /dev/ttyUSB0", "radio /dev/tty")],
        Bad,
    ),
    (
        "policy",
        "device-a-keyboard",
        &[("radio /dev/ttyUSB0", "radio /dev/input/event0")],
        Bad,
    ),
    (
        "policy",
        "device-raw-usb",
        &[("radio /dev/ttyUSB0", "radio /dev/bus/usb/001/002")],
        Bad,
    ),
    (
        "policy",
        "device-raw-disk",
        &[("radio /dev/ttyUSB0", "radio /dev/sg3")],
        Bad,
    ),
    (
        "policy",
        "device-security-chip",
        &[("radio /dev/ttyUSB0", "radio /dev/tpmrm0")],
        Bad,
    ),
    (
        "policy",
        "device-graphics",
        &[("radio /dev/ttyUSB0", "radio /dev/dri/card0")],
        Good,
    ),
    (
        "policy",
        "devices-unknown",
        &[("graphics,serial", "graphics,sound")],
        Bad,
    ),
    (
        "policy",
        "devices-none",
        &[("graphics,serial", "none")],
        Good,
    ),
    (
        "policy",
        "card-15",
        &[("home_card = eth0", "home_card = enx0123456789ab")],
        Good,
    ),
    (
        "policy",
        "card-16",
        &[("home_card = eth0", "home_card = enx0123456789abc")],
        Bad,
    ),
    (
        "policy",
        "docker-none",
        &[("docker = lab", "docker = none")],
        Good,
    ),
    (
        "policy",
        "docker-an-unknown-environment",
        &[("docker = lab", "docker = labs")],
        Bad,
    ),
    (
        "policy",
        "environment-called-none",
        &[
            ("docker = lab", "docker = none"),
            ("[environment live]", "[environment none]"),
            ("environment = live", "environment = none"),
        ],
        Bad,
    ),
    (
        "policy",
        "config-yes",
        &[("power_config = no", "power_config = yes")],
        Bad,
    ),
    (
        "policy",
        "self-update-yes",
        &[("power_self_update = no", "power_self_update = yes")],
        Bad,
    ),
    (
        "policy",
        "docker-without-the-power",
        &[("power_server_docker = yes", "power_server_docker = no")],
        Bad,
    ),
    (
        "policy",
        "network-without-the-power",
        &[("server-docker,vpn", "server-docker,server-network,vpn")],
        Bad,
    ),
    (
        "policy",
        "network-with-the-power",
        &[
            ("server-docker,vpn", "server-docker,server-network,vpn"),
            ("power_server_network = no", "power_server_network = yes"),
        ],
        Good,
    ),
    (
        "policy",
        "version-1-key",
        &[(
            "power_software_keys = no\n",
            "power_software_keys = no\npower_shell = no\n",
        )],
        Bad,
    ),
    // C3 3.2: its sections
    (
        "policy",
        "signers-0",
        &[("signers = 8", "signers = 0")],
        Bad,
    ),
    (
        "policy",
        "signers-9",
        &[("signers = 8", "signers = 9")],
        Bad,
    ),
    (
        "policy",
        "clicks-lock",
        &[("clicks = none", "clicks = lock")],
        Bad,
    ),
    (
        "policy",
        "clicks-not-sorted",
        &[("clicks = none", "clicks = stop,start")],
        Bad,
    ),
    (
        "policy",
        "accesses-unknown",
        &[("accesses = none", "accesses = internet")],
        Bad,
    ),
    (
        "policy",
        "rights-all",
        &[("rights = none", "rights = all")],
        Bad,
    ),
    (
        "policy",
        "wait-31",
        &[("wait_days_min = 30", "wait_days_min = 31")],
        Bad,
    ),
    (
        "policy",
        "lend-a-home",
        &[("lend = none", "lend = /home/ana/photos")],
        Good,
    ),
    (
        "policy",
        "lend-all-homes",
        &[("lend = none", "lend = /home")],
        Bad,
    ),
    (
        "policy",
        "lend-root",
        &[("lend = none", "lend = /root")],
        Bad,
    ),
    (
        "policy",
        "lend-everything",
        &[("lend = none", "lend = /")],
        Bad,
    ),
    (
        "policy",
        "lend-etc",
        &[("lend = none", "lend = /etc/app")],
        Bad,
    ),
    (
        "policy",
        "lend-lib64",
        &[("lend = none", "lend = /lib64")],
        Bad,
    ),
    ("policy", "lend-var", &[("lend = none", "lend = /var")], Bad),
    (
        "policy",
        "lend-var-lib",
        &[("lend = none", "lend = /var/lib")],
        Bad,
    ),
    (
        "policy",
        "lend-var-www",
        &[("lend = none", "lend = /var/www")],
        Good,
    ),
    (
        "policy",
        "lend-docker",
        &[("lend = none", "lend = /var/lib/docker/volumes/x")],
        Bad,
    ),
    (
        "policy",
        "lend-containers",
        &[("lend = none", "lend = /var/lib/containers")],
        Bad,
    ),
    (
        "policy",
        "lend-starwalk",
        &[("lend = none", "lend = /var/lib/starwalk-node")],
        Bad,
    ),
    (
        "policy",
        "lend-snap",
        &[("lend = none", "lend = /var/snap")],
        Bad,
    ),
    (
        "policy",
        "lend-var-run",
        &[("lend = none", "lend = /var/run/user")],
        Bad,
    ),
    (
        "policy",
        "lend-a-name-that-starts-alike",
        &[("lend = none", "lend = /etcetera,/runs,/usr2")],
        Good,
    ),
    (
        "policy",
        "lend-with-a-space",
        &[("lend = none", "lend = /srv/my photos")],
        Bad,
    ),
    (
        "policy",
        "app-in-an-unknown-environment",
        &[("environment = live", "environment = lives")],
        Bad,
    ),
    (
        "policy",
        "signer-key-twice",
        &[("apps = *", "key_2 = <hw>\napps = *")],
        Bad,
    ),
    (
        "policy",
        "signer-key-skipped",
        &[
            ("key_1 = <hw>\napps", "key_1 = <hw>\nkey_3 = <sw>\napps"),
            ("power_software_keys = no", "power_software_keys = yes"),
        ],
        Bad,
    ),
    (
        "policy",
        "signer-chip-key",
        &[("apps = *", "key_2 = <chip>\napps = *")],
        Good,
    ),
    (
        "policy",
        "signer-software-key",
        &[("apps = *", "key_2 = <sw>\napps = *")],
        Bad,
    ),
    (
        "policy",
        "signer-software-key-allowed",
        &[
            ("apps = *", "key_2 = <sw>\napps = *"),
            ("power_software_keys = no", "power_software_keys = yes"),
        ],
        Good,
    ),
    (
        "policy",
        "signer-action-unknown",
        &[("deploy,remove", "deploy,update")],
        Bad,
    ),
    (
        "policy",
        "version-1",
        &[("version = 2", "version = 1")],
        Bad,
    ),
    (
        "policy",
        "version-3",
        &[("version = 2", "version = 3")],
        Bad,
    ),
    // C2 9: the click
    (
        "click click",
        "start",
        &[("verb = update", "verb = start")],
        Good,
    ),
    (
        "click click",
        "backup",
        &[("verb = update", "verb = backup")],
        Good,
    ),
    (
        "click click",
        "self-off",
        &[("verb = update", "verb = self-off")],
        Good,
    ),
    (
        "click click",
        "lock-an-app",
        &[("verb = update", "verb = lock")],
        Bad,
    ),
    (
        "click click",
        "lock",
        &[("verb = update\napp = photos", "verb = lock")],
        Good,
    ),
    (
        "click click",
        "unlock",
        &[("verb = update\napp = photos", "verb = unlock")],
        Bad,
    ),
    (
        "click click",
        "deploy",
        &[("verb = update", "verb = deploy")],
        Bad,
    ),
    (
        "click click",
        "remove",
        &[("verb = update", "verb = remove")],
        Bad,
    ),
    (
        "click click",
        "stop-nothing",
        &[("verb = update\napp = photos", "verb = stop")],
        Bad,
    ),
    (
        "click click",
        "stop-docker",
        &[("verb = update\napp = photos", "verb = stop\ndocker = {a}")],
        Good,
    ),
    (
        "click click",
        "update-docker",
        &[("app = photos", "docker = {a}")],
        Bad,
    ),
    (
        "click click",
        "self-off-docker",
        &[(
            "verb = update\napp = photos",
            "verb = self-off\ndocker = {a}",
        )],
        Bad,
    ),
    (
        "click click",
        "both",
        &[(
            "verb = update\napp = photos",
            "verb = stop\napp = photos\ndocker = {a}",
        )],
        Bad,
    ),
    (
        "click click",
        "with-an-image",
        &[("by = admin-lead", "by = admin-lead\nimage = x")],
        Bad,
    ),
    // C10 3.4: what the window says about itself
    (
        "window window",
        "with-a-link",
        &[("release = 0.2.0", "link = x\nrelease = 0.2.0")],
        Bad,
    ),
    // C8 3.1: whose images a person allowed before
    (
        "allowed allowed",
        "with-a-whole-image",
        &[("photos", "photos/server")],
        Bad,
    ),
    (
        "allowed allowed",
        "in-another-order",
        &[("docker.io", "zz.example.com")],
        Bad,
    ),
    // C8 5: what sw asks for, and what it hears
    (
        "session session-link",
        "about-new-app",
        &[("deploy app-1 photos", "deploy app-1")],
        Good,
    ),
    (
        "session session-link",
        "about-unlock",
        &[("deploy app-1 photos", "unlock app-1")],
        Good,
    ),
    (
        "session session-link",
        "about-move-back",
        &[("deploy app-1 photos", "move-back app-1 photos")],
        Good,
    ),
    (
        "session session-link",
        "about-move",
        &[(
            "deploy app-1 photos",
            "deploy app-1 abababababababababababababababababababababababababababababababab",
        )],
        Good,
    ),
    (
        "session session-link",
        "about-stop-docker",
        &[(
            "deploy app-1 photos",
            "stop app-1 abababababababababababababababababababababababababababababababab",
        )],
        Good,
    ),
    (
        "session session-link",
        "about-approve",
        &[("deploy app-1 photos", "approve 7k2f9qxm4a8b6c3d5e1g0h2j4n")],
        Good,
    ),
    (
        "session session-link",
        "about-change",
        &[("deploy app-1 photos", "change app-1 photos")],
        Good,
    ),
    (
        "session session-link",
        "about-start-nothing",
        &[("deploy app-1 photos", "start app-1")],
        Bad,
    ),
    (
        "session session-link",
        "about-unlock-an-app",
        &[("deploy app-1 photos", "unlock app-1 photos")],
        Bad,
    ),
    (
        "session session-link",
        "about-lock",
        &[("deploy app-1 photos", "lock app-1")],
        Bad,
    ),
    (
        "session session-link",
        "about-self-off",
        &[("deploy app-1 photos", "self-off app-1 photos")],
        Bad,
    ),
    (
        "session session-link",
        "about-remove-docker",
        &[(
            "deploy app-1 photos",
            "remove app-1 abababababababababababababababababababababababababababababababab",
        )],
        Bad,
    ),
    (
        "session session-link",
        "about-approve-a-name",
        &[("deploy app-1 photos", "approve photos")],
        Bad,
    ),
    (
        "session session-link",
        "about-approve-and-more",
        &[(
            "deploy app-1 photos",
            "approve 7k2f9qxm4a8b6c3d5e1g0h2j4n photos",
        )],
        Bad,
    ),
    (
        "session session-link",
        "about-change-nothing",
        &[("deploy app-1 photos", "change app-1")],
        Bad,
    ),
    (
        "session session-link",
        "about-change-docker",
        &[(
            "deploy app-1 photos",
            "change app-1 abababababababababababababababababababababababababababababababab",
        )],
        Bad,
    ),
    (
        "session session-link",
        "about-a-word-alone",
        &[("deploy app-1 photos", "deploy")],
        Bad,
    ),
    (
        "session session-link",
        "about-two-spaces",
        &[("deploy app-1 photos", "deploy app-1  photos")],
        Bad,
    ),
    (
        "session session-link",
        "about-one-part-more",
        &[("deploy app-1 photos", "deploy app-1 photos web")],
        Bad,
    ),
    (
        "session session-link",
        "about-no-action",
        &[("deploy app-1 photos", "build app-1 photos")],
        Bad,
    ),
    (
        "session session",
        "version-1",
        &[("version = 2", "version = 1")],
        Bad,
    ),
    (
        "session session",
        "without-a-token",
        &[("token = 2m9x4k7c1v8b3n6q0r5s9t2w4y\n", "")],
        Bad,
    ),
    (
        "open open",
        "a-token-in-place",
        &[("code = ", "token = ")],
        Bad,
    ),
    ("open open", "short", &[("4c7n0w3z", "4c7n0w3")], Bad),
    // C8 5: how approvals are sent, and what waits
    (
        "sending sending",
        "one",
        &[(
            "approvals = 2\nfiles = yes\nlist = yes\n",
            "approvals = 1\n",
        )],
        Good,
    ),
    (
        "sending sending",
        "one-with-a-list",
        &[("approvals = 2\n", "approvals = 1\n")],
        Bad,
    ),
    (
        "sending sending",
        "two-without-a-list",
        &[("list = yes\n", "")],
        Bad,
    ),
    (
        "sending sending",
        "none",
        &[("approvals = 2\n", "approvals = 0\n")],
        Bad,
    ),
    (
        "sending sending",
        "24",
        &[("approvals = 2\n", "approvals = 24\n")],
        Good,
    ),
    (
        "sending sending",
        "25",
        &[("approvals = 2\n", "approvals = 25\n")],
        Bad,
    ),
    (
        "sending sending",
        "only-two",
        &[("files = yes\nlist = yes\nsignature = yes\n", "list = yes\n")],
        Good,
    ),
    (
        "sending sending",
        "files-no",
        &[("files = yes\n", "files = no\n")],
        Bad,
    ),
    (
        "sending sending",
        "signature-no",
        &[("signature = yes\n", "signature = no\n")],
        Bad,
    ),
    (
        "sending sending",
        "a-draft-of-two",
        &[("signature = yes\n", "signature = yes\ndraft = yes\n")],
        Bad,
    ),
    (
        "sending sending",
        "changes-of-two",
        &[("signature = yes\n", "signature = yes\nchanges = <a>\n")],
        Bad,
    ),
    (
        "sending sending",
        "one-with-everything",
        &[(
            "approvals = 2\nfiles = yes\nlist = yes\nsignature = yes\n",
            "approvals = 1\nfiles = yes\nsignature = yes\ndraft = yes\nchanges = <a>\n",
        )],
        Good,
    ),
    (
        "sending sending",
        "changes-before-the-draft",
        &[(
            "approvals = 2\nfiles = yes\nlist = yes\nsignature = yes\n",
            "approvals = 1\nchanges = <a>\ndraft = yes\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "app-backup",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = backup\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-move-back",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = move-back\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-remove",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = remove\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-restart",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = restart\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-restore",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = restore\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-start",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = start\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-stop",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = stop\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-undo",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = undo\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-update",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = update\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "app-unlock",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = unlock\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "app-lock",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = lock\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "app-self-off",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = self-off\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "app-no-word",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\nenvironment = production\naction = build\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "docker-restart",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "docker = {a}\nenvironment = production\naction = restart\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "docker-start",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "docker = {a}\nenvironment = production\naction = start\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "docker-stop",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "docker = {a}\nenvironment = production\naction = stop\n",
        )],
        Good,
    ),
    (
        "proposals proposals",
        "docker-deploy",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "docker = {a}\nenvironment = production\naction = deploy\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "docker-remove",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "docker = {a}\nenvironment = production\naction = remove\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "docker-unlock",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "docker = {a}\nenvironment = production\naction = unlock\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "app-and-docker",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\ndocker = {a}\nenvironment = production\naction = start\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "app-without-environment",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "app = web\naction = deploy\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "docker-without-environment",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "docker = {a}\naction = start\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "environment-alone",
        &[(
            "app = web\nenvironment = production\naction = deploy\n",
            "environment = production\naction = deploy\n",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "unlock-with-environment",
        &[(
            "node = app-2\naction = unlock",
            "node = app-2\nenvironment = production\naction = unlock",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "server-deploy",
        &[(
            "node = app-2\naction = unlock",
            "node = app-2\naction = deploy",
        )],
        Bad,
    ),
    (
        "proposals proposals",
        "version-1",
        &[("version = 2\n", "version = 1\n")],
        Bad,
    ),
    (
        "held held",
        "nobody-signed",
        &[("list_signatures = 1", "list_signatures = 0")],
        Good,
    ),
    (
        "held held",
        "eight",
        &[(
            "signatures = 0\nlist_signatures = 1",
            "signatures = 3\nlist_signatures = 5",
        )],
        Good,
    ),
    (
        "held held",
        "nine",
        &[(
            "signatures = 0\nlist_signatures = 1",
            "signatures = 4\nlist_signatures = 5",
        )],
        Bad,
    ),
    (
        "held held",
        "list-without-its-number",
        &[("list_signatures = 1\n", "")],
        Bad,
    ),
    (
        "held held",
        "bundle",
        &[("kind = intent", "kind = bundle")],
        Bad,
    ),
    ("held held", "files-0", &[("files = 10", "files = 0")], Bad),
    (
        "ask ask",
        "update",
        &[("verb = stop", "verb = update")],
        Good,
    ),
    (
        "ask ask",
        "lock",
        &[("verb = stop\napp = photos", "verb = lock")],
        Good,
    ),
    (
        "ask ask",
        "lock-an-app",
        &[("verb = stop", "verb = lock")],
        Bad,
    ),
    (
        "ask ask",
        "unlock",
        &[("verb = stop\napp = photos", "verb = unlock")],
        Bad,
    ),
    (
        "ask ask",
        "deploy",
        &[("verb = stop", "verb = deploy")],
        Bad,
    ),
    ("ask ask", "stop-nothing", &[("app = photos\n", "")], Bad),
    (
        "ask ask",
        "stop-docker",
        &[("app = photos", "docker = {a}")],
        Good,
    ),
    (
        "ask ask",
        "undo-docker",
        &[("verb = stop\napp = photos", "verb = undo\ndocker = {a}")],
        Bad,
    ),
    (
        "ask ask",
        "both",
        &[("app = photos", "app = photos\ndocker = {a}")],
        Bad,
    ),
    (
        "ask ask",
        "with-a-person",
        &[("app = photos", "app = photos\nby = admin-lead")],
        Bad,
    ),
    (
        "answer answer",
        "refused",
        &[("status = received", "status = refused\ncode = locked")],
        Good,
    ),
    (
        "answer answer",
        "busy",
        &[("status = received", "status = refused\ncode = busy")],
        Good,
    ),
    (
        "answer answer",
        "refused-without-a-code",
        &[("status = received", "status = refused")],
        Bad,
    ),
    (
        "answer answer",
        "received-with-a-code",
        &[("status = received", "status = received\ncode = locked")],
        Bad,
    ),
    (
        "answer answer",
        "internal",
        &[("status = received", "status = refused\ncode = internal")],
        Bad,
    ),
    (
        "answer answer",
        "duplicate",
        &[("status = received", "status = duplicate")],
        Bad,
    ),
    // C5 5: work and its answer
    (
        "work",
        "no-list",
        &[("list = <b>\n", ""), ("list_signatures = 1\n", "")],
        Good,
    ),
    (
        "work",
        "list-without-signatures",
        &[("list_signatures = 1\n", "")],
        Bad,
    ),
    (
        "work",
        "list-signatures-without-list",
        &[("list = <b>\n", "")],
        Bad,
    ),
    (
        "work",
        "nine-signatures",
        &[("signatures = 7\n", "signatures = 8\n")],
        Bad,
    ),
    (
        "work",
        "all-over-the-list",
        &[(
            "signatures = 7\nlist_signatures = 1",
            "signatures = 0\nlist_signatures = 8",
        )],
        Good,
    ),
    (
        "work",
        "nobody-signed",
        &[
            ("signatures = 7\nlist_signatures = 1\n", "signatures = 0\n"),
            ("list = <b>\n", ""),
        ],
        Bad,
    ),
    ("work", "files-0", &[("files = 524288", "files = 0")], Bad),
    (
        "work",
        "files-over",
        &[("files = 524288", "files = 524289")],
        Bad,
    ),
    (
        "work",
        "bundle",
        &[
            ("kind = intent", "kind = bundle"),
            ("files = 524288\nlist = <b>\n", ""),
            ("list_signatures = 1\n", ""),
        ],
        Good,
    ),
    (
        "work",
        "bundle-with-files",
        &[
            ("kind = intent", "kind = bundle"),
            ("list = <b>\n", ""),
            ("list_signatures = 1\n", ""),
        ],
        Bad,
    ),
    (
        "work",
        "bundle-with-a-list",
        &[("kind = intent", "kind = bundle"), ("files = 524288\n", "")],
        Bad,
    ),
    (
        "workack",
        "received",
        &[("status = refused\ncode = locked", "status = received")],
        Good,
    ),
    (
        "workack",
        "duplicate",
        &[("status = refused\ncode = locked", "status = duplicate")],
        Good,
    ),
    (
        "workack",
        "refused-without-a-code",
        &[("\ncode = locked", "")],
        Bad,
    ),
    (
        "workack",
        "received-with-a-code",
        &[("status = refused", "status = received")],
        Bad,
    ),
    (
        "workack",
        "code-internal",
        &[("code = locked", "code = internal")],
        Good,
    ),
    (
        "workack",
        "code-copies-full",
        &[("code = locked", "code = copies_full")],
        Good,
    ),
    (
        "workack",
        "code-of-a-receipt",
        &[("code = locked", "code = old_generation")],
        Bad,
    ),
    // C5 5: what Horizon asks for
    (
        "read-logs",
        "all-containers",
        &[("container = server\n", "")],
        Good,
    ),
    (
        "read-logs",
        "container-alone",
        &[("app = photos\n", "")],
        Bad,
    ),
    (
        "read-logs",
        "nothing-more",
        &[(
            "container = server\nlines = 1000\nsince = 1798999400\nbefore = 1799006001.250 2\nfind = Timeout after 5 s\nmark = error\nmark = panic\nmarked = yes\nslots = 96\n",
            "",
        )],
        Good,
    ),
    (
        "read-logs",
        "lines-0",
        &[("lines = 1000", "lines = 0")],
        Bad,
    ),
    (
        "read-logs",
        "lines-1001",
        &[("lines = 1000", "lines = 1001")],
        Bad,
    ),
    ("read-logs", "slots-0", &[("slots = 96", "slots = 0")], Bad),
    (
        "read-logs",
        "slots-97",
        &[("slots = 96", "slots = 97")],
        Bad,
    ),
    (
        "read-logs",
        "slots-without-a-mark",
        &[("mark = error\nmark = panic\nmarked = yes\n", "")],
        Good,
    ),
    (
        "read-logs",
        "marked-without-a-mark",
        &[("mark = error\nmark = panic\n", "")],
        Bad,
    ),
    (
        "read-logs",
        "marked-no",
        &[("marked = yes", "marked = no")],
        Bad,
    ),
    (
        "read-logs",
        "marks-not-sorted",
        &[("mark = error\nmark = panic", "mark = panic\nmark = error")],
        Bad,
    ),
    (
        "read-logs",
        "marks-8",
        &[(
            "mark = error\nmark = panic",
            "mark = a\nmark = b\nmark = c\nmark = d\nmark = e\nmark = f\nmark = g\nmark = h",
        )],
        Good,
    ),
    (
        "read-logs",
        "marks-9",
        &[(
            "mark = error\nmark = panic",
            "mark = a\nmark = b\nmark = c\nmark = d\nmark = e\nmark = f\nmark = g\nmark = h\nmark = i",
        )],
        Large,
    ),
    (
        "read-logs",
        "before-without-a-count",
        &[("before = 1799006001.250 2", "before = 1799006001.250")],
        Bad,
    ),
    (
        "read-logs",
        "before-a-time",
        &[("before = 1799006001.250 2", "before = 1799006001 2")],
        Bad,
    ),
    (
        "read-logs",
        "failed-beside-lines",
        &[("slots = 96\n", "slots = 96\nfailed = yes\n")],
        Bad,
    ),
    (
        "read-logs",
        "failed",
        &[(
            "lines = 1000\nsince = 1798999400\nbefore = 1799006001.250 2\nfind = Timeout after 5 s\nmark = error\nmark = panic\nmarked = yes\nslots = 96\n",
            "failed = yes\n",
        )],
        Good,
    ),
    (
        "read-logs",
        "of-docker",
        &[
            ("app = photos\ncontainer = server\n", "docker = {a}\n"),
            (
                "find = Timeout after 5 s\nmark = error\nmark = panic\nmarked = yes\nslots = 96\n",
                "",
            ),
        ],
        Good,
    ),
    (
        "read-logs",
        "of-docker-with-find",
        &[
            ("app = photos\ncontainer = server\n", "docker = {a}\n"),
            ("mark = error\nmark = panic\nmarked = yes\nslots = 96\n", ""),
        ],
        Bad,
    ),
    (
        "read-logs",
        "of-docker-with-slots",
        &[
            ("app = photos\ncontainer = server\n", "docker = {a}\n"),
            (
                "find = Timeout after 5 s\nmark = error\nmark = panic\nmarked = yes\n",
                "",
            ),
        ],
        Bad,
    ),
    (
        "read-logs",
        "of-an-app-and-docker",
        &[("container = server\n", "docker = {a}\n")],
        Bad,
    ),
    (
        "read-docker",
        "logs-of-two",
        &[("kind = docker", "kind = logs")],
        Bad,
    ),
    (
        "read-docker",
        "not-sorted",
        &[("docker = {a}\ndocker = {b}", "docker = {b}\ndocker = {a}")],
        Bad,
    ),
    (
        "read-docker",
        "none",
        &[("docker = {a}\ndocker = {b}\n", "")],
        Bad,
    ),
    (
        "read-docker",
        "with-an-app",
        &[("docker = {a}\n", "app = photos\ndocker = {a}\n")],
        Bad,
    ),
    (
        "read-report",
        "with-an-app",
        &[("kind = report\n", "kind = report\napp = photos\n")],
        Bad,
    ),
    (
        "read-writes",
        "with-a-container",
        &[("app = photos\n", "app = photos\ncontainer = server\n")],
        Bad,
    ),
    (
        "read-image",
        "without-a-tag",
        &[("tag = 16-alpine\n", "")],
        Bad,
    ),
    (
        "read-image",
        "with-lines",
        &[("tag = 16-alpine\n", "tag = 16-alpine\nlines = 5\n")],
        Bad,
    ),
    // C6 5: the receipt
    (
        "receipt-2 click",
        "by-in-an-intent",
        &[("kind = click", "kind = intent")],
        Bad,
    ),
    (
        "receipt-2 click",
        "self",
        &[
            ("kind = click", "kind = self"),
            ("ref = 7a4c2e9g1j5m8p3r6t0v4x7z2b\n", ""),
            ("by = admin-lead\n", ""),
        ],
        Good,
    ),
    (
        "receipt-2 click",
        "self-with-a-ref",
        &[("kind = click", "kind = self"), ("by = admin-lead\n", "")],
        Bad,
    ),
    (
        "receipt-2 click",
        "with-a-generation",
        &[("app = photos\n", "app = photos\ngeneration = 4\n")],
        Bad,
    ),
    (
        "receipt-2 click",
        "an-action-that-is-no-verb",
        &[("action = update", "action = deploy")],
        Bad,
    ),
    (
        "receipt-2 click",
        "missing-mb",
        &[
            (
                "result = applied\ncode = ok",
                "result = failed\ncode = no_space",
            ),
            ("image = database", "missing_mb = 40\nimage = database"),
        ],
        Good,
    ),
    (
        "receipt-2 click",
        "missing-mb-with-another-code",
        &[("image = database", "missing_mb = 40\nimage = database")],
        Bad,
    ),
    (
        "receipt-2 click",
        "image-twice",
        &[("image = server", "image = database")],
        Bad,
    ),
    (
        "receipt-2 click",
        "code-of-a-version-1-outcome",
        &[("code = ok", "code = health_failed")],
        Good,
    ),
    (
        "receipt-2 click",
        "code-registry-limit",
        &[("code = ok", "code = registry_limit")],
        Good,
    ),
    (
        "receipt-2 click",
        "code-unknown",
        &[("code = ok", "code = fine")],
        Bad,
    ),
    (
        "receipt-2 click",
        "rseq-0",
        &[("rseq = 18", "rseq = 0")],
        Bad,
    ),
    (
        "receipt-2 signed",
        "docker-and-app",
        &[("app = photos\n", "app = photos\ndocker = {a}\n")],
        Bad,
    ),
    (
        "receipt-2 signed",
        "generation-without-an-app",
        &[("app = photos\n", "")],
        Bad,
    ),
    (
        "receipt-2 signed",
        "action-lock",
        &[("action = deploy", "action = lock")],
        Good,
    ),
    (
        "receipt-2 signed",
        "action-unknown",
        &[("action = deploy", "action = shell")],
        Bad,
    ),
    (
        "receipt-2 signed",
        "bundle",
        &[
            ("kind = intent", "kind = bundle"),
            ("ref = 5q2w8r4t6y1p9a3s7d0f5g2h4j\n", ""),
            ("generation = 4\n", ""),
        ],
        Good,
    ),
    (
        "receipt-2 signed",
        "local-with-signatures",
        &[
            ("kind = intent", "kind = local"),
            ("ref = 5q2w8r4t6y1p9a3s7d0f5g2h4j\n", ""),
            ("generation = 4\n", ""),
        ],
        Bad,
    ),
    (
        "receipt-2 signed",
        "signature-3-after-1",
        &[("[signature 2]", "[signature 3]")],
        Bad,
    ),
    (
        "receipt-2 signed",
        "signature-verified",
        &[("result = counted", "result = verified")],
        Good,
    ),
    (
        "receipt-2 signed",
        "signature-not-in-list",
        &[("result = counted", "result = not_in_list")],
        Good,
    ),
    (
        "receipt-2 signed",
        "signature-ok",
        &[("result = counted", "result = ok")],
        Bad,
    ),
    (
        "receipt-2 docker",
        "with-an-app",
        &[("docker = {a}", "app = photos\ndocker = {a}")],
        Bad,
    ),
    // C6 6: the report
    ("report", "seq-0", &[("seq = 30112", "seq = 0")], Bad),
    ("report", "cores-0", &[("cores = 8", "cores = 0")], Bad),
    (
        "report",
        "percent-101",
        &[("disk_percent = 22", "disk_percent = 101")],
        Bad,
    ),
    (
        "report",
        "can-unknown",
        &[("can = home,lend,lock", "can = home,shell")],
        Bad,
    ),
    (
        "report",
        "registry-twice",
        &[("registry = ghcr.io timeout", "registry = docker.io timeout")],
        Bad,
    ),
    (
        "report",
        "registry-another-code",
        &[("registry = ghcr.io timeout", "registry = ghcr.io busy")],
        Bad,
    ),
    ("report", "cut-no", &[("cut = yes", "cut = no")], Bad),
    (
        "report",
        "docker-not-shown",
        &[("docker = shown", "docker = found")],
        Bad,
    ),
    (
        "report",
        "docker-unknown",
        &[("docker = shown", "docker = yes")],
        Bad,
    ),
    (
        "report",
        "docker-1-and-3",
        &[("[docker 2]", "[docker 3]")],
        Bad,
    ),
    (
        "report",
        "docker-0-and-1",
        &[("[docker 2]", "[docker 1]"), ("[docker 1]", "[docker 0]")],
        Bad,
    ),
    (
        "report",
        "docker-id-twice",
        &[("id = {b}", "id = {a}")],
        Bad,
    ),
    (
        "report",
        "docker-name-with-a-line-first",
        &[("name = Jenkins", "name = _jenkins")],
        Bad,
    ),
    (
        "report",
        "docker-port-both",
        &[("port = 50000/udp local", "port = 8080 local")],
        Bad,
    ),
    (
        "report",
        "docker-port-closed",
        &[("port = 8080 open", "port = 8080 closed")],
        Bad,
    ),
    (
        "report",
        "step-without-an-action",
        &[("action = update\n", "")],
        Bad,
    ),
    (
        "report",
        "step-mb-without-a-step",
        &[("step = fetch\n", "")],
        Bad,
    ),
    (
        "report",
        "step-mb-copy",
        &[("step = fetch", "step = copy")],
        Good,
    ),
    (
        "report",
        "step-mb-start",
        &[("step = fetch", "step = start")],
        Bad,
    ),
    (
        "report",
        "step-start",
        &[("step = fetch\nstep_mb = 12 940", "step = start")],
        Good,
    ),
    (
        "report",
        "step-mb-all",
        &[("step_mb = 12 940", "step_mb = 940 940")],
        Good,
    ),
    (
        "report",
        "step-mb-more-than-all",
        &[("step_mb = 12 940", "step_mb = 941 940")],
        Bad,
    ),
    (
        "report",
        "action-alone",
        &[("step = fetch\nstep_mb = 12 940\n", "")],
        Good,
    ),
    (
        "report",
        "wait-31",
        &[("wait_days = 3", "wait_days = 31")],
        Bad,
    ),
    (
        "report",
        "updates-unknown",
        &[("updates = self", "updates = never")],
        Bad,
    ),
    ("report", "form-3", &[("form = 2", "form = 3")], Bad),
    (
        "report",
        "form-2-without-an-approval",
        &[("approval = <b>\n", "")],
        Good,
    ),
    (
        "report",
        "form-1-with-an-approval",
        &[("form = 1", "form = 1\napproval = <a>")],
        Bad,
    ),
    (
        "report",
        "form-1-does-not-fit",
        &[("form = 1\nfits = yes", "form = 1\nfits = no")],
        Bad,
    ),
    (
        "report",
        "form-1-with-a-tag",
        &[("registry.example.com/shop -", "registry.example.com/shop 1")],
        Bad,
    ),
    (
        "report",
        "form-1-with-another-name",
        &[("container = shop", "container = shop2")],
        Bad,
    ),
    (
        "report",
        "container-twice",
        &[("container = server", "container = database")],
        Bad,
    ),
    (
        "report",
        "container-another-state",
        &[("database running", "database healthy")],
        Bad,
    ),
    (
        "report",
        "port-of-the-server-twice",
        &[("server 3001/udp 20002", "server 3001/udp 20001")],
        Bad,
    ),
    (
        "report",
        "port-inside-twice",
        &[("server 3001/udp 20002", "server 3001 20002")],
        Bad,
    ),
    (
        "report",
        "ready-twice",
        &[(
            "waiting = database",
            "ready = server 2.5.2 <a> 1798900000\nwaiting = database",
        )],
        Bad,
    ),
    (
        "report",
        "wants-more-two-versions",
        &[(
            "next = database",
            "wants_more = server 2.6.1\nnext = database",
        )],
        Good,
    ),
    (
        "report",
        "next-is-a-tag",
        &[("17.*-alpine 17.5-alpine", "17.5-alpine 17.*-alpine")],
        Bad,
    ),
    (
        "report",
        "data-twice",
        &[("data = thumbs", "data = library")],
        Bad,
    ),
    (
        "report",
        "copy-twice-at-one-time",
        &[("copy = 1799006412", "copy = 1798106412")],
        Bad,
    ),
    (
        "report",
        "copy-why",
        &[("1799006412 update", "1799006412 manual")],
        Bad,
    ),
    // C6 7.1: the header of a log
    (
        "logs",
        "lines-1001",
        &[("lines = 1000", "lines = 1001")],
        Bad,
    ),
    ("logs", "bytes-0", &[("bytes = 131072", "bytes = 0")], Bad),
    (
        "logs",
        "bytes-over",
        &[("bytes = 131072", "bytes = 131073")],
        Bad,
    ),
    (
        "logs",
        "next-without-truncated",
        &[("truncated = yes", "truncated = no")],
        Bad,
    ),
    (
        "logs",
        "truncated-without-next",
        &[("next = 1799006001.250 2\n", "")],
        Bad,
    ),
    (
        "logs",
        "more-marked-than-lines",
        &[("slot = 9 9", "slot = 9 10")],
        Bad,
    ),
    (
        "logs",
        "counted-without-slots",
        &[("slot = 0 0\nslot = 340 12\nslot = 340 12\nslot = 9 9\n", "")],
        Bad,
    ),
    (
        "logs",
        "failed-with-slots",
        &[
            ("failed = no", "failed = yes"),
            ("counted = 1799000000.000\n", ""),
        ],
        Bad,
    ),
    (
        "logs",
        "failed",
        &[
            ("failed = no", "failed = yes"),
            (
                "counted = 1799000000.000\nslot = 0 0\nslot = 340 12\nslot = 340 12\nslot = 9 9\n",
                "",
            ),
        ],
        Good,
    ),
    (
        "logs",
        "of-nothing",
        &[("app = photos\ncontainer = server\n", "")],
        Bad,
    ),
    (
        "logs",
        "of-both",
        &[("container = server\n", "docker = {a}\n")],
        Bad,
    ),
    (
        "logs-docker",
        "failed",
        &[("failed = no", "failed = yes")],
        Bad,
    ),
    (
        "logs-docker",
        "with-slots",
        &[("body =", "slot = 0 0\nbody =")],
        Bad,
    ),
    (
        "logs-docker",
        "with-a-container",
        &[("docker = {a}", "container = server\ndocker = {a}")],
        Bad,
    ),
    // C10 4.3: the call
    (
        "hcall-2 decide",
        "nobody-signed",
        &[("signatures = 7", "signatures = 8")],
        Bad,
    ),
    (
        "hcall-2 decide",
        "bundle",
        &[(
            "kind = intent\nfiles = 524288\nlist = <b>\nsignatures = 7\nlist_signatures = 1",
            "kind = bundle\nsignatures = 3",
        )],
        Good,
    ),
    (
        "hcall-2 decide",
        "bundle-with-files",
        &[(
            "kind = intent\nfiles = 524288\nlist = <b>\nsignatures = 7\nlist_signatures = 1",
            "kind = bundle\nfiles = 9\nsignatures = 3",
        )],
        Bad,
    ),
    (
        "hcall-2 logs",
        "without-an-id",
        &[("id = 3q8d5n1w7r2t4y6b9c0e2f4g6h\n", "")],
        Bad,
    ),
    (
        "hcall-2 logs",
        "of-docker",
        &[
            ("app = photos\ncontainer = server\n", "docker = {a}\n"),
            (
                "find = Timeout after 5 s\nmark = error\nmark = panic\nmarked = yes\nslots = 96\n",
                "",
            ),
        ],
        Good,
    ),
    (
        "hcall-2 logs",
        "of-docker-failed",
        &[
            ("app = photos\ncontainer = server\n", "docker = {a}\n"),
            (
                "lines = 1000\nsince = 1798999400\nbefore = 1799006001.250 2\nfind = Timeout after 5 s\nmark = error\nmark = panic\nmarked = yes\nslots = 96\n",
                "failed = yes\n",
            ),
        ],
        Bad,
    ),
    (
        "hcall-2 logs",
        "two-of-docker",
        &[
            (
                "app = photos\ncontainer = server\n",
                "docker = {a}\ndocker = {b}\n",
            ),
            (
                "find = Timeout after 5 s\nmark = error\nmark = panic\nmarked = yes\nslots = 96\n",
                "",
            ),
        ],
        Bad,
    ),
    (
        "hcall-2 logs",
        "marked-without-a-mark",
        &[("mark = error\nmark = panic\n", "")],
        Bad,
    ),
    (
        "hcall-2 act",
        "docker",
        &[("app = photos", "docker = {a}")],
        Good,
    ),
    (
        "hcall-2 act",
        "both",
        &[("app = photos", "app = photos\ndocker = {a}")],
        Bad,
    ),
    ("hcall-2 act", "nothing", &[("app = photos\n", "")], Bad),
    (
        "hcall-2 act",
        "lock",
        &[("verb = restart\napp = photos", "verb = lock")],
        Good,
    ),
    (
        "hcall-2 act",
        "unlock",
        &[("verb = restart\napp = photos", "verb = unlock")],
        Good,
    ),
    (
        "hcall-2 act",
        "lock-an-app",
        &[("verb = restart", "verb = lock")],
        Bad,
    ),
    (
        "hcall-2 act",
        "deploy",
        &[("verb = restart", "verb = deploy")],
        Bad,
    ),
    (
        "hcall-2 enrol-begin",
        "without-replace",
        &[("replace = yes\n", "")],
        Good,
    ),
    (
        "hcall-2-answer reload",
        "nothing-wrong",
        &[("invalid = Line 4: this value is not known\n", "")],
        Good,
    ),
    // C10 6.1: what a server keeps
    (
        "nodestate",
        "bundle-version-alone",
        &[("bundle_digest = <a>\n", "")],
        Bad,
    ),
    (
        "nodestate",
        "bundle-digest-alone",
        &[("bundle_version = 3\n", "")],
        Bad,
    ),
    (
        "nodestate",
        "no-bundle",
        &[("bundle_version = 3\nbundle_digest = <a>\n", "")],
        Good,
    ),
    (
        "nodestate",
        "used-twice",
        &[(
            "used = 7a4c2e9g1j5m8p3r6t0v4x7z2b 1799006520",
            "used = 3q8d5n1w7r2t4y6b9c0e2f4g6h 1799006521",
        )],
        Bad,
    ),
    (
        "nodestate",
        "used-not-sorted",
        &[(
            "used = 7a4c2e9g1j5m8p3r6t0v4x7z2b",
            "used = 2a4c2e9g1j5m8p3r6t0v4x7z2b",
        )],
        Bad,
    ),
    (
        "nodestate",
        "clicks-without-a-number",
        &[("clicks = 20821 14", "clicks = 20821")],
        Bad,
    ),
    (
        "nodestate",
        "an-app",
        &[(
            "1799006520\n",
            "1799006520\n\n[app shop]\nenvironment = lab\n",
        )],
        Bad,
    ),
    (
        "appstate",
        "another-user",
        &[("app = photos", "app = photo")],
        Bad,
    ),
    (
        "appstate",
        "form-1-with-an-approval",
        &[("form = 2", "form = 1")],
        Bad,
    ),
    (
        "appstate",
        "form-1",
        &[("form = 2\napproval = <a>", "form = 1")],
        Good,
    ),
    (
        "appstate",
        "open-without-an-id",
        &[("open_id = 7a4c2e9g1j5m8p3r6t0v4x7z2b\n", "")],
        Good,
    ),
    (
        "appstate",
        "open-without-a-digest",
        &[("open_digest = <b>\n", "")],
        Bad,
    ),
    (
        "appstate",
        "open-without-an-action",
        &[("open_action = update\n", "")],
        Bad,
    ),
    (
        "appstate",
        "open-without-a-step",
        &[("open_step = copy\n", "")],
        Bad,
    ),
    (
        "appstate",
        "open-without-a-number",
        &[("open_rseq = 17\n", "")],
        Bad,
    ),
    (
        "appstate",
        "open-copy-alone",
        &[(
            "open_id = 7a4c2e9g1j5m8p3r6t0v4x7z2b\nopen_digest = <b>\nopen_action = update\nopen_step = copy\nopen_rseq = 17\n",
            "",
        )],
        Bad,
    ),
    (
        "appstate",
        "nothing-open",
        &[(
            "open_id = 7a4c2e9g1j5m8p3r6t0v4x7z2b\nopen_digest = <b>\nopen_action = update\nopen_step = copy\nopen_rseq = 17\nopen_copy = 1799006412\n",
            "",
        )],
        Good,
    ),
    (
        "appstate",
        "open-lock",
        &[("open_action = update", "open_action = lock")],
        Bad,
    ),
    (
        "appstate",
        "removed-with-a-port",
        &[
            ("stopped = no", "removed = 1799006412\nstopped = no"),
            (
                "open_id = 7a4c2e9g1j5m8p3r6t0v4x7z2b\nopen_digest = <b>\nopen_action = update\nopen_step = copy\nopen_rseq = 17\nopen_copy = 1799006412\n",
                "",
            ),
        ],
        Bad,
    ),
    (
        "appstate",
        "removed-and-open",
        &[
            ("stopped = no", "removed = 1799006412\nstopped = no"),
            (
                "port = server 3001 20001\nport = server 3001/udp 20002\n",
                "",
            ),
        ],
        Bad,
    ),
    (
        "appstate",
        "removed",
        &[
            (
                "stopped = no",
                "removed = 1799006412\ndata_kept = yes\nstopped = no",
            ),
            (
                "open_id = 7a4c2e9g1j5m8p3r6t0v4x7z2b\nopen_digest = <b>\nopen_action = update\nopen_step = copy\nopen_rseq = 17\nopen_copy = 1799006412\nport = server 3001 20001\nport = server 3001/udp 20002\n",
                "",
            ),
        ],
        Good,
    ),
    (
        "appstate",
        "data-kept-of-an-app-that-is-there",
        &[("stopped = no", "data_kept = yes\nstopped = no")],
        Bad,
    ),
    (
        "appstate",
        "self-off-no",
        &[("self_off = yes", "self_off = no")],
        Bad,
    ),
    (
        "appstate",
        "port-1024",
        &[("server 3001 20001", "server 3001 1024")],
        Good,
    ),
    (
        "appstate",
        "port-1023",
        &[("server 3001 20001", "server 3001 1023")],
        Bad,
    ),
    (
        "appstate",
        "port-of-the-server-twice",
        &[("server 3001/udp 20002", "server 3001/udp 20001")],
        Bad,
    ),
    (
        "appstate",
        "runs-twice",
        &[("runs = server", "runs = database")],
        Bad,
    ),
    (
        "appstate",
        "copy-twice",
        &[("copy = 1799006412 update", "copy = 1798106412 update")],
        Bad,
    ),
    (
        "appstate",
        "used-with-a-moment",
        &[("1798110000", "1798110000.000")],
        Bad,
    ),
];

/// Repeats a line, with the number of it in the place of `#`, to come to a limit.
fn many(line: &str, count: usize) -> String {
    (0..count)
        .map(|n| line.replace('#', &format!("{n:04}")))
        .collect()
}

/// A limit: the base, the name, what is replaced, the line, the most of them, and what one more comes out as.
pub(super) type Limit = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    usize,
);

const LIMITS: &[Limit] = &[
    (
        "appstate",
        "not-again",
        "not_again = server 2.4.9 <c>\nnot_again = server 2.4.9-1 <c>\n",
        "not_again = server # <c>\n",
        64,
    ),
    (
        "appstate",
        "copy",
        "copy = 1798106412 deploy 1390 <a>\ncopy = 1799006412 update 1410 <a>\n",
        "copy = 179810# backup 1 <a>\n",
        20,
    ),
    (
        "appstate",
        "clicked",
        "clicked = 1799000000\nclicked = 1799006400\n",
        "clicked = 179810#\n",
        60,
    ),
    (
        "appstate",
        "used",
        "used = 5q2w8r4t6y1p9a3s7d0f5g2h4j 1798110000\n",
        "used = 5q2w8r4t6y1p9a3s7d0f5g# 1798110000\n",
        250,
    ),
    (
        "nodestate",
        "used",
        "used = 3q8d5n1w7r2t4y6b9c0e2f4g6h 1799006520\nused = 7a4c2e9g1j5m8p3r6t0v4x7z2b 1799006520\n",
        "used = 5q2w8r4t6y1p9a3s7d0f5g# 1799006520\n",
        1000,
    ),
    (
        "logs",
        "slot",
        "slot = 0 0\nslot = 340 12\nslot = 340 12\nslot = 9 9\n",
        "slot = 1 1\n",
        96,
    ),
    (
        "read-docker",
        "docker",
        "docker = {a}\ndocker = {b}\n",
        "docker = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab#\n",
        24,
    ),
    (
        "report",
        "containers",
        "container = database running 1799006420 0 35 210 docker.io/library/postgres 16.9-alpine <c>\ncontainer = server starting 1799006431 2 1200 602 registry.example.com/photos/server - <d>\n",
        "container = c# done 1 0 0 0 r.io/a - <a>\n",
        999,
    ),
];

/// How many documents with one byte changed each base gives.
const PER_BASE: usize = 6;

fn verdict_is(code: Want) -> Option<Code> {
    match code {
        Good => None,
        Bad => Some(Code::BadFormat),
        Large => Some(Code::TooLarge),
    }
}

/// The required keys of a document's schema that stand in `text`, each with the text without its first line.
fn without_each(keys: &[Key], text: &str) -> Vec<(&'static str, String)> {
    keys.iter()
        .filter(|key| key.required)
        .filter_map(|key| {
            let start = text.find(&format!("\n{} = ", key.name))?;
            let (before, rest) = text.split_at_checked(start.checked_add(1)?)?;
            let (_, after) = rest.split_once('\n')?;
            Some((key.name, format!("{before}{after}")))
        })
        .collect()
}

/// Adds every case of these groups.
///
/// # Errors
///
/// A case that did not come out as it was meant to, or a change that changes nothing.
pub fn add_all(set: &mut Set, built: &Built) -> Result<(), String> {
    let bases = bases(built);
    let mut rng = Rng::new(0x5eed_2026_1225);
    // every case that comes out in another way than it was meant to, so that one run names them all
    let mut wrong: Vec<String> = Vec::new();
    let mut add = |group: &'static str,
                   verb: Option<&str>,
                   name: &str,
                   text: &str,
                   want: Want|
     -> Option<String> {
        let mut cases = Group::new(set, group);
        match verdict_is(want) {
            None => cases.expect(name, text.as_bytes(), verb, true),
            Some(code) => cases.expect_code(name, text.as_bytes(), verb, code),
        }
        .err()
    };
    for (group, verb, name, text) in &bases {
        wrong.extend(add(group, *verb, &format!("valid-{name}"), text, Good));
        let schema = v2::schema_of(group).ok_or("a group without a schema")?;
        let (top, sections) = text.split_once("\n\n").unwrap_or((text, ""));
        for (key, gone) in without_each(schema.top, &format!("{top}\n")) {
            let gone = if sections.is_empty() {
                gone
            } else {
                format!("{gone}\n{sections}")
            };
            wrong.extend(add(
                group,
                *verb,
                &format!("{name}-without-{}", key.replace('_', "-")),
                &gone,
                Bad,
            ));
        }
        for kind in schema.sections {
            let Some(at) = text.find(&format!("\n[{} ", kind.name)) else {
                continue;
            };
            let (before, section) = text.split_at_checked(at).unwrap_or((text, ""));
            for (key, gone) in without_each(kind.keys, section) {
                let case = format!("{name}-{}-without-{}", kind.name, key.replace('_', "-"));
                wrong.extend(add(group, *verb, &case, &format!("{before}{gone}"), Bad));
            }
        }
    }
    let find = |which: &str| {
        let (group, name) = which.split_once(' ').unwrap_or(("", which));
        bases
            .iter()
            .find(|(g, _, n, _)| *n == name && (group.is_empty() || *g == group))
            .ok_or_else(|| format!("no base called {which}"))
    };
    let approval = &find("approval")?.3;
    for (name, text, want) in approval_cases::many_containers(approval) {
        wrong.extend(add(
            "intent-2",
            None,
            &format!("approval-{name}"),
            &text,
            want,
        ));
    }
    for (which, name, changes, want) in CASES
        .iter()
        .chain(approval_cases::CASES)
        .chain(lookup_cases::CASES)
        .chain(facts_cases::CASES)
        .chain(changes_cases::CASES)
    {
        let (group, verb, base, text) = find(which)?;
        let mut changed = text.clone();
        for (from, to) in *changes {
            let from = fill(from);
            if !changed.contains(&from) {
                return Err(format!("{which}/{name} changes nothing: {from}"));
            }
            changed = changed.replacen(&from, &fill(to), 1);
        }
        let old = changed.contains("\nversion = 1\n") != text.contains("\nversion = 1\n");
        if old || changed.contains("\nversion = 3\n") {
            Group::new(set, group).expect_code(
                &format!("{base}-{name}"),
                changed.as_bytes(),
                *verb,
                Code::BadVersion,
            )?;
            continue;
        }
        let mut cases = Group::new(set, group);
        let case = format!("{base}-{name}");
        match verdict_is(*want) {
            None => cases.expect(&case, changed.as_bytes(), *verb, true),
            Some(code) => cases.expect_code(&case, changed.as_bytes(), *verb, code),
        }
        .err()
        .into_iter()
        .for_each(|e| wrong.push(e));
    }
    for (which, name, from, line, most) in LIMITS
        .iter()
        .chain(approval_cases::LIMITS)
        .chain(lookup_cases::LIMITS)
        .chain(facts_cases::LIMITS)
        .chain(changes_cases::LIMITS)
    {
        let (group, verb, base, text) = find(which)?;
        for (count, want) in [(*most, true), (most.saturating_add(1), false)] {
            let full = text.replacen(&fill(from), &many(&fill(line), count), 1);
            let case = format!("{base}-{name}-{count}");
            let mut cases = Group::new(set, group);
            wrong.extend(
                if want {
                    cases.expect(&case, full.as_bytes(), *verb, true)
                } else {
                    cases.expect_code(&case, full.as_bytes(), *verb, Code::TooLarge)
                }
                .err(),
            );
        }
    }
    // a verb takes the keys of its own row: the call of each verb is given to each of the others
    for (group, _, name, text) in bases.iter().filter(|(g, ..)| g.starts_with("hcall-2")) {
        for (verb, _) in &VERBS {
            if verb != name {
                Group::new(set, group).add(
                    &format!("{name}-for-{verb}"),
                    text.as_bytes(),
                    Some(verb),
                );
            }
        }
    }
    Group::new(set, "hcall-2").expect_code(
        "verb-nothing-called-this",
        b"format = starwalk-hcall\nversion = 2\n",
        Some("shell"),
        Code::BadFormat,
    )?;
    for (group, verb, name, text) in &bases {
        for n in 0..PER_BASE {
            let changed = mutate_once(&mut rng, text.as_bytes());
            Group::new(set, group).add(&format!("mut-{name}-{n}"), &changed, *verb);
        }
    }
    let missing = GROUPS
        .iter()
        .find(|(g, _)| !bases.iter().any(|(b, ..)| b == g));
    wrong.extend(missing.map(|(g, _)| format!("no case for {g}")));
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n"))
    }
}
