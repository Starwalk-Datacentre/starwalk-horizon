//! The cases of the approval of version 2 and of the list (C2 3 and 4.2), and of what revision 32 added to the policy
//! and the report.

use super::v2_cases::{Case, Limit, Want};

use Want::{Bad, Good, Large};

/// The good documents, each with the name of its cases. The first one uses every key.
pub(super) const BASES: &[(&str, &str, &str)] = &[
    ("intent-2", "approval", APPROVAL),
    (
        "intent-2",
        "app-update",
        "format = starwalk-intent\nversion = 2\nid = 5q2w8r4t6y1p9a3s7d0f5g2h4j\nnode = app-1\napp = photos\nenvironment = lab\ngeneration = 7\ncreated = 1798106400\nexpires = 1798110000\nproposer = admin-lead\naction = update\ntake = database 16.10-alpine <b>\ntake = server 2.4.2 <a>\n",
    ),
    (
        "intent-2",
        "app-remove",
        "format = starwalk-intent\nversion = 2\nid = 5q2w8r4t6y1p9a3s7d0f5g2h4j\nnode = app-1\napp = photos\nenvironment = lab\ngeneration = 7\ncreated = 1798106400\nexpires = 1798110000\nproposer = admin-lead\naction = remove\ndata = keep\n",
    ),
    (
        "intent-2",
        "app-restore",
        "format = starwalk-intent\nversion = 2\nid = 5q2w8r4t6y1p9a3s7d0f5g2h4j\nnode = app-1\napp = photos\nenvironment = lab\ngeneration = 7\ncreated = 1798106400\nexpires = 1798110000\nproposer = admin-lead\naction = restore\ncopy = 1798106412\n",
    ),
    (
        "intent-2",
        "app-stop",
        "format = starwalk-intent\nversion = 2\nid = 5q2w8r4t6y1p9a3s7d0f5g2h4j\nnode = app-1\napp = photos\nenvironment = lab\ngeneration = 7\ncreated = 1798106400\nexpires = 1798110000\nproposer = admin-lead\naction = stop\nreason = Over the holidays\n",
    ),
    (
        "intent-2",
        "docker-stop",
        "format = starwalk-intent\nversion = 2\nid = 5q2w8r4t6y1p9a3s7d0f5g2h4j\nnode = app-1\ndocker = {a}\nenvironment = lab\ncreated = 1798106400\nexpires = 1798110000\nproposer = admin-lead\naction = stop\n",
    ),
    (
        "intent-2",
        "unlock",
        "format = starwalk-intent\nversion = 2\nid = 5q2w8r4t6y1p9a3s7d0f5g2h4j\nnode = app-1\ncreated = 1798106400\nexpires = 1798110000\nproposer = admin-lead\naction = unlock\nlock = 1799006000\n",
    ),
    (
        "list",
        "list",
        "format = starwalk-list\nversion = 1\napproval = <a>\napproval = <b>\n",
    ),
];

const APPROVAL: &str = "format = starwalk-intent
version = 2
id = 5q2w8r4t6y1p9a3s7d0f5g2h4j
node = app-1
app = photos
environment = lab
generation = 7
base = <a>
created = 1798106400
expires = 1798192800
proposer = admin-lead
action = deploy
reason = A newer version line
wait_days = 3
updates = self
page = server 3001
open = home
memory_mb = 4096
cpu_millis = 2000
left_out = server: extra_hosts, the server itself
left_out = database: links

[container database]
image = docker.io/library/postgres
line = 16.*-alpine
version = 16.9-alpine
digest = <b>
from_docker = {b}
rights = chown,dac_override,setgid,setuid
health = run
health_arg = pg_isready
health_arg = -U
health_arg = photos
health_wait = 60
shm_mb = 128
stop_signal = SIGINT
stop_wait = 30
ulimit = memlock unlimited unlimited
ulimit = nofile 1024 65536
sysctl = net.core.somaxconn=1024
sysctl = net.ipv4.ip_local_port_range=1024 65000
setting = POSTGRES_DB=photos
setting = POSTGRES_USER=photos
kept = POSTGRES_PASSWORD
mount = memory 64 write /tmp
mount = data database write /var/lib/postgresql/data

[container docker]
image = docker.io/library/docker
digest = <c>
rights = usual
access = docker
health = tcp 2375

[container look]
image = registry.example.com/photos/look
version = old
image_id = <d>
kept_start = yes
rights = none
access = containers own
network_of = server
health = kept
kept_label = com.example/team[0]

[container prepare]
image = registry.example.com/photos/server
line = 2.*.*
entrypoint = \\e
command = migrate
command = a word with\\nlines
user = 1000:photos
workdir = /
rights = none
once = yes
mount = file photos-yml read /etc/photos.yml

[container server]
image = registry.example.com/photos/server
line = 2.*.*
version = 2.4.1
digest = <d>
called = Web
called = photos_server
hostname = photos.example.com
workdir = /srv/my app
rights = usual
access = all-rights
access = device graphics /dev/dri /dev/dri
access = home 192.168.1.40/24
access = vpn
docker_of = docker
port = 53
port = 53/udp
port = 3001
health = http 3001 /api/ping
needs = database healthy
needs = docker started
needs = prepare done
memory_mb = 1024
cpu_millis = 500
init = yes
read_only = yes
tty = yes
stdin = yes
dns = 192.168.1.1
dns = 1.1.1.1
setting = EMPTY=
setting = GREETING=Sch\\u{f6}ne Fotos
mount = file photos-yml read /etc/photos.yml
mount = lent photos write /photos
mount = data thumbs write /thumbs
label = com.example.a=1
label = com.example/b[0]=x = y

[data database]
copy = yes
from_docker = photos_db

[data thumbs]
copy = no

[file photos-yml]
digest = <a>
bytes = 10
exec = yes

[lent photos]
path = /mnt/my photos
user = 1000:1000
";

pub(super) const CASES: &[Case] = &[
    (
        "approval",
        "life-a-day-and-a-second",
        &[("expires = 1798192800", "expires = 1798192801")],
        Bad,
    ),
    (
        "approval",
        "life-nothing",
        &[("expires = 1798192800", "expires = 1798106400")],
        Bad,
    ),
    (
        "approval",
        "life-backwards",
        &[("expires = 1798192800", "expires = 1798106399")],
        Bad,
    ),
    (
        "approval",
        "generation-0",
        &[("generation = 7", "generation = 0")],
        Bad,
    ),
    ("approval", "without-base", &[("base = <a>\n", "")], Good),
    ("approval", "without-app", &[("app = photos\n", "")], Bad),
    (
        "approval",
        "without-environment",
        &[("environment = lab\n", "")],
        Bad,
    ),
    (
        "approval",
        "without-generation",
        &[("generation = 7\n", "")],
        Bad,
    ),
    (
        "approval",
        "app-and-docker",
        &[("app = photos\n", "app = photos\ndocker = {a}\n")],
        Bad,
    ),
    (
        "approval",
        "docker-deploys",
        &[
            ("app = photos\n", "docker = {a}\n"),
            ("generation = 7\nbase = <a>\n", ""),
        ],
        Bad,
    ),
    (
        "approval",
        "without-wait-days",
        &[("wait_days = 3\n", "")],
        Bad,
    ),
    (
        "approval",
        "wait-days-31",
        &[("wait_days = 3\n", "wait_days = 31\n")],
        Bad,
    ),
    (
        "approval",
        "wait-days-30",
        &[("wait_days = 3\n", "wait_days = 30\n")],
        Good,
    ),
    (
        "approval",
        "without-updates",
        &[("updates = self\n", "")],
        Bad,
    ),
    (
        "approval",
        "updates-never",
        &[("updates = self\n", "updates = never\n")],
        Bad,
    ),
    (
        "approval",
        "memory-0",
        &[("memory_mb = 4096\n", "memory_mb = 0\n")],
        Bad,
    ),
    (
        "approval",
        "cpu-0",
        &[("cpu_millis = 2000\n", "cpu_millis = 0\n")],
        Bad,
    ),
    (
        "approval",
        "lock-of-another-action",
        &[(
            "left_out = database: links\n",
            "left_out = database: links\nlock = 1799006000\n",
        )],
        Bad,
    ),
    (
        "approval",
        "action-self-off",
        &[("action = deploy", "action = self-off")],
        Bad,
    ),
    (
        "approval",
        "action-lock",
        &[("action = deploy", "action = lock")],
        Bad,
    ),
    (
        "approval",
        "action-exec",
        &[("action = deploy", "action = exec")],
        Bad,
    ),
    (
        "approval",
        "signed-by",
        &[(
            "proposer = admin-lead\n",
            "proposer = admin-lead\nsigned_by = <a>\n",
        )],
        Bad,
    ),
    (
        "approval",
        "not-before",
        &[(
            "expires = 1798192800\n",
            "expires = 1798192800\nnot_before = 1798106400\n",
        )],
        Bad,
    ),
    (
        "approval",
        "a-section-certificate",
        &[(
            "user = 1000:1000\n",
            "user = 1000:1000\n\n[certificate web]\nca = {a}\n",
        )],
        Bad,
    ),
    (
        "approval",
        "page-of-nobody",
        &[("page = server 3001", "page = servers 3001")],
        Bad,
    ),
    (
        "approval",
        "page-another-port",
        &[("page = server 3001", "page = server 3002")],
        Bad,
    ),
    (
        "approval",
        "page-udp-only",
        &[
            ("page = server 3001", "page = server 53"),
            ("port = 53\nport = 53/udp", "port = 53/udp"),
        ],
        Bad,
    ),
    (
        "approval",
        "without-a-page",
        &[("page = server 3001\nopen = home\n", "")],
        Good,
    ),
    (
        "approval",
        "open-without-a-page",
        &[("page = server 3001\n", "")],
        Bad,
    ),
    (
        "approval",
        "open-anywhere",
        &[("open = home", "open = internet")],
        Bad,
    ),
    (
        "approval",
        "open-with-the-servers-network",
        &[(
            "access = home 192.168.1.40/24\n",
            "access = home 192.168.1.40/24\naccess = server-network\n",
        )],
        Bad,
    ),
    (
        "approval",
        "servers-network-not-open",
        &[
            ("open = home\n", ""),
            (
                "access = home 192.168.1.40/24\n",
                "access = home 192.168.1.40/24\naccess = server-network\n",
            ),
        ],
        Good,
    ),
    (
        "approval",
        "nothing-to-start-with",
        &[(
            "line = 16.*-alpine\nversion = 16.9-alpine\ndigest = <b>\n",
            "",
        )],
        Bad,
    ),
    (
        "approval",
        "a-digest-alone",
        &[("line = 16.*-alpine\nversion = 16.9-alpine\n", "")],
        Good,
    ),
    (
        "approval",
        "a-line-alone",
        &[("version = 16.9-alpine\ndigest = <b>\n", "")],
        Good,
    ),
    (
        "approval",
        "version-without-a-digest",
        &[(
            "version = 16.9-alpine\ndigest = <b>\n",
            "version = 16.9-alpine\n",
        )],
        Bad,
    ),
    (
        "approval",
        "version-of-another-line",
        &[("version = 16.9-alpine", "version = 17.1-alpine")],
        Bad,
    ),
    (
        "approval",
        "version-of-another-kind",
        &[("version = 16.9-alpine", "version = 16.9")],
        Bad,
    ),
    (
        "approval",
        "image-id-and-a-line",
        &[(
            "version = old\nimage_id",
            "line = old\nversion = old\nimage_id",
        )],
        Bad,
    ),
    (
        "approval",
        "image-id-and-a-digest",
        &[("version = old\n", "version = old\ndigest = <d>\n")],
        Bad,
    ),
    (
        "approval",
        "image-with-a-tag",
        &[(
            "image = docker.io/library/postgres",
            "image = docker.io/library/postgres:16",
        )],
        Bad,
    ),
    (
        "approval",
        "kept-start-and-a-command",
        &[("kept_start = yes\n", "kept_start = yes\ncommand = x\n")],
        Bad,
    ),
    (
        "approval",
        "kept-start-and-an-entrypoint",
        &[("kept_start = yes\n", "kept_start = yes\nentrypoint = x\n")],
        Bad,
    ),
    (
        "approval",
        "kept-start-no",
        &[("kept_start = yes\n", "kept_start = no\n")],
        Bad,
    ),
    (
        "approval",
        "workdir-proc",
        &[("workdir = /srv/my app", "workdir = /proc/1")],
        Bad,
    ),
    (
        "approval",
        "workdir-with-dots",
        &[("workdir = /srv/my app", "workdir = /srv/../etc")],
        Bad,
    ),
    (
        "approval",
        "rights-usual-and-more",
        &[(
            "rights = chown,dac_override,setgid,setuid",
            "rights = chown,usual",
        )],
        Bad,
    ),
    (
        "approval",
        "rights-sys-admin",
        &[(
            "rights = chown,dac_override,setgid,setuid",
            "rights = chown,sys_admin",
        )],
        Bad,
    ),
    (
        "approval",
        "rights-all",
        &[("rights = chown,dac_override,setgid,setuid", "rights = all")],
        Bad,
    ),
    (
        "approval",
        "rights-not-sorted",
        &[(
            "rights = chown,dac_override,setgid,setuid",
            "rights = setuid,chown",
        )],
        Bad,
    ),
    (
        "approval",
        "without-rights",
        &[("rights = chown,dac_override,setgid,setuid\n", "")],
        Bad,
    ),
    (
        "approval",
        "access-not-sorted",
        &[(
            "access = all-rights\naccess = device graphics /dev/dri /dev/dri\n",
            "access = device graphics /dev/dri /dev/dri\naccess = all-rights\n",
        )],
        Bad,
    ),
    (
        "approval",
        "access-twice",
        &[("access = vpn\n", "access = vpn\naccess = vpn\n")],
        Bad,
    ),
    (
        "approval",
        "access-host",
        &[("access = vpn\n", "access = vpn-host\n")],
        Bad,
    ),
    (
        "approval",
        "access-open",
        &[("access = vpn\n", "access = open\naccess = vpn\n")],
        Bad,
    ),
    (
        "approval",
        "containers-of-the-server",
        &[("access = containers own", "access = containers server")],
        Bad,
    ),
    (
        "approval",
        "containers-alone",
        &[("access = containers own", "access = containers")],
        Bad,
    ),
    (
        "approval",
        "home-auto",
        &[("home 192.168.1.40/24", "home auto")],
        Bad,
    ),
    (
        "approval",
        "home-no-bits",
        &[("home 192.168.1.40/24", "home 192.168.1.40")],
        Bad,
    ),
    (
        "approval",
        "device-a-folder",
        &[("/dev/dri /dev/dri", "/mnt/dri /dev/dri")],
        Bad,
    ),
    (
        "approval",
        "device-inside-elsewhere",
        &[("/dev/dri /dev/dri", "/dev/dri /mnt/dri")],
        Bad,
    ),
    (
        "approval",
        "device-with-dots",
        &[("/dev/dri /dev/dri", "/dev/../etc /dev/dri")],
        Bad,
    ),
    (
        "approval",
        "device-with-a-space-inside",
        &[("/dev/dri /dev/dri", "/dev/dri /dev/d ri")],
        Good,
    ),
    (
        "approval",
        "device-with-a-space",
        &[("/dev/dri /dev/dri", "/dev/d ri /dev/dri")],
        Bad,
    ),
    (
        "approval",
        "own-docker-another-image",
        &[(
            "image = docker.io/library/docker",
            "image = docker.io/library/dockers",
        )],
        Bad,
    ),
    (
        "approval",
        "docker-of-nobody",
        &[("docker_of = docker", "docker_of = dockers")],
        Bad,
    ),
    (
        "approval",
        "docker-of-one-without",
        &[("docker_of = docker", "docker_of = database")],
        Bad,
    ),
    (
        "approval",
        "network-of-nobody",
        &[("network_of = server", "network_of = servers")],
        Bad,
    ),
    (
        "approval",
        "port-order",
        &[(
            "port = 53\nport = 53/udp\nport = 3001",
            "port = 3001\nport = 53\nport = 53/udp",
        )],
        Bad,
    ),
    (
        "approval",
        "port-order-of-two-kinds",
        &[("port = 53\nport = 53/udp", "port = 53/udp\nport = 53")],
        Bad,
    ),
    (
        "approval",
        "port-twice",
        &[("port = 53\n", "port = 53\nport = 53\n")],
        Bad,
    ),
    (
        "approval",
        "port-of-the-server",
        &[("port = 53\n", "port = 53:53\n")],
        Bad,
    ),
    (
        "approval",
        "ports-of-the-app-65",
        &[(
            "access = docker\n",
            "access = docker\nport = 100\nport = 101\nport = 102\nport = 103\nport = 104\nport = 105\nport = 106\nport = 107\nport = 108\nport = 109\nport = 110\nport = 111\nport = 112\nport = 113\nport = 114\nport = 115\nport = 116\nport = 117\nport = 118\nport = 119\nport = 120\nport = 121\nport = 122\nport = 123\nport = 124\nport = 125\nport = 126\nport = 127\nport = 128\nport = 129\nport = 130\nport = 131\nport = 132\nport = 133\nport = 134\nport = 135\nport = 136\nport = 137\nport = 138\nport = 139\nport = 140\nport = 141\nport = 142\nport = 143\nport = 144\nport = 145\nport = 146\nport = 147\nport = 148\nport = 149\nport = 150\nport = 151\nport = 152\nport = 153\nport = 154\nport = 155\nport = 156\nport = 157\nport = 158\nport = 159\nport = 160\nport = 161\n",
        )],
        Large,
    ),
    (
        "approval",
        "ports-of-the-app-64",
        &[(
            "access = docker\n",
            "access = docker\nport = 100\nport = 101\nport = 102\nport = 103\nport = 104\nport = 105\nport = 106\nport = 107\nport = 108\nport = 109\nport = 110\nport = 111\nport = 112\nport = 113\nport = 114\nport = 115\nport = 116\nport = 117\nport = 118\nport = 119\nport = 120\nport = 121\nport = 122\nport = 123\nport = 124\nport = 125\nport = 126\nport = 127\nport = 128\nport = 129\nport = 130\nport = 131\nport = 132\nport = 133\nport = 134\nport = 135\nport = 136\nport = 137\nport = 138\nport = 139\nport = 140\nport = 141\nport = 142\nport = 143\nport = 144\nport = 145\nport = 146\nport = 147\nport = 148\nport = 149\nport = 150\nport = 151\nport = 152\nport = 153\nport = 154\nport = 155\nport = 156\nport = 157\nport = 158\nport = 159\nport = 160\n",
        )],
        Good,
    ),
    (
        "approval",
        "without-health",
        &[("health = tcp 2375\n", "")],
        Bad,
    ),
    (
        "approval",
        "run-without-words",
        &[(
            "health_arg = pg_isready\nhealth_arg = -U\nhealth_arg = photos\n",
            "",
        )],
        Bad,
    ),
    (
        "approval",
        "words-without-run",
        &[("health = tcp 2375\n", "health = tcp 2375\nhealth_arg = x\n")],
        Bad,
    ),
    (
        "approval",
        "words-without-health",
        &[("once = yes\n", "health_arg = x\nonce = yes\n")],
        Bad,
    ),
    (
        "approval",
        "health-tcp-without-a-port",
        &[("health = tcp 2375\n", "health = tcp\n")],
        Bad,
    ),
    (
        "approval",
        "health-image-with-a-port",
        &[("health = tcp 2375\n", "health = image 80\n")],
        Bad,
    ),
    (
        "approval",
        "health-image",
        &[("health = tcp 2375\n", "health = image\n")],
        Good,
    ),
    (
        "approval",
        "health-running",
        &[("health = tcp 2375\n", "health = running\n")],
        Good,
    ),
    (
        "approval",
        "health-http-query",
        &[("/api/ping", "/api/ping?x=1")],
        Bad,
    ),
    (
        "approval",
        "health-path-200",
        &[(
            "/api/ping",
            "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )],
        Good,
    ),
    (
        "approval",
        "health-path-201",
        &[(
            "/api/ping",
            "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )],
        Bad,
    ),
    (
        "approval",
        "health-wait-0",
        &[("health_wait = 60", "health_wait = 0")],
        Bad,
    ),
    (
        "approval",
        "health-wait-3601",
        &[("health_wait = 60", "health_wait = 3601")],
        Bad,
    ),
    (
        "approval",
        "needs-nobody",
        &[("needs = database healthy", "needs = databases healthy")],
        Bad,
    ),
    (
        "approval",
        "needs-done-of-one-that-runs-on",
        &[("needs = database healthy", "needs = database done")],
        Bad,
    ),
    (
        "approval",
        "needs-healthy-of-one-that-ends",
        &[("needs = prepare done", "needs = prepare healthy")],
        Bad,
    ),
    (
        "approval",
        "needs-twice",
        &[(
            "needs = docker started",
            "needs = database started\nneeds = docker started",
        )],
        Bad,
    ),
    (
        "approval",
        "needs-itself",
        &[(
            "health = tcp 2375\n",
            "health = tcp 2375\nneeds = docker started\n",
        )],
        Bad,
    ),
    (
        "approval",
        "needs-in-a-circle",
        &[(
            "health_wait = 60\n",
            "health_wait = 60\nneeds = server started\n",
        )],
        Bad,
    ),
    (
        "approval",
        "a-circle-over-the-network",
        &[(
            "needs = prepare done",
            "needs = look started\nneeds = prepare done",
        )],
        Bad,
    ),
    (
        "approval",
        "stop-wait-0",
        &[("stop_wait = 30", "stop_wait = 0")],
        Bad,
    ),
    (
        "approval",
        "stop-wait-1801",
        &[("stop_wait = 30", "stop_wait = 1801")],
        Bad,
    ),
    ("approval", "shm-0", &[("shm_mb = 128", "shm_mb = 0")], Bad),
    (
        "approval",
        "signal-in-small-letters",
        &[("SIGINT", "sigint")],
        Bad,
    ),
    (
        "approval",
        "signal-too-long",
        &[("SIGINT", "SIGABCDEFGHIJK")],
        Bad,
    ),
    (
        "approval",
        "ulimit-of-something-else",
        &[("ulimit = nofile 1024 65536", "ulimit = core 0 0")],
        Bad,
    ),
    (
        "approval",
        "ulimit-many",
        &[("ulimit = nofile 1024 65536", "ulimit = nofile 1024 many")],
        Bad,
    ),
    (
        "approval",
        "sysctl-kernel",
        &[("net.core.somaxconn=1024", "kernel.msgmax=1024")],
        Bad,
    ),
    (
        "approval",
        "sysctl-out-of-net",
        &[("net.core.somaxconn=1024", "net.//.kernel=1024")],
        Bad,
    ),
    (
        "approval",
        "sysctl-empty-word",
        &[("net.core.somaxconn=1024", "net..core=1024")],
        Bad,
    ),
    (
        "approval",
        "sysctl-words",
        &[("net.core.somaxconn=1024", "net.core.somaxconn=many")],
        Bad,
    ),
    (
        "approval",
        "sysctl-nothing",
        &[("net.core.somaxconn=1024", "net.core.somaxconn=")],
        Bad,
    ),
    (
        "approval",
        "dns-a-name",
        &[("dns = 1.1.1.1", "dns = dns.example.com")],
        Bad,
    ),
    (
        "approval",
        "setting-given-and-kept",
        &[("kept = POSTGRES_PASSWORD", "kept = POSTGRES_DB")],
        Bad,
    ),
    (
        "approval",
        "setting-twice",
        &[(
            "setting = POSTGRES_DB=photos\n",
            "setting = POSTGRES_DB=other\nsetting = POSTGRES_DB=photos\n",
        )],
        Bad,
    ),
    (
        "approval",
        "label-given-and-kept",
        &[(
            "label = com.example/b[0]=x = y\n",
            "label = com.example/b[0]=x = y\nkept_label = com.example.a\n",
        )],
        Bad,
    ),
    (
        "approval",
        "label-with-a-space",
        &[("label = com.example.a=1", "label = com example=1")],
        Bad,
    ),
    (
        "approval",
        "sealed",
        &[("setting = EMPTY=\n", "sealed = EMPTY\nsetting = EMPTY=\n")],
        Bad,
    ),
    (
        "approval",
        "mount-nobody",
        &[("mount = data thumbs", "mount = data thumb")],
        Bad,
    ),
    (
        "approval",
        "mount-another-kind",
        &[("mount = lent photos", "mount = data photos")],
        Bad,
    ),
    (
        "approval",
        "mounted-nowhere-data",
        &[("mount = data thumbs write /thumbs\n", "")],
        Bad,
    ),
    (
        "approval",
        "mounted-nowhere-lent",
        &[("mount = lent photos write /photos\n", "")],
        Bad,
    ),
    (
        "approval",
        "mounted-nowhere-file",
        &[
            ("mount = file photos-yml read /etc/photos.yml\n\n", "\n"),
            (
                "mount = file photos-yml read /etc/photos.yml\nmount = lent",
                "mount = lent",
            ),
        ],
        Bad,
    ),
    (
        "approval",
        "mount-the-same-path",
        &[(
            "mount = data thumbs write /thumbs",
            "mount = data thumbs write /photos",
        )],
        Bad,
    ),
    (
        "approval",
        "mount-append",
        &[("mount = memory 64 write", "mount = memory 64 append")],
        Bad,
    ),
    (
        "approval",
        "mount-memory-0",
        &[("mount = memory 64", "mount = memory 0")],
        Good,
    ),
    (
        "approval",
        "mount-memory-a-name",
        &[("mount = memory 64", "mount = memory big")],
        Bad,
    ),
    (
        "approval",
        "mount-a-certificate",
        &[("mount = memory 64", "mount = certificate web")],
        Bad,
    ),
    (
        "approval",
        "mount-a-folder-of-the-server",
        &[(
            "mount = lent photos write /photos",
            "mount = /mnt write /photos",
        )],
        Bad,
    ),
    (
        "approval",
        "mount-in-proc",
        &[("/etc/photos.yml\n\n", "/proc/x\n\n")],
        Bad,
    ),
    (
        "approval",
        "lent-user-a-name",
        &[("user = 1000:1000", "user = ana:ana")],
        Bad,
    ),
    (
        "approval",
        "lent-user-alone",
        &[("user = 1000:1000", "user = 1000")],
        Bad,
    ),
    (
        "approval",
        "lent-with-dots",
        &[("path = /mnt/my photos", "path = /mnt/../etc")],
        Bad,
    ),
    ("approval", "exec-no", &[("exec = yes", "exec = no")], Bad),
    (
        "approval",
        "files-524288",
        &[("bytes = 10", "bytes = 524288")],
        Good,
    ),
    (
        "approval",
        "files-524289",
        &[("bytes = 10", "bytes = 524289")],
        Large,
    ),
    (
        "app-update",
        "without-take",
        &[(
            "take = database 16.10-alpine <b>\ntake = server 2.4.2 <a>\n",
            "",
        )],
        Good,
    ),
    (
        "app-update",
        "one-container-twice",
        &[(
            "take = server 2.4.2 <a>",
            "take = database 16.11-alpine <a>",
        )],
        Bad,
    ),
    (
        "app-update",
        "undo-with-take",
        &[("action = update", "action = undo")],
        Bad,
    ),
    (
        "app-remove",
        "delete",
        &[("data = keep", "data = delete")],
        Good,
    ),
    ("app-remove", "without-data", &[("data = keep\n", "")], Bad),
    (
        "app-remove",
        "something-else",
        &[("data = keep", "data = ask")],
        Bad,
    ),
    (
        "app-remove",
        "with-a-section",
        &[("data = keep\n", "data = keep\n\n[data x]\ncopy = yes\n")],
        Bad,
    ),
    (
        "app-restore",
        "without-copy",
        &[("copy = 1798106412\n", "")],
        Bad,
    ),
    (
        "app-stop",
        "start",
        &[("action = stop", "action = start")],
        Good,
    ),
    (
        "app-stop",
        "restart",
        &[("action = stop", "action = restart")],
        Good,
    ),
    (
        "app-stop",
        "undo",
        &[("action = stop", "action = undo")],
        Good,
    ),
    (
        "app-stop",
        "backup",
        &[("action = stop", "action = backup")],
        Good,
    ),
    (
        "app-stop",
        "move-back",
        &[("action = stop", "action = move-back")],
        Good,
    ),
    (
        "app-stop",
        "deploy-of-nothing",
        &[(
            "action = stop\nreason = Over the holidays\n",
            "action = deploy\nwait_days = 0\nupdates = touch\n",
        )],
        Bad,
    ),
    (
        "docker-stop",
        "start",
        &[("action = stop", "action = start")],
        Good,
    ),
    (
        "docker-stop",
        "restart",
        &[("action = stop", "action = restart")],
        Good,
    ),
    (
        "docker-stop",
        "undo",
        &[("action = stop", "action = undo")],
        Bad,
    ),
    (
        "docker-stop",
        "backup",
        &[("action = stop", "action = backup")],
        Bad,
    ),
    (
        "docker-stop",
        "remove",
        &[("action = stop", "action = remove")],
        Bad,
    ),
    (
        "docker-stop",
        "move-back",
        &[("action = stop", "action = move-back")],
        Bad,
    ),
    (
        "docker-stop",
        "update",
        &[("action = stop", "action = update")],
        Bad,
    ),
    (
        "docker-stop",
        "with-a-generation",
        &[("environment = lab\n", "environment = lab\ngeneration = 1\n")],
        Bad,
    ),
    (
        "docker-stop",
        "without-environment",
        &[("environment = lab\n", "")],
        Bad,
    ),
    (
        "unlock",
        "without-lock",
        &[("lock = 1799006000\n", "")],
        Bad,
    ),
    (
        "unlock",
        "with-an-app",
        &[("node = app-1\n", "node = app-1\napp = photos\n")],
        Bad,
    ),
    (
        "unlock",
        "with-an-environment",
        &[("node = app-1\n", "node = app-1\nenvironment = lab\n")],
        Bad,
    ),
    ("list", "one", &[("approval = <a>\n", "")], Bad),
    (
        "list",
        "twice-the-same",
        &[("approval = <b>", "approval = <a>")],
        Bad,
    ),
    (
        "list",
        "not-sorted",
        &[(
            "approval = <a>\napproval = <b>",
            "approval = <b>\napproval = <a>",
        )],
        Bad,
    ),
    (
        "list",
        "another-key",
        &[("approval = <b>\n", "approval = <b>\nnode = app-1\n")],
        Bad,
    ),
    (
        "report",
        "home-address",
        &[(
            "locked = 1799006000\n",
            "locked = 1799006000\nhome_address = 192.168.1.20/24\n",
        )],
        Good,
    ),
    (
        "report",
        "home-address-public",
        &[(
            "locked = 1799006000\n",
            "locked = 1799006000\nhome_address = 203.0.113.7/24\n",
        )],
        Bad,
    ),
    (
        "report",
        "home-address-next-to-172",
        &[(
            "locked = 1799006000\n",
            "locked = 1799006000\nhome_address = 172.32.0.1/16\n",
        )],
        Bad,
    ),
    (
        "report",
        "open",
        &[
            (
                "locked = 1799006000\n",
                "locked = 1799006000\nhome_address = 192.168.1.20/24\n",
            ),
            (
                "port = server 3001/udp 20002\n",
                "port = server 3001/udp 20002\nopen = 192.168.1.20:20001\n",
            ),
        ],
        Good,
    ),
    (
        "report",
        "open-elsewhere",
        &[
            (
                "locked = 1799006000\n",
                "locked = 1799006000\nhome_address = 192.168.1.20/24\n",
            ),
            (
                "port = server 3001/udp 20002\n",
                "port = server 3001/udp 20002\nopen = 192.168.1.21:20001\n",
            ),
        ],
        Bad,
    ),
    (
        "report",
        "open-at-a-port-of-nobody",
        &[
            (
                "locked = 1799006000\n",
                "locked = 1799006000\nhome_address = 192.168.1.20/24\n",
            ),
            (
                "port = server 3001/udp 20002\n",
                "port = server 3001/udp 20002\nopen = 192.168.1.20:20003\n",
            ),
        ],
        Bad,
    ),
    (
        "report",
        "open-without-an-address",
        &[(
            "port = server 3001/udp 20002\n",
            "port = server 3001/udp 20002\nopen = 192.168.1.20:20001\n",
        )],
        Bad,
    ),
    (
        "report",
        "removed",
        &[(
            "docker = shown\n",
            "removed = blog lab 7 1799000000\nremoved = wiki lab 1 1798999000\ndocker = shown\n",
        )],
        Good,
    ),
    (
        "report",
        "removed-and-there",
        &[(
            "docker = shown\n",
            "removed = photos lab 5 1799000000\ndocker = shown\n",
        )],
        Bad,
    ),
    (
        "report",
        "removed-not-sorted",
        &[(
            "docker = shown\n",
            "removed = wiki lab 1 1798999000\nremoved = blog lab 7 1799000000\ndocker = shown\n",
        )],
        Bad,
    ),
    (
        "report",
        "removed-twice",
        &[(
            "docker = shown\n",
            "removed = blog lab 6 1798999000\nremoved = blog lab 7 1799000000\ndocker = shown\n",
        )],
        Bad,
    ),
    (
        "report",
        "removed-without-a-time",
        &[("docker = shown\n", "removed = blog lab 7\ndocker = shown\n")],
        Bad,
    ),
    (
        "policy",
        "accesses-open",
        &[("server-docker,vpn", "open,server-docker,vpn")],
        Good,
    ),
    (
        "approval",
        "mount-by-line",
        &[(
            "mount = file photos-yml read /etc/photos.yml\nmount = lent photos write /photos\nmount = data thumbs write /thumbs",
            "mount = data thumbs write /thumbs\nmount = file photos-yml read /etc/photos.yml\nmount = lent photos write /photos",
        )],
        Bad,
    ),
];

pub(super) const LIMITS: &[Limit] = &[
    (
        "list",
        "approval",
        "approval = <a>\napproval = <b>\n",
        "approval = sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab#\n",
        24,
    ),
    (
        "approval",
        "left-out",
        "left_out = server: extra_hosts, the server itself\nleft_out = database: links\n",
        "left_out = database: links\n",
        64,
    ),
];

/// The approval with so many containers more, and what comes out: 64 are the most.
pub(super) fn many_containers(approval: &str) -> Vec<(&'static str, String, Want)> {
    [("containers-64", 59, Good), ("containers-65", 60, Large)]
        .into_iter()
        .map(|(name, count, want)| {
            let more: String = (0..count)
                .map(|n| {
                    format!(
                        "[container m{n:02}]\nimage = r.io/a\nline = *\nrights = none\nhealth = running\n\n"
                    )
                })
                .collect();
            let before = "[container prepare]";
            (name, approval.replace(before, &format!("{more}{before}")), want)
        })
        .collect()
}
