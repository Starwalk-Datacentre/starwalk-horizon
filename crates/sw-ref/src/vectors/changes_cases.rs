//! The cases of what a person chose for an app on a page (C8 5). The first good document is an example of the contract.

use super::v2_cases::{Case, Limit, Want};

use Want::{Bad, Good};

/// The good document of a new app, with the name of its cases.
pub(super) const BASES: &[(&str, &str, &str)] = &[(
    "changes",
    "changes-new",
    "format = starwalk-changes\nversion = 1\nnode = app-1\napp = blog\nby = admin-ops\ntime = 1799006460\nchange = set web image nginx\nchange = set web port 80\nchange = set web port 80/udp\nchange = set web data /var/www\nchange = set web setting GREETING=\nchange = set - cpu_millis 500\n",
)];

pub(super) const CASES: &[Case] = &[
    (
        "changes",
        "version-3",
        &[("version = 1", "version = 3")],
        Bad,
    ),
    (
        "changes",
        "without-a-person",
        &[("by = admin-lead\n", "")],
        Bad,
    ),
    (
        "changes",
        "without-a-time",
        &[("time = 1798107000\n", "")],
        Bad,
    ),
    (
        "changes",
        "a-note",
        &[("by = admin-lead\n", "by = admin-lead\nnote = please\n")],
        Bad,
    ),
    (
        "changes",
        "updates-touch",
        &[(
            "change = set - updates self",
            "change = set - updates touch",
        )],
        Good,
    ),
    (
        "changes",
        "updates-show",
        &[("change = set - updates self", "change = set - updates show")],
        Good,
    ),
    (
        "changes",
        "updates-another-word",
        &[(
            "change = set - updates self",
            "change = set - updates night",
        )],
        Bad,
    ),
    (
        "changes",
        "updates-dropped",
        &[("change = set - updates self", "change = drop - updates")],
        Bad,
    ),
    (
        "changes",
        "updates-of-a-container",
        &[(
            "change = set - updates self",
            "change = set server updates self",
        )],
        Bad,
    ),
    (
        "changes",
        "updates-with-more",
        &[(
            "change = set - updates self",
            "change = set - updates self now",
        )],
        Bad,
    ),
    (
        "changes",
        "wait-0",
        &[("change = set - updates self", "change = set - wait_days 0")],
        Good,
    ),
    (
        "changes",
        "wait-30",
        &[("change = set - updates self", "change = set - wait_days 30")],
        Good,
    ),
    (
        "changes",
        "wait-31",
        &[("change = set - updates self", "change = set - wait_days 31")],
        Bad,
    ),
    (
        "changes",
        "wait-dropped",
        &[("change = set - updates self", "change = drop - wait_days")],
        Bad,
    ),
    (
        "changes",
        "memory-dropped",
        &[("change = set - memory_mb 2048", "change = drop - memory_mb")],
        Good,
    ),
    (
        "changes",
        "memory-dropped-with-a-number",
        &[(
            "change = set - memory_mb 2048",
            "change = drop - memory_mb 2048",
        )],
        Bad,
    ),
    (
        "changes",
        "memory-0",
        &[(
            "change = set - memory_mb 2048",
            "change = set - memory_mb 0",
        )],
        Bad,
    ),
    (
        "changes",
        "memory-of-nothing",
        &[("change = set - memory_mb 2048", "change = set - memory_mb")],
        Bad,
    ),
    (
        "changes",
        "memory-of-a-container",
        &[(
            "change = set - memory_mb 2048",
            "change = set server memory_mb 2048",
        )],
        Bad,
    ),
    (
        "changes",
        "cpu-dropped",
        &[(
            "change = set - memory_mb 2048",
            "change = drop - cpu_millis",
        )],
        Good,
    ),
    (
        "changes",
        "cpu-0",
        &[(
            "change = set - memory_mb 2048",
            "change = set - cpu_millis 0",
        )],
        Bad,
    ),
    (
        "changes",
        "setting-empty",
        &[(
            "change = set server setting LOG_LEVEL=only errors",
            "change = set server setting LOG_LEVEL=",
        )],
        Good,
    ),
    (
        "changes",
        "setting-with-signs",
        &[(
            "change = set server setting LOG_LEVEL=only errors",
            "change = set server setting LOG_LEVEL=a=b \\n\\u{e4}\\s",
        )],
        Good,
    ),
    (
        "changes",
        "setting-written-another-way",
        &[(
            "change = set server setting LOG_LEVEL=only errors",
            "change = set server setting LOG_LEVEL=\\u{61}",
        )],
        Bad,
    ),
    (
        "changes",
        "setting-without-a-value",
        &[(
            "change = set server setting LOG_LEVEL=only errors",
            "change = set server setting LOG_LEVEL",
        )],
        Bad,
    ),
    (
        "changes",
        "setting-of-the-app",
        &[(
            "change = set server setting LOG_LEVEL=only errors",
            "change = set - setting LOG_LEVEL=a",
        )],
        Bad,
    ),
    (
        "changes",
        "setting-dropped-with-a-value",
        &[(
            "change = drop server setting TZ",
            "change = drop server setting TZ=UTC",
        )],
        Bad,
    ),
    (
        "changes",
        "setting-dropped-without-a-name",
        &[(
            "change = drop server setting TZ",
            "change = drop server setting",
        )],
        Bad,
    ),
    (
        "changes",
        "setting-set-and-dropped",
        &[(
            "change = drop server setting TZ",
            "change = drop server setting LOG_LEVEL",
        )],
        Bad,
    ),
    (
        "changes",
        "setting-of-two-containers",
        &[(
            "change = drop server setting TZ",
            "change = drop database setting LOG_LEVEL",
        )],
        Good,
    ),
    (
        "changes",
        "setting-twice",
        &[(
            "change = drop server setting TZ",
            "change = set server setting LOG_LEVEL=all",
        )],
        Bad,
    ),
    (
        "changes",
        "access-all-rights",
        &[(
            "change = set server access home",
            "change = set server access all-rights",
        )],
        Good,
    ),
    (
        "changes",
        "access-containers",
        &[(
            "change = set server access home",
            "change = set server access containers",
        )],
        Good,
    ),
    (
        "changes",
        "access-docker",
        &[(
            "change = set server access home",
            "change = set server access docker",
        )],
        Good,
    ),
    (
        "changes",
        "access-graphics",
        &[(
            "change = set server access home",
            "change = set server access graphics",
        )],
        Good,
    ),
    (
        "changes",
        "access-serial",
        &[(
            "change = set server access home",
            "change = set server access serial",
        )],
        Good,
    ),
    (
        "changes",
        "access-server-docker",
        &[(
            "change = set server access home",
            "change = set server access server-docker",
        )],
        Good,
    ),
    (
        "changes",
        "access-server-network",
        &[(
            "change = set server access home",
            "change = set server access server-network",
        )],
        Good,
    ),
    (
        "changes",
        "access-tuner",
        &[(
            "change = set server access home",
            "change = set server access tuner",
        )],
        Good,
    ),
    (
        "changes",
        "access-vpn",
        &[(
            "change = set server access home",
            "change = set server access vpn",
        )],
        Good,
    ),
    (
        "changes",
        "access-dropped",
        &[(
            "change = set server access home",
            "change = drop server access vpn",
        )],
        Good,
    ),
    (
        "changes",
        "access-to-a-shell",
        &[(
            "change = set server access home",
            "change = set server access shell",
        )],
        Bad,
    ),
    (
        "changes",
        "access-of-the-app",
        &[(
            "change = set server access home",
            "change = set - access vpn",
        )],
        Bad,
    ),
    (
        "changes",
        "access-without-a-word",
        &[(
            "change = set server access home",
            "change = drop server access",
        )],
        Bad,
    ),
    (
        "changes",
        "access-set-and-dropped",
        &[(
            "change = drop server setting TZ",
            "change = drop server access home",
        )],
        Bad,
    ),
    (
        "changes",
        "a-command",
        &[(
            "change = set server access home",
            "change = set server command sh",
        )],
        Bad,
    ),
    (
        "changes",
        "a-user",
        &[(
            "change = set server access home",
            "change = set server user root",
        )],
        Bad,
    ),
    (
        "changes",
        "a-folder-of-the-server",
        &[(
            "change = set server access home",
            "change = set server lent /srv",
        )],
        Bad,
    ),
    (
        "changes",
        "another-verb",
        &[(
            "change = set server access home",
            "change = add server access vpn",
        )],
        Bad,
    ),
    (
        "changes",
        "two-spaces",
        &[(
            "change = set server access home",
            "change = set server  access vpn",
        )],
        Bad,
    ),
    (
        "changes",
        "a-container-that-is-no-name",
        &[(
            "change = set server access home",
            "change = set Server access vpn",
        )],
        Bad,
    ),
    (
        "changes",
        "image-of-an-app-that-is-there",
        &[(
            "change = set server access home",
            "change = set server image nginx",
        )],
        Bad,
    ),
    (
        "changes",
        "port-of-an-app-that-is-there",
        &[(
            "change = set server access home",
            "change = set server port 80",
        )],
        Bad,
    ),
    (
        "changes",
        "data-of-an-app-that-is-there",
        &[(
            "change = set server access home",
            "change = set server data /var/www",
        )],
        Bad,
    ),
    (
        "changes-new",
        "image-with-a-space",
        &[(
            "change = set web image nginx",
            "change = set web image docker run nginx",
        )],
        Good,
    ),
    (
        "changes-new",
        "image-with-a-space-at-its-end",
        &[(
            "change = set web image nginx",
            "change = set web image nginx ",
        )],
        Bad,
    ),
    (
        "changes-new",
        "image-of-the-app",
        &[("change = set web image nginx", "change = set - image nginx")],
        Bad,
    ),
    (
        "changes-new",
        "image-dropped",
        &[("change = set web image nginx", "change = drop web image")],
        Bad,
    ),
    (
        "changes-new",
        "image-twice",
        &[(
            "change = set web port 80\n",
            "change = set web image caddy\n",
        )],
        Bad,
    ),
    (
        "changes-new",
        "image-of-two",
        &[(
            "change = set web port 80\n",
            "change = set db image postgres\n",
        )],
        Good,
    ),
    (
        "changes-new",
        "port-0",
        &[("change = set web port 80\n", "change = set web port 0\n")],
        Bad,
    ),
    (
        "changes-new",
        "port-tcp",
        &[(
            "change = set web port 80\n",
            "change = set web port 80/tcp\n",
        )],
        Bad,
    ),
    (
        "changes-new",
        "port-twice",
        &[(
            "change = set web port 80\n",
            "change = set web port 80/udp\n",
        )],
        Bad,
    ),
    (
        "changes-new",
        "port-dropped",
        &[("change = set web port 80\n", "change = drop web port 80\n")],
        Bad,
    ),
    (
        "changes-new",
        "data-with-a-space",
        &[("/var/www", "/var/my files")],
        Good,
    ),
    (
        "changes-new",
        "data-that-goes-up",
        &[("/var/www", "/var/../etc")],
        Bad,
    ),
    (
        "changes-new",
        "data-of-everything",
        &[("/var/www", "/")],
        Bad,
    ),
    (
        "changes-new",
        "data-dropped",
        &[(
            "change = set web data /var/www",
            "change = drop web data /var/www",
        )],
        Bad,
    ),
    (
        "changes",
        "nothing",
        &[(
            "change = set - updates self\nchange = set - memory_mb 2048\nchange = set server setting LOG_LEVEL=only errors\nchange = drop server setting TZ\nchange = set server access home\n",
            "",
        )],
        Bad,
    ),
];

/// A list has at most 256 changes.
pub(super) const LIMITS: &[Limit] = &[(
    "changes-new",
    "settings",
    "change = set web setting GREETING=\nchange = set - cpu_millis 500\n",
    "change = set web setting A#=\n",
    252,
)];
