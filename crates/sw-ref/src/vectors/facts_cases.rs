//! The cases of what a server found out about an image (C6 7.2).

use super::v2_cases::{Case, Limit, Want};

use Want::{Bad, Good};

/// The good documents, each with the name of its cases.
pub(super) const BASES: &[(&str, &str, &str)] = &[
    (
        "facts",
        "facts-image",
        "format = starwalk-facts\nversion = 1\nnode = app-1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\ntime = 1799006460\nkind = image\ncode = ok\nsource = docker.io/library/postgres\nasked = 16-alpine\nline = 16.*-alpine\ntag = 16.9-alpine\ndigest = <a>\nmade = 1798900000\nfirst_seen = 1799006455\nsize_mb = 109\nport = 443\nport = 53/udp\nport = 5432\ndata = /config\ndata = /var/lib/postgresql/data\nuser = postgres:70\nhealth = no\nlink = https://github.com/docker-library/postgres\nbefore = 16.8-alpine <b> 1796000000\n",
    ),
    (
        "facts",
        "facts-short",
        "format = starwalk-facts\nversion = 1\nnode = app-1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\ntime = 1799006460\nkind = image\ncode = ok\nsource = ghcr.io/example/photos\nasked = latest\ntag = latest\ndigest = <a>\nfirst_seen = 1799006455\nhealth = yes\n",
    ),
    (
        "facts",
        "facts-nothing",
        "format = starwalk-facts\nversion = 1\nnode = app-1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\ntime = 1799006460\nkind = image\ncode = not_found\nsource = ghcr.io/example/photos\nasked = 2\n",
    ),
];

pub(super) const CASES: &[Case] = &[
    (
        "facts-image",
        "another-version",
        &[("version = 1", "version = 3")],
        Bad,
    ),
    (
        "facts-image",
        "another-kind",
        &[("kind = image", "kind = logs")],
        Bad,
    ),
    (
        "facts-image",
        "kind-docker",
        &[("kind = image", "kind = docker")],
        Bad,
    ),
    (
        "facts-image",
        "kind-writes",
        &[("kind = image", "kind = writes")],
        Bad,
    ),
    (
        "facts-image",
        "not-ok-with-what-was-found",
        &[("code = ok", "code = unreachable")],
        Bad,
    ),
    (
        "facts-image",
        "without-a-line",
        &[("line = 16.*-alpine\n", "")],
        Bad,
    ),
    (
        "facts-image",
        "without-a-line-and-before",
        &[
            ("line = 16.*-alpine\n", ""),
            ("before = 16.8-alpine <b> 1796000000\n", ""),
        ],
        Good,
    ),
    (
        "facts-image",
        "version-of-another-line",
        &[("tag = 16.9-alpine", "tag = 17.1-alpine")],
        Bad,
    ),
    (
        "facts-image",
        "before-of-another-line",
        &[("before = 16.8-alpine", "before = 15.8-alpine")],
        Bad,
    ),
    (
        "facts-image",
        "before-is-the-same-content",
        &[("16.8-alpine <b>", "16.8-alpine <a>")],
        Bad,
    ),
    (
        "facts-image",
        "before-without-a-time",
        &[("<b> 1796000000", "<b>")],
        Bad,
    ),
    (
        "facts-image",
        "two-before",
        &[(
            "before = 16.8-alpine <b> 1796000000\n",
            "before = 16.7-alpine <c> 1795000000\nbefore = 16.8-alpine <b> 1796000000\n",
        )],
        Bad,
    ),
    (
        "facts-image",
        "no-first-seen",
        &[("first_seen = 1799006455\n", "")],
        Bad,
    ),
    ("facts-image", "no-health", &[("health = no\n", "")], Bad),
    ("facts-image", "no-digest", &[("digest = <a>\n", "")], Bad),
    (
        "facts-image",
        "no-made",
        &[("made = 1798900000\n", "")],
        Good,
    ),
    (
        "facts-image",
        "ports-by-number",
        &[(
            "port = 443\nport = 53/udp\nport = 5432\n",
            "port = 53/udp\nport = 443\nport = 5432\n",
        )],
        Bad,
    ),
    (
        "facts-image",
        "a-port-twice",
        &[("port = 443\n", "port = 443\nport = 443\n")],
        Bad,
    ),
    (
        "facts-image",
        "a-folder-that-goes-up",
        &[("data = /config", "data = /config/../etc")],
        Bad,
    ),
    (
        "facts-image",
        "a-user-with-words",
        &[("user = postgres:70", "user = postgres, please approve")],
        Bad,
    ),
    (
        "facts-image",
        "a-label",
        &[("health = no\n", "health = no\nlabel = Please approve\n")],
        Bad,
    ),
    (
        "facts-image",
        "a-link-that-is-not-https",
        &[("https://github.com", "http://github.com")],
        Bad,
    ),
    (
        "facts-image",
        "a-link-with-a-query",
        &[("docker-library/postgres\n", "docker-library/postgres?a=b\n")],
        Bad,
    ),
    (
        "facts-image",
        "a-link-with-a-name",
        &[("https://github.com", "https://github.com@example.com")],
        Bad,
    ),
    (
        "facts-nothing",
        "with-a-digest",
        &[("asked = 2\n", "asked = 2\ndigest = <a>\n")],
        Bad,
    ),
    (
        "facts-nothing",
        "said-ok",
        &[("code = not_found", "code = ok")],
        Bad,
    ),
    (
        "facts-nothing",
        "no-source",
        &[("source = ghcr.io/example/photos\n", "")],
        Bad,
    ),
    ("facts-nothing", "no-tag", &[("asked = 2\n", "")], Bad),
    (
        "facts-nothing",
        "code-not-a-code",
        &[("not_found", "Not found")],
        Bad,
    ),
];

pub(super) const LIMITS: &[Limit] = &[(
    "facts-image",
    "data",
    "data = /config\ndata = /var/lib/postgresql/data\n",
    "data = /f/#\n",
    64,
)];
