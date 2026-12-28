//! The cases of the question to the lookup, of its answer (C10 5.1.1) and of what a server saw (C10 6.1).

use super::v2_cases::{Case, Limit, Want};

use Want::{Bad, Good};

/// The good documents, each with the name of its cases.
pub(super) const BASES: &[(&str, &str, &str)] = &[
    (
        "lookup",
        "ask-digest",
        "format = starwalk-lookup\nversion = 1\nask = digest\nsource = docker.io/library/nginx\ntag = 1.31.2-alpine\n",
    ),
    (
        "lookup",
        "ask-tags",
        "format = starwalk-lookup\nversion = 1\nask = tags\nsource = registry.example.com:5000/team/web\nprivate = yes\n",
    ),
    (
        "lookup",
        "ask-about",
        "format = starwalk-lookup\nversion = 1\nask = about\nsource = ghcr.io/example/photos\ndigest = <a>\n",
    ),
    (
        "found",
        "found-digest",
        "format = starwalk-found\nversion = 1\nask = digest\nresult = ok\ndigest = <a>\n",
    ),
    (
        "found",
        "found-tags",
        "format = starwalk-found\nversion = 1\nask = tags\nresult = ok\nleft_out = 2\ntag = 1.31.1\ntag = 1.31.2\ntag = latest\n",
    ),
    (
        "found",
        "found-about",
        "format = starwalk-found\nversion = 1\nask = about\nresult = ok\nport = 53\nport = 53/udp\nport = 8080\nfolder = /config\nfolder = /data\nmade = 1798900000\nsize_mb = 109\nuser = postgres:70\nhealth = no\nlink = https://github.com/docker-library/postgres\n",
    ),
    (
        "found",
        "found-limit",
        "format = starwalk-found\nversion = 1\nask = tags\nresult = registry_limit\nretry = 3600\n",
    ),
    (
        "found",
        "found-nothing",
        "format = starwalk-found\nversion = 1\nask = digest\nresult = not_found\n",
    ),
    (
        "versions",
        "versions",
        "format = starwalk-versions\nversion = 1\nsource = docker.io/library/nginx\nlooked = 1799000000\ncode = ok\nseen = 1.31.1 <a> 1798000000\nseen = 1.31.2 <a> 1798500000\nseen = 1.31.2 <b> 1798400000\n",
    ),
];

pub(super) const CASES: &[Case] = &[
    (
        "ask-digest",
        "no-tag",
        &[("tag = 1.31.2-alpine\n", "")],
        Bad,
    ),
    (
        "ask-digest",
        "and-a-digest",
        &[(
            "tag = 1.31.2-alpine\n",
            "tag = 1.31.2-alpine\ndigest = <a>\n",
        )],
        Bad,
    ),
    (
        "ask-digest",
        "private",
        &[("tag =", "private = yes\ntag =")],
        Good,
    ),
    (
        "ask-digest",
        "private-no",
        &[("tag =", "private = no\ntag =")],
        Bad,
    ),
    (
        "ask-digest",
        "private-last",
        &[("alpine\n", "alpine\nprivate = yes\n")],
        Bad,
    ),
    (
        "ask-digest",
        "another-word",
        &[("= digest", "= layers")],
        Bad,
    ),
    (
        "ask-digest",
        "a-tag-in-the-source",
        &[("/nginx", "/nginx:1.31")],
        Bad,
    ),
    ("ask-digest", "no-path", &[("/library/nginx", "")], Bad),
    (
        "ask-digest",
        "an-address",
        &[("docker.io", "10.0.0.7:5000")],
        Bad,
    ),
    (
        "ask-digest",
        "a-url",
        &[("docker.io", "https://docker.io")],
        Bad,
    ),
    (
        "ask-digest",
        "a-tag-with-a-slash",
        &[("1.31.2-alpine", "../latest")],
        Bad,
    ),
    (
        "ask-digest",
        "another-version",
        &[("version = 1", "version = 3")],
        Bad,
    ),
    (
        "ask-tags",
        "from-a-tag",
        &[("= yes\n", "= yes\ntag = v2.7.0\n")],
        Good,
    ),
    (
        "ask-tags",
        "from-two-tags",
        &[("= yes\n", "= yes\ntag = v2.7.0\ntag = v2.7.1\n")],
        Bad,
    ),
    (
        "ask-tags",
        "from-no-tag",
        &[("= yes\n", "= yes\ntag = v2&n=9\n")],
        Bad,
    ),
    (
        "ask-tags",
        "from-a-tag-and-a-digest",
        &[("= yes\n", "= yes\ntag = v2.7.0\ndigest = <a>\n")],
        Bad,
    ),
    (
        "ask-tags",
        "with-a-digest",
        &[("= yes\n", "= yes\ndigest = <a>\n")],
        Bad,
    ),
    ("ask-tags", "public", &[("private = yes\n", "")], Good),
    ("ask-about", "no-digest", &[("digest = <a>\n", "")], Bad),
    (
        "ask-about",
        "with-a-tag",
        &[("digest =", "tag = latest\ndigest =")],
        Bad,
    ),
    ("found-digest", "without", &[("digest = <a>\n", "")], Bad),
    (
        "found-digest",
        "for-tags",
        &[("ask = digest", "ask = tags")],
        Bad,
    ),
    (
        "found-digest",
        "for-about",
        &[("ask = digest", "ask = about")],
        Bad,
    ),
    (
        "found-digest",
        "but-not-found",
        &[("= ok", "= not_found")],
        Bad,
    ),
    (
        "found-digest",
        "and-a-tag",
        &[("digest = <a>\n", "digest = <a>\ntag = latest\n")],
        Bad,
    ),
    (
        "found-digest",
        "and-a-port",
        &[("digest = <a>\n", "digest = <a>\nport = 80\n")],
        Bad,
    ),
    (
        "found-digest",
        "and-retry",
        &[("= ok\n", "= ok\nretry = 5\n")],
        Bad,
    ),
    (
        "found-digest",
        "another-result",
        &[("= ok", "= perhaps")],
        Bad,
    ),
    (
        "found-tags",
        "none-left-out",
        &[("left_out = 2\n", "")],
        Good,
    ),
    (
        "found-tags",
        "zero-left-out",
        &[("left_out = 2", "left_out = 0")],
        Bad,
    ),
    (
        "found-tags",
        "no-tags",
        &[("tag = 1.31.1\ntag = 1.31.2\ntag = latest\n", "")],
        Good,
    ),
    (
        "found-tags",
        "twice",
        &[("tag = latest\n", "tag = latest\ntag = latest\n")],
        Bad,
    ),
    (
        "found-tags",
        "not-sorted",
        &[(
            "tag = 1.31.1\ntag = 1.31.2\n",
            "tag = 1.31.2\ntag = 1.31.1\n",
        )],
        Bad,
    ),
    ("found-tags", "no-tag", &[("= latest", "= a/b")], Bad),
    (
        "found-tags",
        "but-too-large",
        &[("= ok", "= too_large")],
        Bad,
    ),
    (
        "found-tags",
        "for-about",
        &[("ask = tags", "ask = about")],
        Bad,
    ),
    (
        "found-about",
        "nothing",
        &[(
            "port = 53\nport = 53/udp\nport = 8080\nfolder = /config\nfolder = /data\n",
            "",
        )],
        Good,
    ),
    (
        "found-about",
        "udp-first",
        &[("port = 53\nport = 53/udp\n", "port = 53/udp\nport = 53\n")],
        Bad,
    ),
    (
        "found-about",
        "by-bytes",
        &[(
            "port = 53\nport = 53/udp\nport = 8080\n",
            "port = 8080\nport = 9\n",
        )],
        Bad,
    ),
    (
        "found-about",
        "by-number",
        &[("port = 53\n", "port = 9\nport = 53\n")],
        Good,
    ),
    (
        "found-about",
        "port-twice",
        &[("port = 8080\n", "port = 8080\nport = 8080\n")],
        Bad,
    ),
    (
        "found-about",
        "tcp-is-not-written",
        &[("= 8080", "= 8080/tcp")],
        Bad,
    ),
    (
        "found-about",
        "folder-of-the-kernel",
        &[("= /data", "= /proc/1")],
        Bad,
    ),
    (
        "found-about",
        "folders-not-sorted",
        &[(
            "folder = /config\nfolder = /data\n",
            "folder = /data\nfolder = /config\n",
        )],
        Bad,
    ),
    (
        "found-about",
        "folder-before-port",
        &[("port = 53\n", "folder = /a\nport = 53\n")],
        Bad,
    ),
    (
        "found-about",
        "for-digest",
        &[("ask = about", "ask = digest")],
        Bad,
    ),
    (
        "found-about",
        "only-that-it-has-a-check",
        &[
            (
                "port = 53\nport = 53/udp\nport = 8080\nfolder = /config\nfolder = /data\nmade = 1798900000\nsize_mb = 109\nuser = postgres:70\n",
                "",
            ),
            (
                "= no\nlink = https://github.com/docker-library/postgres\n",
                "= yes\n",
            ),
        ],
        Good,
    ),
    ("found-about", "no-health", &[("health = no\n", "")], Bad),
    (
        "found-about",
        "health-in-words",
        &[("= no\n", "= none\n")],
        Bad,
    ),
    (
        "found-about",
        "user-twice",
        &[("user = postgres:70\n", "user = postgres:70\nuser = root\n")],
        Bad,
    ),
    (
        "found-about",
        "user-with-a-space",
        &[("postgres:70", "postgres 70")],
        Bad,
    ),
    (
        "found-about",
        "date-in-words",
        &[("1798900000", "2026-12-30")],
        Bad,
    ),
    (
        "found-about",
        "size-with-a-unit",
        &[("= 109", "= 109MB")],
        Bad,
    ),
    (
        "found-about",
        "link-without-tls",
        &[("https://", "http://")],
        Bad,
    ),
    (
        "found-about",
        "link-with-a-question",
        &[("/postgres\n", "/postgres?a=b\n")],
        Bad,
    ),
    (
        "found-about",
        "a-label-of-another-name",
        &[("link =", "title =")],
        Bad,
    ),
    (
        "found-digest",
        "and-health",
        &[("digest = <a>\n", "digest = <a>\nhealth = no\n")],
        Bad,
    ),
    (
        "found-tags",
        "and-a-link",
        &[(
            "tag = latest\n",
            "tag = latest\nlink = https://example.com/\n",
        )],
        Bad,
    ),
    (
        "found-nothing",
        "with-a-size",
        &[("not_found\n", "not_found\nsize_mb = 5\n")],
        Bad,
    ),
    ("found-limit", "no-time", &[("retry = 3600\n", "")], Good),
    ("found-limit", "zero", &[("3600", "0")], Bad),
    ("found-limit", "a-day", &[("3600", "86400")], Good),
    ("found-limit", "over-a-day", &[("3600", "86401")], Bad),
    (
        "found-limit",
        "but-unreachable",
        &[("registry_limit", "unreachable")],
        Bad,
    ),
    (
        "found-nothing",
        "unreachable",
        &[("not_found", "unreachable")],
        Good,
    ),
    (
        "found-nothing",
        "too-large",
        &[("not_found", "too_large")],
        Good,
    ),
    (
        "found-nothing",
        "bad-answer",
        &[("not_found", "bad_answer")],
        Good,
    ),
    (
        "found-nothing",
        "with-a-digest",
        &[("not_found\n", "not_found\ndigest = <a>\n")],
        Bad,
    ),
    (
        "versions",
        "never-seen",
        &[(
            "seen = 1.31.1 <a> 1798000000\nseen = 1.31.2 <a> 1798500000\nseen = 1.31.2 <b> 1798400000\n",
            "",
        )],
        Good,
    ),
    (
        "versions",
        "failed",
        &[("code = ok", "code = registry_limit")],
        Good,
    ),
    (
        "versions",
        "another-code",
        &[("code = ok", "code = denied")],
        Bad,
    ),
    (
        "versions",
        "two-first-times",
        &[(
            "seen = 1.31.2 <b>",
            "seen = 1.31.2 <a> 1798600000\nseen = 1.31.2 <b>",
        )],
        Bad,
    ),
    (
        "versions",
        "not-sorted",
        &[(
            "seen = 1.31.1 <a> 1798000000\nseen = 1.31.2 <a> 1798500000\n",
            "seen = 1.31.2 <a> 1798500000\nseen = 1.31.1 <a> 1798000000\n",
        )],
        Bad,
    ),
    ("versions", "no-time", &[(" 1798000000", "")], Bad),
];

pub(super) const LIMITS: &[Limit] = &[
    (
        "found-about",
        "folder",
        "folder = /config\nfolder = /data\n",
        "folder = /f/#\n",
        64,
    ),
    (
        "versions",
        "seen",
        "seen = 1.31.1 <a> 1798000000\nseen = 1.31.2 <a> 1798500000\nseen = 1.31.2 <b> 1798400000\n",
        "seen = 1.# <a> 1798000000\n",
        256,
    ),
];
