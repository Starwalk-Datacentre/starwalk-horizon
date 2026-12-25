//! The types that revisions 23 and 24 added to C1 3.4, keys that repeat (C1 3.3), the limits a contract
//! may raise (C1 3.6), and the order of two tags in a line (C1 3.4.2).
//!
//! The formats that use these types come with rules of their own, so a value at the edge of its
//! type would be refused there for another reason. The group `types` therefore has a small format
//! that no contract has: `starwalk-types`, with one key for each type. `tests/vectors/README.md`
//! lists its keys.

use std::cmp::Ordering;

use super::docs::Group;
use super::mutations::mutate_once;
use super::{Set, docs};
use crate::rng::Rng;
use crate::text::{Code, Kind, Order, Refuse, Schema, many, opt, req};
use crate::types::{self, Item, Part, Ty};

const IMAGE: &[Part] = &[
    Part::Is(Ty::Name),
    Part::Is(Ty::Tag),
    Part::Dash(Ty::Digest),
];
const MOUNT: &[Part] = &[Part::Is(Ty::Name), Part::Is(Ty::Folder)];
const MIRROR: &[Part] = &[Part::Is(Ty::Registry), Part::Or(Ty::Registry, Ty::Source)];

/// The format of the group `types`. `mark` is the one key that must be there, so that a line
/// always follows the ones a case is about. The limits are those of an approval (C2 3).
pub static TYPES: Schema = Schema {
    format: "starwalk-types",
    versions: &[1],
    max_bytes: 131_072,
    max_lines: 4096,
    max_line: 16640,
    top: &[
        opt("names", Ty::Set(Item::Name)),
        opt("folders", Ty::Set(Item::Folder)),
        opt("choice", Ty::Words(&["restart", "start", "stop"])),
        opt("source", Ty::Source),
        opt("tag", Ty::Tag),
        opt("line", Ty::Line),
        opt("docker", Ty::Dockerid),
        many("alias", Ty::Alias, Order::Sorted, 3),
        opt("user", Ty::Who),
        opt("inside", Ty::Inside),
        opt("folder", Ty::Folder),
        opt("link", Ty::Link),
        opt("text", Ty::Str),
        many("word", Ty::Str, Order::Given, 3),
        many("setting", Ty::Assigned, Order::By(0), 3),
        opt("port", Ty::InnerPort),
        many("image", Ty::Row(IMAGE), Order::By(0), 3),
        many("mount", Ty::Row(MOUNT), Order::By(1), 3),
        opt("mirror", Ty::Row(MIRROR)),
        opt("moment", Ty::Moment),
        opt("device", Ty::Device),
        req("mark", Ty::Uint),
    ],
    tails: &[],
    sections: &[Kind {
        name: "part",
        keys: &[many("word", Ty::Str, Order::Given, 2)],
        max: 2100,
    }],
};

const HEAD: &str = "format = starwalk-types\nversion = 1\n";

/// A document of the format with these lines, and `mark` after them.
fn document(lines: &[String]) -> String {
    let mut out = HEAD.to_string();
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("mark = 1\n");
    out
}

fn one(key: &str, value: &str) -> String {
    document(&[format!("{key} = {value}")])
}

/// How a value should come out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edge {
    /// The document is good.
    In,
    /// It is `bad_format`.
    Out,
    /// It is `too_large`.
    Over,
}

use Edge::{In, Out, Over};

fn expect(g: &mut Group<'_>, name: &str, raw: &[u8], edge: Edge) -> Result<(), String> {
    match edge {
        In => g.expect(name, raw, None, true),
        Out => g.expect_code(name, raw, None, Code::BadFormat),
        Over => g.expect_code(name, raw, None, Code::TooLarge),
    }
}

/// A type: its name in a case, the key that has it, and the values with what should come out.
type Table = (
    &'static str,
    &'static str,
    Vec<(&'static str, String, Edge)>,
);

fn t(label: &'static str, value: impl Into<String>, edge: Edge) -> (&'static str, String, Edge) {
    (label, value.into(), edge)
}

/// Any text, as a value by itself.
fn texts() -> Table {
    let every: String = (b'!'..=b'~')
        .map(char::from)
        .flat_map(|c| if c == '\\' { vec![c, c] } else { vec![c] })
        .collect();
    let values = vec![
        t("one-letter", "a", In),
        t("space-inside", "a b", In),
        t("two-spaces-inside", "a  b", In),
        t("every-printable-character", every, In),
        t("backslash", r"\\", In),
        t("backslash-then-n", r"\\n", In),
        t("line-break", r"\n", In),
        t("tab", r"\t", In),
        t("breaks-at-both-ends", r"\na\n", In),
        t("nothing", r"\e", In),
        t("space-alone", r"\s", In),
        t("two-spaces-alone", r"\s\s", In),
        t("three-spaces-alone", r"\s \s", In),
        t("space-first", r"\sa", In),
        t("space-last", r"a\s", In),
        t("two-spaces-first", r"\s a", In),
        t("two-spaces-last", r"a \s", In),
        t("number-1", r"\u{1}", In),
        t("number-8", r"\u{8}", In),
        t("number-b", r"\u{b}", In),
        t("number-d", r"\u{d}", In),
        t("number-1f", r"\u{1f}", In),
        t("number-7f", r"\u{7f}", In),
        t("number-80", r"\u{80}", In),
        t("number-e9-inside", r"caf\u{e9} au lait", In),
        t("number-d7ff", r"\u{d7ff}", In),
        t("number-e000", r"\u{e000}", In),
        t("number-ffff", r"\u{ffff}", In),
        t("number-1f600", r"\u{1f600}", In),
        t("number-10ffff", r"\u{10ffff}", In),
        t("number-of-a-wide-space-first", r"\u{3000}a", In),
        t("empty", "", Out),
        t("space-first-as-itself", " a", Out),
        t("space-last-as-itself", "a ", Out),
        t("escaped-space-inside", r"a\sb", Out),
        t("three-escaped-spaces", r"\s\s\s", Out),
        t("nothing-then-more", r"\ea", Out),
        t("more-then-nothing", r"a\e", Out),
        t("nothing-twice", r"\e\e", Out),
        t("one-backslash", r"\", Out),
        t("backslash-last", r"a\", Out),
        t("three-backslashes", r"\\\", Out),
        t("letter-r", r"a\rb", Out),
        t("letter-0", r"a\0b", Out),
        t("letter-n-in-upper-case", r"a\Nb", Out),
        t("letter-u-in-upper-case", r"\U{e9}", Out),
        t("quote", "a\\\"b", Out),
        t("two-hex-digits", r"\x41", Out),
        t("number-0", r"\u{0}", Out),
        t("number-with-no-digit", r"\u{}", Out),
        t("number-with-a-zero-in-front", r"\u{0e9}", Out),
        t("number-in-upper-case", r"\u{E9}", Out),
        t("number-with-a-plus", r"\u{+e9}", Out),
        t("number-with-a-space", r"\u{ e9}", Out),
        t("number-with-an-underscore", r"\u{e_9}", Out),
        t("number-with-another-letter", r"\u{eg}", Out),
        t("number-d800", r"\u{d800}", Out),
        t("number-dfff", r"\u{dfff}", Out),
        t("number-110000", r"\u{110000}", Out),
        t("number-ffffff", r"\u{ffffff}", Out),
        t("number-of-7-digits", r"\u{1000000}", Out),
        t("number-of-a-space", r"a\u{20}b", Out),
        t("number-of-a-letter", r"\u{41}", Out),
        t("number-of-a-tilde", r"\u{7e}", Out),
        t("number-of-a-backslash", r"\u{5c}", Out),
        t("number-of-a-line-break", r"\u{a}", Out),
        t("number-of-a-tab", r"\u{9}", Out),
        t("number-with-no-braces", r"\u00e9", Out),
        t("number-not-closed", r"\u{e9", Out),
        t("number-not-opened", r"\ue9}", Out),
        t("a-raw-character", "caf\u{e9}", Out),
        t("a-raw-tab", "a\tb", Out),
    ];
    ("string", "text", values)
}

/// A name, an equals sign, and any text. No text is nothing here.
fn settings() -> Table {
    let values = vec![
        t("value", "TZ=Europe/Berlin", In),
        t("no-text", "TZ=", In),
        t("equals-sign-in-the-text", "A=b=c", In),
        t("text-of-one-equals-sign", "A==", In),
        t("underscore-first", "_a=b", In),
        t("dot-and-hyphen", "a.b-c=d", In),
        t("space-first-in-the-text", r"A=\sb", In),
        t("text-of-one-space", r"A=\s", In),
        t("space-last-in-the-text", r"A=b\s", In),
        t("name-of-128", format!("{}=b", "A".repeat(128)), In),
        t("name-of-129", format!("{}=b", "A".repeat(129)), Out),
        t("no-text-as-a-value-has-it", r"A=\e", Out),
        t("space-as-itself-first-in-the-text", "A= b", Out),
        t("space-as-itself-last-in-the-text", "A=b ", Out),
        t("no-equals-sign", "A", Out),
        t("no-name", "=b", Out),
        t("digit-first", "1A=b", Out),
        t("hyphen-first", "-A=b", Out),
        t("dot-first", ".A=b", Out),
        t("space-in-the-name", "A B=c", Out),
        t("space-before-the-equals-sign", "A =b", Out),
        t("escape-in-the-name", r"A\n=b", Out),
        t("bad-escape-in-the-text", r"A=\x41", Out),
    ];
    ("setting", "setting", values)
}

fn sets() -> Vec<Table> {
    let names = |n: usize| -> String {
        let names: Vec<String> = (0..n).map(|i| format!("n{i:02}")).collect();
        names.join(",")
    };
    vec![
        (
            "set-of-names",
            "names",
            vec![
                t("none", "none", In),
                t("one", "a", In),
                t("two", "a,b", In),
                t("name-that-starts-with-none", "none-a", In),
                t("name-that-ends-with-none", "a-none", In),
                t("max-64-items", names(64), In),
                t("none-and-a-name", "none,z", Out),
                t("a-name-and-none", "a,none", Out),
                t("none-twice", "none,none", Out),
                t("none-in-upper-case", "NONE", Out),
                t("empty", "", Out),
                t("star", "*", Out),
                t("unsorted", "b,a", Out),
                t("duplicate", "a,a", Out),
                t("space-after-comma", "a, b", Out),
                t("trailing-comma", "a,", Out),
                t("65-items", names(65), Over),
                t("65-items-with-none", format!("{},none", names(64)), Over),
                t("65-items-not-sorted", format!("{},a", names(64)), Over),
            ],
        ),
        (
            "set-of-folders",
            "folders",
            vec![
                t("none", "none", In),
                t("one", "/mnt", In),
                t("three", "/media,/mnt,/srv", In),
                t("colon", "/srv/a:b", In),
                t("escaped-character", r"/srv/caf\u{e9}", In),
                t("unsorted", "/mnt,/media", Out),
                t("space-inside", "/mnt/my media", Out),
                t("not-a-folder", "/mnt,srv", Out),
                t("slash-last", "/mnt/", Out),
                t("the-root", "/", Out),
            ],
        ),
        (
            "set-of-fixed-words",
            "choice",
            vec![
                t("none", "none", In),
                t("one", "start", In),
                t("all", "restart,start,stop", In),
                t("another-word", "pause", Out),
                t("another-word-among-them", "pause,start", Out),
                t("unsorted", "start,restart", Out),
            ],
        ),
    ]
}

fn names_from_outside() -> Vec<Table> {
    let of = |n: usize| "a".repeat(n);
    let digest = format!("@sha256:{}", "a".repeat(64));
    let source = |n: usize| format!("docker.io/{}", "a".repeat(n - 10));
    vec![
        (
            "source",
            "source",
            vec![
                t("docker-hub", "docker.io/library/postgres", In),
                t("port", "localhost:5000/a", In),
                t("separators-in-the-path", "ghcr.io/a/b_c.d-e", In),
                t("max-183", source(183), In),
                t("over-184", source(184), Out),
                t("tag", "docker.io/library/postgres:16", Out),
                t("digest", format!("docker.io/a{digest}"), Out),
                t("no-registry", "postgres", Out),
                t("no-path", "docker.io/", Out),
                t("empty-segment", "docker.io//a", Out),
                t("slash-last", "docker.io/a/", Out),
                t("upper-registry", "Docker.io/a", Out),
                t("upper-path", "docker.io/A", Out),
                t("address", "10.0.0.5/a", Out),
                t("two-underscores", "docker.io/a__b", In),
                t("three-underscores", "docker.io/a___b", Out),
                t("two-underscores-twice", "docker.io/a__b__c", In),
                t("many-hyphens", "docker.io/a----b", In),
                t("two-dots", "docker.io/a..b", Out),
                t("two-kinds-together", "docker.io/a-_b", Out),
                t("two-kinds-around-two", "docker.io/a_-_b", Out),
                t("two-underscores-first", "docker.io/__a", Out),
                t("two-hyphens-last", "docker.io/a--", Out),
                t("two-underscores-before-the-slash", "docker.io/a__/b", Out),
                t("empty", "", Out),
            ],
        ),
        (
            "tag",
            "tag",
            vec![
                t("version", "16.9-alpine", In),
                t("word", "latest", In),
                t("underscore-first", "_a", In),
                t("digit", "0", In),
                t("every-kind-of-character", "Aa0_b.c-d", In),
                t("dot-last", "1.", In),
                t("max-128", of(128), In),
                t("over-129", of(129), Out),
                t("dot-first", ".a", Out),
                t("hyphen-first", "-a", Out),
                t("slash", "a/b", Out),
                t("colon", "a:b", Out),
                t("plus", "1.0+a", Out),
                t("star", "1.*", Out),
                t("space", "a b", Out),
                t("empty", "", Out),
            ],
        ),
        (
            "line",
            "line",
            vec![
                t("one-star", "16.*-alpine", In),
                t("two-stars", "1.*.*", In),
                t("every-version", "*.*.*", In),
                t("one-tag", "nightly", In),
                t("one-tag-of-digits", "16", In),
                t("star-alone", "*", In),
                t("star-after-a-letter", "v*", In),
                t("star-between-letters", "a*b", In),
                t("star-then-dot", "1.*.", In),
                t("max-8-stars", "*.*.*.*.*.*.*.*", In),
                t("max-128", format!("*.{}", of(126)), In),
                t("over-129", format!("*.{}", of(127)), Out),
                t("over-9-stars", "*.*.*.*.*.*.*.*.*", Out),
                t("digit-before-the-star", "16*", Out),
                t("digit-after-the-star", "*16", Out),
                t("digit-before-a-star-inside", "1.6*.2", Out),
                t("two-stars-side-by-side", "1.**", Out),
                t("dot-first", ".*", Out),
                t("hyphen-first", "-*", Out),
                t("space", "1.* a", Out),
                t("slash", "a/*", Out),
                t("empty", "", Out),
            ],
        ),
        (
            "docker-id",
            "docker",
            vec![
                t("64-hex", "0".repeat(64), In),
                t("63-hex", "0".repeat(63), Out),
                t("65-hex", "0".repeat(65), Out),
                t("upper", "F".repeat(64), Out),
                t("digest", format!("sha256:{}", "0".repeat(64)), Out),
            ],
        ),
        (
            "alias",
            "alias",
            vec![
                t("name", "db", In),
                t("digit", "0", In),
                t("upper", "DB", In),
                t("dot-underscore-hyphen", "a.b_c-d", In),
                t("max-63", of(63), In),
                t("over-64", of(64), Out),
                t("underscore-first", "_a", Out),
                t("hyphen-first", "-a", Out),
                t("dot-first", ".a", Out),
                t("space", "a b", Out),
                t("colon", "a:b", Out),
                t("empty", "", Out),
            ],
        ),
        (
            "who",
            "user",
            vec![
                t("root-number", "0", In),
                t("user-and-group-numbers", "1000:1000", In),
                t("user-name", "node", In),
                t("user-and-group-names", "www-data:www-data", In),
                t("name-and-number", "node:0", In),
                t("every-kind-of-character", "Aa0_b.c-d", In),
                t("max-32-and-32", format!("{0}:{0}", of(32)), In),
                t("underscore-first", "_apt", In),
                t("digit-first", "0a", In),
                t("zeros-then-a-letter", "00a:0b", In),
                t("max-number", "4294967295:4294967295", In),
                t("over-number", "4294967296", Out),
                t("two-zeros", "00", Out),
                t("group-with-a-zero-in-front", "a:01", Out),
                t("hyphen-first", "-x", Out),
                t("dot-first", ".x", Out),
                t("group-with-a-hyphen-first", "a:-x", Out),
                t("hyphen-alone", "-", Out),
                t("user-over-33", of(33), Out),
                t("group-over-33", format!("a:{}", of(33)), Out),
                t("no-group", "a:", Out),
                t("no-user", ":a", Out),
                t("three-parts", "a:b:c", Out),
                t("space", "a b", Out),
                t("slash", "a/b", Out),
                t("empty", "", Out),
            ],
        ),
        (
            "link",
            "link",
            vec![
                t("root", "https://example.com/", In),
                t("path", "https://web.example.com/a/b.html", In),
                t("address", "https://10.0.0.5/a", In),
                t("every-kind-of-character", "https://a.b/aZ09._~/-", In),
                t("max-200", format!("https://a.b/{}", of(188)), In),
                t("over-201", format!("https://a.b/{}", of(189)), Out),
                t("no-path", "https://example.com", Out),
                t("no-host", "https:///a", Out),
                t("not-tls", "http://example.com/a", Out),
                t("upper-scheme", "HTTPS://example.com/a", Out),
                t("upper-host", "https://Example.com/a", Out),
                t("port", "https://example.com:8443/a", Out),
                t("user", "https://a@example.com/", Out),
                t("query", "https://example.com/a?b", Out),
                t("fragment", "https://example.com/a#b", Out),
                t("percent", "https://example.com/a%20b", Out),
                t("space", "https://example.com/a b", Out),
                t("empty", "", Out),
            ],
        ),
        (
            "moment",
            "moment",
            vec![
                t("time", "1798100060.123", In),
                t("zeros", "1.000", In),
                t("max", "99999999999.999", In),
                t("time-of-12-digits", "100000000000.000", Out),
                t("time-0", "0.001", Out),
                t("leading-zero", "01.001", Out),
                t("no-dot", "1798100060123", Out),
                t("no-time", ".123", Out),
                t("no-thousandths", "1798100060.", Out),
                t("time-alone", "1798100060", Out),
                t("two-digits", "1798100060.12", Out),
                t("four-digits", "1798100060.1234", Out),
                t("two-dots", "1798100060.12.3", Out),
                t("comma", "1798100060,123", Out),
                t("letter", "1798100060.12a", Out),
                t("plus", "1798100060.+12", Out),
                t("space", "1798100060. 12", Out),
                t(
                    "escaped-character",
                    r"1798100060.
3",
                    Out,
                ),
                t("empty", "", Out),
            ],
        ),
        (
            "device",
            "device",
            vec![
                t("one-part", "/dev/ttyUSB0", In),
                t("more-parts", "/dev/serial/by-id/usb-a_b:1.0-if00", In),
                t("space-inside", "/dev/my stick", In),
                t("escaped-character", r"/dev/caf\u{e9}", In),
                t("max-1024", format!("/dev/{}", of(1019)), In),
                t("over-1025", format!("/dev/{}", of(1020)), Over),
                t("the-folder-itself", "/dev", Out),
                t("slash-last", "/dev/", Out),
                t("starts-like-dev", "/device/a", Out),
                t("another-folder", "/srv/dev/a", Out),
                t("two-dots", "/dev/../etc", Out),
                t("two-slashes", "/dev//a", Out),
                t("no-slash-first", "dev/a", Out),
                t("upper", "/DEV/a", Out),
                t("empty", "", Out),
            ],
        ),
        (
            "inner-port",
            "port",
            vec![
                t("tcp", "80", In),
                t("udp", "53/udp", In),
                t("max", "65535/udp", In),
                t("zero", "0", Out),
                t("over", "65536/udp", Out),
                t("tcp-said", "53/tcp", Out),
                t("nothing-after-the-slash", "53/", Out),
                t("leading-zero", "053/udp", Out),
                t("udp-twice", "53/udp/udp", Out),
                t("no-number", "/udp", Out),
                t("space", "53 /udp", Out),
            ],
        ),
    ]
}

fn paths() -> Vec<Table> {
    // What both kinds of path take and refuse.
    let both = || {
        vec![
            t("one-part", "/a", In),
            t("space-inside", "/data/my files", In),
            t("space-last", r"/a\s", In),
            t("dot-first-in-a-part", "/a/.b", In),
            t("three-dots", "/a/...", In),
            t("escaped-character", r"/caf\u{e9}/a", In),
            t("line-break", r"/a\nb", In),
            t("max-1024", format!("/{}", "a".repeat(1023)), In),
            t("over-1025", format!("/{}", "a".repeat(1024)), Over),
            t("the-root", "/", Out),
            t("no-slash-first", "a/b", Out),
            t("home", "~/a", Out),
            t("slash-last", "/a/", Out),
            t("two-slashes-first", "//a", Out),
            t("two-slashes-inside", "/a//b", Out),
            t("one-dot", "/a/./b", Out),
            t("two-dots-last", "/a/..", Out),
            t("two-dots-first", "/../a", Out),
            t("a-dot-by-its-number", r"/a/\u{2e}", Out),
            t("a-slash-by-its-number", r"/a\u{2f}b", Out),
            t("no-text", r"\e", Out),
            t("empty", "", Out),
        ]
    };
    let mut inside = both();
    inside.extend([
        t("starts-like-proc", "/process", In),
        t("starts-like-dev", "/dev-tools", In),
        t("proc-further-down", "/var/proc", In),
        t("colon", "/a:b", Out),
        t("comma", "/a,b", Out),
        t("proc", "/proc", Out),
        t("in-proc", "/proc/1", Out),
        t("sys", "/sys", Out),
        t("dev", "/dev", Out),
        t("in-dev", "/dev/sda", Out),
    ]);
    let mut folder = both();
    folder.extend([
        t("colon", "/srv/a:b", In),
        t("comma", "/srv/a,b", In),
        t("proc", "/proc", In),
        t("in-dev", "/dev/sda", In),
    ]);
    vec![("inside", "inside", inside), ("folder", "folder", folder)]
}

fn rows() -> Vec<Table> {
    let digest = format!("sha256:{}", "a".repeat(64));
    vec![
        (
            "row",
            "image",
            vec![
                t("digest", format!("db 16.9 {digest}"), In),
                t("hyphen-for-none", "db 16.9 -", In),
                t("two-parts", "db 16.9", Out),
                t("four-parts", "db 16.9 - -", Out),
                t("two-spaces", "db  16.9 -", Out),
                t("two-hyphens", "db 16.9 --", Out),
                t("hyphen-where-a-part-is-needed", "db - -", Out),
                t("bad-first-part", "DB 16.9 -", Out),
                t("bad-last-part", "db 16.9 sha256:aa", Out),
                t("parts-in-another-order", format!("db {digest} 16.9"), Out),
            ],
        ),
        (
            "row-with-a-path",
            "mount",
            vec![
                t("path", "db /a", In),
                t("spaces-in-the-path", "db /a b  c", In),
                t("space-last-in-the-path", r"db /a\s", In),
                t("max-1024", format!("db /{}", "a".repeat(1020)), In),
                t("over-1025", format!("db /{}", "a".repeat(1021)), Over),
                t("no-path", "db", Out),
                t("two-spaces", "db  /a", Out),
                t("no-name", "/a", Out),
                t("not-a-path", "db a", Out),
            ],
        ),
        (
            "row-with-one-of-two",
            "mirror",
            vec![
                t("the-first", "docker.io mirror.example.com", In),
                t("the-second", "docker.io mirror.example.com/hub", In),
                t("neither", "docker.io mirror.example.com/", Out),
                t("one-part", "docker.io", Out),
                t("three-parts", "docker.io a.io b.io", Out),
            ],
        ),
    ]
}

/// Keys that repeat (C1 3.3), and what decides when a document has more than one fault (C1 3.8).
fn repeats(g: &mut Group<'_>) -> Result<(), String> {
    let lines = |lines: &[&str]| lines.iter().map(|l| (*l).to_string()).collect::<Vec<_>>();
    for (name, given, edge) in [
        (
            "given-three-lines",
            &["word = b", "word = a", "word = b"][..],
            In,
        ),
        (
            "given-four-lines",
            &["word = a", "word = b", "word = c", "word = d"],
            Over,
        ),
        (
            "given-four-lines-the-last-is-bad",
            &["word = a", "word = b", "word = c", r"word = \x"],
            Over,
        ),
        (
            "given-four-lines-the-second-is-bad",
            &["word = a", r"word = \x", "word = c", "word = d"],
            Out,
        ),
        (
            "given-four-lines-the-last-has-no-value",
            &["word = a", "word = b", "word = c", "word = "],
            Out,
        ),
        (
            "sorted-three-lines",
            &["alias = a", "alias = b", "alias = c"],
            In,
        ),
        (
            "sorted-by-bytes",
            &["alias = B", "alias = a", "alias = a-b"],
            In,
        ),
        ("sorted-two-equal", &["alias = a", "alias = a"], Out),
        ("sorted-the-other-way", &["alias = b", "alias = a"], Out),
        (
            "sorted-the-third-goes-back",
            &["alias = a", "alias = c", "alias = b"],
            Out,
        ),
        (
            "sorted-four-lines-the-last-goes-back",
            &["alias = a", "alias = c", "alias = d", "alias = b"],
            Over,
        ),
        // By its name, not by the whole value: the equals sign sorts after the dot.
        ("by-name", &["setting = A=1", "setting = A.B=2"], In),
        (
            "by-name-as-the-whole-value-sorts",
            &["setting = A.B=2", "setting = A=1"],
            Out,
        ),
        (
            "by-name-two-equal",
            &["setting = A=1", "setting = A=2"],
            Out,
        ),
        ("by-the-second-part", &["mount = b /a", "mount = a /b"], In),
        (
            "by-the-second-part-two-equal",
            &["mount = a /a", "mount = b /a"],
            Out,
        ),
        (
            "by-the-second-part-as-the-whole-value-sorts",
            &["mount = a /b", "mount = b /a"],
            Out,
        ),
        ("by-the-first-part", &["image = a 2 -", "image = b 1 -"], In),
        (
            "by-the-first-part-two-equal",
            &["image = a 1 -", "image = a 2 -"],
            Out,
        ),
        ("lines-apart", &["word = a", "port = 80", "word = b"], Out),
        (
            "lines-with-an-empty-one-between",
            &["word = a", "", "word = b"],
            Out,
        ),
        ("in-the-wrong-place", &["port = 80", "word = a"], Out),
        ("a-key-that-stands-once", &["tag = a", "tag = b"], Out),
    ] {
        let raw = document(&lines(given));
        expect(g, &format!("rule-repeat-{name}"), raw.as_bytes(), edge)?;
    }
    let part = |words: usize| format!("{HEAD}mark = 1\n\n[part a]\n{}", "word = x\n".repeat(words));
    for (name, words, edge) in [
        ("in-a-section-none", 0, In),
        ("in-a-section-two-lines", 2, In),
        ("in-a-section-three-lines", 3, Over),
    ] {
        expect(
            g,
            &format!("rule-repeat-{name}"),
            part(words).as_bytes(),
            edge,
        )?;
    }
    // A word that is not on the list is a rule of the document, and comes after every line.
    let long = format!("tag = {}", "a".repeat(1025));
    for (name, given, edge) in [
        (
            "word-not-on-the-list-then-a-long-value",
            ["choice = pause", &long],
            Over,
        ),
        (
            "word-that-is-no-name-then-a-long-value",
            ["choice = PAUSE", &long],
            Out,
        ),
        (
            "bad-value-then-a-long-value",
            ["source = postgres", &long],
            Out,
        ),
        ("long-value-then-a-bad-one", [&long, "line = 1*"], Over),
    ] {
        let raw = document(&lines(&given));
        expect(g, &format!("rule-order-{name}"), raw.as_bytes(), edge)?;
    }
    Ok(())
}

/// The limits that this format raises, as a contract may (C1 3.6), and the ones it does not.
fn limits(g: &mut Group<'_>) -> Result<(), String> {
    let text = |n: usize| "a".repeat(n);
    let value = |key: &str, value: String| one(key, &value).into_bytes();
    let line = |n: usize| document(&["x".repeat(n - 1)]).into_bytes();
    let parts = |n: usize| -> Vec<u8> {
        let mut out = format!("{HEAD}mark = 1\n");
        for i in 0..n {
            out.push_str(&format!("\n[part p{i:04}]\n"));
        }
        out.into_bytes()
    };
    let cases: Vec<(&str, Vec<u8>, Edge)> = vec![
        ("text-of-16384", value("text", text(16384)), In),
        ("text-of-16385", value("text", text(16385)), Over),
        (
            "text-of-16384-after-a-name",
            value("setting", format!("A={}", text(16384))),
            In,
        ),
        (
            "text-of-16385-after-a-name",
            value("setting", format!("A={}", text(16385))),
            Over,
        ),
        (
            "name-of-1024-before-a-text",
            value("setting", format!("{}=a", text(1024))),
            Out,
        ),
        (
            "name-of-1025-before-a-text",
            value("setting", format!("{}=a", text(1025))),
            Over,
        ),
        (
            "setting-of-1025-with-no-equals-sign",
            value("setting", text(1025)),
            Over,
        ),
        ("value-of-1024", value("tag", text(1024)), Out),
        ("value-of-1025", value("tag", text(1025)), Over),
        ("row-of-1024", value("image", text(1024)), Out),
        ("row-of-1025", value("image", text(1025)), Over),
        ("line-of-16640-bytes", line(16640), Out),
        ("line-of-16641-bytes", line(16641), Over),
        ("2101-lines-valid", parts(1049), In),
        (
            "4096-lines",
            format!("{HEAD}{}", "x\n".repeat(4094)).into_bytes(),
            Out,
        ),
        (
            "4097-lines",
            format!("{HEAD}{}", "x\n".repeat(4095)).into_bytes(),
            Over,
        ),
    ];
    for (name, raw, edge) in cases {
        expect(g, &format!("limit-{name}"), &raw, edge)?;
    }
    Ok(())
}

/// A document with every key, for the changed copies.
fn full() -> String {
    let lines = [
        "names = admin,web".to_string(),
        "folders = /media,/mnt,/srv".to_string(),
        "choice = restart,start".to_string(),
        "source = docker.io/library/postgres".to_string(),
        "tag = 16.9-alpine".to_string(),
        "line = 16.*-alpine".to_string(),
        format!("docker = {}", "4d".repeat(32)),
        "alias = cache".to_string(),
        "alias = db".to_string(),
        "user = 1000:www-data".to_string(),
        r"inside = /var/lib/my data\s".to_string(),
        r"folder = /srv/caf\u{e9}/a:b".to_string(),
        "link = https://web.example.com/a.html".to_string(),
        r"text = \sone\\two\tthree\n\u{1f600}".to_string(),
        "word = sh".to_string(),
        "word = -c".to_string(),
        r"word = \e".to_string(),
        "setting = LANG=".to_string(),
        "setting = TZ=Europe/Berlin".to_string(),
        "port = 53/udp".to_string(),
        format!("image = app 1.0 sha256:{}", "7e".repeat(32)),
        "image = db 16.9-alpine -".to_string(),
        "mount = db /srv/a".to_string(),
        "mount = app /srv/b c".to_string(),
        "mirror = docker.io mirror.example.com/hub".to_string(),
        "moment = 1798100060.123".to_string(),
        "device = /dev/serial/by-id/usb-1:0".to_string(),
    ];
    format!("{}\n[part one]\nword = a b\nword = \\s\n", document(&lines))
}

/// Pieces that make texts which are nearly right.
const PIECES: [&str; 24] = [
    "\\", "\\\\", "\\n", "\\t", "\\s", "\\e", "\\u{", "}", " ", "a", "n", "s", "e", "u", "{", "0",
    "e9", "20", "d800", "dfff", "10ffff", "110000", "E9", "7f",
];

/// Changed copies of the full document, and texts put together from the pieces, from a seed of
/// their own: the set that came before must stay as it was.
fn changed(g: &mut Group<'_>) {
    let mut rng = Rng::new(0x5eed_2026_1224);
    let full = full().into_bytes();
    for n in 0..48 {
        g.add(
            &format!("mut-full-{n}"),
            &mutate_once(&mut rng, &full),
            None,
        );
    }
    for n in 0..96 {
        let count = rng.between(1, 6);
        let text: String = (0..count)
            .filter_map(|_| PIECES.get(rng.below(PIECES.len())).copied())
            .collect();
        let key = if n % 2 == 0 { "text" } else { "setting" };
        let value = if n % 2 == 0 {
            text
        } else {
            format!("A={text}")
        };
        g.add(&format!("mut-text-{n}"), one(key, &value).as_bytes(), None);
    }
}

// ------------------------------------------------------------------ the order in a line

/// The verdict of the group `line-order`: three lines, a `line` and two tags. It says which of
/// the two tags is the higher one, or that one of them is `outside` the line.
#[must_use]
pub fn line_order(raw: &[u8]) -> String {
    let refused = format!("refuse {}", Code::BadFormat.as_str());
    let Some(text) = std::str::from_utf8(raw)
        .ok()
        .and_then(|t| t.strip_suffix('\n'))
    else {
        return refused;
    };
    let [line, first, second] = text.split('\n').collect::<Vec<_>>()[..] else {
        return refused;
    };
    if !types::is_line(line) || !types::is_tag(first) || !types::is_tag(second) {
        return refused;
    }
    let word = match types::higher_in_line(line, first, second) {
        None => "outside",
        Some(Ordering::Greater) => "first",
        Some(Ordering::Less) => "second",
        Some(Ordering::Equal) => "same",
    };
    format!("accept {word}")
}

fn order_cases(set: &mut Set) -> Result<(), String> {
    let mut add = |name: &str, line: &str, a: &str, b: &str| -> String {
        let raw = format!("{line}\n{a}\n{b}\n").into_bytes();
        let verdict = line_order(&raw);
        set.add("line-order", name, vec![("in", raw)], &verdict);
        verdict
    };
    let max = "9".repeat(18);
    let over = "9".repeat(19);
    for (name, line, a, b, want) in [
        (
            "higher-number",
            "16.*-alpine",
            "16.10-alpine",
            "16.9-alpine",
            "first",
        ),
        (
            "lower-number",
            "16.*-alpine",
            "16.9-alpine",
            "16.10-alpine",
            "second",
        ),
        (
            "same-tag",
            "16.*-alpine",
            "16.9-alpine",
            "16.9-alpine",
            "same",
        ),
        ("first-star-decides", "1.*.*", "1.30.0", "1.29.9", "first"),
        (
            "second-star-decides",
            "1.*.*",
            "1.29.4",
            "1.29.10",
            "second",
        ),
        ("year-first", "*.*.*", "2026.11.1", "2025.12.3", "first"),
        ("equal-numbers-the-shorter", "1.*", "1.2", "1.02", "first"),
        (
            "equal-numbers-the-same-length",
            "1.*.*",
            "1.02.1",
            "1.2.01",
            "first",
        ),
        ("equal-numbers-zero", "1.*", "1.0", "1.000", "first"),
        ("number-before-length", "1.*", "1.03", "1.2", "first"),
        ("largest-number", "1.*", &format!("1.{max}"), "1.1", "first"),
        (
            "one-digit-too-many",
            "1.*",
            &format!("1.{over}"),
            "1.1",
            "outside",
        ),
        (
            "eighteen-digits-with-zeros",
            "1.*",
            "1.000000000000000002",
            "1.1",
            "first",
        ),
        (
            "nineteen-digits-with-zeros",
            "1.*",
            "1.0000000000000000002",
            "1.1",
            "outside",
        ),
        (
            "another-kind",
            "16.*-alpine",
            "16.9-alpine",
            "16.10-bookworm",
            "outside",
        ),
        (
            "another-version",
            "16.*-alpine",
            "17.1-alpine",
            "16.9-alpine",
            "outside",
        ),
        ("no-number", "16.*", "16.x", "16.1", "outside"),
        ("fewer-parts", "*.*.*", "1.2", "1.2.3", "outside"),
        ("more-parts", "*.*", "1.2.3", "1.2", "outside"),
        ("longer-tag", "16.*", "16.1-alpine", "16.1", "outside"),
        ("one-tag", "nightly", "nightly", "nightly", "same"),
        (
            "one-tag-and-another",
            "nightly",
            "nightly",
            "latest",
            "outside",
        ),
        ("digits-in-the-text", "v2-*", "v2-10", "v2-9", "first"),
        (
            "digits-in-the-text-differ",
            "v2-*",
            "v3-10",
            "v2-9",
            "outside",
        ),
        ("star-between-letters", "a*b", "a10b", "a9b", "first"),
        ("star-alone", "*", "20261224", "20251224", "first"),
        ("both-outside", "16.*", "a", "b", "outside"),
    ] {
        let got = add(name, line, a, b);
        if got != format!("accept {want}") {
            return Err(format!(
                "line-order/{name} was meant to be {want}, and is: {got}"
            ));
        }
    }
    for (name, line, a, b) in [
        ("not-a-line", "16*", "161", "162"),
        ("not-a-tag", "16.*", "16.1", "-16.1"),
        ("a-line-for-a-tag", "16.*", "16.*", "16.1"),
        ("empty-tag", "16.*", "", "16.1"),
    ] {
        let got = add(name, line, a, b);
        if got != "refuse bad_format" {
            return Err(format!(
                "line-order/{name} was meant to be refused, and is: {got}"
            ));
        }
    }
    // Tags made to fall inside a line, and then sometimes changed by one character.
    let mut rng = Rng::new(0x5eed_2026_1225);
    let lines = [
        "*",
        "1.*",
        "*.*",
        "v*-rc*",
        "2.*.*-alpine",
        "a*.*b",
        "*_*.*-*",
    ];
    let numbers = [
        "0",
        "00",
        "1",
        "01",
        "2",
        "9",
        "10",
        "010",
        "99",
        "123456789012345678",
    ];
    for n in 0..80 {
        let line = lines.get(rng.below(lines.len())).copied().unwrap_or("*");
        let mut tag = || -> String {
            let mut out = String::new();
            for c in line.chars() {
                match c {
                    '*' => out.push_str(numbers.get(rng.below(numbers.len())).unwrap_or(&"0")),
                    c => out.push(c),
                }
            }
            if rng.below(8) == 0 {
                out.push(char::from(rng.pick(b"0.-ax")));
            }
            out
        };
        let (a, b) = (tag(), tag());
        add(&format!("mut-{n}"), line, &a, &b);
    }
    Ok(())
}

/// Reads a document of the group `types`.
///
/// # Errors
///
/// The refusal.
pub fn read(raw: &[u8]) -> Result<crate::text::Doc, Refuse> {
    crate::text::check(raw, &TYPES)
}

/// Adds the two groups.
///
/// # Errors
///
/// The case that did not come out as intended.
pub fn add_all(set: &mut Set) -> Result<(), String> {
    let mut g = Group::new(set, "types");
    g.expect("valid-every-key", full().as_bytes(), None, true)?;
    g.expect("valid-only-mark", document(&[]).as_bytes(), None, true)?;
    let mut tables = vec![texts(), settings()];
    tables.extend(sets());
    tables.extend(names_from_outside());
    tables.extend(paths());
    tables.extend(rows());
    for (ty, key, values) in tables {
        for (label, value, edge) in values {
            let name = format!("type-{ty}-{label}");
            expect(&mut g, &name, one(key, &value).as_bytes(), edge)?;
        }
    }
    repeats(&mut g)?;
    limits(&mut g)?;
    changed(&mut g);
    let short = document(&["tag = 1.0".to_string(), "port = 80".to_string()]);
    for (name, variant, code) in docs::form_variants(&short, "mark", false) {
        g.expect_code(&format!("form-{name}"), variant.as_bytes(), None, code)?;
    }
    order_cases(set)
}
