//! The groups of documents: every valid example, every type at its boundary values, the ways a
//! document can fail to be canonical, the limits, and the refusal codes that belong to a
//! document. Every verdict is made by [`read`], and every case that is meant to be refused or
//! accepted is checked to be so when the set is made.

use std::collections::BTreeMap;

use super::{Set, text_cases, verdict};
use crate::caps;
use crate::examples::{Built, Fixed};
use crate::internal;
use crate::policy;
use crate::schemas;
use crate::text::{self, Code, Refuse, Schema};
use crate::v2;
use crate::wire::put_string;

/// Reads a document of a group, and gives the canonical bytes. `verb` is the second input of the
/// groups `hcall`, `hcall-answer`, `icall` and `icall-answer`.
///
/// # Errors
///
/// The refusal.
pub fn read(group: &str, raw: &[u8], verb: Option<&str>) -> Result<Vec<u8>, Refuse> {
    if group == "types" {
        return text_cases::read(raw).map(|doc| text::write(&doc, &text_cases::TYPES));
    }
    if let Some(schema) = v2::schema_of(group) {
        return v2::check(group, raw, verb).map(|doc| text::write(&doc, schema));
    }
    let name = group.strip_suffix("-answer").unwrap_or(group);
    let schema = schemas::by_name(name).ok_or(Refuse::new(Code::Internal, "no such group"))?;
    let doc = match (group, verb) {
        ("intent", _) => policy::check_intent(raw)?,
        ("policy", _) => policy::check_policy(raw)?,
        ("owner", _) => policy::check_owner(raw)?,
        ("report", _) => caps::check_report(raw)?,
        ("receipt", _) => caps::check_receipt(raw)?,
        ("denylist", _) => caps::check_denylist(raw)?,
        ("bye", _) => crate::rules::check_bye(raw)?,
        ("config", _) => crate::rules::check_config(raw)?,
        ("person", _) => crate::rules::check_person(raw)?,
        ("workack", _) => crate::rules::check_workack(raw)?,
        ("read", _) => crate::rules::check_read(raw)?,
        ("error", _) => crate::rules::check_error(raw)?,
        ("hcall", Some(v)) => internal::check_hcall(raw, v)?,
        ("hcall-answer", Some(v)) => internal::check_hcall_answer(raw, v)?,
        ("icall", Some(v)) => internal::check_icall(raw, v)?,
        ("icall-answer", Some(v)) => internal::check_icall_answer(raw, v)?,
        ("nodestate", _) => internal::check_nodestate(raw)?,
        ("nodeserials", _) => internal::check_nodeserials(raw)?,
        _ => text::check(raw, schema)?,
    };
    Ok(text::write(&doc, schema))
}

/// An example document: its group, the path in the examples, and the verb if the group has one.
pub(super) type Example = (&'static str, &'static str, Option<&'static str>);

/// Every example that is a document, with the group that reads it.
pub(super) const EXAMPLES: &[Example] = &[
    ("intent", "intent", None),
    ("policy", "policy", None),
    ("owner", "owner", None),
    ("hello", "wire/hello", None),
    ("welcome", "wire/welcome", None),
    ("bye", "wire/bye", None),
    ("work", "wire/work", None),
    ("workack", "wire/workack", None),
    ("read", "wire/read", None),
    ("stored", "wire/stored", None),
    ("csr", "wire/csr", None),
    ("receipt", "wire/receipt1", None),
    ("receipt", "wire/receipt2", None),
    ("report", "wire/report", None),
    ("logs", "wire/logs", None),
    ("denylist", "install/denylist", None),
    ("challenge", "api/challenge", None),
    ("session", "api/session", None),
    ("proposals", "api/proposals", None),
    ("error", "api/error", None),
    ("enrol", "api/enrol", None),
    ("nodeconf", "api/nodeconf", None),
    ("keys", "api/keys", None),
    ("config", "install/config", None),
    ("person", "install/first-person", None),
    ("hcall", "internal/hcall-decide", Some("decide")),
    ("hcall", "internal/hcall-logs", Some("logs")),
    ("hcall", "internal/hcall-position", Some("receipts")),
    ("hcall", "internal/hcall-report", Some("report")),
    ("hcall-answer", "internal/hcall-position", Some("receipts")),
    ("icall", "internal/icall-init", Some("init")),
    ("icall", "internal/icall-person", Some("issue-person")),
    ("icall", "internal/icall-node", Some("issue-node")),
    ("icall", "internal/icall-revoke", Some("revoke")),
    ("icall", "internal/icall-revoke-node", Some("revoke")),
    ("icall", "internal/icall-export", Some("export-keys")),
    (
        "icall-answer",
        "internal/icall-issued",
        Some("issue-person"),
    ),
    ("nodestate", "internal/nodestate", None),
    ("nodekey", "internal/nodekey", None),
    ("issuerstate", "internal/issuerstate", None),
    ("noderecord", "internal/noderecord", None),
    ("nodeserials", "internal/nodeserials", None),
];

/// The example documents by path, with the fixed `api/enrol`.
#[derive(Debug)]
pub struct Examples {
    files: BTreeMap<&'static str, Vec<u8>>,
}

impl Examples {
    /// Collects the documents of the built examples and the fixed ones.
    #[must_use]
    pub fn new(built: &Built, fixed: &Fixed) -> Self {
        let mut files: BTreeMap<&'static str, Vec<u8>> =
            built.files().iter().map(|(p, b)| (*p, b.clone())).collect();
        if let Some(enrol) = fixed.get("api/enrol") {
            files.insert("api/enrol", enrol.to_vec());
        }
        Self { files }
    }

    /// The bytes of an example, or nothing.
    #[must_use]
    pub fn get(&self, path: &str) -> Vec<u8> {
        self.files.get(path).cloned().unwrap_or_default()
    }

    /// The text of an example.
    #[must_use]
    pub fn text(&self, path: &str) -> String {
        String::from_utf8_lossy(&self.get(path)).into_owned()
    }
}

/// A group being filled. `add` makes the verdict by reading the input.
#[derive(Debug)]
pub struct Group<'a> {
    set: &'a mut Set,
    name: &'static str,
}

impl<'a> Group<'a> {
    /// Starts a group.
    pub fn new(set: &'a mut Set, name: &'static str) -> Self {
        Self { set, name }
    }

    /// Adds a case and returns its verdict line.
    pub fn add(&mut self, case: &str, raw: &[u8], verb: Option<&str>) -> String {
        let verdict = verdict(&read(self.name, raw, verb));
        let mut files = vec![("in", raw.to_vec())];
        if let Some(v) = verb {
            files.push(("verb", format!("{v}\n").into_bytes()));
        }
        self.set.add(self.name, case, files, &verdict);
        verdict
    }

    /// Adds a case that must come out as accepted (`want` true) or refused (`want` false), and
    /// fails if it does not: a case that does not test what its name says is a mistake here.
    ///
    /// # Errors
    ///
    /// The case that did not come out as intended.
    pub fn expect(
        &mut self,
        case: &str,
        raw: &[u8],
        verb: Option<&str>,
        want: bool,
    ) -> Result<(), String> {
        let v = self.add(case, raw, verb);
        if v.starts_with("accept") == want {
            Ok(())
        } else {
            Err(format!(
                "{}/{case} was meant to be {}, and is: {v}",
                self.name,
                if want { "accepted" } else { "refused" }
            ))
        }
    }

    /// Like `expect`, with the exact code the case must be refused with.
    ///
    /// # Errors
    ///
    /// The case that did not come out as intended.
    pub fn expect_code(
        &mut self,
        case: &str,
        raw: &[u8],
        verb: Option<&str>,
        code: Code,
    ) -> Result<(), String> {
        let v = self.add(case, raw, verb);
        if v == format!("refuse {}", code.as_str()) {
            Ok(())
        } else {
            Err(format!(
                "{}/{case} was meant to be {}, and is: {v}",
                self.name,
                code.as_str()
            ))
        }
    }
}

// ------------------------------------------------------------------ editing documents as text

/// Replaces the value of the first line that starts with `key = `.
#[must_use]
pub fn set_value(doc: &str, key: &str, value: &str) -> String {
    let prefix = format!("{key} = ");
    let mut done = false;
    doc.split('\n')
        .map(|line| {
            if !done && line.starts_with(&prefix) {
                done = true;
                format!("{prefix}{value}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Removes the first line that starts with `key = `.
#[must_use]
pub fn remove_key(doc: &str, key: &str) -> String {
    let prefix = format!("{key} = ");
    let mut done = false;
    doc.split('\n')
        .filter(|line| {
            if !done && line.starts_with(&prefix) {
                done = true;
                false
            } else {
                true
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Replaces the first `from` with `to`. The text is returned as it was if `from` is not there.
#[must_use]
pub fn sub(doc: &str, from: &str, to: &str) -> String {
    doc.replacen(from, to, 1)
}

/// How a value at a boundary should be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edge {
    /// Inside the type: the document is accepted.
    In,
    /// Outside: the document is refused.
    Out,
}

use Edge::{In, Out};

/// One type at its boundaries: the group and the example that carry it, the key, and the values.
struct TypeSet {
    ty: &'static str,
    group: &'static str,
    base: &'static str,
    key: &'static str,
    values: Vec<(&'static str, String, Edge)>,
}

fn v(label: &'static str, value: impl Into<String>, edge: Edge) -> (&'static str, String, Edge) {
    (label, value.into(), edge)
}

const SK: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=";
const SW: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILuzMYltmBY1OIbmW8lqVJZ5ffUDnWEGXHCWigqCHfIX";
/// A hardware key on P-256, of the test key in `ecdsa_cases`.
const CHIP: &str = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBFs2iQ2svXyalrt0oe4os9LXW3LgmiDvJc+Ob9ip8DUNDhS+2NRoKjTYNTi9/1uW6JpmZuwNtXRdAvoSEAct91oAAAAEc3NoOg==";

fn digest_of(c: char, n: usize) -> String {
    format!("sha256:{}", c.to_string().repeat(n))
}

/// The types of C1 3.4, each at its boundary values just inside and just outside.
fn type_sets() -> Vec<TypeSet> {
    let hash = "a".repeat(64);
    let image = |path: &str| format!("{path}@sha256:{hash}");
    let fill255 = 255 - "r.io/".len() - "@sha256:".len() - 64;
    let dns253 = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(61));
    let names = |n: usize| -> String {
        (0..n)
            .map(|i| format!("n{i:02}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let numbers = |n: usize| -> String {
        (10..10 + n)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    vec![
        TypeSet {
            ty: "name",
            group: "intent",
            base: "intent",
            key: "node",
            values: vec![
                v("one-char", "a", In),
                v("digit", "0", In),
                v("hyphen-inside", "a-b", In),
                v("hyphen-last", "a-", In),
                v("max-40", "a".repeat(40), In),
                v("empty", "", Out),
                v("hyphen-first", "-a", Out),
                v("upper", "A", Out),
                v("underscore", "a_b", Out),
                v("space-inside", "a b", Out),
                v("over-41", "a".repeat(41), Out),
                v("non-ascii", "caf\u{e9}", Out),
                v("dot", "a.b", Out),
            ],
        },
        TypeSet {
            ty: "id",
            group: "intent",
            base: "intent",
            key: "id",
            values: vec![
                v("first-0", format!("0{}", "0".repeat(25)), In),
                v("first-7-last-z", format!("7{}", "z".repeat(25)), In),
                v("example", "7k2f9qxm4a8b6c3d5e1g0h2j4n", In),
                v("first-8", format!("8{}", "0".repeat(25)), Out),
                v("short-25", "0".repeat(25), Out),
                v("long-27", "0".repeat(27), Out),
                v("letter-i", format!("{}i", "0".repeat(25)), Out),
                v("letter-l", format!("{}l", "0".repeat(25)), Out),
                v("letter-o", format!("{}o", "0".repeat(25)), Out),
                v("letter-u", format!("{}u", "0".repeat(25)), Out),
                v("upper", format!("{}A", "0".repeat(25)), Out),
            ],
        },
        TypeSet {
            ty: "digest",
            group: "work",
            base: "wire/work",
            key: "digest",
            values: vec![
                v("zeros", digest_of('0', 64), In),
                v("all-f", digest_of('f', 64), In),
                v("short-63", digest_of('0', 63), Out),
                v("long-65", digest_of('0', 65), Out),
                v("upper-hex", digest_of('A', 64), Out),
                v("sha1", format!("sha1:{}", "0".repeat(64)), Out),
                v("no-prefix", "0".repeat(64), Out),
                v("not-hex", format!("sha256:g{}", "0".repeat(63)), Out),
            ],
        },
        TypeSet {
            ty: "uint",
            group: "stored",
            base: "wire/stored",
            key: "epoch",
            values: vec![
                v("zero", "0", In),
                v("one", "1", In),
                v("ten-digits", "1000000000", In),
                v("max", "4294967295", In),
                v("over-max", "4294967296", Out),
                v("leading-zero", "01", Out),
                v("double-zero", "00", Out),
                v("negative", "-1", Out),
                v("plus", "+1", Out),
                v("decimal", "1.0", Out),
                v("eleven-digits", "10000000000", Out),
                v("hex", "0x1", Out),
                v("empty", "", Out),
            ],
        },
        TypeSet {
            ty: "time",
            group: "hello",
            base: "wire/hello",
            key: "time",
            values: vec![
                v("one", "1", In),
                v("example", "1797603700", In),
                v("max-11-digits", "99999999999", In),
                v("twelve-digits", "100000000000", Out),
                v("leading-zero", "01", Out),
                v("negative", "-1", Out),
                v("empty", "", Out),
                v("zero", "0", Out),
            ],
        },
        TypeSet {
            ty: "bool",
            group: "config",
            base: "install/config",
            key: "software_keys",
            values: vec![
                v("yes", "yes", In),
                v("no", "no", In),
                v("upper-first", "Yes", Out),
                v("upper", "YES", Out),
                v("true", "true", Out),
                v("one", "1", Out),
                v("y", "y", Out),
                v("trailing-space", "no ", Out),
                v("empty", "", Out),
            ],
        },
        TypeSet {
            ty: "port",
            group: "config",
            base: "install/config",
            key: "people_port",
            values: vec![
                v("one", "1", In),
                v("example", "8443", In),
                v("max", "65535", In),
                v("zero", "0", Out),
                v("over-max", "65536", Out),
                v("leading-zero", "08", Out),
                v("negative", "-1", Out),
                v("five-nines", "99999", Out),
                v("empty", "", Out),
            ],
        },
        TypeSet {
            ty: "text",
            group: "config",
            base: "install/config",
            key: "org",
            values: vec![
                v("one-char", "a", In),
                v("max-200", "x".repeat(200), In),
                v("inner-spaces", "a  b", In),
                v("tilde", "~", In),
                v("punctuation", "a=b [c]", In),
                v("over-201", "x".repeat(201), Out),
                v("leading-space", " a", Out),
                v("trailing-space", "a ", Out),
                v("tab", "a\tb", Out),
                v("del", "a\u{7f}", Out),
                v("non-ascii", "caf\u{e9}", Out),
                v("empty", "", Out),
            ],
        },
        TypeSet {
            ty: "registry",
            group: "policy",
            base: "policy",
            key: "registries",
            values: vec![
                v("one-char", "a", In),
                v("host", "docker.io", In),
                v("host-and-port", "registry.example.com:5000", In),
                v("port-one-digit", "a:1", In),
                v("max-255", format!("{}:1", longest_name()), In),
                v("label-63", "a".repeat(63), In),
                v("label-64", "a".repeat(64), Out),
                v("ip-address", "10.0.0.5:5000", Out),
                v("upper", "A.io", Out),
                v("hyphen-first", "-a", Out),
                v("hyphen-last", "a-", Out),
                v("dot-first", ".a", Out),
                v("dot-last", "a.", Out),
                v("empty-port", "a:", Out),
                v("no-host", ":5000", Out),
                v("port-six-digits", "a:123456", Out),
                v("port-letters", "a:b", Out),
                v("slash", "a/b", Out),
                v("over-256", format!("{}:10", longest_name()), Out),
                v("port-65536", "a:65536", Out),
                v("port-zero", "a:0", Out),
                v("double-dot", "a..b", Out),
            ],
        },
        TypeSet {
            ty: "image",
            group: "intent",
            base: "intent",
            key: "image",
            values: vec![
                v("example", image("registry.example.com/shop"), In),
                v("two-segments", image("docker.io/library/nginx"), In),
                v("separators", image("r.io/a.b_c-d/e"), In),
                v("with-port", image("r.io:5000/shop"), In),
                v(
                    "max-255",
                    format!("r.io/{}@sha256:{hash}", "p".repeat(fill255)),
                    In,
                ),
                v(
                    "over-256",
                    format!("r.io/{}@sha256:{hash}", "p".repeat(fill255 + 1)),
                    Out,
                ),
                v("tag", format!("r.io/shop:latest@sha256:{hash}"), Out),
                v("no-digest", "r.io/shop", Out),
                v(
                    "short-digest",
                    format!("r.io/shop@sha256:{}", "a".repeat(63)),
                    Out,
                ),
                v("no-registry", image("shop"), Out),
                v("double-slash", image("r.io//shop"), Out),
                v("upper", image("r.io/Shop"), Out),
                v("trailing-slash", image("r.io/shop/"), Out),
                v("hyphen-first", image("r.io/-shop"), Out),
                v("double-dot", image("r.io/sh..op"), Out),
                v("user-info", image("u@r.io/shop"), Out),
                v("sha1", format!("r.io/shop@sha1:{hash}"), Out),
            ],
        },
        TypeSet {
            ty: "keyfp",
            group: "receipt",
            base: "wire/receipt2",
            key: "key",
            values: vec![
                v("43-chars", format!("SHA256:{}", "A".repeat(43)), In),
                v(
                    "plus-and-slash",
                    format!("SHA256:{}+/A", "a".repeat(40)),
                    In,
                ),
                v("stray-bits", format!("SHA256:{}B", "A".repeat(42)), Out),
                v("42-chars", format!("SHA256:{}", "A".repeat(42)), Out),
                v("44-chars", format!("SHA256:{}", "A".repeat(44)), Out),
                v("padding", format!("SHA256:{}=", "A".repeat(42)), Out),
                v("sha1", format!("SHA1:{}", "A".repeat(43)), Out),
                v("no-prefix", "A".repeat(43), Out),
            ],
        },
        TypeSet {
            ty: "code",
            group: "error",
            base: "api/error",
            key: "code",
            values: vec![
                v("one-char", "a", In),
                v("underscore", "not_found", In),
                v("max-32", "a".repeat(32), In),
                v("over-33", "a".repeat(33), Out),
                v("upper", "A", Out),
                v("digit", "a1", Out),
                v("hyphen", "a-b", Out),
                v("underscore-first", "_a", Out),
                v("empty", "", Out),
            ],
        },
        TypeSet {
            ty: "version",
            group: "hello",
            base: "wire/hello",
            key: "agent_version",
            values: vec![
                v("example", "0.1.0", In),
                v("zeros", "0.0.0", In),
                v("max-digits", "9999.9999.9999", In),
                v("two-parts", "1.2", Out),
                v("four-parts", "1.2.3.4", Out),
                v("five-digits", "10000.1.1", Out),
                v("empty-part", "1..3", Out),
                v("letters", "a.b.c", Out),
                v("suffix", "1.2.3-rc1", Out),
                v("v-prefix", "v1.2.3", Out),
                v("leading-zeros", "01.02.03", Out),
            ],
        },
        TypeSet {
            ty: "host",
            group: "config",
            base: "install/config",
            key: "address",
            values: vec![
                v("ipv4", "10.0.0.5", In),
                v("ipv4-zeros", "0.0.0.0", In),
                v("ipv4-max", "255.255.255.255", In),
                v("name", "example.com", In),
                v("one-char", "a", In),
                v("label-63", "a".repeat(63), In),
                v("max-253", dns253.clone(), In),
                v("ipv4-256", "256.1.1.1", Out),
                v("ipv4-leading-zero", "01.2.3.4", Out),
                v("upper", "A.com", Out),
                v("empty-label", "a..b", Out),
                v("trailing-dot", "a.", Out),
                v("leading-dot", ".a", Out),
                v("hyphen-first", "-a.com", Out),
                v("hyphen-last", "a-.com", Out),
                v("underscore", "a_b", Out),
                v("label-64", "a".repeat(64), Out),
                v("over-254", format!("{dns253}b"), Out),
                v("ipv6", "[::1]", Out),
                v("with-port", "10.0.0.5:80", Out),
                v("five-numeric-labels", "1.2.3.4.5", Out),
            ],
        },
        TypeSet {
            ty: "host",
            group: "issuerstate",
            base: "internal/issuerstate",
            key: "address",
            values: vec![
                v("ipv4", "10.0.0.5", In),
                v("name", "example.com", In),
                v("one-number", "1", Out),
                v("number-as-last-label", "10.0a0.5", Out),
                v("five-numeric-labels", "1.2.3.4.5", Out),
            ],
        },
        TypeSet {
            ty: "key-application",
            group: "owner",
            base: "owner",
            key: "key_1",
            values: vec![
                v("64-characters", hardware_key_named(64), In),
                v("65-characters", hardware_key_named(65), Out),
            ],
        },
        TypeSet {
            ty: "pubkey",
            group: "keys",
            base: "api/keys",
            key: "key_1",
            values: vec![
                v("hardware-key", SK, In),
                v("software-key", SW, In),
                v("with-comment", format!("{SW} comment"), Out),
                v("no-key", "ssh-ed25519", Out),
                v("rsa", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7", Out),
                v(
                    "type-word-swapped",
                    SW.replacen("ssh-ed25519 ", "sk-ssh-ed25519@openssh.com ", 1),
                    Out,
                ),
                v("spare-bits-set", SK.replace("HNzaDo=", "HNzaDp="), Out),
                v("truncated", SW.get(..SW.len() - 1).unwrap_or(""), Out),
                v("extra-padding", format!("{SW}="), Out),
                v("chip-key", CHIP, In),
                v(
                    "chip-key-application-of-64-characters",
                    chip_key(b"nistp256", 4, 64, 64),
                    In,
                ),
                v(
                    "chip-key-application-of-65-characters",
                    chip_key(b"nistp256", 4, 64, 65),
                    Out,
                ),
                v(
                    "chip-key-no-application",
                    chip_key(b"nistp256", 4, 64, 0),
                    Out,
                ),
                v(
                    "chip-key-of-another-curve",
                    chip_key(b"nistp384", 4, 64, 4),
                    Out,
                ),
                v("chip-key-without-a-curve", chip_key(b"", 4, 64, 4), Out),
                v("chip-key-compressed", chip_key(b"nistp256", 2, 32, 4), Out),
                v(
                    "chip-key-first-byte-6",
                    chip_key(b"nistp256", 6, 64, 4),
                    Out,
                ),
                v(
                    "chip-key-a-byte-short",
                    chip_key(b"nistp256", 4, 63, 4),
                    Out,
                ),
                v("chip-key-a-byte-long", chip_key(b"nistp256", 4, 65, 4), Out),
                v(
                    "chip-key-type-word-swapped",
                    CHIP.replacen(
                        "sk-ecdsa-sha2-nistp256@openssh.com ",
                        "sk-ssh-ed25519@openssh.com ",
                        1,
                    ),
                    Out,
                ),
                v(
                    "ecdsa-software-key",
                    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFs2iQ2svXyalrt0oe4os9LXW3LgmiDvJc+Ob9ip8DUNDhS+2NRoKjTYNTi9/1uW6JpmZuwNtXRdAvoSEAct91o=",
                    Out,
                ),
            ],
        },
        TypeSet {
            ty: "pubkey-software",
            group: "enrol",
            base: "api/enrol",
            key: "public_key",
            values: vec![
                v("software-key", SW, In),
                v("hardware-key", SK, Out),
                v("chip-key", CHIP, Out),
            ],
        },
        TypeSet {
            ty: "health",
            group: "intent",
            base: "intent",
            key: "health",
            values: vec![
                v("tcp", "tcp", In),
                v("root", "http:/", In),
                v("path", "http:/healthz", In),
                v("all-characters", "http:/aZ09._~/-", In),
                v("double-slash", "http://x/y", In),
                v("max-128", format!("http:/{}", "a".repeat(127)), In),
                v("over-129", format!("http:/{}", "a".repeat(128)), Out),
                v("upper", "TCP", Out),
                v("no-path", "http:", Out),
                v("no-slash", "http:healthz", Out),
                v("query", "http:/a?b=1", Out),
                v("space", "http:/a b", Out),
                v("https", "https:/a", Out),
                v("empty", "", Out),
            ],
        },
        TypeSet {
            ty: "star-list-of-names",
            group: "policy",
            base: "policy",
            key: "applies_to",
            values: vec![
                v("star", "*", In),
                v("one", "a", In),
                v("two", "a,b", In),
                v("max-64-items", names(64), In),
                v("star-and-name", "*,a", Out),
                v("name-and-star", "a,*", Out),
                v("unsorted", "b,a", Out),
                v("duplicate", "a,a", Out),
                v("trailing-comma", "a,", Out),
                v("leading-comma", ",a", Out),
                v("space-after-comma", "a, b", Out),
                v("empty-item", "a,,b", Out),
                v("over-65-items", names(65), Out),
                v("over-65-items-not-sorted", format!("{},a", names(65)), Out),
                v("upper", "A", Out),
                v("double-star", "**", Out),
            ],
        },
        TypeSet {
            ty: "list-of-uints",
            group: "hello",
            base: "wire/hello",
            key: "protocols",
            values: vec![
                v("one", "1", In),
                v("two", "1,2", In),
                v("prefix-first", "1,10", In),
                v("byte-order", "10,9", In),
                v("max-64-items", numbers(64), In),
                v("duplicate", "1,1", Out),
                v("descending", "2,1", Out),
                v("leading-zero", "01", Out),
                v("letter", "1,a", Out),
                v("over-65-items", numbers(65), Out),
                v("numeric-order", "9,10", Out),
            ],
        },
        TypeSet {
            ty: "list-of-registries",
            group: "policy",
            base: "policy",
            key: "registries",
            values: vec![
                v("two", "a.io,b.io:5000", In),
                v("unsorted", "b.io,a.io", Out),
                v("duplicate", "a.io,a.io", Out),
                v("bad-item", "a.io,B.io", Out),
            ],
        },
        TypeSet {
            ty: "enum",
            group: "work",
            base: "wire/work",
            key: "kind",
            values: vec![
                v("intent", "intent", In),
                v("bundle", "bundle", In),
                v("upper", "Intent", Out),
                v("other-word", "report", Out),
                v("plural", "intents", Out),
                v("empty", "", Out),
            ],
        },
        TypeSet {
            ty: "range-5-to-300",
            group: "welcome",
            base: "wire/welcome",
            key: "ping",
            values: vec![
                v("min", "5", In),
                v("example", "30", In),
                v("max", "300", In),
                v("under", "4", Out),
                v("over", "301", Out),
                v("leading-zero", "05", Out),
                v("empty", "", Out),
            ],
        },
        TypeSet {
            ty: "range-15-to-900",
            group: "welcome",
            base: "wire/welcome",
            key: "idle",
            values: vec![
                v("min", "15", In),
                v("max", "900", In),
                v("under", "14", Out),
                v("over", "901", Out),
            ],
        },
        TypeSet {
            ty: "range-1-to-8",
            group: "work",
            base: "wire/work",
            key: "signatures",
            values: vec![
                v("min", "1", In),
                v("max", "8", In),
                v("under", "0", Out),
                v("over", "9", Out),
            ],
        },
        TypeSet {
            ty: "range-1-to-1000",
            group: "read",
            base: "wire/read",
            key: "lines",
            values: vec![
                v("min", "1", In),
                v("max", "1000", In),
                v("under", "0", Out),
                v("over", "1001", Out),
            ],
        },
        TypeSet {
            ty: "serial",
            group: "nodeserials",
            base: "internal/nodeserials",
            key: "serial",
            values: vec![
                v("32-hex", "0".repeat(32), In),
                v("31-hex", "0".repeat(31), Out),
                v("33-hex", "0".repeat(33), Out),
                v("upper", "F".repeat(32), Out),
            ],
        },
        TypeSet {
            ty: "hex64",
            group: "nodekey",
            base: "internal/nodekey",
            key: "seed",
            values: vec![
                v("64-hex", "0".repeat(64), In),
                v("63-hex", "0".repeat(63), Out),
                v("65-hex", "0".repeat(65), Out),
                v("upper", "F".repeat(64), Out),
            ],
        },
    ]
}

/// A hardware key in OpenSSH text whose application string is `len` characters long.
fn hardware_key_named(len: usize) -> String {
    let kind = "sk-ssh-ed25519@openssh.com";
    let mut blob = put_string(kind.as_bytes());
    blob.extend(put_string(&[0x5a; 32]));
    blob.extend(put_string("s".repeat(len).as_bytes()));
    format!("{kind} {}", crate::b64::encode(&blob))
}

/// The line of a key on P-256 with its parts as they are given: the curve, the first byte and
/// how many follow it, and how long the application is.
fn chip_key(curve: &[u8], first: u8, more: usize, application: usize) -> String {
    let kind = "sk-ecdsa-sha2-nistp256@openssh.com";
    let point = [vec![first], vec![0x5a; more]].concat();
    let blob = [
        put_string(kind.as_bytes()),
        put_string(curve),
        put_string(&point),
        put_string("s".repeat(application).as_bytes()),
    ]
    .concat();
    format!("{kind} {}", crate::b64::encode(&blob))
}

/// The longest host name: 253 characters in labels of 63 at most.
fn longest_name() -> String {
    format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61))
}

fn type_cases(set: &mut Set, ex: &Examples) -> Result<(), String> {
    for ts in type_sets() {
        let mut base = ex.text(ts.base);
        // `retry` comes only with `rate`, so the cases that change the code leave it out.
        if ts.group == "error" {
            base = base.replace("retry = 60\n", "");
        }
        let verb = EXAMPLES
            .iter()
            .find(|(g, p, _)| *g == ts.group && *p == ts.base)
            .and_then(|(_, _, v)| *v);
        for (label, value, edge) in &ts.values {
            let raw = set_value(&base, ts.key, value).into_bytes();
            let name = format!("type-{}-{label}", ts.ty);
            let mut g = Group::new(set, group_name(ts.group)?);
            g.expect(&name, &raw, verb, *edge == In)?;
        }
    }
    Ok(())
}

/// The group names as `'static` strings.
pub(super) fn group_name(name: &str) -> Result<&'static str, String> {
    const NAMES: [&str; 33] = [
        "intent",
        "policy",
        "owner",
        "hello",
        "welcome",
        "bye",
        "work",
        "workack",
        "read",
        "stored",
        "csr",
        "receipt",
        "report",
        "logs",
        "denylist",
        "challenge",
        "session",
        "proposals",
        "error",
        "enrol",
        "nodeconf",
        "keys",
        "config",
        "person",
        "hcall",
        "hcall-answer",
        "icall",
        "icall-answer",
        "nodestate",
        "nodekey",
        "issuerstate",
        "noderecord",
        "nodeserials",
    ];
    NAMES
        .iter()
        .find(|n| **n == name)
        .copied()
        .ok_or_else(|| format!("no group called {name}"))
}

// ------------------------------------------------------------------ the ways to be not canonical

/// Edits a document line by line. The final LF is put back.
fn edit_lines(doc: &str, f: impl FnOnce(&mut Vec<String>)) -> String {
    let body = doc.strip_suffix('\n').unwrap_or(doc);
    let mut lines: Vec<String> = body.split('\n').map(str::to_string).collect();
    f(&mut lines);
    format!("{}\n", lines.join("\n"))
}

/// Changes the line of one key, if it is there.
fn edit_key(doc: &str, key: &str, f: impl FnOnce(&mut String)) -> String {
    let prefix = format!("{key} = ");
    edit_lines(doc, |lines| {
        if let Some(line) = lines.iter_mut().find(|l| l.starts_with(&prefix)) {
            f(line);
        }
    })
}

/// The first and the last line of the first section, as positions, if the document has one.
fn first_section(lines: &[String]) -> Option<(usize, usize)> {
    let start = lines.iter().position(|l| l.starts_with('['))?;
    let end = lines
        .iter()
        .skip(start)
        .position(String::is_empty)
        .map_or(lines.len(), |n| start + n);
    Some((start, end))
}

/// The ways a document can fail to be canonical (C1 3.5), made from a good one. `key` is a key
/// of the top level. Each is refused with the code that comes with it.
pub(super) fn form_variants(
    doc: &str,
    key: &str,
    with_sections: bool,
) -> Vec<(&'static str, String, Code)> {
    let bad = Code::BadFormat;
    let value_of = |f: fn(&mut String)| edit_key(doc, key, f);
    let mut out: Vec<(&'static str, String, Code)> = vec![
        (
            "two-spaces-before-equals",
            value_of(|l| *l = l.replacen(" = ", "  = ", 1)),
            bad,
        ),
        (
            "two-spaces-after-equals",
            value_of(|l| *l = l.replacen(" = ", " =  ", 1)),
            bad,
        ),
        (
            "no-space-after-equals",
            value_of(|l| *l = l.replacen(" = ", " =", 1)),
            bad,
        ),
        (
            "no-space-before-equals",
            value_of(|l| *l = l.replacen(" = ", "= ", 1)),
            bad,
        ),
        (
            "no-spaces-around-equals",
            value_of(|l| *l = l.replacen(" = ", "=", 1)),
            bad,
        ),
        (
            "tab-after-equals",
            value_of(|l| *l = l.replacen(" = ", " =\t", 1)),
            bad,
        ),
        (
            "tab-instead-of-space",
            value_of(|l| *l = l.replacen(" = ", "\t=\t", 1)),
            bad,
        ),
        ("space-at-end-of-value", value_of(|l| l.push(' ')), bad),
        ("tab-at-end-of-value", value_of(|l| l.push('\t')), bad),
        (
            "empty-value",
            value_of(|l| *l = format!("{} = ", l.split(" = ").next().unwrap_or(""))),
            bad,
        ),
        (
            "no-value-and-no-equals",
            value_of(|l| *l = l.split(" = ").next().unwrap_or("").to_string()),
            bad,
        ),
        (
            "key-in-upper-case",
            value_of(|l| *l = l.to_uppercase()),
            bad,
        ),
        ("crlf-everywhere", doc.replace('\n', "\r\n"), bad),
        ("crlf-on-the-first-line", doc.replacen('\n', "\r\n", 1), bad),
        (
            "cr-before-the-final-lf",
            doc.strip_suffix('\n')
                .map_or_else(String::new, |d| format!("{d}\r\n")),
            bad,
        ),
        (
            "no-final-lf",
            doc.strip_suffix('\n').unwrap_or(doc).to_string(),
            bad,
        ),
        ("two-final-lf", format!("{doc}\n"), bad),
        ("empty-line-first", format!("\n{doc}"), bad),
        (
            "empty-line-after-format",
            edit_lines(doc, |l| l.insert(1, String::new())),
            bad,
        ),
        (
            "empty-line-after-version",
            edit_lines(doc, |l| l.insert(2, String::new())),
            bad,
        ),
        (
            "empty-line-between-keys",
            edit_lines(doc, |l| l.insert(4, String::new())),
            bad,
        ),
        (
            "version-before-format",
            edit_lines(doc, |l| l.swap(0, 1)),
            bad,
        ),
        (
            "no-version-line",
            edit_lines(doc, |l| {
                l.remove(1);
            }),
            bad,
        ),
        ("two-keys-swapped", edit_lines(doc, |l| l.swap(2, 3)), bad),
        (
            "key-twice",
            edit_lines(doc, |l| {
                let line = l.get(2).cloned().unwrap_or_default();
                l.insert(3, line);
            }),
            bad,
        ),
        (
            "unknown-key",
            edit_lines(doc, |l| l.insert(3, "mystery = 1".to_string())),
            bad,
        ),
        (
            "unknown-key-after-the-last",
            edit_lines(doc, |l| {
                let at = l.iter().position(String::is_empty).unwrap_or(l.len());
                l.insert(at, "mystery = 1".to_string());
            }),
            bad,
        ),
        ("byte-above-7e", sub(doc, " = ", " = \u{e9}"), bad),
        ("nul-byte", sub(doc, " = ", " = \0"), bad),
        ("del-byte", sub(doc, " = ", " = \u{7f}"), bad),
        ("bell-byte", sub(doc, " = ", " = \u{7}"), bad),
        (
            "format-of-another-document",
            sub(doc, "format = starwalk-", "format = starwalk-x"),
            Code::BadVersion,
        ),
        (
            "another-format-and-a-bad-line-later",
            format!(
                "{}x\ty = 1\n",
                sub(doc, "format = starwalk-", "format = starwalk-x")
            ),
            Code::BadVersion,
        ),
        (
            "another-format-and-no-final-lf",
            sub(doc, "format = starwalk-", "format = starwalk-x")
                .trim_end_matches('\n')
                .to_owned(),
            Code::BadFormat,
        ),
        (
            "format-key-in-upper-case",
            sub(doc, "format = ", "Format = "),
            bad,
        ),
        (
            "version-2",
            sub(doc, "version = 1", "version = 2"),
            Code::BadVersion,
        ),
        (
            "version-0",
            sub(doc, "version = 1", "version = 0"),
            Code::BadVersion,
        ),
        (
            "version-4294967295",
            sub(doc, "version = 1", "version = 4294967295"),
            Code::BadVersion,
        ),
        (
            "version-with-a-leading-zero",
            sub(doc, "version = 1", "version = 01"),
            bad,
        ),
        (
            "version-over-a-uint",
            sub(doc, "version = 1", "version = 4294967296"),
            bad,
        ),
        (
            "version-not-a-number",
            sub(doc, "version = 1", "version = one"),
            bad,
        ),
        ("version-empty", sub(doc, "version = 1", "version = "), bad),
    ];
    if with_sections {
        let header = |f: fn(&mut String)| {
            edit_lines(doc, |l| {
                if let Some(line) = l.iter_mut().find(|x| x.starts_with('[')) {
                    f(line);
                }
            })
        };
        out.extend([
            (
                "section-with-no-empty-line-before",
                doc.replacen("\n\n[", "\n[", 1),
                bad,
            ),
            (
                "section-with-two-empty-lines-before",
                doc.replacen("\n\n[", "\n\n\n[", 1),
                bad,
            ),
            ("empty-line-at-the-end", format!("{doc}\n"), bad),
            (
                "section-header-with-two-spaces",
                header(|l| *l = l.replacen(' ', "  ", 1)),
                bad,
            ),
            (
                "section-header-with-a-space-at-the-end",
                header(|l| l.push(' ')),
                bad,
            ),
            (
                "section-header-in-upper-case",
                header(|l| *l = l.to_uppercase()),
                bad,
            ),
            (
                "section-header-without-a-name",
                header(|l| *l = l.split(' ').next().unwrap_or("").to_string() + "]"),
                bad,
            ),
            (
                "section-kind-unknown",
                header(|l| *l = l.replacen('[', "[zzz", 1)),
                bad,
            ),
            (
                "section-name-with-an-underscore",
                header(|l| *l = l.replacen(']', "_x]", 1)),
                bad,
            ),
            (
                "section-key-unknown",
                edit_lines(doc, |l| {
                    if let Some((start, _)) = first_section(l) {
                        l.insert(start + 1, "mystery = 1".to_string());
                    }
                }),
                bad,
            ),
            (
                "section-key-twice",
                edit_lines(doc, |l| {
                    if let Some((start, _)) = first_section(l) {
                        let line = l.get(start + 1).cloned().unwrap_or_default();
                        l.insert(start + 2, line);
                    }
                }),
                bad,
            ),
            (
                "section-keys-swapped",
                edit_lines(doc, |l| {
                    if let Some((start, _)) = first_section(l) {
                        l.swap(start + 1, start + 2);
                    }
                }),
                bad,
            ),
            (
                "section-twice",
                edit_lines(doc, |l| {
                    if let Some((start, end)) = first_section(l) {
                        let block: Vec<String> =
                            l.iter().skip(start).take(end - start).cloned().collect();
                        for (k, line) in std::iter::once(String::new()).chain(block).enumerate() {
                            l.insert(end + k, line);
                        }
                    }
                }),
                bad,
            ),
            (
                "sections-of-a-kind-not-sorted",
                edit_lines(doc, |l| {
                    if let Some((start, end)) = first_section(l) {
                        let block: Vec<String> =
                            l.iter().skip(start).take(end - start).cloned().collect();
                        let name = block
                            .first()
                            .map(|h| h.replacen(' ', " 0", 1))
                            .unwrap_or_default();
                        for (k, line) in std::iter::once(String::new())
                            .chain(std::iter::once(name))
                            .chain(block.into_iter().skip(1))
                            .enumerate()
                        {
                            l.insert(end + k, line);
                        }
                    }
                }),
                bad,
            ),
        ]);
    }
    out
}

fn form_cases(
    set: &mut Set,
    ex: &Examples,
    group: &'static str,
    base: &str,
    key: &str,
    with_sections: bool,
) -> Result<(), String> {
    let text = ex.text(base);
    for (name, variant, code) in form_variants(&text, key, with_sections) {
        if variant == text {
            return Err(format!(
                "{group}: the variant {name} did not change the document"
            ));
        }
        let case = format!("form-{name}");
        Group::new(set, group).expect_code(&case, variant.as_bytes(), None, code)?;
    }
    Ok(())
}

// ------------------------------------------------------------------ the rules of C2, C3 and C4

/// A key that no example uses, made from a fixed test seed.
fn extra_key(i: u8) -> String {
    crate::prim::ed25519_public(&[i; 32])
        .and_then(|p| crate::sshsig::authorized_line(&crate::sshsig::sk_blob(&p, b"ssh:")))
        .unwrap_or_default()
}

/// The case name of a rule: `rule-<name>`, or `amb-rule-<name>` when the name starts with `amb-`.
fn rule_name(name: &str) -> String {
    match name.strip_prefix("amb-") {
        Some(rest) => format!("amb-rule-{rest}"),
        None => format!("rule-{name}"),
    }
}

/// Adds a case that must be accepted, or must be refused with `bad_format`.
fn ok_or_bad(
    g: &mut Group<'_>,
    name: &str,
    raw: &str,
    verb: Option<&str>,
    accepted: bool,
) -> Result<(), String> {
    if accepted {
        g.expect(name, raw.as_bytes(), verb, true)
    } else {
        g.expect_code(name, raw.as_bytes(), verb, Code::BadFormat)
    }
}

fn rule_cases(set: &mut Set, ex: &Examples) -> Result<(), String> {
    // ---- the intent (C2 3 and C2 5 step 4)
    let intent = ex.text("intent");
    let mut g = Group::new(set, "intent");
    for (name, key, value, accepted) in [
        ("generation-1", "generation", "1", true),
        ("generation-0", "generation", "0", false),
        ("generation-4294967295", "generation", "4294967295", true),
        (
            "expires-1-second-after-created",
            "expires",
            "1797603411",
            true,
        ),
        ("expires-equal-to-created", "expires", "1797603410", false),
        ("expires-before-created", "expires", "1797603409", false),
        (
            "expires-86400-seconds-after-created",
            "expires",
            "1797689810",
            true,
        ),
        (
            "expires-86401-seconds-after-created",
            "expires",
            "1797689811",
            false,
        ),
        ("health-wait-1", "health_wait", "1", true),
        ("health-wait-0", "health_wait", "0", false),
        ("health-wait-600", "health_wait", "600", true),
        ("health-wait-601", "health_wait", "601", false),
        ("memory-16", "memory_mb", "16", true),
        ("memory-15", "memory_mb", "15", false),
        ("memory-65536", "memory_mb", "65536", true),
        ("memory-65537", "memory_mb", "65537", false),
    ] {
        ok_or_bad(
            &mut g,
            &format!("rule-{name}"),
            &set_value(&intent, key, value),
            None,
            accepted,
        )?;
    }
    for (name, value, accepted) in [
        ("cpu-50", "50", true),
        ("cpu-49", "49", false),
        ("cpu-64000", "64000", true),
        ("cpu-64001", "64001", false),
    ] {
        let raw = sub(
            &intent,
            "memory_mb = 256\n",
            &format!("memory_mb = 256\ncpu_millis = {value}\n"),
        );
        ok_or_bad(&mut g, &rule_name(name), &raw, None, accepted)?;
    }
    let remove = "format = starwalk-intent\nversion = 1\nid = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nnode = app-1\napp = shop\nenvironment = production\ngeneration = 43\ncreated = 1797603410\nexpires = 1797607010\nproposer = admin-dev\naction = remove\nreason = Retire the shop\n";
    ok_or_bad(&mut g, "valid-remove", remove, None, true)?;
    for (name, raw) in [
        (
            "remove-with-a-key-of-deploy",
            format!("{remove}port = 8080\n"),
        ),
        (
            "action-restart",
            sub(remove, "action = remove", "action = restart"),
        ),
        (
            "deploy-without-its-keys",
            remove.replace("action = remove", "action = deploy"),
        ),
        (
            "reserved-key-not-before",
            sub(
                &intent,
                "proposer = admin-dev\n",
                "not_before = 1797603400\nproposer = admin-dev\n",
            ),
        ),
        (
            "reserved-key-after",
            format!("{intent}after = 7k2f9qxm4a8b6c3d5e1g0h2j4n\n"),
        ),
        ("reserved-key-volumes", format!("{intent}volumes = data\n")),
        (
            "optional-keys-in-the-wrong-order",
            sub(
                &intent,
                "health_wait = 30\nmemory_mb = 256\n",
                "memory_mb = 256\nhealth_wait = 30\n",
            ),
        ),
        (
            "deploy-keys-before-the-action-keys",
            sub(
                &intent,
                "action = deploy\nreason = Release 2026.12.3: checkout fix\n",
                "reason = Release 2026.12.3: checkout fix\naction = deploy\n",
            ),
        ),
    ] {
        ok_or_bad(&mut g, &format!("rule-{name}"), &raw, None, false)?;
    }
    ok_or_bad(
        &mut g,
        "rule-reason-with-a-backslash",
        &sub(&intent, "Release 2026.12.3: checkout fix", "x\\ny"),
        None,
        true,
    )?;

    // ---- the policy (C3 3.1 to 3.3)
    let policy = ex.text("policy");
    let mut g = Group::new(set, "policy");
    for (name, key, value, accepted) in [
        ("policy-version-1", "policy_version", "1", true),
        ("policy-version-0", "policy_version", "0", false),
        ("max-validity-60", "max_validity", "60", true),
        ("max-validity-59", "max_validity", "59", false),
        ("max-validity-86400", "max_validity", "86400", true),
        ("max-validity-86401", "max_validity", "86401", false),
        ("memory-16", "memory_mb_per_app", "16", true),
        ("memory-15", "memory_mb_per_app", "15", false),
        ("memory-65536", "memory_mb_per_app", "65536", true),
        ("memory-65537", "memory_mb_per_app", "65537", false),
        ("cpu-50", "cpu_millis_per_app", "50", true),
        ("cpu-49", "cpu_millis_per_app", "49", false),
        ("cpu-64000", "cpu_millis_per_app", "64000", true),
        ("cpu-64001", "cpu_millis_per_app", "64001", false),
        ("apps-max-1", "apps_max", "1", true),
        ("apps-max-0", "apps_max", "0", false),
        ("apps-max-200", "apps_max", "200", true),
        ("apps-max-201", "apps_max", "201", false),
        ("power-config-yes", "power_config", "yes", false),
        ("power-self-update-yes", "power_self_update", "yes", false),
        (
            "power-software-keys-yes",
            "power_software_keys",
            "yes",
            true,
        ),
        ("environment-signers-1", "signers", "1", true),
        ("environment-signers-0", "signers", "0", false),
        ("environment-signers-8", "signers", "8", true),
        ("environment-signers-9", "signers", "9", false),
    ] {
        ok_or_bad(
            &mut g,
            &format!("rule-{name}"),
            &set_value(&policy, key, value),
            None,
            accepted,
        )?;
    }
    let ports = |first: &str, last: &str, apps_max: &str| {
        sub(
            &policy,
            "apps_max = 20\n",
            &format!("apps_max = {apps_max}\n{first}{last}"),
        )
    };
    let first = |n: u32| format!("app_ports_first = {n}\n");
    let last = |n: u32| format!("app_ports_last = {n}\n");
    for (name, raw, accepted) in [
        (
            "ports-default-range-holds-200-apps",
            ports("", "", "200"),
            true,
        ),
        (
            "ports-208-hold-200-apps",
            ports(&first(20000), &last(20207), "200"),
            true,
        ),
        (
            "ports-207-do-not-hold-200-apps",
            ports(&first(20000), &last(20206), "200"),
            false,
        ),
        (
            "ports-first-1024",
            ports(&first(1024), &last(1051), "20"),
            true,
        ),
        (
            "ports-first-1023",
            ports(&first(1023), &last(1100), "20"),
            false,
        ),
        (
            "ports-28-hold-20-apps",
            ports(&first(30000), &last(30027), "20"),
            true,
        ),
        (
            "ports-27-do-not-hold-20-apps",
            ports(&first(30000), &last(30026), "20"),
            false,
        ),
        (
            "ports-last-before-first",
            ports(&first(30000), &last(29999), "20"),
            false,
        ),
        (
            "ports-first-above-the-default-last",
            ports(&first(21000), "", "20"),
            false,
        ),
        (
            "ports-last-below-the-default-first",
            ports("", &last(19990), "20"),
            false,
        ),
        (
            "ports-last-above-the-default-first",
            ports("", &last(20100), "20"),
            true,
        ),
        (
            "ports-after-the-powers",
            sub(
                &policy,
                "power_config = no\n",
                "power_config = no\napp_ports_first = 20000\n",
            ),
            false,
        ),
    ] {
        ok_or_bad(&mut g, &rule_name(name), &raw, None, accepted)?;
    }
    let keys = crate::examples::Keys::new().map_err(|_| "the stand-in keys".to_string())?;
    let (k_dev, k_lead, k_ops, k_owner) = (
        keys.dev.line,
        keys.lead.line,
        keys.ops.line,
        keys.owner.line,
    );
    let lead_line = format!("key_1 = {k_lead}");
    let soft_on = |p: &str| sub(p, "power_software_keys = no", "power_software_keys = yes");
    let with_soft = sub(
        &policy,
        &format!("key_1 = {k_ops}"),
        &format!("key_1 = {SW}"),
    );
    for (name, raw, accepted) in [
        (
            "signer-keys-in-order",
            sub(
                &policy,
                &lead_line,
                &format!("{lead_line}\nkey_2 = {k_owner}"),
            ),
            true,
        ),
        (
            "signer-with-four-keys",
            sub(
                &policy,
                &lead_line,
                &format!(
                    "{lead_line}\nkey_2 = {k_owner}\nkey_3 = {}\nkey_4 = {}",
                    extra_key(5),
                    extra_key(6)
                ),
            ),
            true,
        ),
        (
            "signer-key-3-without-key-2",
            sub(
                &policy,
                &lead_line,
                &format!("{lead_line}\nkey_3 = {k_owner}"),
            ),
            false,
        ),
        (
            "signer-key-4-without-key-3",
            sub(
                &policy,
                &lead_line,
                &format!("{lead_line}\nkey_2 = {k_owner}\nkey_4 = {}", extra_key(5)),
            ),
            false,
        ),
        (
            "key-of-one-person-under-another",
            sub(&policy, &lead_line, &format!("key_1 = {k_dev}")),
            false,
        ),
        (
            "key-twice-for-one-person",
            sub(
                &policy,
                &lead_line,
                &format!("{lead_line}\nkey_2 = {k_lead}"),
            ),
            false,
        ),
        (
            "chip-key-with-the-power-off",
            sub(&policy, &lead_line, &format!("{lead_line}\nkey_2 = {CHIP}")),
            true,
        ),
        ("software-key-with-the-power-off", with_soft.clone(), false),
        ("software-key-with-the-power-on", soft_on(&with_soft), true),
        (
            "app-in-an-environment-that-does-not-exist",
            sub(
                &policy,
                "[app shop]\nenvironment = production",
                "[app shop]\nenvironment = qa",
            ),
            false,
        ),
        (
            "action-that-version-1-does-not-know",
            sub(
                &policy,
                "actions = deploy,remove\n\n[signer admin-lead]",
                "actions = deploy,restart\n\n[signer admin-lead]",
            ),
            false,
        ),
        (
            "actions-star",
            sub(
                &policy,
                "actions = deploy,remove\n\n[signer admin-lead]",
                "actions = *\n\n[signer admin-lead]",
            ),
            true,
        ),
        (
            "actions-deploy-only",
            sub(
                &policy,
                "actions = deploy,remove\n\n[signer admin-lead]",
                "actions = deploy\n\n[signer admin-lead]",
            ),
            true,
        ),
        (
            "no-signer-at-all",
            format!(
                "{}\n",
                policy
                    .split("\n[signer")
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('\n')
            ),
            true,
        ),
        (
            "a-power-left-out",
            remove_key(&policy, "power_self_update"),
            false,
        ),
        (
            "applies-to-every-node",
            set_value(&policy, "applies_to", "*"),
            true,
        ),
    ] {
        ok_or_bad(&mut g, &rule_name(name), &raw, None, accepted)?;
    }

    // ---- the owner file (C4 3)
    let owner = ex.text("owner");
    let mut g = Group::new(set, "owner");
    let two = |req: u8| {
        format!(
            "format = starwalk-owner\nversion = 1\nrequired = {req}\nkey_1 = {k_owner}\nkey_2 = {k_dev}\n"
        )
    };
    let three = |req: u8| format!("{}key_3 = {k_lead}\n", two(req));
    for (name, raw, accepted) in [
        ("required-1-of-1", owner.clone(), true),
        ("required-0", set_value(&owner, "required", "0"), false),
        ("required-2-of-1", set_value(&owner, "required", "2"), false),
        ("required-1-of-2", two(1), true),
        ("required-2-of-2", two(2), true),
        ("required-3-of-2", two(3), false),
        ("required-3-of-3", three(3), true),
        ("required-4-of-3", three(4), false),
        (
            "key-3-without-key-2",
            format!("{owner}key_3 = {k_dev}\n"),
            false,
        ),
        (
            "fourth-key",
            format!("{}key_4 = {k_ops}\n", three(1)),
            false,
        ),
        (
            "chip-key",
            sub(
                &owner,
                &format!("key_1 = {k_owner}"),
                &format!("key_1 = {CHIP}"),
            ),
            true,
        ),
        (
            "software-key",
            sub(
                &owner,
                &format!("key_1 = {k_owner}"),
                &format!("key_1 = {SW}"),
            ),
            false,
        ),
        (
            "same-key-twice",
            format!("{owner}key_2 = {k_owner}\n"),
            false,
        ),
    ] {
        ok_or_bad(&mut g, &rule_name(name), &raw, None, accepted)?;
    }
    Ok(())
}

/// Sections over the number a contract allows: the policy's 16 environments, 256 apps and 64
/// signers.
fn cap_cases(set: &mut Set, ex: &Examples) -> Result<(), String> {
    let policy = ex.text("policy");
    let head = policy
        .split("\n[environment")
        .next()
        .unwrap_or("")
        .to_string();
    let environments = |n: usize| -> String {
        let mut names: Vec<String> = (0..n.saturating_sub(1))
            .map(|i| format!("e{i:02}"))
            .collect();
        names.push("production".to_string());
        names
            .iter()
            .map(|name| format!("\n[environment {name}]\nsigners = 1\n"))
            .collect()
    };
    let apps = |n: usize| -> String {
        (0..n)
            .map(|i| format!("\n[app a{i:03}]\nenvironment = production\n"))
            .collect()
    };
    let signers = |n: usize| -> String {
        (0..n)
            .map(|i| {
                let key = extra_key(u8::try_from(i + 1).unwrap_or(1));
                format!("\n[signer s{i:02}]\nkey_1 = {key}\napps = *\nactions = deploy,remove\n")
            })
            .collect()
    };
    let mut g = Group::new(set, "policy");
    for (kind, counts) in [
        ("environments", [16usize, 17]),
        ("apps", [256, 257]),
        ("signers", [64, 65]),
    ] {
        for (n, accepted) in [(counts[0], true), (counts[1], false)] {
            let body = match kind {
                "environments" => format!("{head}{}", environments(n)),
                "apps" => format!("{head}{}{}", environments(1), apps(n)),
                _ => format!("{head}{}{}", environments(1), signers(n)),
            };
            let name = format!("limit-{n}-{kind}");
            if accepted {
                g.expect(&name, body.as_bytes(), None, true)?;
            } else {
                g.expect_code(&name, body.as_bytes(), None, Code::TooLarge)?;
            }
        }
    }
    // The count is checked at the header: a broken line inside the section that passes it is not
    // looked at. Found by fuzzing the two readers against each other.
    let body = format!("{head}{}", environments(17)).replace(
        "[environment production]\nsigners = 1\n",
        "[environment production]\nsigners\n",
    );
    g.expect_code(
        "limit-17-environments-with-a-bad-line",
        body.as_bytes(),
        None,
        Code::TooLarge,
    )?;
    Ok(())
}

// ------------------------------------------------------------------ limits

/// `doc` followed by whole lines of junk, so that it is exactly `size` bytes. It is not a valid
/// document, but it is not over a limit of `size` bytes either.
fn padded(doc: &str, size: usize) -> Vec<u8> {
    let mut out = doc.as_bytes().to_vec();
    while out.len() < size {
        let take = (size - out.len()).min(1000);
        out.extend(std::iter::repeat_n(b'x', take - 1));
        out.push(b'\n');
    }
    out
}

/// `doc` followed by lines of the form `j<n> = 1`, until it has `lines` lines.
fn with_lines(doc: &str, lines: usize) -> Vec<u8> {
    let mut out = doc.to_string();
    let have = out.matches('\n').count();
    for i in 0..lines.saturating_sub(have) {
        out.push_str(&format!("j{i} = 1\n"));
    }
    out.into_bytes()
}

fn limit_cases(set: &mut Set, ex: &Examples) -> Result<(), String> {
    // a document of exactly its size limit is not yet too large, and fails as a document, and one
    // byte more is too large before anything is read
    for (group, base, limit) in [
        ("intent", "intent", 4096usize),
        ("owner", "owner", 2048),
        ("hello", "wire/hello", 4096),
        ("csr", "wire/csr", 4096),
        ("receipt", "wire/receipt2", 16384),
        ("config", "install/config", 2048),
        ("person", "install/first-person", 2048),
        ("nodekey", "internal/nodekey", 512),
        ("issuerstate", "internal/issuerstate", 1024),
        ("noderecord", "internal/noderecord", 1024),
        ("nodeserials", "internal/nodeserials", 512),
        ("nodestate", "internal/nodestate", 65536),
    ] {
        let text = ex.text(base);
        let mut g = Group::new(set, group);
        g.expect_code(
            &format!("limit-{limit}-bytes-is-not-too-large"),
            &padded(&text, limit),
            None,
            Code::BadFormat,
        )?;
        g.expect_code(
            &format!("limit-{}-bytes-is-too-large", limit + 1),
            &padded(&text, limit + 1),
            None,
            Code::TooLarge,
        )?;
    }
    // the calls have two limits: 2048 bytes and 16 lines
    for (group, base, verb) in [
        ("hcall", "internal/hcall-report", "report"),
        ("icall", "internal/icall-person", "issue-person"),
    ] {
        let text = ex.text(base);
        let mut g = Group::new(set, group);
        g.expect_code(
            "limit-2048-bytes-is-not-too-large",
            &padded(&text, 2048),
            Some(verb),
            Code::BadFormat,
        )?;
        g.expect_code(
            "limit-2049-bytes-is-too-large",
            &padded(&text, 2049),
            Some(verb),
            Code::TooLarge,
        )?;
        g.expect_code(
            "limit-16-lines-is-not-too-large",
            &with_lines(&text, 16),
            Some(verb),
            Code::BadFormat,
        )?;
        g.expect_code(
            "limit-17-lines-is-too-large",
            &with_lines(&text, 17),
            Some(verb),
            Code::TooLarge,
        )?;
    }
    // the policy at its size limit, valid: 65536 bytes, and 65537
    let mut g = Group::new(set, "policy");
    g.expect("limit-65536-bytes-valid", &big_policy(65536)?, None, true)?;
    g.expect_code(
        "limit-65537-bytes-is-too-large",
        &big_policy(65537)?,
        None,
        Code::TooLarge,
    )?;
    // the line limit of C1: 2048 lines and 2049, in proposals, which have no cap of their own
    let proposals = ex.text("api/proposals");
    let many = |n: usize| -> Vec<u8> {
        let mut t = String::from("format = starwalk-proposals\nversion = 1\ntime = 1797603450\n");
        for i in 0..n {
            t.push_str(&format!("\n[proposal p{i:03}]\nid = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nnode = app-1\napp = shop\nenvironment = production\naction = deploy\nproposer = admin-dev\ncreated = 1797603410\nexpires = 1797607010\ndigest = {}\nsignatures = 1\n", digest_of('a', 64)));
        }
        t.into_bytes()
    };
    let mut g = Group::new(set, "proposals");
    g.expect_code(
        "limit-2048-lines-is-not-too-large",
        &with_lines(&proposals, 2048),
        None,
        Code::BadFormat,
    )?;
    g.expect_code(
        "limit-2049-lines-is-too-large",
        &with_lines(&proposals, 2049),
        None,
        Code::TooLarge,
    )?;
    g.expect(
        "limit-170-proposals-is-2043-lines-valid",
        &many(170),
        None,
        true,
    )?;
    g.expect_code(
        "limit-171-proposals-is-2055-lines",
        &many(171),
        None,
        Code::TooLarge,
    )?;
    // the value limit and the line limit, in the policy: five registries make a value of 1024
    let policy = ex.text("policy");
    let registries = |len: usize| -> String {
        // Host names in labels of 63, so that each item is a registry.
        let name = |c: char, n: usize| -> String {
            (0..n).map(|i| if i % 64 == 63 { '.' } else { c }).collect()
        };
        let mut items: Vec<String> = (b'a'..b'e').map(|c| name(char::from(c), 204)).collect();
        let used: usize = items.iter().map(String::len).sum::<usize>() + 4;
        items.push(name('e', len.saturating_sub(used)));
        items.join(",")
    };
    let mut g = Group::new(set, "policy");
    g.expect(
        "limit-value-of-1024-characters",
        set_value(&policy, "registries", &registries(1024)).as_bytes(),
        None,
        true,
    )?;
    g.expect_code(
        "limit-value-of-1025-characters",
        set_value(&policy, "registries", &registries(1025)).as_bytes(),
        None,
        Code::TooLarge,
    )?;
    // A line of 1100 bytes with its LF is at the limit and one more byte is over it. A value over
    // 1024 is over its own limit first, so the line limit is tried with a line that is no key.
    let line = |len: usize| {
        let registries_line = policy
            .lines()
            .find(|l| l.starts_with("registries = "))
            .unwrap_or_default()
            .to_owned();
        policy.replacen(&registries_line, &"x".repeat(len - 1), 1)
    };
    g.expect_code(
        "limit-line-of-1100-bytes-is-not-too-large",
        line(1100).as_bytes(),
        None,
        Code::BadFormat,
    )?;
    g.expect_code(
        "limit-line-of-1101-bytes-is-too-large",
        line(1101).as_bytes(),
        None,
        Code::TooLarge,
    )?;
    // the report: 200 apps are at the cap and 201 are over it
    let report = ex.text("wire/report");
    let with_apps = |n: usize| -> Vec<u8> {
        let mut t = report.split("\n\n[app").next().unwrap_or("").to_string();
        for i in 0..n {
            t.push_str(&format!("\n\n[app a{i:03}]\nenvironment = production\ngeneration = 42\nimage = registry.example.com/shop@sha256:{}\nstate = running\nsince = 1797603527\nrestarts = 0\nport = {}", "a".repeat(64), 20000 + i));
        }
        t.push('\n');
        t.into_bytes()
    };
    // C6 6: how long an approval may live, 60 to 86400, or not said at all
    let mut g = Group::new(set, "report");
    let after = "policy_source = ";
    let with = |line: &str| -> String {
        let mut t = String::new();
        for l in report.lines() {
            t.push_str(l);
            t.push('\n');
            if l.starts_with(after) {
                t.push_str(line);
            }
        }
        t
    };
    for (case, value, good) in [
        ("max-validity-60", "60", true),
        ("max-validity-86400", "86400", true),
        ("max-validity-59", "59", false),
        ("max-validity-86401", "86401", false),
    ] {
        g.expect(
            case,
            with(&format!("max_validity = {value}\n")).as_bytes(),
            None,
            good,
        )?;
    }
    let denylist = |n: usize| -> Vec<u8> {
        let mut t = String::from("format = starwalk-denylist\nversion = 1\nupdated = 1797603000\n");
        for i in 0..n {
            t.push_str(&format!("\n[serial {i:032x}]\nkind = node\nwho = app-2\ntime = 1797500000\nreason = replaced\n"));
        }
        t.into_bytes()
    };
    let mut g = Group::new(set, "denylist");
    g.expect("limit-300-entries", &denylist(300), None, true)?;
    g.expect_code(
        "limit-301-entries-is-too-large",
        &denylist(301),
        None,
        Code::TooLarge,
    )?;
    // the rules that the bytes of one list decide (C7 4 and 10)
    let head = "format = starwalk-denylist\nversion = 1\nupdated = 1797603000\n";
    let entry = |serial: &str| {
        format!(
            "\n[serial {serial}]\nkind = person\nwho = admin-old\ntime = 1797000000\nreason = revoked\n"
        )
    };
    let (s1, s2) = (
        "3c7e9a1f5b2d48e0a6c1d9f4b7e2a053",
        "9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e",
    );
    g.expect(
        "two-entries",
        format!("{head}{}{}", entry(s1), entry(s2)).as_bytes(),
        None,
        true,
    )?;
    g.expect("no-entries", head.as_bytes(), None, true)?;
    for (case, serial) in [
        ("serial-too-short", "3c7e9a1f5b2d48e0"),
        (
            "serial-of-33-characters",
            "3c7e9a1f5b2d48e0a6c1d9f4b7e2a0530",
        ),
        ("serial-in-capitals", "3C7E9A1F5B2D48E0A6C1D9F4B7E2A053"),
        ("serial-not-hex", "3c7e9a1f5b2d48e0a6c1d9f4b7e2a05z"),
    ] {
        g.expect_code(
            case,
            format!("{head}{}", entry(serial)).as_bytes(),
            None,
            Code::BadFormat,
        )?;
    }
    g.expect_code(
        "serial-twice",
        format!("{head}{}{}", entry(s1), entry(s1)).as_bytes(),
        None,
        Code::BadFormat,
    )?;
    let receipt = ex.text("wire/receipt1");
    let head = receipt
        .split("\n\n[signature")
        .next()
        .unwrap_or("")
        .to_string();
    let signatures = |n: usize| -> Vec<u8> {
        let mut t = head.clone();
        for i in 1..=n {
            t.push_str(&format!(
                "\n\n[signature {i}]\nkey = SHA256:{}\nresult = counted",
                "A".repeat(43)
            ));
        }
        t.push('\n');
        t.into_bytes()
    };
    let mut g = Group::new(set, "receipt");
    g.expect("limit-8-signature-sections", &signatures(8), None, true)?;
    g.expect_code(
        "limit-9-signature-sections-is-too-large",
        &signatures(9),
        None,
        Code::TooLarge,
    )?;
    let mut g = Group::new(set, "report");
    g.expect("limit-200-apps", &with_apps(200), None, true)?;
    g.expect_code(
        "limit-201-apps-is-too-large",
        &with_apps(201),
        None,
        Code::TooLarge,
    )?;
    Ok(())
}

/// A valid policy of exactly `size` bytes: 50 signers with four distinct keys each, whose lists
/// of apps together make up the rest.
fn big_policy(size: usize) -> Result<Vec<u8>, String> {
    const SIGNERS: usize = 50;
    let head = "format = starwalk-policy\nversion = 1\npolicy_version = 7\napplies_to = app-1\nmax_validity = 3600\nregistries = registry.example.com\nmemory_mb_per_app = 512\napps_max = 20\npower_config = no\npower_self_update = no\npower_software_keys = no\n\n[environment production]\nsigners = 1\n";
    let key = |i: usize, j: u8| -> String {
        let mut seed = [0x5au8; 32];
        if let Some(b) = seed.first_mut() {
            *b = u8::try_from(i).unwrap_or(0);
        }
        if let Some(b) = seed.get_mut(1) {
            *b = j;
        }
        crate::prim::ed25519_public(&seed)
            .and_then(|p| crate::sshsig::authorized_line(&crate::sshsig::sk_blob(&p, b"ssh:")))
            .unwrap_or_default()
    };
    // a sorted list of at most 64 names of up to 40 characters, joined by commas, `len` long
    let apps = |len: usize| -> String {
        let count = len.div_ceil(41).clamp(1, 64);
        let letters = len.saturating_sub(count - 1);
        let (base, extra) = (letters / count, letters % count);
        (0..count)
            .map(|i| {
                let width = (base + usize::from(i < extra)).max(4);
                format!("a{i:03}{}", "z".repeat(width - 4))
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let section = |i: usize, apps: &str| -> String {
        format!(
            "\n[signer s{i:02}]\nkey_1 = {}\nkey_2 = {}\nkey_3 = {}\nkey_4 = {}\napps = {apps}\nactions = deploy,remove\n",
            key(i, 1),
            key(i, 2),
            key(i, 3),
            key(i, 4)
        )
    };
    let fixed = section(0, "").len();
    let total = size
        .checked_sub(head.len() + SIGNERS * fixed)
        .ok_or("the big policy cannot be that small")?;
    let (each, extra) = (total / SIGNERS, total % SIGNERS);
    if each + 1 > 1024 || each < 6 {
        return Err("the lists of apps would be too long or too short".to_string());
    }
    let mut text = head.to_string();
    for i in 0..SIGNERS {
        text.push_str(&section(i, &apps(each + usize::from(i < extra))));
    }
    if text.len() != size {
        return Err(format!(
            "the big policy is {} bytes, not {size}",
            text.len()
        ));
    }
    Ok(text.into_bytes())
}

// ------------------------------------------------------------------ the rules of C5 and C6

fn c5_c6_cases(set: &mut Set, ex: &Examples) -> Result<(), String> {
    // ---- the config (C9 7): a node is named in single machine mode only
    let config = ex.text("install/config");
    let mut g = Group::new(set, "config");
    let separate = config.replace("mode = single", "mode = separate");
    ok_or_bad(&mut g, "rule-separate-with-a-node", &separate, None, false)?;
    let without = separate.replace("node = this-machine\n", "");
    ok_or_bad(&mut g, "rule-separate-without-a-node", &without, None, true)?;
    // ---- the first person (C9 8): the hash is argon2id
    let person = ex.text("install/first-person");
    let mut g = Group::new(set, "person");
    let older = person.replace("$argon2id$", "$argon2i$");
    ok_or_bad(&mut g, "rule-hash-not-argon2id", &older, None, false)?;
    let mut g = Group::new(set, "bye");
    for word in crate::rules::BYE_CODES {
        let raw = format!("format = starwalk-bye\nversion = 1\ncode = {word}\n");
        g.expect(
            &format!("rule-code-{}", word.replace('_', "-")),
            raw.as_bytes(),
            None,
            true,
        )?;
    }
    for word in ["ok", "replace", "not_found", "rate_limit"] {
        let raw = format!("format = starwalk-bye\nversion = 1\ncode = {word}\n");
        g.expect_code(
            &format!("rule-code-{}-is-not-carried", word.replace('_', "-")),
            raw.as_bytes(),
            None,
            Code::BadFormat,
        )?;
    }
    let ack = |status: &str, code: &str| -> String {
        let tail = if code.is_empty() {
            String::new()
        } else {
            format!("code = {code}\n")
        };
        format!(
            "format = starwalk-workack\nversion = 1\nid = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nstatus = {status}\n{tail}"
        )
    };
    let mut g = Group::new(set, "workack");
    for status in ["received", "duplicate"] {
        ok_or_bad(
            &mut g,
            &format!("rule-{status}"),
            &ack(status, ""),
            None,
            true,
        )?;
        ok_or_bad(
            &mut g,
            &format!("rule-{status}-with-a-code"),
            &ack(status, "busy"),
            None,
            false,
        )?;
    }
    for word in crate::rules::WORKACK_CODES {
        ok_or_bad(
            &mut g,
            &format!("rule-refused-with-{}", word.replace('_', "-")),
            &ack("refused", word),
            None,
            true,
        )?;
    }
    for word in ["rate", "denied", "bad_signature", "unknown_signer"] {
        ok_or_bad(
            &mut g,
            &format!(
                "rule-refused-with-{}-is-not-carried",
                word.replace('_', "-")
            ),
            &ack("refused", word),
            None,
            false,
        )?;
    }
    ok_or_bad(
        &mut g,
        "rule-refused-without-a-code",
        &ack("refused", ""),
        None,
        false,
    )?;
    let read = |kind: &str, extra: &str| {
        format!(
            "format = starwalk-read\nversion = 1\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\nkind = {kind}\n{extra}"
        )
    };
    let mut g = Group::new(set, "read");
    ok_or_bad(&mut g, "rule-report-alone", &read("report", ""), None, true)?;
    ok_or_bad(
        &mut g,
        "rule-logs-with-app-lines-and-since",
        &read("logs", "app = shop\nlines = 3\nsince = 1797603400\n"),
        None,
        true,
    )?;
    ok_or_bad(
        &mut g,
        "rule-logs-with-the-app-only",
        &read("logs", "app = shop\n"),
        None,
        true,
    )?;
    ok_or_bad(
        &mut g,
        "rule-logs-without-an-app",
        &read("logs", ""),
        None,
        false,
    )?;
    for (name, extra) in [
        ("app", "app = shop\n"),
        ("lines", "lines = 3\n"),
        ("since", "since = 1797603400\n"),
    ] {
        ok_or_bad(
            &mut g,
            &format!("rule-report-with-{name}"),
            &read("report", extra),
            None,
            false,
        )?;
    }
    let error = |code: &str, tail: &str| {
        format!("format = starwalk-error\nversion = 1\ncode = {code}\n{tail}")
    };
    let mut g = Group::new(set, "error");
    let with_rate = error("rate", "retry = 5\n");
    ok_or_bad(&mut g, "rule-rate-with-retry", &with_rate, None, true)?;
    let with_busy = error("busy", "retry = 5\n");
    ok_or_bad(&mut g, "rule-busy-with-retry", &with_busy, None, false)?;
    let logs = ex.text("wire/logs");
    let mut g = Group::new(set, "logs");
    for (name, key, value, accepted) in [
        ("lines-0", "lines", "0", true),
        ("lines-1000", "lines", "1000", true),
        ("lines-1001", "lines", "1001", false),
        ("bytes-0", "bytes", "0", false),
        ("bytes-1", "bytes", "1", true),
        ("bytes-131072", "bytes", "131072", true),
        ("bytes-131073", "bytes", "131073", false),
    ] {
        let raw = set_value(&logs, key, value);
        ok_or_bad(&mut g, &rule_name(name), &raw, None, accepted)?;
    }
    let receipt = ex.text("wire/receipt2");
    let bundle = ex.text("wire/receipt1");
    let mut g = Group::new(set, "receipt");
    for (name, raw, accepted) in [
        ("rseq-1", set_value(&bundle, "rseq", "1"), true),
        ("rseq-0", set_value(&bundle, "rseq", "0"), false),
        (
            "bundle-with-a-ref",
            sub(
                &bundle,
                "result = installed\n",
                "ref = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nresult = installed\n",
            ),
            false,
        ),
        (
            "bundle-with-an-app",
            sub(
                &bundle,
                "policy_version = 7\n",
                "policy_version = 7\napp = shop\n",
            ),
            false,
        ),
        (
            "bundle-with-a-generation",
            sub(
                &bundle,
                "policy_version = 7\n",
                "policy_version = 7\ngeneration = 1\n",
            ),
            false,
        ),
        (
            "local-with-an-app",
            sub(
                &set_value(&bundle, "kind", "local"),
                "policy_version = 7\n",
                "policy_version = 7\napp = shop\n",
            ),
            false,
        ),
        (
            "local-without-them",
            set_value(&bundle, "kind", "local"),
            true,
        ),
        ("signature-without-a-key", remove_key(&receipt, "key"), true),
        (
            "signature-verified-and-not-weighed",
            sub(
                &receipt,
                "counter = 12\nresult = counted\n",
                "counter = 12\nresult = verified\n",
            ),
            true,
        ),
        (
            "code-of-an-ending",
            set_value(&receipt, "code", "health_failed"),
            true,
        ),
        (
            "code-of-a-refusal",
            set_value(&receipt, "code", "power_widened"),
            true,
        ),
        (
            "code-that-no-receipt-has",
            set_value(&receipt, "code", "o"),
            false,
        ),
        (
            "code-of-a-signature",
            set_value(&receipt, "code", "counted"),
            false,
        ),
        (
            "signatures-numbered-from-2",
            sub(&receipt, "[signature 1]", "[signature 3]"),
            false,
        ),
        (
            "signatures-with-a-gap",
            sub(&receipt, "[signature 2]", "[signature 3]"),
            false,
        ),
        (
            "signature-with-no-number",
            sub(&receipt, "[signature 1]", "[signature a]"),
            false,
        ),
        (
            "signature-refused",
            sub(
                &receipt,
                "counter = 12\nresult = counted\n",
                "counter = 12\nresult = scope_denied\n",
            ),
            true,
        ),
        (
            "signature-with-ok",
            sub(
                &receipt,
                "counter = 12\nresult = counted\n",
                "counter = 12\nresult = ok\n",
            ),
            false,
        ),
        (
            "signature-with-an-ending",
            sub(
                &receipt,
                "counter = 12\nresult = counted\n",
                "counter = 12\nresult = start_failed\n",
            ),
            false,
        ),
        ("intent-with-all-three", receipt, true),
    ] {
        ok_or_bad(&mut g, &rule_name(name), &raw, None, accepted)?;
    }
    Ok(())
}

// ------------------------------------------------------------------ the rules of C10

/// A value that is good for each key of the two call formats.
fn sample(key: &str, kind: &str) -> String {
    match key {
        "kind" => kind.to_string(),
        "id" => "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_string(),
        "app" => "shop".to_string(),
        "lines" => "3".to_string(),
        "since" => "1797603400".to_string(),
        "digest" => digest_of('a', 64),
        "epoch" => "1797599000".to_string(),
        "rseq" => "2".to_string(),
        "cert_expires" => "1800195000".to_string(),
        "node" => "app-3".to_string(),
        "replace" | "owner" => "yes".to_string(),
        "org" => "example-org".to_string(),
        "address" => "10.0.0.5".to_string(),
        "name" => "admin-ops".to_string(),
        "public_key" => SW.to_string(),
        "serial" => "5c1e7b4d0a93f2e86d1b3c5a7f409a02".to_string(),
        "who" => "admin-old".to_string(),
        "reason" => "revoked".to_string(),
        "passphrase" => "lantern-copper-meadow-quartz-harbor".to_string(),
        _ => "x".to_string(),
    }
}

/// The keys of a call or an answer, with a good value for each.
type Keys = Vec<(&'static str, String)>;

fn good_values(keys: &[&'static str], kind: &str) -> Keys {
    keys.iter().map(|k| (*k, sample(k, kind))).collect()
}

/// A call or an answer with these keys, in the order of the format.
fn call_text(schema: &Schema, keys: &[(&str, String)]) -> String {
    let mut text = format!("format = {}\nversion = 1\n", schema.format);
    for key in schema.top {
        if let Some((_, value)) = keys.iter().find(|(k, _)| *k == key.name) {
            text.push_str(&format!("{} = {value}\n", key.name));
        }
    }
    text
}

/// The cases of one verb: it works with its required keys, with each optional key, and not with
/// a required key missing or with a key that the verb does not take.
fn verb_cases(
    g: &mut Group<'_>,
    schema: &Schema,
    rule: &internal::VerbRule,
    kind: &str,
) -> Result<(), String> {
    let verb = rule.verb;
    let mut base = good_values(rule.required, kind);
    for (key, value) in &mut base {
        // the reason of an export is seal or backup
        if verb == "export-keys" && *key == "reason" {
            *value = "seal".to_string();
        }
    }
    // a revoke of a person has a serial, and a revoke of a node has none
    if verb == "revoke" && kind == "person" {
        base.push(("serial", sample("serial", kind)));
    }
    let named = |what: &str, key: &str| format!("verb-{verb}-{what}-{}", key.replace('_', "-"));
    g.expect(
        &format!("verb-{verb}-valid-required-keys"),
        call_text(schema, &base).as_bytes(),
        Some(verb),
        true,
    )?;
    for key in rule
        .optional
        .iter()
        .filter(|k| !(verb == "revoke" && **k == "serial"))
    {
        let mut keys = base.clone();
        keys.push((key, sample(key, kind)));
        g.expect(
            &named("valid-with", key),
            call_text(schema, &keys).as_bytes(),
            Some(verb),
            true,
        )?;
    }
    for key in rule.required {
        let keys: Keys = base.iter().filter(|(k, _)| k != key).cloned().collect();
        g.expect_code(
            &named("missing", key),
            call_text(schema, &keys).as_bytes(),
            Some(verb),
            Code::BadFormat,
        )?;
    }
    let taken: Vec<&str> = rule.required.iter().chain(rule.optional).copied().collect();
    let extras: Vec<&'static str> = schema
        .top
        .iter()
        .map(|k| k.name)
        .filter(|k| !taken.contains(k))
        .collect();
    for key in [extras.first(), extras.last()].into_iter().flatten() {
        let mut keys = base.clone();
        keys.push((key, sample(key, kind)));
        g.expect_code(
            &named("extra", key),
            call_text(schema, &keys).as_bytes(),
            Some(verb),
            Code::BadFormat,
        )?;
    }
    Ok(())
}

fn call_cases(set: &mut Set) -> Result<(), String> {
    let mut g = Group::new(set, "hcall");
    for rule in &internal::HELPER_VERBS {
        verb_cases(&mut g, &schemas::HCALL, rule, "intent")?;
    }
    g.expect_code(
        "verb-nothing-called-this",
        call_text(&schemas::HCALL, &[]).as_bytes(),
        Some("nope"),
        Code::BadFormat,
    )?;
    let mut g = Group::new(set, "icall");
    for rule in &internal::ISSUER_VERBS {
        // a revoke is tried for a person here and for a node below
        verb_cases(&mut g, &schemas::ICALL, rule, "person")?;
    }
    g.expect_code(
        "verb-nothing-called-this",
        call_text(&schemas::ICALL, &[]).as_bytes(),
        Some("nope"),
        Code::BadFormat,
    )?;
    for (verb, reasons, bad) in [
        (
            "revoke",
            &["revoked", "replaced", "lost", "left", "recovered"][..],
            &["seal", "backup", "other"][..],
        ),
        (
            "export-keys",
            &["seal", "backup"][..],
            &["revoked", "lost", "other"][..],
        ),
    ] {
        let base: Keys = if verb == "revoke" {
            vec![("kind", "node".to_string()), ("who", "app-2".to_string())]
        } else {
            Vec::new()
        };
        for (words, accepted) in [(reasons, true), (bad, false)] {
            for reason in words {
                let mut keys = base.clone();
                keys.push(("reason", (*reason).to_string()));
                let raw = call_text(&schemas::ICALL, &keys);
                ok_or_bad(
                    &mut g,
                    &format!("verb-{verb}-reason-{reason}"),
                    &raw,
                    Some(verb),
                    accepted,
                )?;
            }
        }
    }
    let revoke = |kind: &str, serial: bool| -> String {
        let mut keys: Keys = vec![
            ("kind", kind.to_string()),
            ("who", "admin-old".to_string()),
            ("reason", "revoked".to_string()),
        ];
        if serial {
            keys.push(("serial", sample("serial", "person")));
        }
        call_text(&schemas::ICALL, &keys)
    };
    ok_or_bad(
        &mut g,
        "verb-revoke-person-with-a-serial",
        &revoke("person", true),
        Some("revoke"),
        true,
    )?;
    ok_or_bad(
        &mut g,
        "verb-revoke-person-without-a-serial",
        &revoke("person", false),
        Some("revoke"),
        false,
    )?;
    ok_or_bad(
        &mut g,
        "verb-revoke-node-without-a-serial",
        &revoke("node", false),
        Some("revoke"),
        true,
    )?;
    ok_or_bad(
        &mut g,
        "verb-revoke-node-with-a-serial",
        &revoke("node", true),
        Some("revoke"),
        false,
    )?;
    // the answers: the keys of the answer and no others
    for (group, schema, answers, alone, one_key, other_key) in [
        (
            "hcall-answer",
            &schemas::HCALL,
            &internal::HELPER_ANSWERS[..],
            "find",
            "epoch",
            "node",
        ),
        (
            "icall-answer",
            &schemas::ICALL,
            &internal::ISSUER_ANSWERS[..],
            "export-keys",
            "serial",
            "who",
        ),
    ] {
        let mut g = Group::new(set, group_name(group)?);
        for (verb, keys) in answers {
            let full = good_values(keys, "person");
            g.expect(
                &format!("verb-{verb}-valid"),
                call_text(schema, &full).as_bytes(),
                Some(verb),
                true,
            )?;
            for key in *keys {
                let fewer: Keys = full.iter().filter(|(k, _)| k != key).cloned().collect();
                g.expect_code(
                    &format!("verb-{verb}-missing-{}", key.replace('_', "-")),
                    call_text(schema, &fewer).as_bytes(),
                    Some(verb),
                    Code::BadFormat,
                )?;
            }
            let mut more = full.clone();
            more.push((other_key, sample(other_key, "person")));
            g.expect_code(
                &format!("verb-{verb}-extra-{other_key}"),
                call_text(schema, &more).as_bytes(),
                Some(verb),
                Code::BadFormat,
            )?;
        }
        if group == "hcall-answer" {
            // C10 4.2: `reload` alone may say why the policy file cannot be used
            let says = |more: &str| {
                format!(
                    "format = starwalk-hcall\nversion = 1\n{more}invalid = line 5: a comment. The file takes none\n"
                )
            };
            g.expect(
                "verb-reload-invalid",
                says("").as_bytes(),
                Some("reload"),
                true,
            )?;
            for (case, more, verb) in [
                (
                    "verb-reload-invalid-and-another-key",
                    "node = app-1\n",
                    "reload",
                ),
                ("verb-find-invalid", "", "find"),
            ] {
                g.expect_code(case, says(more).as_bytes(), Some(verb), Code::BadFormat)?;
            }
        }
        // a verb that answers with the call alone
        g.expect(
            &format!("verb-{alone}-the-call-alone"),
            call_text(schema, &[]).as_bytes(),
            Some(alone),
            true,
        )?;
        let with_one = call_text(schema, &[(one_key, sample(one_key, "node"))]);
        g.expect_code(
            &format!("verb-{alone}-with-a-key"),
            with_one.as_bytes(),
            Some(alone),
            Code::BadFormat,
        )?;
    }
    Ok(())
}

fn serials_and_state_cases(set: &mut Set, ex: &Examples) -> Result<(), String> {
    let serials = ex.text("internal/nodeserials");
    let mut g = Group::new(set, "nodeserials");
    let without_previous = remove_key(&remove_key(&serials, "previous"), "previous_issued");
    for (name, raw, accepted) in [
        ("valid-without-a-previous-serial", without_previous, true),
        (
            "previous-issued-one-second-before",
            set_value(&serials, "previous_issued", "1797499999"),
            true,
        ),
        (
            "previous-issued-at-the-same-second",
            set_value(&serials, "previous_issued", "1797500000"),
            true,
        ),
        (
            "previous-issued-later",
            set_value(&serials, "previous_issued", "1797500001"),
            true,
        ),
        (
            "previous-without-its-date",
            remove_key(&serials, "previous_issued"),
            false,
        ),
        (
            "previous-issued-past-32-bits",
            set_value(&serials, "previous_issued", "4294967296"),
            true,
        ),
        (
            "issued-past-32-bits",
            set_value(&serials, "issued", "4294967296"),
            true,
        ),
        (
            "previous-date-without-the-serial",
            remove_key(&serials, "previous"),
            false,
        ),
        (
            "previous-equal-to-the-serial",
            set_value(&serials, "previous", "9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e"),
            false,
        ),
    ] {
        ok_or_bad(&mut g, &rule_name(name), &raw, None, accepted)?;
    }
    // the state document: the caps and the rules of C10 6.1
    let big = |apps: usize, seen: usize, open: usize| {
        String::from_utf8_lossy(&crate::checks::state_with(apps, seen, open)).into_owned()
    };
    let mut g = Group::new(set, "nodestate");
    g.expect(
        "limit-200-apps-250-ids-4-open-the-largest",
        big(200, 250, 4).as_bytes(),
        None,
        true,
    )?;
    g.expect_code(
        "limit-201-apps-is-too-large",
        big(201, 250, 4).as_bytes(),
        None,
        Code::TooLarge,
    )?;
    g.expect_code(
        "limit-251-ids-is-too-large",
        big(200, 251, 4).as_bytes(),
        None,
        Code::TooLarge,
    )?;
    let state = ex.text("internal/nodestate");
    for (name, raw, accepted) in [
        (
            "bundle-version-without-its-digest",
            remove_key(&state, "bundle_digest"),
            false,
        ),
        (
            "bundle-digest-without-its-version",
            remove_key(&state, "bundle_version"),
            false,
        ),
        (
            "no-bundle-at-all",
            remove_key(&remove_key(&state, "bundle_digest"), "bundle_version"),
            true,
        ),
        (
            "quarantine-until-after-the-bundle",
            sub(
                &state,
                "created = 1797599000\n",
                "quarantine_until = 1797603000\ncreated = 1797599000\n",
            ),
            true,
        ),
        (
            "port-1024",
            sub(&state, "port = 20000", "port = 1024"),
            true,
        ),
        (
            "port-1023",
            sub(&state, "port = 20000", "port = 1023"),
            false,
        ),
        (
            "open-record-without-its-action",
            remove_key(&state, "open_action"),
            false,
        ),
        (
            "open-record-without-its-id",
            remove_key(&state, "open_id"),
            false,
        ),
        (
            "open-action-remove",
            sub(&state, "open_action = deploy", "open_action = remove"),
            true,
        ),
        (
            "open-action-restart",
            sub(&state, "open_action = deploy", "open_action = restart"),
            false,
        ),
        (
            "removed-app-with-an-open-id",
            sub(
                &state,
                "removed = 1797600100\n",
                "removed = 1797600100\nopen_id = 4m3k5p7r9t2v4x6z1a3c5e7g9j\n",
            ),
            false,
        ),
        (
            "removed-app-with-a-port",
            sub(
                &state,
                "removed = 1797600100\n",
                "port = 20001\nremoved = 1797600100\n",
            ),
            false,
        ),
        (
            "user-with-15-hex-characters",
            sub(&state, "swa-8d9001d32c6a703d", "swa-8d9001d32c6a703"),
            false,
        ),
        (
            "user-with-17-hex-characters",
            sub(&state, "swa-8d9001d32c6a703d", "swa-8d9001d32c6a703de"),
            false,
        ),
        (
            "user-with-upper-case-hex",
            sub(&state, "swa-8d9001d32c6a703d", "swa-8D9001D32C6A703D"),
            false,
        ),
        (
            "user-not-starting-with-swa",
            sub(&state, "swa-8d9001d32c6a703d", "app-8d9001d32c6a703d"),
            false,
        ),
        (
            "remembered-name-that-is-not-an-id",
            sub(
                &state,
                "[seen 7k2f9qxm4a8b6c3d5e1g0h2j4n]",
                "[seen 7k2f9qxm4a8b6c3d5e1g0h2j4]",
            ),
            false,
        ),
        (
            "user-that-the-name-does-not-give",
            sub(&state, "swa-8d9001d32c6a703d", "swa-0000000000000000"),
            false,
        ),
        (
            "user-used-by-two-apps",
            sub(&state, "swa-def53e95f1fc7a2a", "swa-8d9001d32c6a703d"),
            false,
        ),
        (
            "port-used-by-two-apps",
            big(2, 0, 0).replace("port = 20001", "port = 20000"),
            false,
        ),
        ("two-apps-with-their-own-ports", big(2, 0, 0), true),
    ] {
        ok_or_bad(&mut g, &rule_name(name), &raw, None, accepted)?;
    }
    Ok(())
}

// ------------------------------------------------------------------ the whole group list

/// Adds the groups of documents.
///
/// # Errors
///
/// A case that did not come out as it was meant to.
pub fn add_all(set: &mut Set, built: &Built, fixed: &Fixed) -> Result<(), String> {
    let ex = Examples::new(built, fixed);
    for (group, path, verb) in EXAMPLES.iter() {
        let name = match path.rsplit('/').next() {
            Some(n) => n,
            None => path,
        };
        let case = format!("valid-{}", name.replace('.', "-"));
        Group::new(set, group_name(group)?).expect(&case, &ex.get(path), *verb, true)?;
    }
    type_cases(set, &ex)?;
    form_cases(set, &ex, "intent", "intent", "node", false)?;
    form_cases(set, &ex, "policy", "policy", "policy_version", true)?;
    form_cases(set, &ex, "owner", "owner", "required", false)?;
    form_cases(set, &ex, "receipt", "wire/receipt2", "epoch", true)?;
    rule_cases(set, &ex)?;
    cap_cases(set, &ex)?;
    limit_cases(set, &ex)?;
    c5_c6_cases(set, &ex)?;
    call_cases(set)?;
    serials_and_state_cases(set, &ex)?;
    Ok(())
}
