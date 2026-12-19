#![cfg(test)]
//! The tests of C2 that one intent decides on its own: `intent_fields`, the order of its keys, and
//! `image_registry`. What needs a clock, a policy or the node's state is `sw-policy`'s, and so is
//! `intent_order`, the order of the checks.

use std::fs;
use std::path::PathBuf;

use sw_docs::fuzz::intent_parse;
use sw_docs::{Action, Intent};
use sw_text::Refusal;

/// The text in the example, the value to put there, and whether that is read.
type Bound<'a> = (&'a str, &'a str, &'a [(&'a str, bool)]);

fn example(path: &str) -> String {
    let mut file = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    file.push("../../docs/contracts/examples");
    file.push(path);
    String::from_utf8(fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display())))
        .unwrap()
}

/// `text` with the first `from` replaced by `to`. `from` must be there.
fn change(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from:?} is not in the text");
    text.replacen(from, to, 1)
}

fn parse(text: &str) -> Result<Intent, Refusal> {
    Intent::parse(text.as_bytes())
}

/// The example intent with `action = remove` and no key of a `deploy`.
fn remove_example() -> String {
    let text = example("intent");
    text.split("image = ")
        .next()
        .unwrap()
        .replace("action = deploy", "action = remove")
}

#[derive(Default)]
struct Cases {
    failures: Vec<String>,
    checked: usize,
}

impl Cases {
    /// `text` is read, and written back to the same bytes.
    fn accept(&mut self, what: &str, text: &str) {
        self.checked += 1;
        match parse(text) {
            Ok(intent) => {
                if intent.to_bytes().as_deref() != Ok(text.as_bytes()) {
                    self.failures
                        .push(format!("{what}: read but not written back"));
                }
            }
            Err(code) => self.failures.push(format!("{what}: refused as {code}")),
        }
    }

    fn refuse(&mut self, what: &str, text: &str, want: Refusal) {
        self.checked += 1;
        match parse(text) {
            Err(code) if code == want => {}
            other => self
                .failures
                .push(format!("{what}: {other:?}, wanted {want}")),
        }
    }

    fn done(self) {
        assert!(
            self.failures.is_empty(),
            "{} of {} cases failed:\n{}",
            self.failures.len(),
            self.checked,
            self.failures.join("\n")
        );
    }
}

#[test]
fn intent_fields() {
    let good = example("intent");
    let mut c = Cases::default();

    // The example, as typed values.
    let intent = parse(&good).unwrap();
    assert_eq!(intent.short_ref(), "7k2f9qxm");
    assert_eq!(intent.generation, 42);
    assert_eq!(
        (intent.created, intent.expires),
        (1_797_603_410, 1_797_607_010)
    );
    assert_eq!(intent.action.name(), "deploy");
    let Action::Deploy(deploy) = &intent.action else {
        panic!("not a deploy")
    };
    assert_eq!(
        (
            deploy.port,
            deploy.health_wait,
            deploy.memory_mb,
            deploy.cpu_millis
        ),
        (8080, Some(30), Some(256), None)
    );
    assert_eq!(intent.image_registry(), Some("registry.example.com"));
    assert_eq!(intent.to_bytes().as_deref(), Ok(good.as_bytes()));
    c.accept("the example", &good);
    let remove = remove_example();
    let removed = parse(&remove).unwrap();
    assert_eq!(removed.action, Action::Remove);
    assert_eq!(removed.image_registry(), None);
    c.accept("a remove", &remove);

    // Every field at its boundary: (the text in the example, the value to put there, accepted).
    let bounds: &[Bound<'_>] = &[
        (
            "generation = 42",
            "generation = ",
            &[
                ("0", false),
                ("1", true),
                ("2", true),
                ("4294967295", true),
                ("4294967296", false),
                ("042", false),
            ],
        ),
        (
            "expires = 1797607010",
            "expires = ",
            &[
                ("1797603409", false), // before created
                ("1797603410", false), // equal to created
                ("1797603411", true),  // one second
                ("1797689810", true),  // created + 86400
                ("1797689811", false), // one second more
            ],
        ),
        (
            "port = 8080",
            "port = ",
            &[
                ("0", false),
                ("1", true),
                ("65535", true),
                ("65536", false),
                ("08080", false),
            ],
        ),
        (
            "health_wait = 30",
            "health_wait = ",
            &[("0", false), ("1", true), ("600", true), ("601", false)],
        ),
        (
            "memory_mb = 256",
            "memory_mb = ",
            &[
                ("0", false),
                ("15", false),
                ("16", true),
                ("65536", true),
                ("65537", false),
            ],
        ),
    ];
    for (found, prefix, values) in bounds {
        for (value, ok) in *values {
            let text = change(&good, found, &format!("{prefix}{value}"));
            let what = format!("{prefix}{value}");
            if *ok {
                c.accept(&what, &text)
            } else {
                c.refuse(&what, &text, Refusal::BadFormat)
            }
        }
    }
    let with_cpu = |value: &str| {
        change(
            &good,
            "memory_mb = 256\n",
            &format!("memory_mb = 256\ncpu_millis = {value}\n"),
        )
    };
    for (value, ok) in [
        ("0", false),
        ("49", false),
        ("50", true),
        ("64000", true),
        ("64001", false),
    ] {
        let text = with_cpu(value);
        if ok {
            c.accept(&format!("cpu_millis = {value}"), &text)
        } else {
            c.refuse(&format!("cpu_millis = {value}"), &text, Refusal::BadFormat)
        }
    }

    // The optional keys are optional one at a time.
    for key in ["health_wait = 30\n", "memory_mb = 256\n"] {
        c.accept(&format!("without {key:?}"), &change(&good, key, ""));
    }
    c.accept(
        "without health_wait and memory_mb",
        &change(
            &change(&good, "health_wait = 30\n", ""),
            "memory_mb = 256\n",
            "",
        ),
    );
    c.accept("tcp health", &change(&good, "http:/healthz", "tcp"));

    // Types that a field must have.
    c.refuse(
        "id with a first character over 7",
        &change(&good, "id = 7k2f", "id = 8k2f"),
        Refusal::BadFormat,
    );
    c.refuse(
        "id too short",
        &change(
            &good,
            "7k2f9qxm4a8b6c3d5e1g0h2j4n",
            "7k2f9qxm4a8b6c3d5e1g0h2j4",
        ),
        Refusal::BadFormat,
    );
    c.refuse(
        "node in capitals",
        &change(&good, "node = app-1", "node = App-1"),
        Refusal::BadFormat,
    );
    c.refuse(
        "empty reason",
        &change(
            &good,
            "reason = Release 2026.12.3: checkout fix",
            "reason = ",
        ),
        Refusal::BadFormat,
    );
    c.refuse(
        "reason with a trailing space",
        &change(&good, "checkout fix\n", "checkout fix \n"),
        Refusal::BadFormat,
    );
    c.accept(
        "reason of 200 characters",
        &change(&good, "Release 2026.12.3: checkout fix", &"r".repeat(200)),
    );
    c.refuse(
        "reason of 201 characters",
        &change(&good, "Release 2026.12.3: checkout fix", &"r".repeat(201)),
        Refusal::BadFormat,
    );
    c.refuse(
        "an image with a tag",
        &change(&good, "shop@sha256:", "shop:latest@sha256:"),
        Refusal::BadFormat,
    );
    c.refuse(
        "an image with no digest",
        &change(
            &good,
            &format!(
                "@sha256:{}",
                "3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3"
            ),
            "",
        ),
        Refusal::BadFormat,
    );

    // The action, and the keys that go with it.
    for action in ["restart", "Deploy", "deploy ", "start", "scale", ""] {
        c.refuse(
            &format!("action {action:?}"),
            &change(&good, "action = deploy", &format!("action = {action}")),
            Refusal::BadFormat,
        );
    }
    for key in ["image = ", "port = ", "health = "] {
        let line = good.lines().find(|l| l.starts_with(key)).unwrap();
        c.refuse(
            &format!("a deploy without {key}"),
            &change(&good, &format!("{line}\n"), ""),
            Refusal::BadFormat,
        );
    }
    for (key, line) in [
        (
            "image",
            good.lines()
                .find(|l| l.starts_with("image = "))
                .unwrap()
                .to_owned(),
        ),
        ("port", "port = 8080".to_owned()),
        ("health", "health = tcp".to_owned()),
        ("health_wait", "health_wait = 30".to_owned()),
        ("memory_mb", "memory_mb = 256".to_owned()),
        ("cpu_millis", "cpu_millis = 100".to_owned()),
    ] {
        c.refuse(
            &format!("a remove with {key}"),
            &format!("{remove}{line}\n"),
            Refusal::BadFormat,
        );
    }

    // Keys that the format does not list, among them the ones C2 3.2 reserves.
    for line in [
        "not_before = 1797603400",
        "after = 1797603400",
        "sealed = x",
        "extra = 1",
        "env = production",
        "ID = x",
    ] {
        c.refuse(
            &format!("the key {line:?}"),
            &change(&good, "port = 8080\n", &format!("port = 8080\n{line}\n")),
            Refusal::BadFormat,
        );
    }
    c.refuse(
        "a key twice",
        &change(&good, "app = shop\n", "app = shop\napp = shop\n"),
        Refusal::BadFormat,
    );
    c.refuse("a section", &format!("{good}\n[x y]\n"), Refusal::BadFormat);

    // The writer holds the same rules: it will not write what the reader would refuse.
    let mut broken = intent.clone();
    broken.generation = 0;
    assert_eq!(broken.to_bytes(), Err(Refusal::BadFormat));
    let mut broken = intent.clone();
    broken.expires = broken.created;
    assert_eq!(broken.to_bytes(), Err(Refusal::BadFormat));
    let mut broken = intent.clone();
    broken.expires = broken.created + 86_401;
    assert_eq!(broken.to_bytes(), Err(Refusal::BadFormat));
    let mut broken = intent.clone();
    if let Action::Deploy(d) = &mut broken.action {
        d.health_wait = Some(601);
    }
    assert_eq!(broken.to_bytes(), Err(Refusal::BadFormat));
    let mut broken = intent.clone();
    broken.node = "Not A Name".to_owned();
    assert_eq!(broken.to_bytes(), Err(Refusal::BadFormat));
    c.done();
}

#[test]
fn intent_key_order() {
    let good = example("intent");

    // The keys come in the order of the format: every pair of neighbours swapped is refused, and
    // so is every key moved to the end.
    let lines: Vec<&str> = good.lines().collect();
    for i in 0..lines.len() - 1 {
        let mut swapped = lines.clone();
        swapped.swap(i, i + 1);
        let text = format!("{}\n", swapped.join("\n"));
        assert_eq!(
            parse(&text).map(|_| ()),
            Err(Refusal::BadFormat),
            "lines {i} and {} swapped",
            i + 1
        );
    }
    for i in 2..lines.len() {
        let mut moved = lines.clone();
        let line = moved.remove(i);
        moved.push(line);
        let text = format!("{}\n", moved.join("\n"));
        if text != good {
            assert_eq!(
                parse(&text).map(|_| ()),
                Err(Refusal::BadFormat),
                "line {i} moved to the end"
            );
        }
    }

    // The checks of C2 5 that one document decides run in this order: the size (step 1), then the
    // format and the version, then the syntax (step 3), then the rules of the fields (step 4).
    // Steps 2 and 5 to 10 need keys, a clock, a policy or the node's state.
    let rule_broken = change(&good, "generation = 42", "generation = 0");
    let syntax_broken = change(&good, "app = shop", "app  = shop");
    assert_eq!(parse(&rule_broken).map(|_| ()), Err(Refusal::BadFormat));
    assert_eq!(parse(&syntax_broken).map(|_| ()), Err(Refusal::BadFormat));
    // A document that is both: the syntax comes first, and the code is the same.
    assert_eq!(
        parse(&change(&rule_broken, "app = shop", "app  = shop")).map(|_| ()),
        Err(Refusal::BadFormat)
    );
    // An unknown version is refused before the fields are looked at, even if they are wrong.
    let v2 = change(&rule_broken, "version = 1", "version = 2");
    assert_eq!(parse(&v2).map(|_| ()), Err(Refusal::BadVersion));
    assert_eq!(
        parse(&change(&v2, "app = shop", "app  = shop")).map(|_| ()),
        Err(Refusal::BadVersion)
    );
    assert_eq!(
        parse(&change(&good, "starwalk-intent", "starwalk-policy")).map(|_| ()),
        Err(Refusal::BadVersion)
    );
    // The size comes before everything: over 4096 bytes is `too_large` whatever else is wrong.
    let big = format!("{}{}\n", syntax_broken, "r".repeat(4096));
    assert_eq!(parse(&big).map(|_| ()), Err(Refusal::TooLarge));
    // Exactly 4096 bytes in 2048 lines is looked at, and refused for what it is. One byte more is too large.
    let lines_of_x = "x\n".repeat(2048);
    assert_eq!(lines_of_x.len(), 4096);
    assert_eq!(parse(&lines_of_x).map(|_| ()), Err(Refusal::BadFormat));
    assert_eq!(
        parse(&format!("{lines_of_x}x")).map(|_| ()),
        Err(Refusal::TooLarge)
    );

    // The entry point of the fuzz target holds on these inputs too.
    for text in [
        &good,
        &rule_broken,
        &syntax_broken,
        &v2,
        &big,
        &remove_example(),
    ] {
        assert_eq!(intent_parse(text.as_bytes()), Ok(()));
    }
}

#[test]
fn image_registry() {
    let good = example("intent");
    let digest = "3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3";
    let with = |image: &str| {
        change(
            &good,
            &format!("registry.example.com/shop@sha256:{digest}"),
            image,
        )
    };
    let registry_of =
        |image: &str| parse(&with(image)).map(|i| i.image_registry().map(str::to_owned));

    // The registry is exactly what a policy compares: the host name and the port, as written.
    for (image, registry) in [
        (
            format!("registry.example.com/shop@sha256:{digest}"),
            "registry.example.com",
        ),
        (
            format!("registry.example.com:5000/shop@sha256:{digest}"),
            "registry.example.com:5000",
        ),
        (
            format!("docker.io/traefik/whoami@sha256:{digest}"),
            "docker.io",
        ),
        (format!("localhost/a@sha256:{digest}"), "localhost"),
        (
            format!("localhost:65535/a/b/c@sha256:{digest}"),
            "localhost:65535",
        ),
    ] {
        assert_eq!(
            registry_of(&image),
            Ok(Some(registry.to_owned())),
            "{image}"
        );
    }

    // Look-alike host names are other registries. A policy that lists `registry.example.com`
    // does not list any of them, because a registry is matched as the whole text.
    for lookalike in [
        "registry.example.com.evil.net",
        "registry.example.corn",
        "registry-example.com",
        "xregistry.example.com",
        "registry.example.com-evil.io",
        "registry.example.com:5000",
        "registry.example.co",
        "registryexample.com",
    ] {
        let got = registry_of(&format!("{lookalike}/shop@sha256:{digest}")).unwrap();
        assert_ne!(got.as_deref(), Some("registry.example.com"), "{lookalike}");
        assert_eq!(got.as_deref(), Some(lookalike));
    }

    // What an image reference may not hold: a port that is not a port, user information, a tag
    // instead of a digest or beside it, capitals, an address, a scheme, an empty or odd path.
    for bad in [
        format!("registry.example.com:0/shop@sha256:{digest}"),
        format!("registry.example.com:65536/shop@sha256:{digest}"),
        format!("registry.example.com:05000/shop@sha256:{digest}"),
        format!("registry.example.com:/shop@sha256:{digest}"),
        format!("user@registry.example.com/shop@sha256:{digest}"),
        format!("user:password@registry.example.com/shop@sha256:{digest}"),
        format!("registry.example.com@evil.net/shop@sha256:{digest}"),
        format!("registry.example.com/shop:latest@sha256:{digest}"),
        "registry.example.com/shop:latest".to_owned(),
        "registry.example.com/shop".to_owned(),
        format!("registry.example.com/shop@sha1:{digest}"),
        format!("registry.example.com/shop@{digest}"),
        format!("Registry.Example.com/shop@sha256:{digest}"),
        format!("registry.example.com./shop@sha256:{digest}"),
        format!("10.0.0.5/shop@sha256:{digest}"),
        format!("https://registry.example.com/shop@sha256:{digest}"),
        format!("registry.example.com//shop@sha256:{digest}"),
        format!("registry.example.com/@sha256:{digest}"),
        format!("registry.example.com/../shop@sha256:{digest}"),
        format!("registry.example.com/Shop@sha256:{digest}"),
        format!("shop@sha256:{digest}"),
    ] {
        assert_eq!(
            parse(&with(&bad)).map(|_| ()),
            Err(Refusal::BadFormat),
            "{bad}"
        );
    }

    // The registry of a `remove` is nothing: it has no image.
    assert_eq!(
        parse(&remove_example()).map(|i| i.image_registry().map(str::to_owned)),
        Ok(None)
    );
}
