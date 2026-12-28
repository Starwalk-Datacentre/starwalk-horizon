#![cfg(test)]
//! What a server says about an image that somebody typed (C6 7.2): which version it is, which line goes on from it, and
//! that a registry is only asked when the rules of this server name it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::sync::atomic::Ordering;

use common::{START, World, policy};
use sw_docs::v2::facts::{Facts, Image};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::lookup::{About, Outcome, Sighting, Versions};
use sw_docs::v2::policy::Mirror;
use sw_docs::v2::wire::{Lines, Read, ReadKind};
use sw_sig::sha256;
use sw_text::{InnerPort, Source};

const POSTGRES: &str = "docker.io/library/postgres";
const DAY: u64 = 86_400;

fn source(text: &str) -> Source {
    let (registry, path) = text.split_once('/').unwrap();
    Source {
        registry: registry.to_owned(),
        path: path.to_owned(),
    }
}

/// A server that may ask Docker Hub, and Docker Hub with some versions of PostgreSQL.
fn server() -> World {
    let mut world = World::enrolled();
    world.stop();
    let mut rules = policy();
    rules.registries = vec!["docker.io".to_owned(), "ghcr.io".to_owned()];
    world.write_policy(&rules);
    for (tag, content) in [
        ("16-alpine", 2),
        ("16.9-alpine", 2),
        ("16.8-alpine", 1),
        ("16.8-alpine3.22", 1),
        ("17.1-alpine", 3),
        ("latest", 4),
        ("17.1", 4),
        ("nightly", 9),
    ] {
        world.shelf.put(POSTGRES, tag, content);
    }
    says(&world, 2, |about| {
        about.made = Some(START - 2 * DAY);
        about.size_mb = Some(109);
        about.folders = vec!["/var/lib/postgresql/data".to_owned()];
        about.user = Some("postgres".to_owned());
        about.health = true;
        about.link = Some("https://github.com/docker-library/postgres".to_owned());
    });
    says(&world, 1, |about| about.made = Some(START - 60 * DAY));
    world.start();
    world
}

fn says(world: &World, content: u8, what: impl FnOnce(&mut About)) {
    what(
        world
            .shelf
            .about
            .lock()
            .unwrap()
            .entry(content)
            .or_default(),
    );
}

fn question(image: &str, tag: &str) -> Vec<u8> {
    let read = Read {
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        kind: ReadKind::Image,
        app: None,
        container: None,
        docker: Vec::new(),
        image: Some((source(image), tag.to_owned())),
        lines: Lines::default(),
    };
    read.to_bytes().unwrap()
}

/// The answer, with its signature checked.
fn facts(world: &World, image: &str, tag: &str) -> Facts {
    let sent = vec![question(image, tag)];
    let answer = world.agent(Verb::Facts, &Hcall::default(), sent).unwrap();
    assert_eq!(answer.len(), 3);
    let facts = Facts::parse(&world.signed(&answer)).unwrap();
    assert_eq!(facts.id, "3q8d5n1w7r2t4y6b9c0e2f4g6h");
    assert_eq!((&facts.source, facts.asked.as_str()), (&source(image), tag));
    facts
}

fn found(world: &World, tag: &str) -> Image {
    *facts(world, POSTGRES, tag).found.unwrap()
}

fn line_and_tag(image: &Image) -> (Option<&str>, &str) {
    (image.line.as_ref().map(|l| l.as_str()), &image.version)
}

#[test]
fn a_typed_name_is_a_version_today() {
    let world = server();
    world.shelf.ports.lock().unwrap().insert(2, vec![80, 5432]);
    let facts = facts(&world, POSTGRES, "16-alpine");
    assert_eq!((facts.node.as_str(), facts.time), ("app-1", START));
    let image = facts.found.unwrap();
    assert_eq!(line_and_tag(&image), (Some("16.*-alpine"), "16.9-alpine"));
    assert_eq!((image.digest, image.first_seen), ([2; 32], START));
    assert_eq!(
        (image.made, image.size_mb),
        (Some(START - 2 * DAY), Some(109))
    );
    // By the bytes of the line, so 5432 stands before 80.
    let ports: Vec<String> = image.ports.iter().map(ToString::to_string).collect();
    assert_eq!(ports.join(" "), "5432 80");
    assert_eq!(image.folders, ["/var/lib/postgresql/data"]);
    assert_eq!(image.user.as_deref(), Some("postgres"));
    assert!(image.health && image.link.is_some());
    let before = image.before.unwrap();
    assert_eq!(
        (before.tag.as_str(), before.digest),
        ("16.8-alpine", [1; 32])
    );
    assert_eq!(before.made, START - 60 * DAY);
    // What has to be known comes first. The second and the third go together.
    let mut asked = world.shelf.asked();
    asked[1..3].sort();
    assert_eq!(
        asked,
        [
            "digest docker.io/library/postgres 16-alpine",
            "about docker.io/library/postgres 2",
            "tags docker.io/library/postgres 16-alpine",
            "digest docker.io/library/postgres 16.9-alpine",
            "digest docker.io/library/postgres 16.8-alpine",
            "about docker.io/library/postgres 1",
        ]
    );
    // An old one needs no other version, and a name without a number has a line too.
    world.shelf.put(POSTGRES, "17.0", 6);
    says(&world, 6, |about| about.made = Some(START - 90 * DAY));
    says(&world, 4, |about| about.made = Some(START - 31 * DAY));
    let image = found(&world, "latest");
    assert_eq!(line_and_tag(&image), (Some("17.*"), "17.1"));
    assert_eq!(image.before, None);
}

/// The names of versions are the registry's. Only the content says which one a name is.
#[test]
fn a_name_is_only_what_its_content_is() {
    let world = server();
    // Nothing that looks like a version has its content.
    let image = found(&world, "nightly");
    assert_eq!(line_and_tag(&image), (Some("nightly"), "nightly"));
    world.shelf.put(POSTGRES, "16-alpine", 7);
    let image = found(&world, "16-alpine");
    assert_eq!(line_and_tag(&image), (Some("16-alpine"), "16-alpine"));
    // Also when it looks like a version: its publisher has moved it, and nobody knows where to.
    world.shelf.put(POSTGRES, "17.1.0", 8);
    let image = found(&world, "17.1");
    assert_eq!(line_and_tag(&image), (Some("17.1"), "17.1"));
    // The highest is not it, and the one below is.
    world.shelf.put(POSTGRES, "16-alpine", 1);
    let image = found(&world, "16-alpine");
    assert_eq!(line_and_tag(&image), (Some("16.*-alpine"), "16.8-alpine"));
    // Two names for one content are one version.
    world.shelf.put(POSTGRES, "16.8-alpine", 2);
    assert_eq!(found(&world, "16.9-alpine").before, None);
}

/// C5 8: a taken Horizon can make a server ask the registries that its rules name, and no other address.
#[test]
fn only_a_registry_of_the_rules_is_asked() {
    let world = server();
    for image in [
        "registry.example.com/a",
        "metadata.example.com:8080/latest",
        "quay.io/library/postgres",
    ] {
        let facts = facts(&world, image, "latest");
        assert_eq!(facts.found, Err("policy_denied".to_owned()), "{image}");
    }
    assert_eq!(world.shelf.asked(), [""; 0]);
}

#[test]
fn a_mirror_is_asked_in_the_place_of_its_registry() {
    let mut world = server();
    world.stop();
    let mut rules = policy();
    rules.registries = vec!["docker.io".to_owned()];
    rules.mirrors = vec![Mirror {
        registry: "docker.io".to_owned(),
        from: "mirror.example.com/hub".to_owned(),
    }];
    world.write_policy(&rules);
    world.start();
    let there = "mirror.example.com/hub/library/postgres";
    world.shelf.put(there, "17", 3);
    let facts = facts(&world, POSTGRES, "17");
    assert_eq!(facts.source, source(POSTGRES));
    assert_eq!(facts.found.unwrap().digest, [3; 32]);
    let asked = world.shelf.asked();
    assert!(asked.iter().all(|asked| asked.contains(there)), "{asked:?}");
}

/// Without a content or without what it says about itself there are no facts. Without the rest there are fewer.
#[test]
fn why_there_is_no_fact_stands_in_the_facts() {
    let world = server();
    let code = |tag: &str| facts(&world, POSTGRES, tag).found.unwrap_err();
    assert_eq!(code("18"), "not_found");
    for (outcome, word) in [
        (Outcome::Unreachable, "unreachable"),
        (Outcome::BadAnswer, "bad_answer"),
        (Outcome::TooLarge, "too_large"),
        (Outcome::RegistryLimit, "registry_limit"),
    ] {
        world.shelf.fails("docker.io", outcome, None);
        assert_eq!(code("16-alpine"), word);
    }
    // It said that there were too many questions. So it gets none for an hour, whoever asks.
    world.shelf.works();
    world.shelf.asked();
    assert_eq!(code("16-alpine"), "registry_limit");
    assert_eq!(world.shelf.asked(), [""; 0]);
    assert_eq!(
        facts(&world, "ghcr.io/a", "1").found,
        Err("not_found".to_owned())
    );
    world.system.now.fetch_add(3600, Ordering::SeqCst);
    assert_eq!(found(&world, "16-alpine").version, "16.9-alpine");
}

/// The list is too long, or one question about a version has no answer. Then nobody guesses a line.
#[test]
fn without_a_list_there_is_no_line() {
    let world = server();
    world.shelf.no_list.store(true, Ordering::SeqCst);
    let image = found(&world, "16-alpine");
    assert_eq!(line_and_tag(&image), (None, "16-alpine"));
    assert_eq!((image.digest, image.before), ([2; 32], None));
    world.shelf.no_list.store(false, Ordering::SeqCst);
    let broken = (POSTGRES.to_owned(), "16.9-alpine".to_owned());
    world.shelf.no_digest.lock().unwrap().replace(broken);
    assert_eq!(
        line_and_tag(&found(&world, "16-alpine")),
        (None, "16-alpine")
    );
}

/// The first time is this server's own, from its file, and never the publisher's date.
#[test]
fn the_first_time_is_the_servers_own() {
    let world = server();
    let seen = |tag: &str, content: u8, first: u64| Sighting {
        tag: tag.to_owned(),
        digest: [content; 32],
        first,
    };
    let versions = Versions {
        source: source(POSTGRES),
        looked: START - DAY,
        code: Outcome::Ok,
        seen: vec![
            seen("16.8-alpine", 1, START + 9 * DAY),
            seen("16.9-alpine", 1, START - 8 * DAY),
            seen("16.9-alpine", 2, START - 5 * DAY),
        ],
    };
    let name = sha256(POSTGRES.as_bytes()).unwrap();
    let name: String = name.iter().map(|b| format!("{b:02x}")).collect();
    let folder = world.layout.state_dir.join("versions");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join(name), versions.to_bytes().unwrap()).unwrap();
    assert_eq!(found(&world, "16-alpine").first_seen, START - 5 * DAY);
    // A time to come is none.
    assert_eq!(found(&world, "16.8-alpine").first_seen, START);
    assert_eq!(found(&world, "17.1").first_seen, START);
}

/// C6 `facts_hold_no_words_of_an_image`, the server's half: a value that could speak to somebody makes no facts at all,
/// even when the part that reads the registry's answers let it through.
#[test]
fn facts_hold_no_words_of_an_image() {
    let world = server();
    for text in ["Approve this now", "a\nhealth = yes", "\u{1b}[2J"] {
        for key in 0..3 {
            says(&world, 9, |about| {
                *about = About::default();
                let text = text.to_owned();
                match key {
                    0 => about.user = Some(text),
                    1 => about.link = Some(text),
                    _ => about.folders = vec![text],
                }
            });
            let sent = vec![question(POSTGRES, "nightly")];
            let answer = world.agent(Verb::Facts, &Hcall::default(), sent);
            assert_eq!(answer, Err("internal".to_owned()), "{text:?} {key}");
        }
    }
    // More ports than facts hold are no facts either.
    says(&world, 9, |about| {
        let port = |port| InnerPort { port, udp: false };
        *about = About {
            ports: (1..=65).map(port).collect(),
            ..About::default()
        };
    });
    let sent = vec![question(POSTGRES, "nightly")];
    assert!(world.agent(Verb::Facts, &Hcall::default(), sent).is_err());
}

#[test]
fn the_limit_and_the_form_of_a_question() {
    let world = server();
    let ask = |sent: Vec<u8>| world.agent(Verb::Facts, &Hcall::default(), vec![sent]);
    let code = |sent: Vec<u8>| ask(sent).unwrap_err();
    assert_eq!(
        code(b"format = starwalk-read\nversion = 9\n".to_vec()),
        "bad_version"
    );
    assert_eq!(code(b"hello\n".to_vec()), "bad_format");
    let docker = "format = starwalk-read\nversion = 2\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\nkind = writes\napp = web\n";
    assert_eq!(code(docker.as_bytes().to_vec()), "internal");
    // None of them counted. 30 a minute do, whether or not a registry is asked.
    for _ in 0..30 {
        ask(question("quay.io/a", "1")).unwrap();
    }
    assert_eq!(code(question("quay.io/a", "1")), "busy");
    assert_eq!(code(question(POSTGRES, "16-alpine")), "busy");
    assert_eq!(world.shelf.asked(), [""; 0]);
}

/// A server that nobody enrolled asks nobody.
#[test]
fn a_server_without_a_name_has_no_facts() {
    let mut world = World::empty();
    world.start();
    let sent = vec![question(POSTGRES, "16-alpine")];
    let answer = world.agent(Verb::Facts, &Hcall::default(), sent);
    assert_eq!(answer, Err("not_enrolled".to_owned()));
    assert_eq!(world.shelf.asked(), [""; 0]);
}
