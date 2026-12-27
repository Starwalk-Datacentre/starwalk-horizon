#![cfg(test)]
//! What a person signs, version 2 (C2 3 and 4.2): the rules that the contract names a test for, and the worked
//! examples. The cases that both readers share are in `tests/vectors/`.

mod common;

use std::fs;

use common::{Cases, Verdict, change, example, example_bytes};
use sw_docs::v2::approval::{Approval, Ask, Change, Deploy, List};
use sw_docs::v2::policy::Access;
use sw_text::Refusal;

fn read(text: &str) -> Verdict {
    let approval = Approval::parse(text.as_bytes())?;
    if approval.to_bytes()? == text.as_bytes() {
        Ok(())
    } else {
        Err(Refusal::Internal)
    }
}

/// The approval of the vectors that has every key at least once.
fn with_every_key() -> String {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/vectors/intent-2/valid-approval.in"
    );
    fs::read_to_string(folder).unwrap()
}

fn app_of(text: &str) -> Box<Deploy> {
    match Approval::parse(text.as_bytes()).unwrap().ask {
        Ask::App(_, Change::Deploy(deploy)) => deploy,
        other => panic!("{other:?}"),
    }
}

/// The two approvals of C2 8 are read, and what they say comes through.
#[test]
fn worked_examples_are_read() {
    let web = example("intent-2");
    assert_eq!(read(&web), Ok(()));
    let app = app_of(&web);
    assert_eq!((app.containers.len(), app.open_home), (1, false));

    let photos = example("intent-2-photos");
    assert_eq!(read(&photos), Ok(()));
    let app = app_of(&photos);
    let order: Vec<&str> = app
        .start_order()
        .unwrap()
        .iter()
        .map(|container| container.name.as_str())
        .collect();
    assert_eq!(order.len(), app.containers.len());
    let at = |name: &str| order.iter().position(|known| *known == name);
    for container in &app.containers {
        for need in &container.needs {
            assert!(at(&need.container) < at(&container.name), "{order:?}");
        }
    }

    let list = List::parse(&example_bytes("list")).unwrap();
    assert_eq!(list.approvals.len(), 2);
    assert_eq!(list.to_bytes().unwrap(), example_bytes("list"));
}

/// C1 3.3 and C2 3: a key stands in one place. No line changes places with the next one, except the words whose order
/// has a meaning, and none stands twice, except such a word.
#[test]
fn every_key_has_one_place() {
    let text = with_every_key();
    assert_eq!(read(&text), Ok(()));
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let given = |line: &str| {
        ["left_out", "entrypoint", "command", "health_arg", "dns"]
            .iter()
            .any(|key| line.split(" = ").next() == Some(key))
    };
    let same_key = |a: &str, b: &str| a.split(" = ").next() == b.split(" = ").next();
    let mut cases = Cases::default();
    for (at, line) in lines.iter().enumerate() {
        let mut twice = lines.clone();
        twice.insert(at, line);
        let free = given(line);
        let what = format!("line {at} twice: {line}");
        match read(&twice.concat()) {
            Ok(()) => cases.is(&what, free),
            Err(_) => cases.is(&what, !free),
        }
        let Some(next) = lines.get(at + 1) else {
            continue;
        };
        let mut swapped = lines.clone();
        swapped.swap(at, at + 1);
        let free = free && same_key(line, next);
        let what = format!("line {at} after the next one: {line}");
        cases.is(&what, read(&swapped.concat()).is_ok() == free);
    }
    cases.done();
}

/// C2 3.5: every name that a container, a mount or the page says is there, and nothing is there that no container uses.
#[test]
fn names_must_exist() {
    let text = with_every_key();
    let mut cases = Cases::default();
    for (from, to) in [
        ("page = server 3001", "page = nobody 3001"),
        ("page = server 3001", "page = server 3002"),
        ("needs = database healthy", "needs = databases healthy"),
        ("docker_of = docker", "docker_of = nobody"),
        ("network_of = server", "network_of = nobody"),
        ("mount = data thumbs", "mount = data nobody"),
        ("mount = lent photos", "mount = lent nobody"),
        ("mount = file photos-yml", "mount = file nobody"),
        ("[data thumbs]", "[data thumbs-2]"),
        ("[file photos-yml]", "[file photos-yml-2]"),
        ("[lent photos]", "[lent photos-2]"),
    ] {
        let what = format!("{from} -> {to}");
        cases.refuse(&what, read(&change(&text, from, to)), Refusal::BadFormat);
    }
    cases.done();
}

/// C2 3.5: containers that wait for each other never start, so nobody signs them. Two that wait for the same one are
/// no circle.
#[test]
fn needs_in_a_circle() {
    let container = |name: &str, more: &str| {
        format!(
            "\n[container {name}]\nimage = docker.io/library/nginx\nline = *\nrights = none\nhealth = running\n{more}"
        )
    };
    let app = |a: &str, b: &str, c: &str| {
        let web = example("intent-2");
        let top = web.split_once("\n\n").unwrap().0;
        let top: String = top
            .lines()
            .filter(|line| !line.starts_with("page = ") && !line.starts_with("open = "))
            .map(|line| format!("{line}\n"))
            .collect();
        format!(
            "{top}{}{}{}",
            container("a", a),
            container("b", b),
            container("c", c)
        )
    };
    let mut cases = Cases::default();
    for (what, a, b, c, good) in [
        (
            "a line",
            "needs = b started\n",
            "needs = c healthy\n",
            "",
            true,
        ),
        (
            "two for one",
            "needs = b started\nneeds = c started\n",
            "needs = c started\n",
            "",
            true,
        ),
        ("itself", "needs = a started\n", "", "", false),
        (
            "two",
            "needs = b started\n",
            "needs = a started\n",
            "",
            false,
        ),
        (
            "three",
            "needs = b started\n",
            "needs = c started\n",
            "needs = a started\n",
            false,
        ),
        (
            "a circle beside one that waits",
            "needs = b started\n",
            "needs = c started\n",
            "needs = b started\n",
            false,
        ),
    ] {
        let got = read(&app(a, b, c));
        if good {
            cases.accept(what, got);
        } else {
            cases.refuse(what, got, Refusal::BadFormat);
        }
    }
    let network = |a: &str, b: &str| {
        let more = |other: &str, needs: &str| {
            let of = if other.is_empty() {
                String::new()
            } else {
                format!("network_of = {other}\n")
            };
            format!(
                "image = docker.io/library/nginx\nline = *\nrights = none\n{of}health = running\n{needs}"
            )
        };
        let plain = "image = docker.io/library/nginx\nline = *\nrights = none\nhealth = running\n";
        let text = app("", "", "");
        let text = change(
            &text,
            &format!("[container a]\n{plain}"),
            &format!("[container a]\n{}", more(a, "")),
        );
        change(
            &text,
            &format!("[container b]\n{plain}"),
            &format!("[container b]\n{}", more("", b)),
        )
    };
    cases.accept(
        "the network of one that waits for nobody",
        read(&network("b", "")),
    );
    cases.refuse(
        "the network of one that waits for it",
        read(&network("b", "needs = a started\n")),
        Refusal::BadFormat,
    );
    cases.done();
}

/// What is asked for beyond the usual is found by its word in the policy.
#[test]
fn an_access_is_found_by_its_word() {
    let app = app_of(&with_every_key());
    let server = app.container("server").unwrap();
    for (access, there) in [
        (Access::AllRights, true),
        (Access::Device, true),
        (Access::Home, true),
        (Access::Vpn, true),
        (Access::Docker, false),
        (Access::ServerDocker, false),
        (Access::ServerNetwork, false),
    ] {
        assert_eq!(server.has(access), there, "{access:?}");
    }
    assert!(app.open_home);
    assert!(app.container("nobody").is_none());
}
