//! The six operations of the issuer (contracts C7 12 and C10 8), one at a time, on the issuer itself: what each
//! one makes, writes and refuses. The sockets and the callers are in `doors.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::{
    ADDRESS, Fixture, ORG, START, ask, certificate_of, denylist, export_call, init_call, logged,
    node_call, person_call, read, read_text, renew_call, revoke_node_call, revoke_person_call,
};
use starwalk_horizon_issuer::{Door, Fail, Issuer, Reply, Who};
use sw_docs::{DenylistEntry, EntryKind, IssuerState, NodeSerials, Op, Reason};
use sw_pki::{Address, Authority, Kind, inspect, pem_decode, read_client, sha256};

const DAY: i64 = 86_400;

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Every file below a folder with its bytes, so that two looks can be compared.
fn tree(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                found.push((path.display().to_string(), std::fs::read(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn init_makes_both_authorities_and_the_files() {
    let fixture = Fixture::new("init");
    let layout = &fixture.layout;
    let issuer = fixture.start();
    assert!(!issuer.ready());
    let reply = ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
    assert!(reply.parts.is_empty());
    assert!(issuer.ready());

    // The files, with the owner and mode of C10 8.
    assert_eq!(mode(&layout.access_ca()), 0o644);
    assert_eq!(mode(&layout.agent_ca()), 0o644);
    assert_eq!(mode(&layout.denylist()), 0o644);
    assert_eq!(mode(&layout.state()), 0o600);
    assert_eq!(
        mode(&layout.identity(starwalk_horizon_issuer::Listener::People)),
        0o640
    );
    assert_eq!(
        mode(&layout.identity(starwalk_horizon_issuer::Listener::Agent)),
        0o640
    );
    assert_eq!(mode(&layout.nodes()), 0o700);

    // The state holds what the name constraints fix.
    let state = IssuerState::parse(&read(&layout.state())).unwrap();
    assert_eq!(
        (state.org.as_str(), state.address.as_str(), state.created),
        (ORG, ADDRESS, u64::try_from(START).unwrap())
    );

    // Two self signed roots of 10 years, with the names of C7 3.
    for (path, name) in [
        (layout.access_ca(), "example-org access CA"),
        (layout.agent_ca(), "example-org agent CA"),
    ] {
        let der = pem_decode(&read_text(&path), "CERTIFICATE").unwrap();
        let seen = inspect(&der).unwrap();
        assert_eq!(seen.subject_cn, name);
        assert_eq!(seen.subject, seen.issuer);
        assert_eq!(seen.not_after - seen.not_before, 3652 * DAY);
        assert_eq!(seen.not_before, START - 300);
    }

    // The listeners' certificates: the address as the name, 90 days, a key before the certificate in one file.
    for (listener, dir) in [
        (starwalk_horizon_issuer::Listener::People, &layout.web),
        (starwalk_horizon_issuer::Listener::Agent, &layout.agent),
    ] {
        let path = layout.identity(listener);
        assert_eq!(path.parent().unwrap(), dir);
        let text = read_text(&path);
        assert!(text.starts_with(&common::key_open()));
        let seen = inspect(&certificate_of(&text)).unwrap();
        assert_eq!(seen.subject_cn, ADDRESS);
        assert_eq!(seen.not_after - START, 90 * DAY);
    }

    // The denylist is there and empty, so that the readers can tell a list from a missing one.
    let list = denylist(layout);
    assert!(list.entries.is_empty());
    assert_eq!(list.updated, u64::try_from(START).unwrap());
}

#[test]
fn init_again_replaces_everything_and_after_setup_it_is_over() {
    let fixture = Fixture::new("reinit");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("web-1", 1),
    )
    .unwrap();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_person_call(&"cd".repeat(16), "admin-old", "left"),
    )
    .unwrap();
    let first_root = read(&layout.access_ca());
    assert!(layout.node("web-1").exists());
    assert_eq!(denylist(layout).entries.len(), 1);

    // Setup is still running: a new `init` makes new authorities, and what the old ones made is gone.
    ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
    assert_ne!(read(&layout.access_ca()), first_root);
    assert!(!layout.node("web-1").exists());
    assert!(denylist(layout).entries.is_empty());

    // The seal that the first `init` allowed is a seal for the second one too, once.
    ask(
        &issuer,
        Door::Root,
        Who::Root,
        Op::ExportKeys,
        &export_call("seal"),
    )
    .unwrap();
    assert_eq!(
        ask(
            &issuer,
            Door::Root,
            Who::Root,
            Op::ExportKeys,
            &export_call("seal")
        )
        .unwrap_err(),
        Fail::DENIED
    );
    ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
    ask(
        &issuer,
        Door::Root,
        Who::Root,
        Op::ExportKeys,
        &export_call("seal"),
    )
    .unwrap();

    // Setup has finished: never again.
    std::fs::write(&layout.setup_done, b"").unwrap();
    let before = tree(&fixture.base);
    assert_eq!(
        ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap_err(),
        Fail::DENIED
    );
    assert_eq!(
        tree(&fixture.base),
        before,
        "a refused init changes nothing"
    );
}

#[test]
fn init_takes_an_address_that_horizon_can_have() {
    let fixture = Fixture::new("init-address");
    let issuer = fixture.start();
    for bad in ["::1", "10.0.0.5:8443", "Horizon.Example.Com", "a b", ""] {
        let mut call = init_call();
        call.address = Some(bad.to_owned());
        assert_eq!(
            ask(&issuer, Door::Setup, Who::Setup, Op::Init, &call).unwrap_err(),
            Fail::BAD_FORMAT,
            "{bad:?}"
        );
    }
    // A refused address makes nothing, and does not use up one of the ten an hour.
    assert!(!fixture.layout.state().exists());
    let mut call = init_call();
    call.address = Some("10.0.0.5".to_owned());
    ask(&issuer, Door::Setup, Who::Setup, Op::Init, &call).unwrap();
    assert!(issuer.ready());
}

#[test]
fn a_person_gets_a_package_that_opens_and_nothing_is_written() {
    let fixture = Fixture::new("person");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    let before = tree(&fixture.base);

    let reply = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssuePerson,
        &person_call("admin-ops"),
    )
    .unwrap();
    assert_eq!(reply.parts.len(), 1);
    let serial = reply.call.serial.clone().unwrap();
    let digest = reply.call.digest.unwrap();
    let passphrase = reply
        .call
        .passphrase
        .as_ref()
        .unwrap()
        .expose_str()
        .unwrap()
        .to_owned();

    // Five words of the list, in lowercase, joined by hyphens: 64 bits.
    let words: Vec<&str> = passphrase.split('-').collect();
    assert_eq!(words.len(), 5);
    assert!(
        words
            .iter()
            .all(|w| w.len() == 3 && w.bytes().all(|b| b.is_ascii_lowercase()))
    );

    // The package opens with it and with nothing else.
    let package = &reply.parts[0];
    assert!(sw_pkcs12::read(package, &passphrase).is_ok());
    assert!(sw_pkcs12::read(package, &format!("{passphrase}x")).is_err());
    let opened = sw_pkcs12::read(package, &passphrase).unwrap();
    assert_eq!(
        opened.friendly_name.as_deref(),
        Some("StarWalk example-org admin-ops")
    );

    // The certificate in it is the one that the answer names, and the root is the one on disk.
    let client = read_client(&opened.leaf_cert).unwrap();
    assert_eq!(client.serial.to_hex(), serial);
    assert_eq!(client.common_name, "admin-ops");
    assert_eq!(client.digest, digest);
    assert_eq!(sha256(&opened.leaf_cert), digest);
    let root = pem_decode(&read_text(&layout.access_ca()), "CERTIFICATE").unwrap();
    assert_eq!(opened.ca_certs, vec![root]);

    // Made in memory and never written (C7 5).
    assert_eq!(tree(&fixture.base), before);

    // Each package has its own key, serial and passphrase.
    let other = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssuePerson,
        &person_call("admin-ops"),
    )
    .unwrap();
    assert_ne!(other.call.serial, reply.call.serial);
    assert_ne!(
        other.call.passphrase.as_ref().unwrap().expose(),
        reply.call.passphrase.as_ref().unwrap().expose()
    );
    assert_ne!(other.parts[0], reply.parts[0]);

    // A name that is not a name of C1 is refused.
    let long = "a".repeat(41);
    for bad in ["Admin", "admin ops", "", "-admin", long.as_str()] {
        assert_eq!(
            ask(
                &issuer,
                Door::Clients,
                Who::Web,
                Op::IssuePerson,
                &person_call(bad)
            )
            .unwrap_err(),
            Fail::BAD_FORMAT,
            "{bad:?}"
        );
    }
}

#[test]
fn a_node_certificate_is_built_from_its_name_and_its_key_and_recorded() {
    let fixture = Fixture::new("node");
    let layout = &fixture.layout;
    let issuer = fixture.ready();

    let reply = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("web-1", 7),
    )
    .unwrap();
    let serial = reply.call.serial.clone().unwrap();
    assert_eq!(reply.parts.len(), 1);
    let der = pem_decode(std::str::from_utf8(&reply.parts[0]).unwrap(), "CERTIFICATE").unwrap();
    let seen = inspect(&der).unwrap();
    assert_eq!(seen.serial.to_hex(), serial);
    assert_eq!(seen.subject_cn, "node-web-1");
    assert!(
        seen.spki.ends_with(&[7u8; 32]),
        "the node's own key, and no other"
    );
    let agent_root =
        inspect(&pem_decode(&read_text(&layout.agent_ca()), "CERTIFICATE").unwrap()).unwrap();
    assert_eq!(seen.issuer, agent_root.subject);
    assert_eq!(seen.not_after - seen.not_before, 90 * DAY + 300);

    // The record, before the certificate is let go.
    let path = layout.node("web-1");
    assert_eq!(mode(&path), 0o600);
    let record = NodeSerials::parse(&read(&path)).unwrap();
    assert_eq!(record.node, "web-1");
    assert_eq!(record.current.serial, serial);
    assert_eq!(record.current.issued, u64::try_from(START).unwrap());
    assert!(record.previous.is_none());

    // A renewal moves the serial to `previous`, and a third one drops the first.
    fixture.clock.advance(60 * DAY.unsigned_abs());
    let second = ask(
        &issuer,
        Door::Clients,
        Who::Agent,
        Op::IssueNode,
        &renew_call("web-1", 8, &serial),
    )
    .unwrap();
    let record = NodeSerials::parse(&read(&path)).unwrap();
    assert_eq!(record.current.serial, second.call.serial.clone().unwrap());
    assert_eq!(record.previous.as_ref().unwrap().serial, serial);
    assert_eq!(
        record.previous.as_ref().unwrap().issued,
        u64::try_from(START).unwrap()
    );
    fixture.clock.advance(60 * DAY.unsigned_abs());
    let third = ask(
        &issuer,
        Door::Clients,
        Who::Agent,
        Op::IssueNode,
        &renew_call("web-1", 9, record.current.serial.as_str()),
    )
    .unwrap();
    let record = NodeSerials::parse(&read(&path)).unwrap();
    assert_eq!(record.current.serial, third.call.serial.clone().unwrap());
    assert_eq!(
        record.previous.unwrap().serial,
        second.call.serial.clone().unwrap()
    );

    // The first one had ended by then, so the denylist needs no word on it.
    assert!(denylist(layout).entries.is_empty());

    // Another node has a record of its own, and a name that is not a name is refused.
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("edge-1", 1),
    )
    .unwrap();
    assert!(layout.node("edge-1").exists());
    assert_eq!(
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::IssueNode,
            &node_call("../x", 1)
        )
        .unwrap_err(),
        Fail::BAD_FORMAT
    );
    assert_eq!(std::fs::read_dir(layout.nodes()).unwrap().count(), 2);
}

#[test]
fn a_record_that_cannot_be_read_is_replaced_by_the_next_certificate() {
    let fixture = Fixture::new("node-damaged");
    let issuer = fixture.ready();
    let path = fixture.layout.node("web-1");
    let first = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("web-1", 1),
    )
    .unwrap()
    .call
    .serial
    .clone()
    .unwrap();
    std::fs::write(&path, b"not a record").unwrap();
    // A revoke by name is `not_ready` and nothing else is.
    assert_eq!(
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::Revoke,
            &revoke_node_call("web-1", "revoked")
        )
        .unwrap_err(),
        Fail::NOT_READY
    );
    assert!(
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::IssuePerson,
            &person_call("admin-ops")
        )
        .is_ok()
    );
    // The node must be able to renew. The new record has the new serial, and the one that asked.
    let renewed = ask(
        &issuer,
        Door::Clients,
        Who::Agent,
        Op::IssueNode,
        &renew_call("web-1", 2, &first),
    )
    .unwrap();
    let record = NodeSerials::parse(&read(&path)).unwrap();
    assert_eq!(record.current.serial, renewed.call.serial.clone().unwrap());
    assert_eq!(record.previous.unwrap().serial, first);
    assert!(logged().contains("the record of web-1 was damaged and is replaced"));
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("web-1", "revoked"),
    )
    .unwrap();
    assert_eq!(denylist(&fixture.layout).entries.len(), 2);

    // A record that is another node's, or is not a file at all, says nothing either.
    let other = NodeSerials::parse(&read(&fixture.layout.node("web-1"))).unwrap();
    let mut wrong = other.clone();
    wrong.node = "edge-1".to_owned();
    std::fs::write(&path, wrong.to_bytes().unwrap()).unwrap();
    assert_eq!(
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::Revoke,
            &revoke_node_call("web-1", "revoked")
        )
        .unwrap_err(),
        Fail::NOT_READY
    );
    // A node that never had a certificate has no record, and nothing to revoke.
    assert_eq!(
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::Revoke,
            &revoke_node_call("nobody", "revoked")
        )
        .unwrap_err(),
        Fail::NOT_READY
    );
}

#[test]
fn a_revoke_adds_what_it_names_and_nothing_twice() {
    let fixture = Fixture::new("revoke");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    let serial = "3c7e9a1f5b2d48e0a6c1d9f4b7e2a053";

    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_person_call(serial, "admin-old", "revoked"),
    )
    .unwrap();
    let list = denylist(layout);
    assert_eq!(
        list.entries,
        vec![DenylistEntry {
            serial: serial.to_owned(),
            kind: EntryKind::Person,
            who: "admin-old".to_owned(),
            time: u64::try_from(START).unwrap(),
            reason: Reason::Revoked,
        }]
    );
    assert_eq!(list.updated, u64::try_from(START).unwrap());

    // The same serial again is the same entry. The list is not written, so its `updated` stays.
    fixture.clock.advance(100);
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_person_call(serial, "admin-old", "left"),
    )
    .unwrap();
    let list = denylist(layout);
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].reason, Reason::Revoked);
    assert_eq!(list.updated, u64::try_from(START).unwrap());

    // A node: the current and the previous serial, from the issuer's own record.
    let first = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 1),
    )
    .unwrap();
    let second = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 2),
    )
    .unwrap();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("app-2", "replaced"),
    )
    .unwrap();
    let list = denylist(layout);
    let node_entries: Vec<&DenylistEntry> = list
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::Node)
        .collect();
    assert_eq!(node_entries.len(), 2);
    assert!(
        node_entries
            .iter()
            .all(|e| e.who == "app-2" && e.reason == Reason::Replaced)
    );
    let serials: Vec<&str> = node_entries.iter().map(|e| e.serial.as_str()).collect();
    assert!(serials.contains(&first.call.serial.as_deref().unwrap()));
    assert!(serials.contains(&second.call.serial.as_deref().unwrap()));
    assert_eq!(list.updated, u64::try_from(START).unwrap() + 100);

    // Revoking the node again changes nothing.
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("app-2", "revoked"),
    )
    .unwrap();
    assert_eq!(denylist(layout).entries.len(), 3);
}

#[test]
fn a_revoke_of_a_node_skips_a_serial_that_has_ended() {
    let fixture = Fixture::new("revoke-old");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    let old = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 1),
    )
    .unwrap();
    // 91 days later the first certificate has ended. The second one has not.
    fixture.clock.advance(92 * DAY.unsigned_abs());
    let new = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 2),
    )
    .unwrap();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("app-2", "revoked"),
    )
    .unwrap();
    let list = denylist(layout);
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].serial, new.call.serial.clone().unwrap());
    assert!(!list.contains(&old.call.serial.clone().unwrap()));

    // When both have ended there is nothing to put on the list, and nothing is written.
    fixture.clock.advance(100 * DAY.unsigned_abs());
    let before = read(&layout.denylist());
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("app-2", "revoked"),
    )
    .unwrap();
    assert_eq!(read(&layout.denylist()), before);
}

#[test]
fn listener_renew() {
    let fixture = Fixture::new("renew");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    let identities = [
        starwalk_horizon_issuer::Listener::People,
        starwalk_horizon_issuer::Listener::Agent,
    ];
    let serial_of = |listener| {
        inspect(&certificate_of(&read_text(&layout.identity(listener))))
            .unwrap()
            .serial
            .to_hex()
    };
    let before: Vec<String> = identities.into_iter().map(serial_of).collect();

    // 31 days left: not yet. The hourly look does nothing.
    fixture.clock.advance(59 * DAY.unsigned_abs());
    issuer.maintain();
    assert_eq!(
        identities.into_iter().map(serial_of).collect::<Vec<_>>(),
        before
    );

    // 29 days left: a new pair, as a new file and a rename, and the key and the certificate are a pair.
    fixture.clock.advance(2 * DAY.unsigned_abs());
    issuer.maintain();
    let after: Vec<String> = identities.into_iter().map(serial_of).collect();
    assert_ne!(after[0], before[0]);
    assert_ne!(after[1], before[1]);
    for listener in identities {
        let text = read_text(&layout.identity(listener));
        let der = certificate_of(&text);
        let seen = inspect(&der).unwrap();
        assert_eq!(seen.not_after - fixture.clock_unix(), 90 * DAY);
        let (key_text, _) = text.split_once("-----BEGIN CERTIFICATE-----").unwrap();
        let key = sw_pki::pem_decode_secret(key_text, "PRIVATE KEY").unwrap();
        let pair = rcgen::KeyPair::try_from(&key[..]).unwrap();
        assert_eq!(
            rcgen::PublicKeyData::subject_public_key_info(&pair),
            seen.spki,
            "{listener:?}"
        );
        assert_eq!(mode(&layout.identity(listener)), 0o640);
    }
    // No temporary file is left behind.
    for dir in [&layout.web, &layout.agent] {
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);
    }
    // The pair that was made is good for 90 days, so the next hour changes nothing.
    issuer.maintain();
    assert_eq!(
        identities.into_iter().map(serial_of).collect::<Vec<_>>(),
        after
    );

    // A file that is missing or damaged is made again, whatever the date.
    std::fs::remove_file(layout.identity(identities[0])).unwrap();
    std::fs::write(layout.identity(identities[1]), b"garbage").unwrap();
    issuer.maintain();
    assert_ne!(serial_of(identities[0]), after[0]);
    assert_ne!(serial_of(identities[1]), after[1]);

    // The host's clock set back by a year: nothing is renewed and nothing breaks.
    let kept: Vec<String> = identities.into_iter().map(serial_of).collect();
    fixture.clock.set_unix(START - 365 * DAY);
    issuer.maintain();
    assert_eq!(
        identities.into_iter().map(serial_of).collect::<Vec<_>>(),
        kept
    );

    // `server-certs` renews both now, and only root may ask.
    fixture.clock.set_unix(START + 61 * DAY);
    ask(
        &issuer,
        Door::Root,
        Who::Root,
        Op::ServerCerts,
        &common::call_for(Op::ServerCerts),
    )
    .unwrap();
    assert_ne!(serial_of(identities[0]), kept[0]);
    assert_ne!(serial_of(identities[1]), kept[1]);
    assert_eq!(
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::ServerCerts,
            &common::call_for(Op::ServerCerts)
        )
        .unwrap_err(),
        Fail::DENIED
    );
}

#[test]
fn denylist_full() {
    let fixture = Fixture::new("full");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    let serial = |n: usize| format!("{n:032x}");
    let revoke = |n: usize| {
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::Revoke,
            &revoke_person_call(&serial(n), "admin-old", "revoked"),
        )
    };

    // 300 entries, 60 an hour.
    for n in 0..300 {
        if n > 0 && n % 60 == 0 {
            fixture.clock.advance(3600);
        }
        revoke(n).unwrap();
    }
    assert_eq!(denylist(layout).entries.len(), 300);

    // The 301st finds a full list in which nothing is old enough: refused, and the list is as it was.
    fixture.clock.advance(3600);
    let before = read(&layout.denylist());
    assert_eq!(revoke(300).unwrap_err(), Fail::DENYLIST_FULL);
    assert_eq!(read(&layout.denylist()), before);
    // An entry that is there already is no new entry, even now.
    revoke(5).unwrap();

    // A node whose two serials do not fit is refused whole, and not half done.
    let mut full = denylist(layout);
    full.entries.truncate(299);
    std::fs::write(layout.denylist(), full.to_bytes().unwrap()).unwrap();
    // (A new issuer reads the list that is on disk.)
    let issuer = fixture.restart_with_credentials(&issuer);
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 1),
    )
    .unwrap();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 2),
    )
    .unwrap();
    fixture.clock.advance(3600);
    assert_eq!(
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::Revoke,
            &revoke_node_call("app-2", "revoked")
        )
        .unwrap_err(),
        Fail::DENYLIST_FULL
    );
    assert_eq!(denylist(layout).entries.len(), 299);

    // A year and a day later the people's entries are old enough: they are dropped first, and the call works.
    fixture.clock.advance(367 * 24 * 3600);
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 3),
    )
    .unwrap();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 4),
    )
    .unwrap();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("app-2", "revoked"),
    )
    .unwrap();
    let list = denylist(layout);
    assert_eq!(
        list.entries.len(),
        2,
        "299 old entries went, and the node's two came"
    );
    assert!(list.entries.iter().all(|e| e.kind == EntryKind::Node));
}

#[test]
fn the_hourly_work_drops_entries_that_are_old_enough() {
    let fixture = Fixture::new("drop");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_person_call(&"aa".repeat(16), "admin-old", "left"),
    )
    .unwrap();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("app-2", 1),
    )
    .unwrap();
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("app-2", "revoked"),
    )
    .unwrap();
    assert_eq!(denylist(layout).entries.len(), 2);

    // 92 days: a node's certificate has ended, a person's has not.
    fixture.clock.advance(92 * DAY.unsigned_abs());
    issuer.maintain();
    let list = denylist(layout);
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].kind, EntryKind::Person);
    assert_eq!(list.updated, u64::try_from(START + 92 * DAY).unwrap());

    // 367 days: both have.
    fixture.clock.advance(275 * DAY.unsigned_abs());
    issuer.maintain();
    assert!(denylist(layout).entries.is_empty());
}

#[test]
fn export_keys() {
    let fixture = Fixture::new("export");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    let export =
        |door, who, reason: &str| ask(&issuer, door, who, Op::ExportKeys, &export_call(reason));

    // Only the root socket, and only root on it.
    for (door, who) in [
        (Door::Clients, Who::Web),
        (Door::Clients, Who::Agent),
        (Door::Setup, Who::Setup),
        (Door::Root, Who::Web),
        (Door::Clients, Who::Root),
    ] {
        assert_eq!(
            export(door, who, "seal").unwrap_err(),
            Fail::DENIED,
            "{door:?} {who:?}"
        );
    }

    // A `seal` gives both keys as PKCS#8 in PEM, and they are the keys of the two roots.
    let keys = export(Door::Root, Who::Root, "seal").unwrap();
    assert_eq!(keys.parts.len(), 2);
    let state = IssuerState::parse(&read(&layout.state())).unwrap();
    let address = Address::parse(&state.address).unwrap();
    let load = |kind, root: &Path, part: &[u8]| {
        let key =
            sw_pki::pem_decode_secret(std::str::from_utf8(part).unwrap(), "PRIVATE KEY").unwrap();
        let cert = pem_decode(&read_text(root), "CERTIFICATE").unwrap();
        Authority::load(
            kind,
            ORG,
            (kind == Kind::Access).then_some(&address),
            &cert,
            &key,
        )
    };
    assert!(load(Kind::Access, &layout.access_ca(), &keys.parts[0]).is_ok());
    assert!(load(Kind::Agent, &layout.agent_ca(), &keys.parts[1]).is_ok());
    assert!(
        load(Kind::Access, &layout.access_ca(), &keys.parts[1]).is_err(),
        "the order is access, then agent"
    );

    // A second `seal` for one `init` is refused, and a new `init` allows one again.
    assert_eq!(
        export(Door::Root, Who::Root, "seal").unwrap_err(),
        Fail::DENIED
    );
    ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
    assert!(export(Door::Root, Who::Root, "seal").is_ok());

    // `backup` before setup has finished is refused, and after it, six an hour.
    assert_eq!(
        export(Door::Root, Who::Root, "backup").unwrap_err(),
        Fail::DENIED
    );
    std::fs::write(&layout.setup_done, b"").unwrap();
    for _ in 0..6 {
        let backup = export(Door::Root, Who::Root, "backup").unwrap();
        assert_eq!(backup.parts.len(), 2);
    }
    let refused = export(Door::Root, Who::Root, "backup").unwrap_err();
    assert_eq!((refused.code, refused.retry), ("rate", Some(3600)));
    fixture.clock.advance(3600);
    assert!(export(Door::Root, Who::Root, "backup").is_ok());

    // One log line for each use, with the reason and no key.
    let log = logged();
    assert!(log.contains("export-keys: seal"));
    assert!(log.contains("export-keys: backup"));
    assert!(!log.contains("PRIVATE KEY"));
}

/// Enrols `web-1` and gives the serial of its certificate.
fn enrolled(issuer: &Issuer, seed: u8) -> String {
    serial_of(ask(
        issuer,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("web-1", seed),
    ))
    .unwrap()
}

/// The listener asks for a renewal of `web-1` with the certificate of this serial.
fn renew(issuer: &Issuer, seed: u8, asks: &str) -> Result<String, Fail> {
    serial_of(ask(
        issuer,
        Door::Clients,
        Who::Agent,
        Op::IssueNode,
        &renew_call("web-1", seed, asks),
    ))
}

fn serial_of(reply: Result<Reply, Fail>) -> Result<String, Fail> {
    reply.map(|reply| reply.call.serial.clone().unwrap())
}

fn days(count: u64) -> u64 {
    count * DAY.unsigned_abs()
}

/// C10 8: the listener names the certificate that asks, and an enrolment names none.
#[test]
fn a_renewal_names_the_certificate_that_asks() {
    let fixture = Fixture::new("names");
    let issuer = fixture.ready();
    let first = enrolled(&issuer, 1);
    fixture.clock.advance(days(45));
    for (who, call) in [
        (Who::Agent, node_call("web-1", 2)),
        (Who::Web, renew_call("web-1", 2, &first)),
    ] {
        assert_eq!(
            ask(&issuer, Door::Clients, who, Op::IssueNode, &call).unwrap_err(),
            Fail::BAD_FORMAT,
            "{who:?}"
        );
    }
}

/// C5 9: a certificate younger than 30 days renews nothing, and that costs nothing of the 60 an hour.
#[test]
fn renewal_too_early_is_refused() {
    let fixture = Fixture::new("early");
    let issuer = fixture.ready();
    let first = enrolled(&issuer, 1);
    fixture.clock.advance(days(30) - 1);
    for _ in 0..70 {
        let refused = renew(&issuer, 2, &first).unwrap_err();
        assert_eq!((refused.code, refused.retry), ("rate", Some(1)));
    }
    fixture.clock.advance(1);
    renew(&issuer, 2, &first).unwrap();
}

/// A renewal whose answer was lost is asked for again a day later, with the same certificate. The one that was lost
/// is cut off, and the one in use never is.
#[test]
fn lost_renewal_can_be_asked_again_after_a_day() {
    let fixture = Fixture::new("lost");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    let used = enrolled(&issuer, 1);
    fixture.clock.advance(days(45));
    let mut newest = renew(&issuer, 2, &used).unwrap();
    for round in 1..=40u8 {
        let refused = renew(&issuer, 3, &used).unwrap_err();
        assert_eq!((refused.code, refused.retry), ("rate", Some(86_400)));
        fixture.clock.advance(days(1));
        let next = renew(&issuer, 3, &used).unwrap();
        let list = denylist(layout);
        assert_eq!(list.entries.len(), usize::from(round));
        assert!(list.contains(&newest) && !list.contains(&used) && !list.contains(&next));
        newest = next;
    }
    let record = NodeSerials::parse(&read(&layout.node("web-1"))).unwrap();
    assert_eq!(record.current.serial, newest);
    assert_eq!(record.previous.unwrap().serial, used);
}

/// One that is on the denylist, or that the record has forgotten, renews nothing.
#[test]
fn renewal_with_a_forgotten_certificate_is_refused() {
    let fixture = Fixture::new("forgotten");
    let issuer = fixture.ready();
    let first = enrolled(&issuer, 1);
    fixture.clock.advance(days(40));
    // As an older Horizon left it: two newer ones on record, and no word on the first.
    let second = enrolled(&issuer, 2);
    let third = enrolled(&issuer, 3);
    let list = denylist(&fixture.layout);
    assert!(list.contains(&first), "what falls out is cut off");
    let mut without = list.clone();
    without.entries.clear();
    std::fs::write(fixture.layout.denylist(), without.to_bytes().unwrap()).unwrap();
    let issuer = fixture.restart_with_credentials(&issuer);
    assert_eq!(renew(&issuer, 4, &first).unwrap_err(), Fail::DENIED);

    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("web-1", "replaced"),
    )
    .unwrap();
    fixture.clock.advance(days(45));
    for cut_off in [&second, &third] {
        assert_eq!(renew(&issuer, 4, cut_off).unwrap_err(), Fail::DENIED);
    }
}

/// After a restore the record can be older than the certificate that a node has. That one renews nothing, and the
/// node is enrolled again.
#[test]
fn renewal_after_a_restore_needs_a_new_enrolment() {
    let fixture = Fixture::new("restored");
    let layout = &fixture.layout;
    let issuer = fixture.ready();
    let first = enrolled(&issuer, 1);
    let saved = read(&layout.node("web-1"));
    fixture.clock.advance(days(45));
    let second = renew(&issuer, 2, &first).unwrap();
    std::fs::write(layout.node("web-1"), saved).unwrap();
    fixture.clock.advance(days(45));
    assert_eq!(renew(&issuer, 3, &second).unwrap_err(), Fail::DENIED);
    let third = enrolled(&issuer, 3);
    fixture.clock.advance(days(45));
    renew(&issuer, 4, &third).unwrap();
}
