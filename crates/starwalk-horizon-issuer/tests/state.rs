//! What the issuer does when it starts (contracts C10 8 `issuer_state` and C9 `issuer_keys`): with its keys
//! from the credentials, with none, with a `state` or a file that does not agree with the keys, and with
//! credentials that are not usable. The system part of `issuer_keys`, with `systemd-creds` and a unit that
//! reads the sealed files, runs on the Linux machine (docs/phase1-plan.md step 1.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::{
    Fixture, ask, export_call, init_call, logged, node_call, person_call, read, renew_call,
    revoke_node_call, revoke_person_call,
};
use starwalk_horizon_issuer::{Door, Fail, Issuer, Who};
use sw_docs::{Icall, Op};

const SERIAL: &str = "3c7e9a1f5b2d48e0a6c1d9f4b7e2a053";

/// Every operation as the callers that may ask for it, for the checks of a state in which none works.
fn asks() -> Vec<(Door, Who, Op, Icall)> {
    vec![
        (
            Door::Clients,
            Who::Web,
            Op::IssuePerson,
            person_call("admin-ops"),
        ),
        (
            Door::Clients,
            Who::Agent,
            Op::IssueNode,
            renew_call("web-1", 1, SERIAL),
        ),
        (
            Door::Clients,
            Who::Web,
            Op::Revoke,
            revoke_person_call(SERIAL, "admin-old", "left"),
        ),
        (Door::Root, Who::Root, Op::ServerCerts, Icall::default()),
    ]
}

fn nothing_works_but_a_backup(issuer: &Issuer, fixture: &Fixture, keys: &[Vec<u8>]) {
    assert!(!issuer.ready());
    for (door, who, op, call) in asks() {
        assert_eq!(
            ask(issuer, door, who, op, &call).unwrap_err(),
            Fail::NOT_READY,
            "{op:?}"
        );
    }
    // Keys from the credentials are sealed already, so a `seal` is over.
    assert_eq!(
        ask(
            issuer,
            Door::Root,
            Who::Root,
            Op::ExportKeys,
            &export_call("seal")
        )
        .unwrap_err(),
        Fail::DENIED
    );
    // A backup is still possible once setup has finished, so that root can save the keys of a host whose
    // `state` is damaged. It gives the keys that the credentials hold.
    assert_eq!(
        ask(
            issuer,
            Door::Root,
            Who::Root,
            Op::ExportKeys,
            &export_call("backup")
        )
        .unwrap_err(),
        Fail::DENIED
    );
    std::fs::write(&fixture.layout.setup_done, b"").unwrap();
    // Once setup has finished, `init` is over too.
    assert_eq!(
        ask(issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap_err(),
        Fail::DENIED
    );
    let backup = ask(
        issuer,
        Door::Root,
        Who::Root,
        Op::ExportKeys,
        &export_call("backup"),
    )
    .unwrap();
    assert_eq!(backup.parts, keys);
    std::fs::remove_file(&fixture.layout.setup_done).unwrap();
}

#[test]
fn issuer_state() {
    let fixture = Fixture::new("state");
    let layout = &fixture.layout;
    let first = fixture.ready();
    ask(
        &first,
        Door::Clients,
        Who::Web,
        Op::IssueNode,
        &node_call("web-1", 1),
    )
    .unwrap();
    ask(
        &first,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_person_call(SERIAL, "admin-old", "left"),
    )
    .unwrap();
    let state = read(&layout.state());
    let access = read(&layout.access_ca());
    let identity = read(&layout.identity(starwalk_horizon_issuer::Listener::People));

    // A restart with the keys in the credentials: the same authorities, the same denylist, the same records.
    let second = fixture.restart_with_credentials(&first);
    assert!(second.ready());
    assert_eq!(read(&layout.state()), state, "a restart writes nothing");
    assert_eq!(read(&layout.access_ca()), access);
    assert_eq!(
        read(&layout.identity(starwalk_horizon_issuer::Listener::People)),
        identity
    );
    let package = ask(
        &second,
        Door::Clients,
        Who::Web,
        Op::IssuePerson,
        &person_call("admin-ops"),
    )
    .unwrap();
    let passphrase = package
        .call
        .passphrase
        .as_ref()
        .unwrap()
        .expose_str()
        .unwrap()
        .to_owned();
    let opened = sw_pkcs12::read(&package.parts[0], &passphrase).unwrap();
    // The root in the package is the root that was made before the restart.
    let root = sw_pki::pem_decode(&String::from_utf8(access).unwrap(), "CERTIFICATE").unwrap();
    assert_eq!(opened.ca_certs, vec![root]);
    // The denylist was read: the same serial is the same entry, and a node is revoked by the record.
    ask(
        &second,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_person_call(SERIAL, "admin-old", "left"),
    )
    .unwrap();
    assert_eq!(common::denylist(layout).entries.len(), 1);
    ask(
        &second,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_node_call("web-1", "revoked"),
    )
    .unwrap();
    assert_eq!(common::denylist(layout).entries.len(), 2);
    // A restart with credentials is the end of a `seal`. While setup is unfinished it is not the end of
    // `init`: going back in the wizard makes new authorities, which are then sealed again.
    assert_eq!(
        ask(
            &second,
            Door::Root,
            Who::Root,
            Op::ExportKeys,
            &export_call("seal")
        )
        .unwrap_err(),
        Fail::DENIED
    );
    let before = std::fs::read(layout.access_ca()).unwrap();
    ask(&second, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
    assert_ne!(std::fs::read(layout.access_ca()).unwrap(), before);
    assert!(
        ask(
            &second,
            Door::Root,
            Who::Root,
            Op::ExportKeys,
            &export_call("seal")
        )
        .is_ok()
    );

    // A restart with no credentials: the keys were only in memory, so nothing works but `init`.
    let third = fixture.start();
    assert!(!third.ready());
    for (door, who, op, call) in asks() {
        assert_eq!(
            ask(&third, door, who, op, &call).unwrap_err(),
            Fail::NOT_READY,
            "{op:?}"
        );
    }
    assert_eq!(
        ask(
            &third,
            Door::Root,
            Who::Root,
            Op::ExportKeys,
            &export_call("seal")
        )
        .unwrap_err(),
        Fail::NOT_READY
    );
    ask(&third, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
    assert!(third.ready());
}

#[test]
fn issuer_state_that_does_not_agree_with_the_keys_answers_not_ready() {
    let fixture = Fixture::new("state-damaged");
    let layout = &fixture.layout;
    let first = fixture.ready();
    let exported = ask(
        &first,
        Door::Root,
        Who::Root,
        Op::ExportKeys,
        &export_call("seal"),
    )
    .unwrap();
    let keys = exported.parts.clone();
    let dir = fixture.credentials();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("access-ca-key"), &keys[0]).unwrap();
    std::fs::write(dir.join("agent-ca-key"), &keys[1]).unwrap();
    let ok = fixture.start_with(Some(dir.clone())).unwrap();
    assert!(ok.ready());

    let files = [
        layout.state(),
        layout.access_ca(),
        layout.agent_ca(),
        layout.denylist(),
    ];
    let originals: Vec<Vec<u8>> = files.iter().map(|f| read(f)).collect();
    let other = Fixture::new("state-damaged-other");
    drop(other.ready());
    let mut moved = sw_docs::IssuerState::parse(&read(&layout.state())).unwrap();
    moved.address = "elsewhere.example.com".to_owned();
    let other_state = moved.to_bytes().unwrap();

    let damages: Vec<(&str, usize, Option<Vec<u8>>)> = vec![
        ("the state is damaged", 0, Some(b"not a state".to_vec())),
        ("the state is missing", 0, None),
        // A state that is a state but for another address: the name constraints of the root do not agree.
        ("the access CA", 0, Some(other_state.clone())),
        ("the access CA file is missing", 1, None),
        ("the agent CA file is missing", 2, None),
        // Another installation's roots do not belong to these keys.
        ("the access CA", 1, Some(read(&other.layout.access_ca()))),
        ("the agent CA", 2, Some(read(&other.layout.agent_ca()))),
        (
            "the denylist is damaged",
            3,
            Some(b"format = starwalk-denylist\n".to_vec()),
        ),
        ("the denylist is missing", 3, None),
    ];
    for (why, which, damage) in damages {
        match damage {
            Some(bytes) => std::fs::write(&files[which], bytes).unwrap(),
            None => std::fs::remove_file(&files[which]).unwrap(),
        }
        let issuer = fixture.start_with(Some(dir.clone())).unwrap();
        nothing_works_but_a_backup(&issuer, &fixture, &keys);
        // The log says what did not agree, and never a key.
        let log = logged();
        assert!(log.contains(why), "{why}");
        assert!(!log.contains("PRIVATE KEY"));
        for (file, original) in files.iter().zip(&originals) {
            std::fs::write(file, original).unwrap();
        }
    }
    // The files are as they were, and the issuer is ready again.
    assert!(fixture.start_with(Some(dir)).unwrap().ready());
}

#[test]
fn issuer_keys() {
    let fixture = Fixture::new("keys");
    let first = fixture.ready();
    let exported = ask(
        &first,
        Door::Root,
        Who::Root,
        Op::ExportKeys,
        &export_call("seal"),
    )
    .unwrap();
    let (access, agent) = (exported.parts[0].clone(), exported.parts[1].clone());
    let dir = fixture.credentials();
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, bytes: &[u8]| std::fs::write(dir.join(name), bytes).unwrap();
    let remove = |name: &str| {
        let _ = std::fs::remove_file(dir.join(name));
    };

    // No credentials, an empty folder, and a folder that is not there: the issuer waits for `init`.
    for credentials in [None, Some(dir.clone()), Some(fixture.base.join("nowhere"))] {
        let issuer = fixture.start_with(credentials).unwrap();
        assert!(!issuer.ready());
    }

    // One key without the other is a stop, whichever one it is: the unit fails and the host is looked at.
    write("access-ca-key", &access);
    assert!(
        fixture
            .start_with(Some(dir.clone()))
            .unwrap_err()
            .contains("only one")
    );
    remove("access-ca-key");
    write("agent-ca-key", &agent);
    assert!(
        fixture
            .start_with(Some(dir.clone()))
            .unwrap_err()
            .contains("only one")
    );

    // A file that is not a key, or not the key's form, is a stop too: a changed credential is seen.
    write("access-ca-key", &access);
    for bad in [
        b"garbage".to_vec(),
        Vec::new(),
        access[..access.len() - 20].to_vec(),
        [&access[..], b"x"].concat(),
        access
            .iter()
            .map(|b| if *b == b'A' { b'B' } else { *b })
            .collect(),
        // A certificate where a key is expected.
        std::fs::read(fixture.layout.access_ca()).unwrap(),
    ] {
        write("agent-ca-key", &bad);
        assert!(
            fixture.start_with(Some(dir.clone())).is_err(),
            "{:?}",
            &bad[..bad.len().min(30)]
        );
    }
    // A key that is bigger than a key can be is a stop and is not read to the end.
    write("agent-ca-key", &vec![b'A'; 1 << 20]);
    assert!(fixture.start_with(Some(dir.clone())).is_err());
    // A link is not followed.
    remove("agent-ca-key");
    std::os::unix::fs::symlink(dir.join("access-ca-key"), dir.join("agent-ca-key")).unwrap();
    assert!(fixture.start_with(Some(dir.clone())).is_err());
    remove("agent-ca-key");

    // Both keys, and the right files: ready. The same files are the plain files of a host without
    // `systemd-creds`: the issuer reads the same two paths.
    write("access-ca-key", &access);
    write("agent-ca-key", &agent);
    assert!(fixture.start_with(Some(dir.clone())).unwrap().ready());

    // Keys of the wrong kind for their place are a stop: an access CA is P-256 and an agent CA is Ed25519.
    write("access-ca-key", &agent);
    write("agent-ca-key", &access);
    assert!(fixture.start_with(Some(dir.clone())).is_err());

    // Keys of the right kind that are not these roots' keys, such as another installation's: the issuer is up
    // and not ready, and says so.
    let other = Fixture::new("keys-other");
    let theirs = ask(
        &other.ready(),
        Door::Root,
        Who::Root,
        Op::ExportKeys,
        &export_call("seal"),
    )
    .unwrap();
    write("access-ca-key", &theirs.parts[0]);
    write("agent-ca-key", &theirs.parts[1]);
    let foreign = fixture.start_with(Some(dir.clone())).unwrap();
    assert!(!foreign.ready());
    assert_eq!(
        ask(
            &foreign,
            Door::Clients,
            Who::Web,
            Op::IssuePerson,
            &person_call("admin-ops")
        )
        .unwrap_err(),
        Fail::NOT_READY
    );
}

#[test]
fn an_init_that_fails_half_way_leaves_nothing_that_signs() {
    let fixture = Fixture::new("half");
    let issuer = fixture.ready();
    // The people listener's folder is gone, so the next init writes the new roots and then fails.
    std::fs::remove_dir_all(&fixture.layout.web).unwrap();
    assert_eq!(
        ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap_err(),
        Fail::INTERNAL
    );
    // The keys of the first init do not match the public files any more, and they sign nothing.
    assert!(!issuer.ready());
    for (door, who, op, call) in asks() {
        assert_eq!(
            ask(&issuer, door, who, op, &call).unwrap_err(),
            Fail::NOT_READY,
            "{op:?}"
        );
    }
    let seal = export_call("seal");
    assert_eq!(
        ask(&issuer, Door::Root, Who::Root, Op::ExportKeys, &seal).unwrap_err(),
        Fail::NOT_READY
    );
    // An init that can write makes it whole again.
    std::fs::create_dir_all(&fixture.layout.web).unwrap();
    ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
    assert!(issuer.ready());
    ask(&issuer, Door::Root, Who::Root, Op::ExportKeys, &seal).unwrap();
}
