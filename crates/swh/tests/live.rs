//! What runs after setup asks: C9 `setup_golive` (root's half), `setup_finish`, `enrol_local` and
//! `node_revoke_root`, and C7 `recover`, against the real issuer, a stand-in machine and a stand-in node helper.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::{Base, Issuer, Machine, folders, helper, installed, now, printed};
use sw_docs::config::Mode;
use sw_docs::hcall::Direction;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Policy, Set};
use sw_docs::{Config, Icall, NodeConf, Op, OwnerFile};
use sw_horizon::registry::{self, Lookup};
use sw_sig::Signer;
use sw_store::{First, People, Role, State};
use swh::paths::Paths;
use swh::{Fail, doctor, enrol, finish, golive, recover, trial};

const SECURITY_KEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=";

fn config(mode: Mode, people: u16, agent: u16) -> Config {
    Config {
        org: "example-org".to_owned(),
        address: "10.0.0.5".to_owned(),
        people_port: people,
        agent_port: agent,
        mode,
        node: (mode == Mode::Single).then(|| "this-machine".to_owned()),
        software_keys: false,
        created: now(),
    }
}

/// A host after step 4 of setup: keys made, the config and the request written.
fn at_step_five(name: &str, mode: Mode) -> (Base, Machine, Issuer) {
    let base = Base::new(name);
    let paths = base.paths();
    folders(&paths);
    let issuer = Issuer::start(&paths);
    issuer.init("10.0.0.5");
    request(&paths, &config(mode, 8443, 9443));
    let machine = Machine::new(paths);
    machine
        .state
        .borrow_mut()
        .users
        .insert("swh-web".to_owned(), 991);
    machine
        .state
        .borrow_mut()
        .groups
        .insert("swh-inbox".to_owned(), 992);
    (base, machine, issuer)
}

fn request(paths: &Paths, config: &Config) {
    std::fs::write(
        paths.layout.bootstrap().join("config"),
        config.to_bytes().unwrap(),
    )
    .unwrap();
    std::fs::write(paths.layout.bootstrap().join("golive"), b"").unwrap();
    std::fs::create_dir_all(paths.layout.config.parent().unwrap()).unwrap();
}

fn go(machine: &Machine) -> (Result<(), Fail>, String) {
    printed(|out| golive::golive_within(&machine.paths, machine, out, Duration::from_millis(300)))
}

#[test]
fn setup_golive() {
    let (_base, machine, issuer) = at_step_five("golive", Mode::Single);
    let paths = machine.paths.clone();
    let golive = paths.layout.bootstrap().join("golive");

    // Not by root, and a config that is not one, start nothing.
    machine.state.borrow_mut().root = false;
    assert_eq!(go(&machine).0.unwrap_err().code(), 2);
    machine.state.borrow_mut().root = true;
    std::fs::write(
        paths.layout.bootstrap().join("config"),
        b"format = starwalk-config\nversion = 2\n",
    )
    .unwrap();
    let refused = go(&machine).0.unwrap_err();
    assert!(refused.to_string().contains("bad_version"), "{refused}");
    assert!(
        !golive.exists(),
        "the request stays, and would start golive again and again"
    );
    assert!(!paths.layout.config.exists());
    assert!(!machine.ran().iter().any(|r| r.contains("restart")));

    let wanted = config(Mode::Single, 8443, 9443);
    request(&paths, &wanted);
    let (done, said) = go(&machine);
    done.unwrap();
    assert!(said.contains("Horizon is live on 10.0.0.5:8443"), "{said}");
    assert_eq!(
        std::fs::read(&paths.layout.config).unwrap(),
        wanted.to_bytes().unwrap()
    );
    assert!(!golive.exists());
    for name in ["access-ca-key", "agent-ca-key"] {
        let sealed = std::fs::read(paths.sealed().join(format!("{name}.cred"))).unwrap();
        // Built from pieces, so that the tree holds no key header (cargo xtask no-secrets).
        let header = format!("SEALED:-----BEGIN {}", "PRIVATE KEY");
        assert!(sealed.starts_with(header.as_bytes()), "{name}");
    }
    let drop_in = std::fs::read_to_string(paths.issuer_drop_in()).unwrap();
    assert!(
        drop_in.contains(&format!(
            "LoadCredentialEncrypted=access-ca-key:{}",
            paths.sealed().join("access-ca-key.cred").display()
        )),
        "{drop_in}"
    );
    let ran = machine.ran();
    for command in [
        "systemd-creds encrypt --with-key=host --name=agent-ca-key -",
        "systemctl daemon-reload",
        "systemctl restart starwalk-horizon-issuer.service",
        "systemctl restart starwalk-horizon-web.service starwalk-horizon-agent.service",
        "systemctl restart starwalk-horizon-parse.path",
    ] {
        assert!(
            ran.iter().any(|r| r.starts_with(command)),
            "{command}: {ran:?}"
        );
    }

    // Asked again for the same keys: they are sealed already.
    std::fs::write(&golive, b"").unwrap();
    go(&machine).0.unwrap();
    // Going back made new keys, which are sealed in their place.
    let before = std::fs::read(paths.sealed().join("access-ca-key.cred")).unwrap();
    issuer.init("horizon.example.com");
    std::fs::write(&golive, b"").unwrap();
    go(&machine).0.unwrap();
    assert_ne!(
        std::fs::read(paths.sealed().join("access-ca-key.cred")).unwrap(),
        before
    );

    // A host whose systemd cannot seal keeps them in files that only root reads.
    machine.state.borrow_mut().seals = false;
    issuer.init("10.0.0.5");
    std::fs::write(&golive, b"").unwrap();
    go(&machine).0.unwrap();
    let plain = paths.sealed().join("access-ca-key");
    assert_eq!(
        std::fs::metadata(&plain).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!paths.sealed().join("access-ca-key.cred").exists());
    assert!(
        std::fs::read_to_string(paths.issuer_drop_in())
            .unwrap()
            .contains("LoadCredential=access-ca-key:")
    );

    // A unit that does not start is said, and the request is taken all the same.
    machine
        .state
        .borrow_mut()
        .failing
        .insert("starwalk-horizon-agent.service".to_owned());
    machine
        .state
        .borrow_mut()
        .active
        .remove("starwalk-horizon-agent.service");
    issuer.init("10.0.0.5");
    std::fs::write(&golive, b"").unwrap();
    let failed = go(&machine).0.unwrap_err();
    assert!(
        failed
            .to_string()
            .contains("starwalk-horizon-agent.service"),
        "{failed}"
    );
    assert!(!golive.exists());
}

fn finished(machine: &Machine) -> (Result<(), Fail>, String) {
    printed(|out| finish::finish_setup(&machine.paths, machine, out))
}

#[test]
fn setup_finish() {
    let (base, machine, _issuer) = at_step_five("finish", Mode::Separate);
    let paths = machine.paths.clone();
    go(&machine).0.unwrap();
    machine.clear();

    // No finish file, a crash, a stop and five wrong codes finish nothing.
    finished(&machine).0.unwrap();
    std::fs::write(paths.layout.setup().join("finish"), b"").unwrap();
    for (result, status) in [
        ("exit-code", "1"),
        ("signal", "0"),
        ("success", "1"),
        ("timeout", "0"),
    ] {
        let mut state = machine.state.borrow_mut();
        state
            .env
            .insert("SERVICE_RESULT".to_owned(), result.to_owned());
        state
            .env
            .insert("EXIT_STATUS".to_owned(), status.to_owned());
        drop(state);
        finished(&machine).0.unwrap();
    }
    assert!(machine.ran().is_empty() && !paths.layout.setup_done().exists());

    machine
        .state
        .borrow_mut()
        .env
        .insert("SERVICE_RESULT".to_owned(), "success".to_owned());
    machine
        .state
        .borrow_mut()
        .env
        .insert("EXIT_STATUS".to_owned(), "0".to_owned());
    // A link the setup program could leave behind is removed, never followed.
    let outside = base.0.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("kept"), b"kept").unwrap();
    std::os::unix::fs::symlink(&outside, paths.layout.setup().join("link")).unwrap();
    finished(&machine).0.unwrap();
    assert!(outside.join("kept").exists());
    assert!(!paths.layout.bootstrap().exists() && !paths.layout.setup().exists());
    assert!(paths.layout.setup_done().exists());
    let ran = machine.ran();
    for command in [
        "systemctl enable --now starwalk-horizon-web.service starwalk-horizon-agent.service starwalk-horizon-parse.path",
        "systemctl --no-block stop starwalk-horizon-issuer-setup.socket",
        "systemctl disable --now starwalk-horizon-live.path",
    ] {
        assert!(ran.iter().any(|r| r == command), "{command}: {ran:?}");
    }
    assert!(
        !ran.iter().any(|r| r.contains("starwalk-node-priv")),
        "no node on this machine"
    );
    // Once only.
    machine.clear();
    finished(&machine).0.unwrap();
    assert!(machine.ran().is_empty());
    // And going live again is refused.
    assert_eq!(go(&machine).0.unwrap_err(), Fail::SetUp);
}

/// The node's helper: makes keys, proves them and takes the enrolment.
/// The people as the web process keeps them, with the first person of setup.
fn first_person(paths: &Paths, key: Option<&str>) {
    let mut people = People::open(&paths.layout.app_db()).unwrap();
    let first = First {
        name: "admin-ops",
        role: Role::Admin,
        hash: "$argon2id$x",
        serial: "aa",
        digest: &[1; 32],
        key,
    };
    people.import_first(&first, now()).unwrap();
}

#[test]
fn enrol_local() {
    for (name, key) in [
        ("key", Some(SECURITY_KEY)),
        ("nokey", None),
        (
            "software",
            Some(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/Q",
            ),
        ),
    ] {
        let (_base, machine, issuer) = at_step_five(&format!("enrol-{name}"), Mode::Single);
        let paths = machine.paths.clone();
        go(&machine).0.unwrap();
        first_person(&paths, key);
        std::fs::write(paths.layout.setup().join("finish"), b"").unwrap();
        let (taken, report) = helper(&paths);
        machine.clear();
        let (done, said) = finished(&machine);
        done.unwrap();
        assert!(said.contains("enrolled as this-machine"), "{said}");
        assert!(paths.layout.setup_done().exists());
        let ran = machine.ran();
        assert!(
            ran.iter()
                .any(|r| r.starts_with("starwalk-node-priv install")),
            "{ran:?}"
        );

        let parts = taken.lock().unwrap().first().cloned().unwrap();
        let call = Hcall::parse(&parts[0], Verb::EnrolFinish, Direction::Request).unwrap();
        let hardware = name == "key";
        assert_eq!(call.owner, Some(hardware), "{name}");
        assert_eq!(parts.len(), if hardware { 6 } else { 5 }, "{name}");
        let conf = NodeConf::parse(&parts[1]).unwrap();
        assert_eq!(
            (conf.node.as_str(), conf.horizon.as_str(), conf.agent_port),
            ("this-machine", "10.0.0.5", 9443)
        );
        let certificate = sw_pki::read_client(
            &sw_pki::pem_decode(std::str::from_utf8(&parts[2]).unwrap(), "CERTIFICATE").unwrap(),
        )
        .unwrap();
        assert_eq!(certificate.common_name, "node-this-machine");
        assert_eq!(parts[3], std::fs::read(paths.layout.agent_ca()).unwrap());
        let policy = Policy::parse(parts.last().unwrap()).unwrap();
        assert!(policy.applies_to.contains("this-machine"));
        assert_eq!(policy.environments.len(), 2);
        assert!(
            policy
                .environments
                .iter()
                .all(|e| e.set() == Some(Set::Normal))
        );
        assert_eq!(policy.signers.len(), usize::from(hardware), "{name}");
        if hardware {
            let owner = OwnerFile::parse(&parts[4]).unwrap();
            assert_eq!(owner.keys, policy.signers[0].keys);
        }
        // A software key is never given the node.
        assert!(!String::from_utf8_lossy(parts.last().unwrap()).contains("ssh-ed25519 AAAAC3"));

        // Recorded as the web process records, and the web process's to change.
        let Lookup::Active(record) = registry::look(&paths.layout, "this-machine") else {
            panic!("not recorded");
        };
        assert_eq!(
            (record.report_key.clone(), record.by.as_str()),
            (report, "admin-ops")
        );
        assert_eq!(
            machine
                .state
                .borrow()
                .owners
                .get(&paths.layout.registry().join("this-machine")),
            Some(&(991, 992))
        );
        // Once.
        let (again, said) = printed(|out| enrol::enrol_local(&paths, &machine, out));
        again.unwrap();
        assert!(said.contains("enrolled already"));
        drop(issuer);
    }

    // A host that cannot be a node still finishes, and says how to try again.
    let (_base, machine, _issuer) = at_step_five("enrol-refused", Mode::Single);
    let paths = machine.paths.clone();
    go(&machine).0.unwrap();
    first_person(&paths, None);
    std::fs::write(paths.layout.setup().join("finish"), b"").unwrap();
    machine.state.borrow_mut().node_refuses = true;
    let why = finished(&machine).0.unwrap_err();
    assert!(why.to_string().contains("sudo swh enrol-local"), "{why}");
    assert!(paths.layout.setup_done().exists());
}

#[test]
fn node_revoke_root() {
    let (_base, machine, issuer) = at_step_five("revoke", Mode::Separate);
    let paths = machine.paths.clone();
    go(&machine).0.unwrap();
    let key = Signer::from_seed(&[8; 32]).unwrap();
    let serial = issuer
        .root(
            Op::IssueNode,
            &Icall {
                node: Some("web-1".to_owned()),
                public_key: Some(key.public().clone()),
                ..Icall::default()
            },
        )
        .call
        .serial
        .clone()
        .unwrap();
    registry::write(
        &paths.layout,
        &sw_docs::NodeRecord {
            node: "web-1".to_owned(),
            report_key: key.public().clone(),
            state: sw_docs::RecordState::Active,
            enrolled: 1,
            by: "admin-ops".to_owned(),
            changed: 1,
        },
    )
    .unwrap();
    machine.state.borrow_mut().root = false;
    let (result, _) = printed(|out| recover::node_revoke(&paths, &machine, "web-1", out));
    assert_eq!(result.unwrap_err().code(), 2);
    machine.state.borrow_mut().root = true;
    let (result, said) = printed(|out| recover::node_revoke(&paths, &machine, "web-1", out));
    result.unwrap();
    assert!(said.contains("web-1 is cut off"));
    let denylist = std::fs::read_to_string(paths.layout.denylist()).unwrap();
    assert!(
        denylist.contains(&serial) && denylist.contains("who = web-1"),
        "{denylist}"
    );
    assert!(matches!(
        registry::look(&paths.layout, "web-1"),
        Lookup::Revoked(_)
    ));
}

#[test]
fn recover() {
    let (base, machine, issuer) = at_step_five("recover", Mode::Separate);
    let paths = machine.paths.clone();
    go(&machine).0.unwrap();
    let old = issuer.root(
        Op::IssuePerson,
        &Icall {
            name: Some("admin-ops".to_owned()),
            ..Icall::default()
        },
    );
    let old_serial = old.call.serial.clone().unwrap();
    {
        let mut people = People::open(&paths.layout.app_db()).unwrap();
        people
            .add("admin-ops", Role::Admin, State::Active, now())
            .unwrap();
        people
            .record(
                &old_serial,
                &old.call.digest.unwrap(),
                "admin-ops",
                None,
                now(),
            )
            .unwrap();
        people
            .add("admin-gone", Role::Viewer, State::Revoked, now())
            .unwrap();
    }
    let folder = base.0.join("root-home");
    std::fs::create_dir_all(&folder).unwrap();
    let run = |person: &str, reset: bool| {
        printed(|out| recover::recover(&paths, &machine, person, reset, &folder, out))
    };

    machine.state.borrow_mut().root = false;
    assert_eq!(run("admin-ops", false).0.unwrap_err().code(), 2);
    machine.state.borrow_mut().root = true;
    for (person, why) in [
        ("nobody", "no person called nobody"),
        ("admin-gone", "was revoked"),
        ("Admin Ops", "lowercase"),
    ] {
        let refused = run(person, false).0.unwrap_err();
        assert!(refused.to_string().contains(why), "{person}: {refused}");
    }

    let (done, said) = run("admin-ops", false);
    done.unwrap();
    let file = folder.join("starwalk-access-admin-ops.p12");
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let line = |word: &str| {
        said.lines()
            .find_map(|l| l.trim().strip_prefix(word))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    let opened = sw_pkcs12::read(&std::fs::read(&file).unwrap(), &line("passphrase")).unwrap();
    let serial = sw_pki::read_client(&opened.leaf_cert)
        .unwrap()
        .serial
        .to_hex();
    let people = People::open(&paths.layout.app_db()).unwrap();
    assert_eq!(
        people
            .serials("admin-ops")
            .unwrap()
            .into_iter()
            .map(|(s, _)| s)
            .collect::<Vec<_>>(),
        [serial]
    );
    assert_eq!(
        people.person("admin-ops").unwrap().unwrap().state,
        State::Active
    );
    let denylist = std::fs::read_to_string(paths.layout.denylist()).unwrap();
    assert!(
        denylist.contains(&old_serial) && denylist.contains("reason = recovered"),
        "{denylist}"
    );
    // The file is never written over.
    assert!(
        run("admin-ops", false)
            .0
            .unwrap_err()
            .to_string()
            .contains("is there already")
    );

    std::fs::remove_file(&file).unwrap();
    let (done, said) = run("admin-ops", true);
    done.unwrap();
    let code = said
        .lines()
        .find_map(|l| l.trim().strip_prefix("code"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let person = people.person("admin-ops").unwrap().unwrap();
    assert_eq!(person.state, State::Pending);
    assert_eq!(person.code, Some(sw_password::code_digest(&code)));
}

#[test]
fn the_doctor_names_what_is_wrong() {
    let (_base, machine) = installed("doctor");
    let paths = machine.paths.clone();
    let issuer = Issuer::start(&paths);
    issuer.init("10.0.0.5");
    let people = TcpListener::bind("127.0.0.1:0").unwrap();
    let servers = TcpListener::bind("127.0.0.1:0").unwrap();
    let ports = (
        people.local_addr().unwrap().port(),
        servers.local_addr().unwrap().port(),
    );
    request(&paths, &config(Mode::Separate, ports.0, ports.1));
    go(&machine).0.unwrap();
    machine.state.borrow_mut().active.extend(
        [
            "issuer.socket",
            "issuer.service",
            "web.service",
            "agent.service",
            "parse.path",
        ]
        .map(|unit| format!("starwalk-horizon-{unit}")),
    );
    std::fs::write(paths.layout.setup_done(), b"").unwrap();
    let (result, said) = printed(|out| doctor::doctor(&paths, &machine, out));
    result.unwrap_or_else(|e| panic!("{e}: {said}"));
    for ok in [
        "ok      the certificate of the people listener",
        "ok      the certificate of the access CA root",
        "ok      files and folders have their owners and modes",
    ] {
        assert!(said.contains(ok), "{said}");
    }
    machine
        .state
        .borrow_mut()
        .active
        .remove("starwalk-horizon-web.service");
    let (result, said) = printed(|out| doctor::doctor(&paths, &machine, out));
    assert_eq!(
        result.unwrap_err().to_string(),
        "1 thing is wrong",
        "{said}"
    );
    assert!(
        said.contains("journalctl -u starwalk-horizon-web.service"),
        "{said}"
    );
    // A mode that C9 6 does not give, and an owner that it does not.
    machine
        .state
        .borrow_mut()
        .active
        .insert("starwalk-horizon-web.service".to_owned());
    std::fs::set_permissions(
        paths.layout.denylist(),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let web = paths.layout.state.join("web");
    machine.state.borrow_mut().owners.insert(web, (0, 0));
    let (result, said) = printed(|out| doctor::doctor(&paths, &machine, out));
    assert_eq!(
        result.unwrap_err().to_string(),
        "2 things are wrong",
        "{said}"
    );
    assert!(
        said.contains("chmod 644") && said.contains("chown swh-web:swh-web"),
        "{said}"
    );
    // Told to load the CA keys, and they did not reach it.
    drop(issuer);
    let _without = Issuer::start(&paths);
    let (_, said) = printed(|out| doctor::doctor(&paths, &machine, out));
    assert!(
        said.contains("wrong   the CA keys for the issuer")
            && said.contains("systemctl restart starwalk-horizon-issuer"),
        "{said}"
    );
    // The issuer's unit not told to load the CA keys: it runs, and can issue nothing.
    std::fs::remove_file(paths.issuer_drop_in()).unwrap();
    let (result, said) = printed(|out| doctor::doctor(&paths, &machine, out));
    assert_eq!(
        result.unwrap_err().to_string(),
        "3 things are wrong",
        "{said}"
    );
    assert!(
        said.contains("wrong   the CA keys for the issuer"),
        "{said}"
    );
    assert!(
        said.contains("swh uninstall, which keeps the data"),
        "{said}"
    );
    // With a key file gone, only a backup brings it back.
    std::fs::remove_file(paths.sealed().join("access-ca-key.cred")).unwrap();
    let (_, said) = printed(|out| doctor::doctor(&paths, &machine, out));
    assert!(said.contains("swh restore --input FILE"), "{said}");
    assert!(!said.contains("swh uninstall"), "{said}");
}

/// `swh software-keys` (C9 10.4), in both modes, twice in a row, and everything it refuses.
#[test]
fn software_keys() {
    const SOFT: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/Q";
    let pasted = format!("{SOFT} admin@laptop\n");
    let web = "starwalk-horizon-web.service";
    for mode in [Mode::Single, Mode::Separate] {
        let single = mode == Mode::Single;
        let (_base, machine, _issuer) = at_step_five(&format!("software-{single}"), mode);
        let paths = machine.paths.clone();
        go(&machine).0.unwrap();
        let (_taken, _report) = helper(&paths);
        first_person(&paths, Some(SECURITY_KEY));
        {
            let mut people = People::open(&paths.layout.app_db()).unwrap();
            for (name, state) in [("admin-lee", State::Active), ("admin-gone", State::Revoked)] {
                people.add(name, Role::Admin, state, now()).unwrap();
            }
        }
        let key = sw_text::PublicKey::parse(SECURITY_KEY).unwrap();
        let first = Policy::first("this-machine", "admin-ops", Some(&key));
        if single {
            // A machine that is not enrolled has no rules to change.
            let why = printed(|o| trial::on(&paths, &machine, "admin-ops", &pasted, o)).0;
            assert!(
                why.unwrap_err()
                    .to_string()
                    .contains("sudo swh enrol-local")
            );
            std::fs::write(&paths.policy, first.to_bytes().unwrap()).unwrap();
        }
        let config = || Config::parse(&std::fs::read(&paths.layout.config).unwrap()).unwrap();
        let rules = || Policy::parse(&std::fs::read(&paths.policy).unwrap()).unwrap();
        let registered = || {
            let people = People::open(&paths.layout.app_db()).unwrap();
            let keys = people.keys().unwrap();
            keys.into_iter()
                .filter(|(_, line, _)| line == SOFT)
                .map(|(person, _, _)| person)
                .collect::<Vec<_>>()
        };
        let on = |person: &str, line: &str, typed: &str| {
            machine.state.borrow_mut().typed = [typed.to_owned()].into();
            printed(|out| trial::on(&paths, &machine, person, line, out))
        };
        let off = || printed(|out| trial::off(&paths, &machine, out));

        // Refused, with nothing changed.
        machine.state.borrow_mut().root = false;
        assert_eq!(on("admin-ops", &pasted, "yes").0.unwrap_err().code(), 2);
        assert_eq!(off().0.unwrap_err().code(), 2);
        machine.state.borrow_mut().root = true;
        for (person, line, typed, why) in [
            ("nobody", pasted.as_str(), "yes", "no person called nobody"),
            ("admin-gone", &pasted, "yes", "was revoked"),
            ("Admin Ops", &pasted, "yes", "lowercase"),
            ("admin-ops", SECURITY_KEY, "yes", "needs no switch"),
            (
                "admin-ops",
                "ssh-rsa AAAAB3NzaC1yc2E=",
                "yes",
                "not an ssh-ed25519",
            ),
            ("admin-ops", "", "yes", "not an ssh-ed25519"),
            ("admin-ops", &pasted, "y", "nothing was changed"),
        ] {
            let refused = on(person, line, typed).0.unwrap_err().to_string();
            assert!(refused.contains(why), "{person} {line}: {refused}");
        }
        assert!(!config().software_keys);
        assert!(registered().is_empty());
        if single {
            assert_eq!(rules(), first);
        }

        // On, and what it says before it asks.
        machine.clear();
        let (done, said) = on("admin-ops", &pasted, "yes");
        done.unwrap();
        for words in [
            "SHA256:",
            "Anything that can read that file",
            "sudo swh software-keys off",
        ] {
            assert!(said.contains(words), "{words}: {said}");
        }
        assert!(config().software_keys);
        assert_eq!(registered(), ["admin-ops"]);
        let restarts = |ran: Vec<String>| {
            ran.iter()
                .filter(|r| r.contains("restart") && r.contains(web))
                .count()
        };
        assert_eq!(restarts(machine.ran()), 1);
        if single {
            let now = rules();
            assert_eq!((now.policy_version, now.power_software_keys), (2, true));
            assert_eq!(now.signers.len(), 1);
            assert_eq!(now.signers[0].keys.len(), 2);
            assert_eq!(now.signers[0].keys[1].to_string(), SOFT);
        } else {
            assert!(!paths.policy.exists());
            assert!(
                said.contains("power_software_keys = yes") && said.contains(SOFT),
                "{said}"
            );
        }
        // Again: the same end, and no new version of the rules.
        on("admin-ops", &pasted, "yes").0.unwrap();
        assert_eq!(registered(), ["admin-ops"]);
        if single {
            assert_eq!(rules().policy_version, 2);
        }
        // The key is one person's.
        let why = on("admin-lee", &pasted, "yes").0.unwrap_err().to_string();
        assert!(why.contains("admin-ops's already"), "{why}");

        // Off, twice. The key stays registered, and no session of sw goes on.
        let ends = now() + 3600;
        for _ in 0..2 {
            People::open(&paths.layout.app_db())
                .unwrap()
                .open_api_session(&[7; 32], "admin-ops", &[8; 32], now(), ends)
                .unwrap();
            off().0.unwrap();
            let people = People::open(&paths.layout.app_db()).unwrap();
            assert!(people.api_session(&[7; 32]).unwrap().is_none());
            assert!(!config().software_keys);
            assert_eq!(registered(), ["admin-ops"]);
            if single {
                let now = rules();
                assert_eq!((now.policy_version, now.power_software_keys), (3, false));
                assert_eq!(now.signers, first.signers);
            }
        }
        if !single {
            continue;
        }

        // A person with no signer gets one, as setup writes it, and loses it again.
        let other = Signer::from_seed(&[42; 32]).unwrap().public().to_string();
        on("admin-lee", &other, "yes").0.unwrap();
        let now = rules();
        let people: Vec<&str> = now.signers.iter().map(|s| s.person.as_str()).collect();
        assert_eq!(people, ["admin-lee", "admin-ops"]);
        assert_eq!(now.signers[0].apps, first.signers[0].apps);
        assert_eq!(now.signers[0].actions, first.signers[0].actions);
        off().0.unwrap();
        assert_eq!(rules().signers, first.signers);

        // Rules that the helper does not take are put back, and the command says what is done and what is not.
        let before = std::fs::read(&paths.policy).unwrap();
        std::fs::write(paths.policy.with_extension("refused"), b"").unwrap();
        let why = on("admin-ops", &pasted, "yes").0.unwrap_err().to_string();
        for words in [
            "old ones are back",
            "line 5",
            "this one is registered",
            "Run the command again",
        ] {
            assert!(why.contains(words), "{words}: {why}");
        }
        assert_eq!(std::fs::read(&paths.policy).unwrap(), before);
        assert!(config().software_keys);
        // Off still turns Horizon's own switch, when the node's half does not work.
        on("admin-ops", &pasted, "yes").0.unwrap();
        std::fs::write(paths.policy.with_extension("refused"), b"").unwrap();
        let why = off().0.unwrap_err().to_string();
        assert!(why.contains("may still take software keys"), "{why}");
        assert!(!config().software_keys);
        off().0.unwrap();

        // Rules of 0.1.0 that already say so stay as they are, and a change keeps what they do not open closed.
        let key = &first.signers[0].keys[0];
        let old = format!(
            "format = starwalk-policy\nversion = 1\npolicy_version = 4\napplies_to = this-machine\n\
             max_validity = 3600\nregistries = docker.io\nmemory_mb_per_app = 512\napps_max = 20\n\
             power_config = no\npower_self_update = no\npower_software_keys = no\n\n\
             [environment production]\nsigners = 1\n\n\
             [signer admin-ops]\nkey_1 = {key}\napps = *\nactions = deploy,remove\n"
        );
        std::fs::write(&paths.policy, &old).unwrap();
        off().0.unwrap();
        assert_eq!(std::fs::read_to_string(&paths.policy).unwrap(), old);
        on("admin-ops", &pasted, "yes").0.unwrap();
        assert_eq!(rules().policy_version, 5);
        assert!(rules().environments[0].clicks.is_empty());
        assert_eq!(rules().registries, ["docker.io"]);
        off().0.unwrap();

        // Rules that somebody broke by hand are not touched, and it says how to see why.
        std::fs::write(&paths.policy, b"# mine\n").unwrap();
        let why = on("admin-ops", &pasted, "yes").0.unwrap_err().to_string();
        assert!(why.contains("starwalk-node-priv reload"), "{why}");
        assert_eq!(std::fs::read(&paths.policy).unwrap(), b"# mine\n");
    }
}
