//! Looking after an install (C9 10): backup and restore, upgrade and rollback, and uninstall. With the real
//! issuer, a stand-in machine and a made up GitHub.
//!
//! `backup`: a finished install is backed up, restored onto a clean host, and restored over itself after a
//! server and a person were removed. A wrong passphrase, a damaged file and a file of someone else's change
//! nothing.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use common::{Base, Issuer, Machine, helper, installed, now, printed};
use sw_docs::config::Mode;
use sw_docs::{Config, Denylist, Icall, NodeRecord, Op, RecordState, Stored};
use sw_horizon::registry::{self, Lookup};
use sw_release::{Refusal, Tools};
use sw_sig::Signer;
use sw_store::{
    Beside, First, NewProposal, PEOPLE_VERSION, People, Role, Session, State, StoredSignature, View,
};
use swh::host::Host;
use swh::paths::Paths;
use swh::{Fail, backup, golive, install, recover, restore, uninstall, upgrade};

const PASSPHRASE: &str = "correct horse battery";
const SECURITY_KEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=";
const INBOX: &str = "01797603000-000001-report-web-1";
const PROPOSAL: &str = "0123456789abcdef0123456789abcdef";

/// Ports that answer, for the doctor that a restore runs.
fn ports() -> [TcpListener; 2] {
    [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap())
}

fn people(paths: &Paths) -> People {
    People::open(&paths.layout.app_db()).unwrap()
}

/// A finished install with two people, a session, an approved proposal, a server and what it sent. On a single
/// machine the server is this machine.
fn finished(name: &str, ports: &[TcpListener; 2], mode: Mode) -> (Base, Machine) {
    let server = match mode {
        Mode::Single => "this-machine",
        Mode::Separate => "web-1",
    };
    let (base, machine) = installed(name);
    let paths = machine.paths.clone();
    let issuer = Issuer::start(&paths);
    issuer.init("10.0.0.5");
    let config = Config {
        org: "example-org".to_owned(),
        address: "10.0.0.5".to_owned(),
        people_port: ports[0].local_addr().unwrap().port(),
        agent_port: ports[1].local_addr().unwrap().port(),
        mode,
        node: (mode == Mode::Single).then(|| server.to_owned()),
        software_keys: false,
        created: now(),
    };
    let bootstrap = paths.layout.bootstrap();
    fs::write(bootstrap.join("config"), config.to_bytes().unwrap()).unwrap();
    fs::write(bootstrap.join("golive"), b"").unwrap();
    printed(|out| golive::golive_within(&paths, &machine, out, Duration::from_millis(300)))
        .0
        .unwrap();
    let node = Signer::from_seed(&[8; 32]).unwrap();
    issuer.root(
        Op::IssueNode,
        &Icall {
            node: Some(server.to_owned()),
            public_key: Some(node.public().clone()),
            ..Icall::default()
        },
    );
    *machine.issuer.borrow_mut() = Some(issuer);

    let mut held = people(&paths);
    held.import_first(
        &First {
            name: "admin-ops",
            role: Role::Admin,
            hash: "$argon2id$x",
            serial: "aa",
            digest: &[1; 32],
            key: Some(SECURITY_KEY),
        },
        now(),
    )
    .unwrap();
    held.add("ops-two", Role::Operator, State::Active, now())
        .unwrap();
    held.open_session(
        &[2; 32],
        &Session {
            person: "admin-ops".to_owned(),
            serial: "aa".to_owned(),
            digest: [1; 32],
            csrf: [3; 32],
            created: now(),
            used: now(),
        },
    )
    .unwrap();
    let waiting = NewProposal {
        id: PROPOSAL,
        node: server,
        app: Some("app-1"),
        docker: None,
        environment: Some("production"),
        action: "deploy",
        proposer: "admin-ops",
        created: now(),
        expires: now() + 3600,
        intent: b"intent",
        digest: &[4; 32],
        generation: 1,
        files: None,
    };
    held.add_proposals(&[waiting], &Beside::default(), now())
        .unwrap();
    held.add_signature(
        PROPOSAL,
        &StoredSignature {
            key: SECURITY_KEY.to_owned(),
            person: "admin-ops".to_owned(),
            signature: b"signature".to_vec(),
            added: now(),
            over_list: false,
        },
    )
    .unwrap();
    drop(held);

    registry::write(
        &paths.layout,
        &NodeRecord {
            node: server.to_owned(),
            report_key: node.public().clone(),
            state: RecordState::Active,
            enrolled: 1,
            by: "admin-ops".to_owned(),
            changed: 1,
        },
    )
    .unwrap();
    let position = Stored { epoch: 1, rseq: 5 }.to_bytes().unwrap();
    for (file, held, mode) in [
        (
            paths.layout.positions().join(server),
            position.as_slice(),
            0o600,
        ),
        (paths.layout.inbox().join(INBOX), &b"a frame"[..], 0o640),
    ] {
        fs::write(&file, held).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
    }
    drop(View::open(&paths.layout.view_db()).unwrap());
    fs::write(paths.layout.setup_done(), b"").unwrap();
    // Setup's own folders go when it has finished.
    for folder in [paths.layout.bootstrap(), paths.layout.setup()] {
        fs::remove_dir_all(folder).unwrap();
    }

    machine.clear();
    (base, machine)
}

fn type_in(machine: &Machine, lines: &[&str]) {
    machine.state.borrow_mut().typed = lines.iter().map(|l| (*l).to_owned()).collect();
}

fn back_up(machine: &Machine, to: &Path) -> (Result<(), Fail>, String) {
    let stop = AtomicBool::new(false);
    printed(|out| backup::backup(&machine.paths, machine, to, &stop, out))
}

fn restore_from(machine: &Machine, from: &Path, verify: bool) -> (Result<(), Fail>, String) {
    let stop = AtomicBool::new(false);
    printed(|out| restore::restore(&machine.paths, machine, from, verify, &stop, out))
}

fn why(result: Result<(), Fail>) -> String {
    result.unwrap_err().to_string()
}

fn ran(machine: &Machine, command: &str) -> bool {
    machine.ran().iter().any(|r| r == command)
}

#[test]
fn backup() {
    let listening = ports();
    let (base, source) = finished("backup-source", &listening, Mode::Separate);
    let paths = source.paths.clone();
    let file = base.0.join("horizon.backup");

    // A passphrase that is short, or typed two ways, writes nothing and stops nothing.
    type_in(&source, &["short", "short"]);
    assert!(why(back_up(&source, &file).0).contains("at least 12 characters"));
    type_in(&source, &[PASSPHRASE, "correct horse batterz"]);
    assert!(why(back_up(&source, &file).0).contains("not the same"));
    assert!(!file.exists() && !ran(&source, "systemctl stop starwalk-horizon-web.service"));

    // A file that is another user's is not copied, no part of a backup is left, and the units run again.
    let record = paths.layout.registry().join("web-1");
    source.state.borrow_mut().foreign.insert(record.clone());
    type_in(&source, &[PASSPHRASE, PASSPHRASE]);
    assert!(why(back_up(&source, &file).0).contains("is not swh-web's"));
    assert!(!file.exists());
    assert!(
        source
            .state
            .borrow()
            .active
            .contains("starwalk-horizon-web.service")
    );
    source.state.borrow_mut().foreign.clear();

    // A whole file stays when the units do not start again.
    let kept = base.0.join("kept.backup");
    source
        .state
        .borrow_mut()
        .refused
        .insert("starwalk-horizon-web.service".to_owned());
    type_in(&source, &[PASSPHRASE, PASSPHRASE]);
    assert!(why(back_up(&source, &kept).0).contains("written, but Horizon did not start again"));
    source.state.borrow_mut().refused.clear();
    type_in(&source, &[PASSPHRASE]);
    restore_from(&source, &kept, true).0.unwrap();
    source.state.borrow_mut().active.extend(
        ["web.service", "agent.service", "parse.path"].map(|u| format!("starwalk-horizon-{u}")),
    );

    source.clear();
    type_in(&source, &[PASSPHRASE, PASSPHRASE]);
    let (made, said) = back_up(&source, &file);
    made.unwrap();
    assert!(
        said.contains("Backup written") && said.contains("1 server"),
        "{said}"
    );
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(ran(
        &source,
        "systemctl stop starwalk-horizon-web.service starwalk-horizon-agent.service starwalk-horizon-parse.path"
    ));
    assert!(ran(
        &source,
        "systemctl start starwalk-horizon-web.service starwalk-horizon-agent.service starwalk-horizon-parse.path"
    ));
    let bytes = fs::read(&file).unwrap();
    assert!(bytes.starts_with(b"format = starwalk-backup\nversion = 1\nrelease = "));
    // Nothing of the CA keys or the people is in the clear.
    for clear in ["PRIVATE KEY", "admin-ops", "example-org"] {
        assert!(
            !bytes.windows(clear.len()).any(|w| w == clear.as_bytes()),
            "{clear}"
        );
    }
    // Never over a file.
    type_in(&source, &[PASSPHRASE, PASSPHRASE]);
    assert!(why(back_up(&source, &file).0).contains("never writes over a file"));

    // Onto a clean host, whose setup has not finished.
    let (other, clean) = installed("backup-clean");
    let new = clean.paths.clone();
    *clean.issuer.borrow_mut() = Some(Issuer::start(&new));
    type_in(&clean, &["not the passphrase"]);
    assert!(why(restore_from(&clean, &file, false).0).contains("passphrase is wrong"));
    let damaged = other.0.join("damaged");
    let mut changed = bytes.clone();
    let middle = changed.len() / 2;
    changed[middle] ^= 1;
    fs::write(&damaged, &changed).unwrap();
    type_in(&clean, &[PASSPHRASE]);
    assert!(why(restore_from(&clean, &damaged, false).0).contains("damaged"));
    fs::write(&damaged, &bytes[..bytes.len() - 100]).unwrap();
    type_in(&clean, &[PASSPHRASE]);
    assert!(restore_from(&clean, &damaged, false).0.is_err());
    type_in(&clean, &[PASSPHRASE]);
    let (verified, said) = restore_from(&clean, &file, true);
    verified.unwrap();
    assert!(said.contains("is whole and can be restored"), "{said}");
    assert!(!new.layout.config.exists() && !new.layout.setup_done().exists());
    assert!(new.layout.setup().exists(), "setup is left as it was");
    assert!(!staged(&new));

    // A restore that stops half way leaves setup able to start, and the same command finishes it.
    let sealed = new.sealed();
    fs::remove_dir_all(&sealed).unwrap();
    fs::write(&sealed, b"").unwrap();
    type_in(&clean, &[PASSPHRASE]);
    assert!(why(restore_from(&clean, &file, false).0).contains("did not finish"));
    assert!(new.layout.setup().exists() && new.layout.bootstrap().exists());
    assert!(!new.layout.setup_done().exists() && !staged(&new));
    fs::remove_file(&sealed).unwrap();
    fs::create_dir(&sealed).unwrap();
    fs::set_permissions(&sealed, fs::Permissions::from_mode(0o700)).unwrap();

    type_in(&clean, &[PASSPHRASE]);
    let (restored, said) = restore_from(&clean, &file, false);
    restored.unwrap_or_else(|e| panic!("{e}\n{said}"));
    assert!(said.contains("Restored the backup"), "{said}");
    assert!(said.contains("It answers as 10.0.0.5"), "{said}");
    assert!(!staged(&new));
    assert_eq!(
        fs::read(&new.layout.config).unwrap(),
        fs::read(&paths.layout.config).unwrap()
    );
    for (ours, theirs) in [
        (new.layout.access_ca(), paths.layout.access_ca()),
        (new.layout.agent_ca(), paths.layout.agent_ca()),
        (
            new.layout.inbox().join(INBOX),
            paths.layout.inbox().join(INBOX),
        ),
        (
            new.layout.positions().join("web-1"),
            paths.layout.positions().join("web-1"),
        ),
        (
            new.sealed().join("access-ca-key.cred"),
            paths.sealed().join("access-ca-key.cred"),
        ),
        (
            new.sealed().join("agent-ca-key.cred"),
            paths.sealed().join("agent-ca-key.cred"),
        ),
    ] {
        assert_eq!(
            fs::read(&ours).unwrap(),
            fs::read(theirs).unwrap(),
            "{}",
            ours.display()
        );
    }
    assert!(matches!(
        registry::look(&new.layout, "web-1"),
        Lookup::Active(_)
    ));
    assert!(new.layout.setup_done().exists());
    assert!(!new.layout.setup().exists() && !new.layout.bootstrap().exists());
    assert!(
        new.layout.web_identity().exists(),
        "no listener certificate"
    );
    let held = people(&new);
    assert!(held.person("admin-ops").unwrap().is_some());
    assert!(
        held.session(&[2; 32]).unwrap().is_none(),
        "a session is left"
    );
    // What was approved is not sent again.
    assert!(held.proposals(now(), 10).unwrap().is_empty());
    assert_eq!(held.signatures(PROPOSAL).unwrap().len(), 1);
    drop(held);
    let owners = clean.state.borrow().owners.clone();
    let id = |user: &str| clean.state.borrow().users[user];
    assert_eq!(owners[&new.layout.app_db()].0, id("swh-web"));
    assert_eq!(owners[&new.layout.inbox().join(INBOX)].0, id("swh-agent"));
    assert!(ran(&clean, "systemctl stop starwalk-horizon-setup.service"));
    assert!(ran(
        &clean,
        "systemctl disable --now starwalk-horizon-live.path"
    ));

    // Over itself, after a server and a person were removed: both stay removed.
    printed(|out| recover::node_revoke(&paths, &source, "web-1", out))
        .0
        .unwrap();
    people(&paths)
        .set_state("ops-two", State::Revoked, now())
        .unwrap();
    let denied = denylist(&paths);
    assert_eq!(denied.entries.len(), 1);
    let serial = denied.entries[0].serial.clone();
    source.clear();
    type_in(&source, &[PASSPHRASE, "no"]);
    assert!(why(restore_from(&source, &file, false).0).contains("nothing was changed"));
    assert!(!ran(&source, "systemctl stop starwalk-horizon-web.service"));
    type_in(&source, &[PASSPHRASE, "yes"]);
    let (restored, said) = restore_from(&source, &file, false);
    restored.unwrap_or_else(|e| panic!("{e}\n{said}"));
    assert!(said.contains("A snapshot is in"), "{said}");
    assert!(said.contains("unless this host had removed it"), "{said}");
    assert!(matches!(
        registry::look(&paths.layout, "web-1"),
        Lookup::Revoked(_)
    ));
    assert!(denylist(&paths).contains(&serial));
    let held = people(&paths);
    assert_eq!(
        held.person("ops-two").unwrap().unwrap().state,
        State::Revoked
    );
    drop(held);
    let snapshots: Vec<_> = fs::read_dir(&paths.backups).unwrap().flatten().collect();
    assert_eq!(snapshots.len(), 1);
    let snapshot = fs::read(snapshots[0].path()).unwrap();
    assert!(snapshot.starts_with(b"format = starwalk-snapshot\nversion = 1\n"));
}

fn denylist(paths: &Paths) -> Denylist {
    Denylist::parse(&fs::read(paths.layout.denylist()).unwrap()).unwrap()
}

/// Whether a restore left its staging folder.
fn staged(paths: &Paths) -> bool {
    fs::read_dir(&paths.layout.state)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(".restore-"))
}

/// A single machine install is restored onto a new machine: that machine is enrolled as the server, with the
/// first person's key, and the old record is gone.
#[test]
fn a_single_machine_moves() {
    let listening = ports();
    let (base, source) = finished("move-source", &listening, Mode::Single);
    let file = base.0.join("horizon.backup");
    type_in(&source, &[PASSPHRASE, PASSPHRASE]);
    back_up(&source, &file).0.unwrap();

    let (other, new) = installed("move-new");
    let paths = new.paths.clone();
    *new.issuer.borrow_mut() = Some(Issuer::start(&paths));
    let (taken, report) = helper(&paths);
    type_in(&new, &[PASSPHRASE]);
    let (restored, said) = restore_from(&new, &file, false);
    restored.unwrap_or_else(|e| panic!("{e}\n{said}"));
    assert!(
        said.contains("enrolled as this-machine. admin-ops's security key may sign for it."),
        "{said}"
    );
    assert!(said.contains("turn the old one off"), "{said}");
    assert!(
        new.ran()
            .iter()
            .any(|r| r.starts_with("starwalk-node-priv install"))
    );
    assert_eq!(taken.lock().unwrap().len(), 1);
    let Lookup::Active(record) = registry::look(&paths.layout, "this-machine") else {
        panic!("this machine is not recorded");
    };
    assert_eq!(record.report_key, report);

    // A backup of this machine, restored on it, leaves the node as it is.
    let own = other.0.join("own.backup");
    type_in(&new, &[PASSPHRASE, PASSPHRASE]);
    back_up(&new, &own).0.unwrap();
    type_in(&new, &[PASSPHRASE, "yes"]);
    new.clear();
    let (same, said) = restore_from(&new, &own, false);
    same.unwrap_or_else(|e| panic!("{e}\n{said}"));
    assert!(!said.contains("enrolled"), "{said}");
    assert!(
        !new.ran()
            .iter()
            .any(|r| r.starts_with("starwalk-node-priv install"))
    );
    assert_eq!(taken.lock().unwrap().len(), 1);
}

const HERE: &str = env!("CARGO_PKG_VERSION");
/// A release that is newer than this one, whatever this one is called.
const NEWER: &str = "99.0.0";

/// A made up GitHub with releases of these versions, the last the newest, and a `cosign` that knows them.
struct GitHub {
    versions: &'static [&'static str],
    cosign: bool,
}

fn archive_of(version: &str) -> String {
    format!("starwalk-{version}-x86_64.tar.gz")
}

fn sums(version: &str) -> String {
    let line = |name: &str, bytes: &str| {
        let digest: String = sw_sig::sha256(bytes.as_bytes())
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{digest}  {name}\n")
    };
    line(&archive_of(version), &archive_of(version)) + &line("node-install.sh", "installer")
}

impl Tools for GitHub {
    fn fetch(&self, url: &str, into: &Path, _most: u64) -> Result<(), Refusal> {
        let (folder, file) = url.rsplit_once('/').unwrap();
        let version = if folder.ends_with("/releases/latest/download") {
            self.versions.last().copied()
        } else {
            self.versions
                .iter()
                .find(|v| folder.ends_with(&format!("/releases/download/v{v}")))
                .copied()
        };
        let version = version.ok_or_else(|| Refusal(format!("{url} could not be downloaded")))?;
        let bytes = match file {
            "SHA256SUMS" => sums(version),
            "SHA256SUMS.sigstore.json" => "bundle".to_owned(),
            "node-install.sh" => "installer".to_owned(),
            name => name.to_owned(),
        };
        fs::write(into, bytes).unwrap();
        Ok(())
    }

    fn cosign_present(&self) -> bool {
        self.cosign
    }

    fn cosign_verify(&self, _: &Path, _: &str, _: &Path) -> Result<bool, Refusal> {
        Ok(true)
    }
}

fn upgrade_to(
    machine: &Machine,
    github: &GitHub,
    here: &str,
    wanted: Option<&str>,
) -> (Result<(), Fail>, String) {
    let stop = AtomicBool::new(false);
    printed(|out| upgrade::upgrade_from(&machine.paths, machine, github, here, wanted, &stop, out))
}

fn rollback_to(machine: &Machine, here: &str) -> (Result<(), Fail>, String) {
    let stop = AtomicBool::new(false);
    printed(|out| upgrade::rollback_from(&machine.paths, machine, here, &stop, out))
}

fn in_use(paths: &Paths) -> String {
    let current = fs::read_link(paths.opt.join("current")).unwrap();
    current.file_name().unwrap().to_string_lossy().into_owned()
}

fn releases(paths: &Paths) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(paths.opt.join("releases"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn schema(paths: &Paths) -> u8 {
    fs::read(paths.layout.app_db()).unwrap()[63]
}

#[test]
fn upgrade() {
    let listening = ports();
    let (_base, machine) = finished("upgrade", &listening, Mode::Separate);
    let paths = machine.paths.clone();
    *machine.issuer.borrow_mut() = None;
    *machine.issuer.borrow_mut() = Some(Issuer::start(&paths));
    // The units of a running install, which the doctor looks at.
    for unit in [
        "issuer.socket",
        "issuer.service",
        "web.service",
        "agent.service",
        "parse.path",
    ] {
        let unit = format!("starwalk-horizon-{unit}");
        machine.state.borrow_mut().active.insert(unit);
    }
    fs::write(paths.units.join("starwalk-horizon-old.service"), "[Unit]\n").unwrap();
    let github = GitHub {
        versions: &["0.0.9", NEWER],
        cosign: true,
    };

    // Not an older one, not the same, and nothing without a yes.
    let (older, _) = upgrade_to(&machine, &github, HERE, Some("v0.0.9"));
    assert!(why(older).contains("is older than"));
    let (same, said) = upgrade_to(&machine, &github, HERE, Some(HERE));
    same.unwrap();
    assert!(said.contains("is installed already"), "{said}");
    type_in(&machine, &["no"]);
    assert!(why(upgrade_to(&machine, &github, HERE, None).0).contains("nothing was changed"));
    assert!(!ran(
        &machine,
        "systemctl stop starwalk-horizon-web.service"
    ));
    assert!(!paths.opt.join("releases").join(NEWER).exists());
    // Without cosign the signature is not checked, which SW_REQUIRE_SIGNATURE=1 refuses.
    let unsigned = GitHub {
        versions: &[NEWER],
        cosign: false,
    };
    machine
        .state
        .borrow_mut()
        .env
        .insert("SW_REQUIRE_SIGNATURE".to_owned(), "1".to_owned());
    type_in(&machine, &["yes"]);
    assert!(why(upgrade_to(&machine, &unsigned, HERE, None).0).contains("cosign is not installed"));
    machine
        .state
        .borrow_mut()
        .env
        .remove("SW_REQUIRE_SIGNATURE");

    // A release that does not come up: the one before is back, and today's data with it.
    machine.state.borrow_mut().broken.insert(NEWER.to_owned());
    type_in(&machine, &["yes"]);
    let (failed, said) = upgrade_to(&machine, &github, HERE, None);
    assert!(why(failed).contains("runs again"), "{said}");
    assert!(
        said.contains("Putting v") && said.contains("The checksums and the signature match"),
        "{said}"
    );
    assert_eq!(in_use(&paths), HERE);
    assert!(
        machine
            .state
            .borrow()
            .active
            .contains("starwalk-horizon-web.service")
    );
    assert!(!paths.opt.join("releases").join(NEWER).exists());

    // One that changed the database and did not come up: the data of before is back.
    machine.state.borrow_mut().migrates.insert(NEWER.to_owned());
    type_in(&machine, &["yes"]);
    let (failed, said) = upgrade_to(&machine, &github, HERE, Some(NEWER));
    assert!(why(failed).contains("runs again"), "{said}");
    assert_eq!(i64::from(schema(&paths)), PEOPLE_VERSION);
    assert!(people(&paths).person("admin-ops").unwrap().is_some());

    // One whose doctor finds something that was not wrong before.
    machine.state.borrow_mut().broken.clear();
    machine.state.borrow_mut().migrates.clear();
    machine.state.borrow_mut().sick.insert(NEWER.to_owned());
    type_in(&machine, &["yes"]);
    let (failed, said) = upgrade_to(&machine, &github, HERE, None);
    assert!(why(failed).contains("runs again"), "{said}");
    assert!(said.contains("finds what was not wrong before"), "{said}");
    assert_eq!(in_use(&paths), HERE);
    machine.state.borrow_mut().sick.clear();

    // One that works. It is in use, the obsolete unit is gone, and only it and the one before are kept.
    machine.state.borrow_mut().migrates.insert(NEWER.to_owned());
    type_in(&machine, &["yes"]);
    machine.clear();
    let (done, said) = upgrade_to(&machine, &github, HERE, None);
    done.unwrap_or_else(|e| panic!("{e}\n{said}"));
    assert!(said.contains(&format!("Upgraded to v{NEWER}")), "{said}");
    assert_eq!(in_use(&paths), NEWER);
    assert_eq!(releases(&paths), [HERE.to_owned(), NEWER.to_owned()]);
    assert!(!paths.units.join("starwalk-horizon-old.service").exists());
    assert!(!paths.layout.bootstrap().exists() && !paths.layout.setup().exists());
    assert!(fs::read_dir(&paths.opt).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("download-")
    }));
    assert_eq!(i64::from(schema(&paths)), PEOPLE_VERSION + 1);

    // A server is removed, and then the way back: the data of before the upgrade, without that server.
    printed(|out| recover::node_revoke(&paths, &machine, "web-1", out))
        .0
        .unwrap();
    let serial = denylist(&paths).entries[0].serial.clone();
    type_in(&machine, &["yes"]);
    let (back, said) = rollback_to(&machine, NEWER);
    back.unwrap_or_else(|e| panic!("{e}\n{said}"));
    assert!(said.contains("cannot read today's data"), "{said}");
    assert_eq!(in_use(&paths), HERE);
    assert_eq!(i64::from(schema(&paths)), PEOPLE_VERSION);
    assert!(matches!(
        registry::look(&paths.layout, "web-1"),
        Lookup::Revoked(_)
    ));
    assert!(denylist(&paths).contains(&serial));
    assert!(releases(&paths).contains(&NEWER.to_owned()));
    // Nothing is older than the first release here.
    assert!(why(rollback_to(&machine, HERE).0).contains("no earlier release"));

    // Forward again, to a release that reads the same data: the way back keeps today's.
    machine.state.borrow_mut().migrates.clear();
    type_in(&machine, &["yes"]);
    let (done, said) = upgrade_to(&machine, &github, HERE, None);
    done.unwrap_or_else(|e| panic!("{e}\n{said}"));
    people(&paths)
        .add("ops-three", Role::Viewer, State::Active, now())
        .unwrap();
    type_in(&machine, &["yes"]);
    let (back, said) = rollback_to(&machine, NEWER);
    back.unwrap_or_else(|e| panic!("{e}\n{said}"));
    assert!(said.contains("Today's data is kept."), "{said}");
    assert!(people(&paths).person("ops-three").unwrap().is_some());
}

/// What `get.sh` runs, on a host that `finished` set up.
fn install_again(machine: &Machine, release: &Path) -> (Result<(), Fail>, String) {
    printed(|out| install::install(&machine.paths, machine, release, "checked", out))
}

/// Whether the issuer, started again now, holds its keys.
fn issuer_can_issue(machine: &Machine) -> bool {
    machine
        .run(
            "/usr/bin/systemctl",
            &["restart", "starwalk-horizon-issuer.service"],
            None,
        )
        .unwrap();
    machine.issuer.borrow().as_ref().unwrap().inner.ready()
}

/// The `installer_rerun` case of C9 13 after `uninstall`.
#[test]
fn installer_rerun_after_uninstall() {
    let listening = ports();
    let (base, machine) = finished("again", &listening, Mode::Separate);
    let paths = machine.paths.clone();
    let release = base.release();
    // Set up and installed: refused, as before.
    assert_eq!(
        install_again(&machine, &release).0.unwrap_err(),
        Fail::SetUp
    );
    assert!(issuer_can_issue(&machine));

    type_in(&machine, &["yes"]);
    printed(|out| uninstall::uninstall(&paths, &machine, false, false, out))
        .0
        .unwrap();
    // Without the drop-in that uninstall removed, the issuer has nothing to issue with.
    assert!(!issuer_can_issue(&machine));

    // A database of a newer release: nothing is changed.
    for database in [paths.layout.app_db(), paths.layout.view_db()] {
        let held = fs::read(&database).unwrap();
        let mut newer = held.clone();
        newer[60..64].copy_from_slice(&99_u32.to_be_bytes());
        fs::write(&database, newer).unwrap();
        let (refused, said) = install_again(&machine, &release);
        assert!(why(refused).contains("a newer release"), "{said}");
        assert!(!paths.opt.join("current").exists() && !paths.issuer_drop_in().exists());
        fs::write(&database, held).unwrap();
    }

    // A missing key: the same.
    let key = paths.sealed().join("access-ca-key.cred");
    let aside = paths.sealed().join("aside");
    fs::rename(&key, &aside).unwrap();
    let (refused, said) = install_again(&machine, &release);
    assert!(why(refused).contains("a CA key file is missing"), "{said}");
    assert!(!paths.opt.join("current").exists() && !paths.issuer_drop_in().exists());
    fs::rename(&aside, &key).unwrap();

    let (result, said) = install_again(&machine, &release);
    result.unwrap_or_else(|why| panic!("{why}: {said}"));
    assert!(said.contains("Horizon goes back on it"), "{said}");
    assert!(said.contains("Horizon is back"), "{said}");
    assert!(
        said.contains("ok      the CA keys for the issuer"),
        "{said}"
    );
    assert!(!said.contains("setup?code="), "{said}");
    assert!(issuer_can_issue(&machine));
    assert!(fs::symlink_metadata(paths.bin.join("swh")).is_ok());
    assert!(people(&paths).person("admin-ops").unwrap().is_some());
    for unit in [
        "starwalk-horizon-web.service",
        "starwalk-horizon-agent.service",
    ] {
        assert!(machine.state.borrow().active.contains(unit), "{unit}");
    }
    assert_eq!(
        install_again(&machine, &release).0.unwrap_err(),
        Fail::SetUp
    );
}

#[test]
fn uninstall_leaves_data_until_purged() {
    let listening = ports();
    let (_base, machine) = finished("uninstall", &listening, Mode::Separate);
    let paths = machine.paths.clone();
    let remove =
        |dry_run, purge| printed(|out| uninstall::uninstall(&paths, &machine, dry_run, purge, out));
    let unit = paths.units.join("starwalk-horizon-web.service");
    let (listed, said) = remove(true, true);
    listed.unwrap();
    assert!(
        said.contains("users") && said.contains("Nothing was changed"),
        "{said}"
    );
    assert!(unit.exists() && paths.opt.exists() && paths.layout.state.exists());
    type_in(&machine, &["y"]);
    assert!(why(remove(false, false).0).contains("nothing was changed"));
    assert!(unit.exists());

    type_in(&machine, &["yes"]);
    let (removed, said) = remove(false, false);
    removed.unwrap();
    assert!(said.contains("Its data is kept"), "{said}");
    assert!(!unit.exists() && !paths.opt.exists());
    assert!(fs::symlink_metadata(paths.bin.join("swh")).is_err());
    assert!(!paths.issuer_drop_in().exists());
    assert!(paths.layout.config.exists() && paths.layout.app_db().exists());
    assert!(machine.state.borrow().users.contains_key("swh-web"));

    type_in(&machine, &["yes"]);
    remove(false, true).0.unwrap();
    assert!(!paths.layout.state.exists() && !paths.layout.config.exists());
    let state = machine.state.borrow();
    assert!(
        state
            .users
            .keys()
            .chain(state.groups.keys())
            .all(|name| !name.starts_with("swh")),
        "{:?}",
        state.users
    );
}
