//! `sw` against the real web process (C8 3.1, 4 and 5.2): the package unlocked once, a sign in with a key that
//! `ssh-keygen` signs for, a proposal listed, shown in full and signed, and the files that `sw` keeps and when
//! they go. The signing is real OpenSSH with a software key, which Horizon takes where its switch is on. Then
//! `sw node add`, `pin` and `revoke` with the real issuer, and a server that is pretended.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::VecDeque;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{World, config, now, sha256};
use starwalk_horizon_web::{Clock, Timing};
use sw_cli::Fail;
use sw_cli::commands::{self, Cx, LoginArgs, system_now};
use sw_cli::folder::Folder;
use sw_cli::node::{self, AddArgs, HostKey, Look, Root, Server, Wait};
use sw_cli::release::Release;
use sw_cli::tty::Tty;
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::policy::Star;
use sw_docs::{
    Action, Deploy, Enrol, Icall, Intent, NodeConf, Op, OwnerFile, Policy, Report, SwNode,
};
use sw_horizon::{outbox, registry};
use sw_sig::{Namespace, Require, verify};
use sw_store::{NewProposal, Role, State};
use sw_testkit::TestKey;
use sw_text::{Health, Image, PublicKey};
use zeroize::Zeroizing;

const ID: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";

/// The seconds that the test has moved `sw`'s clock on.
static LATER: AtomicU64 = AtomicU64::new(0);

fn moved() -> u64 {
    system_now() + LATER.load(Ordering::SeqCst)
}

/// A person at a terminal who knows the passphrase and says it, and keeps what `sw` said and showed.
struct Typist {
    passphrase: String,
    asked: usize,
    said: Vec<String>,
    shown: String,
    /// What the person types when asked for a line, in order.
    answers: VecDeque<String>,
}

impl Tty for Typist {
    fn passphrase(&mut self, _prompt: &str) -> io::Result<Zeroizing<String>> {
        self.asked += 1;
        Ok(Zeroizing::new(self.passphrase.clone()))
    }

    fn line(&mut self, prompt: &str) -> io::Result<String> {
        self.said.push(prompt.to_owned());
        Ok(self.answers.pop_front().unwrap_or_default())
    }

    fn say(&mut self, line: &str) {
        self.said.push(line.to_owned());
    }

    fn show(&mut self, text: &str) {
        self.shown.push_str(text);
    }

    fn width(&self) -> usize {
        100
    }
}

fn ssh_keygen() -> PathBuf {
    [
        "/usr/bin/ssh-keygen",
        "/opt/homebrew/opt/openssh/bin/ssh-keygen",
        "/usr/local/bin/ssh-keygen",
    ]
    .map(PathBuf::from)
    .into_iter()
    .find(|p| p.is_file())
    .expect("an ssh-keygen")
}

/// A software key made by OpenSSH: its file, and its public key without the comment.
fn make_key(dir: &Path) -> (String, PublicKey) {
    let file = dir.join("id_ed25519");
    let made = Command::new(ssh_keygen())
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
        .arg(&file)
        .status()
        .unwrap();
    assert!(made.success());
    let line = std::fs::read_to_string(file.with_extension("pub")).unwrap();
    let mut words = line.split_ascii_whitespace();
    let key = PublicKey::parse(&format!(
        "{} {}",
        words.next().unwrap(),
        words.next().unwrap()
    ))
    .unwrap();
    (file.to_str().unwrap().to_owned(), key)
}

/// A person's package and its passphrase, from the real issuer, and the person recorded with a role.
fn package_for(world: &World, name: &str, role: Role) -> (Vec<u8>, String) {
    let reply = world.root(
        starwalk_horizon_issuer::Door::Root,
        starwalk_horizon_issuer::Who::Root,
        Op::IssuePerson,
        &Icall {
            name: Some(name.to_owned()),
            ..Icall::default()
        },
    );
    let passphrase = reply
        .call
        .passphrase
        .as_ref()
        .unwrap()
        .expose_str()
        .unwrap()
        .to_owned();
    let opened = sw_pkcs12::read(&reply.parts[0], &passphrase).unwrap();
    let mut people = world.people();
    people.add(name, role, State::Active, now()).unwrap();
    people
        .record(
            reply.call.serial.as_ref().unwrap(),
            &sha256(&opened.leaf_cert),
            name,
            None,
            now(),
        )
        .unwrap();
    (reply.parts[0].clone(), passphrase)
}

fn intent(id: &str, lasts: u64) -> Vec<u8> {
    let created = now();
    Intent {
        id: id.to_owned(),
        node: "app-1".to_owned(),
        app: "shop".to_owned(),
        environment: "production".to_owned(),
        generation: 3,
        created,
        expires: created + lasts,
        proposer: "admin-dev".to_owned(),
        action: Action::Deploy(Deploy {
            image: Image {
                registry: "registry.example.com".to_owned(),
                path: "shop".to_owned(),
                digest: [7; 32],
            },
            port: 8080,
            health: Health::Http("/healthz".to_owned()),
            health_wait: None,
            memory_mb: Some(256),
            cpu_millis: None,
        }),
        reason: "Ship the fix".to_owned(),
    }
    .to_bytes()
    .unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The sign in, the proposals, the approval, the logout and the end of a session, in one run.
#[test]
fn sw_signs_in_lists_shows_and_signs() {
    let world = World::new("sw");
    let (package, passphrase) = package_for(&world, "admin-ops", Role::Admin);
    let work = std::env::temp_dir().join(format!("sw-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    let (key_file, key) = make_key(&work);
    world
        .people()
        .add_key("admin-ops", &key.to_string(), now())
        .unwrap();
    let mut cfg = config();
    cfg.software_keys = true;
    let web = world.web_with(Timing::default(), Clock::default(), cfg);
    let package_path = work.join("starwalk-access-admin-ops.p12");
    std::fs::write(&package_path, &package).unwrap();
    let folder = Folder::open(work.join("config").join("starwalk")).unwrap();
    let mut typist = Typist {
        passphrase: passphrase.clone(),
        asked: 0,
        said: Vec::new(),
        shown: String::new(),
        answers: VecDeque::new(),
    };
    let horizon = format!("127.0.0.1:{}", web.address().port());
    let args = LoginArgs {
        horizon: Some(horizon),
        package: Some(package_path.clone()),
        key: Some(key_file.clone()),
    };

    // A wrong passphrase keeps nothing.
    let mut wrong = Typist {
        passphrase: "not-the-five-words-of-it".to_owned(),
        asked: 0,
        said: Vec::new(),
        shown: String::new(),
        answers: VecDeque::new(),
    };
    let refused = commands::login(&mut make_with(&folder, &mut wrong), &args);
    assert!(
        matches!(&refused, Err(Fail::Failed(why)) if why.contains("not the passphrase")),
        "{refused:?}"
    );
    for file in ["sw.conf", "package.p12", "identity.pem", "session"] {
        assert!(
            !folder.path().join(file).exists(),
            "{file} was kept after a wrong passphrase"
        );
    }

    // The sign in: the passphrase once, a touch of the key (a software key needs none), and then the files.
    let live = commands::login(&mut make_with(&folder, &mut typist), &args);
    assert!(live.is_ok(), "{live:?} {:?}", typist.said);
    assert_eq!(typist.asked, 1);
    for file in ["sw.conf", "package.p12", "identity.pem", "session"] {
        assert_eq!(mode(&folder.path().join(file)), 0o600, "{file}");
    }
    let conf = std::fs::read_to_string(folder.path().join("sw.conf")).unwrap();
    assert!(conf.contains("person = admin-ops"), "{conf}");
    let pem = std::fs::read_to_string(folder.path().join("identity.pem")).unwrap();
    assert_eq!(pem.matches("-----BEGIN").count(), 3);
    assert!(pem.contains(&["BEGIN ", "PRIVATE KEY"].concat()));
    assert!(
        typist
            .said
            .iter()
            .any(|l| l.starts_with("Signed in as admin-ops")),
        "{:?}",
        typist.said
    );

    // The next commands use the session and ask for nothing.
    commands::proposals(&mut make_with(&folder, &mut typist)).unwrap();
    assert!(
        typist.shown.contains("No proposals are waiting."),
        "{}",
        typist.shown
    );
    assert_eq!(typist.asked, 1);
    typist.shown.clear();
    let bytes = intent(ID, 3000);
    world
        .people()
        .add_proposal(&NewProposal {
            id: ID,
            node: "app-1",
            app: "shop",
            environment: "production",
            action: "deploy",
            proposer: "admin-dev",
            created: now(),
            expires: now() + 3000,
            intent: &bytes,
            digest: &sha256(&bytes),
            generation: 3,
        })
        .unwrap();
    commands::proposals(&mut make_with(&folder, &mut typist)).unwrap();
    assert!(
        typist.shown.contains("7k2f9qxm")
            && typist.shown.contains("shop")
            && typist.shown.contains("app-1, production"),
        "{}",
        typist.shown
    );
    typist.shown.clear();

    // A reference that names nothing, and one that is not a reference.
    let missing = commands::approve(&mut make_with(&folder, &mut typist), "0aaaaaaa", None);
    assert!(
        matches!(&missing, Err(Fail::Failed(why)) if why.contains("No proposal that waits")),
        "{missing:?}"
    );
    let not_one = commands::approve(&mut make_with(&folder, &mut typist), "SHOP", None);
    assert!(matches!(not_one, Err(Fail::Refused(_))));

    // The approval: the intent in full, then the key signs, and Horizon holds the signature.
    commands::approve(&mut make_with(&folder, &mut typist), "7k2f9qxm", None).unwrap();
    for words in [
        "Proposal 7k2f9qxm: deploy shop to app-1 (production)",
        "Request digest",
        &format!(
            "sha256:{}",
            sha256(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
        "format = starwalk-intent",
        "image = registry.example.com/shop@sha256:",
        "health = http:/healthz",
        "reason = Ship the fix",
        "has not reported how many signers it asks for",
        "Signed so far: nobody.",
        "Touch your key to sign as admin-ops",
    ] {
        assert!(typist.shown.contains(words), "{words}\n{}", typist.shown);
    }
    assert!(
        typist
            .said
            .iter()
            .any(|l| l.starts_with("Signed. Horizon holds 1 signature")),
        "{:?}",
        typist.said
    );
    let held = world.people().signatures(ID).unwrap();
    assert_eq!(held.len(), 1);
    // The signature is the key's, over the intent's exact bytes, in the namespace of an approval.
    let verified = verify(
        &held[0].signature,
        &bytes,
        Namespace::Intent,
        &[key.blob()],
        Require::Any,
    )
    .unwrap();
    assert_eq!(verified.index, 0);
    // And the file that goes to the server holds the intent and that signature.
    let names = outbox::list(&world.layout, "app-1").unwrap();
    assert_eq!(names.len(), 1);
    let frame = outbox::read(&world.layout, "app-1", &names[0])
        .unwrap()
        .unwrap();
    assert_eq!(
        (frame.parts[1].clone(), frame.parts[2].clone()),
        (bytes.clone(), held[0].signature.clone())
    );
    assert_eq!(typist.asked, 1, "no passphrase for the approval");

    // The same key again.
    typist.shown.clear();
    let again = commands::approve(&mut make_with(&folder, &mut typist), "7k2f9qxm", None);
    assert!(
        matches!(&again, Err(Fail::Failed(why)) if why.contains("signed this proposal already")),
        "{again:?}"
    );
    assert!(
        typist.shown.contains("Signed so far: SHA256:"),
        "{}",
        typist.shown
    );

    // Logout takes the unlocked key away and keeps the package. The next command signs in again.
    commands::logout(&mut make_with(&folder, &mut typist)).unwrap();
    assert!(
        !folder.path().join("identity.pem").exists() && !folder.path().join("session").exists()
    );
    assert!(folder.path().join("package.p12").exists() && folder.path().join("sw.conf").exists());
    commands::proposals(&mut make_with(&folder, &mut typist)).unwrap();
    assert_eq!(typist.asked, 2, "signed in again, with the passphrase");

    // An hour on, the session has ended and takes the unlocked key with it.
    LATER.fetch_add(3601, Ordering::SeqCst);
    commands::proposals(&mut make_with(&folder, &mut typist)).unwrap();
    assert_eq!(typist.asked, 3);
    LATER.store(0, Ordering::SeqCst);

    // The files of someone else's making are not taken: a pem that others can read.
    std::fs::set_permissions(
        folder.path().join("identity.pem"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let loose = commands::proposals(&mut make_with(&folder, &mut typist));
    assert!(
        matches!(&loose, Err(Fail::Refused(why)) if why.contains("chmod 600")),
        "{loose:?}"
    );
    drop(web);
    let _ = std::fs::remove_dir_all(work);
}

fn make_with<'a>(folder: &Folder, typist: &'a mut Typist) -> Cx<'a> {
    Cx {
        folder: folder.clone(),
        tty: typist,
        now: moved,
        keygen: Some(ssh_keygen()),
    }
}

/// A server that is pretended: it makes its keys as the helper does, keeps what `sw` sends to end the
/// enrolment, and then reports to Horizon as its agent would.
struct Pretend<'a> {
    world: &'a World,
    /// Its TLS key and report key are the test keys of `seed` and the one after it.
    seed: u8,
    installed: bool,
    calls: Vec<String>,
    node: String,
    finished: Vec<Vec<u8>>,
    /// What the server has in /etc/starwalk-node.
    policy: Option<Vec<u8>>,
    owner: bool,
}

/// The host key of every pretended server.
fn host_key() -> String {
    format!("SHA256:{}", "a".repeat(43))
}

impl<'a> Pretend<'a> {
    fn new(world: &'a World, seed: u8, installed: bool) -> Pretend<'a> {
        Pretend {
            world,
            seed,
            installed,
            calls: Vec::new(),
            node: String::new(),
            finished: Vec::new(),
            policy: None,
            owner: false,
        }
    }

    fn report_key(&self) -> PublicKey {
        TestKey::new(self.seed + 1).unwrap().software().unwrap()
    }
}

impl Server for Pretend<'_> {
    fn host_key(&mut self) -> Result<HostKey, Fail> {
        self.calls.push("host_key".to_owned());
        Ok(HostKey {
            kind: "ED25519".to_owned(),
            fingerprint: host_key(),
        })
    }

    fn look(&mut self) -> Result<Look, Fail> {
        self.calls.push("look".to_owned());
        Ok(Look {
            arch: "aarch64".to_owned(),
            system: "Debian 13, rootless Podman 5.4, systemd 257".to_owned(),
            root: Some(Root::Sudo),
            installed: self.installed,
            horizon: false,
            policy: self.policy.clone(),
            owner: self.owner,
        })
    }

    fn begin(
        &mut self,
        _root: Root,
        release: Option<&Release>,
        node: &str,
        replace: bool,
    ) -> Result<Vec<u8>, Fail> {
        let release = release.map_or("-", |r| r.name.as_str());
        self.calls.push(format!("begin {node} {replace} {release}"));
        node.clone_into(&mut self.node);
        let tls = TestKey::new(self.seed).unwrap();
        let mut proof = Enrol {
            node: node.to_owned(),
            public_key: tls.software().unwrap(),
            report_key: self.report_key(),
            time: now(),
        }
        .to_bytes()
        .unwrap();
        let signature = tls.sign_software(Namespace::Csr, &proof).unwrap();
        proof.extend(signature);
        Ok(proof)
    }

    fn finish(&mut self, _root: Root, frame: &[u8]) -> Result<(), Fail> {
        self.calls.push("finish".to_owned());
        let frame = sw_frame::parse(frame, &sw_frame::ROOT_DOOR).unwrap();
        assert_eq!(frame.ftype, Verb::EnrolFinish.type_byte());
        self.finished = frame.parts;
        // As the helper does: the policy is written, and an owner file only when one is sent.
        self.policy = self.finished.last().cloned();
        self.owner |= Hcall::parse(&self.finished[0]).unwrap().owner == Some(true);
        // The agent connects, and its first report reaches Horizon.
        let report = Report {
            node: self.node.clone(),
            epoch: u32::from(self.seed),
            seq: 1,
            time: now(),
            rseq: 0,
            rdigest: [0; 32],
            agent_version: (0, 1, 0),
            policy_version: 1,
            policy_digest: [0; 32],
            policy_source: "local".to_owned(),
            state: "ok".to_owned(),
            clock_synced: true,
            cert_expires: now() + 90 * 86_400,
            uptime: 10,
            os: "Debian GNU/Linux 13".to_owned(),
            kernel: "6.12".to_owned(),
            arch: "aarch64".to_owned(),
            runtime: "podman 5.4.2".to_owned(),
            cpu_percent: 1,
            memory_percent: 2,
            disk_percent: 3,
            apps: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        let signature = TestKey::new(self.seed + 1)
            .unwrap()
            .sign_software(Namespace::Report, &report)
            .unwrap();
        sw_store::View::open(&self.world.layout.view_db())
            .unwrap()
            .put_report(
                &self.node,
                u32::from(self.seed),
                1,
                now(),
                &report,
                &signature,
            )
            .unwrap();
        Ok(())
    }
}

/// A release folder of made up files, as `cargo xtask package` lays one out.
fn release_folder(work: &Path) -> PathBuf {
    let folder = work.join("release");
    std::fs::create_dir_all(&folder).unwrap();
    let mut sums = String::new();
    for (name, bytes) in [
        ("starwalk-0.1.0-aarch64.tar.gz", b"an archive".as_slice()),
        ("node-install.sh", b"an installer"),
    ] {
        std::fs::write(folder.join(name), bytes).unwrap();
        let digest: String = sha256(bytes).iter().map(|b| format!("{b:02x}")).collect();
        sums.push_str(&format!("{digest}  {name}\n"));
    }
    std::fs::write(folder.join("SHA256SUMS"), sums).unwrap();
    folder
}

/// The pin that `sw` keeps of a node.
fn pin_of(folder: &Folder, node: &str) -> Option<SwNode> {
    let bytes = folder.sub("nodes").unwrap().read(node, 512).unwrap()?;
    Some(SwNode::parse(&bytes).unwrap())
}

#[test]
fn sw_adds_pins_and_revokes_a_server() {
    let mut world = World::new("sw-node");
    world.serve_issuer();
    let (package, passphrase) = package_for(&world, "admin-ops", Role::Admin);
    let work = std::env::temp_dir().join(format!("sw-node-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    let (key_file, key) = make_key(&work);
    world
        .people()
        .add_key("admin-ops", &key.to_string(), now())
        .unwrap();
    let mut cfg = config();
    cfg.software_keys = true;
    let web = world.web_with(Timing::default(), Clock::default(), cfg);
    let package_path = work.join("starwalk-access-admin-ops.p12");
    std::fs::write(&package_path, &package).unwrap();
    // A security key's public half, as ssh-keygen leaves it beside the key.
    let hardware = TestKey::new(60).unwrap().hardware().unwrap();
    let hardware_file = work.join("id_ed25519_sk.pub");
    std::fs::write(&hardware_file, format!("{hardware} admin-ops@laptop\n")).unwrap();
    let release = release_folder(&work);
    let folder = Folder::open(work.join("config").join("starwalk")).unwrap();
    let mut typist = Typist {
        passphrase,
        asked: 0,
        said: Vec::new(),
        shown: String::new(),
        answers: VecDeque::new(),
    };
    let cx = |typist: &'_ mut Typist, run: &mut dyn FnMut(&mut Cx<'_>)| {
        run(&mut Cx {
            folder: folder.clone(),
            tty: typist,
            now: system_now,
            keygen: Some(ssh_keygen()),
        });
    };
    cx(&mut typist, &mut |cx| {
        commands::login(
            cx,
            &LoginArgs {
                horizon: Some(format!("127.0.0.1:{}", web.address().port())),
                package: Some(package_path.clone()),
                key: Some(key_file.clone()),
            },
        )
        .map(|_| ())
        .unwrap();
    });
    let wait = Wait {
        every: std::time::Duration::from_millis(50),
        most: std::time::Duration::from_secs(5),
    };
    let add = |typist: &mut Typist, server: &mut Pretend<'_>, args: &AddArgs| {
        let mut result = Ok(());
        cx(typist, &mut |cx| {
            result = node::add_on(cx, server, args, wait);
        });
        result
    };
    let mut args = AddArgs {
        destination: "you@10.0.0.33".to_owned(),
        node: "web-1".to_owned(),
        release: Some(release.clone()),
        key: Some(hardware_file.display().to_string()),
        ..AddArgs::default()
    };

    // A host key that is not confirmed, or not the one expected: nothing is sent.
    let mut server = Pretend::new(&world, 70, false);
    typist.answers.push_back("no".to_owned());
    let said_no = add(&mut typist, &mut server, &args);
    assert!(matches!(said_no, Err(Fail::Ended(_))), "{said_no:?}");
    args.fingerprint = Some("b".repeat(43));
    let other = add(&mut typist, &mut server, &args);
    assert!(
        matches!(&other, Err(Fail::Refused(why)) if why.contains("not the one you gave")),
        "{other:?}"
    );
    assert_eq!(server.calls, ["host_key", "host_key"]);
    assert!(matches!(
        registry::look(&world.layout, "web-1"),
        registry::Lookup::Missing
    ));
    args.fingerprint = None;

    // Confirmed, with a security key: it is the only signer, and the owner key.
    typist.said.clear();
    typist.answers.push_back("yes".to_owned());
    let mut server = Pretend::new(&world, 70, false);
    add(&mut typist, &mut server, &args).unwrap();
    assert_eq!(
        server.calls,
        [
            "host_key",
            "look",
            "begin web-1 false starwalk-0.1.0-aarch64",
            "finish"
        ]
    );
    let [call, conf, certificate, root, owner, policy] = server.finished.as_slice() else {
        panic!("{} parts", server.finished.len());
    };
    assert_eq!(Hcall::parse(call).unwrap().owner, Some(true));
    let conf = NodeConf::parse(conf).unwrap();
    assert_eq!(
        (conf.node.as_str(), conf.horizon.as_str()),
        ("web-1", "127.0.0.1")
    );
    assert!(certificate.starts_with(b"-----BEGIN CERTIFICATE-----\n"));
    assert_eq!(*root, std::fs::read(world.layout.agent_ca()).unwrap());
    assert_eq!(
        OwnerFile::parse(owner).unwrap().keys,
        std::slice::from_ref(&hardware)
    );
    let policy = Policy::parse(policy).unwrap();
    assert_eq!(policy, Policy::first("web-1", "admin-ops", Some(&hardware)));
    let pin = pin_of(&folder, "web-1").expect("pinned");
    assert_eq!(pin.report_key, server.report_key());
    let registry::Lookup::Active(record) = registry::look(&world.layout, "web-1") else {
        panic!("not enrolled");
    };
    assert_eq!(record.report_key, server.report_key());
    for line in [
        "[1/6]  Connecting over SSH       you@10.0.0.33",
        "[2/6]  Checking the server       Debian 13, rootless Podman 5.4, systemd 257",
        "[3/6]  Installing the agent      unprivileged, with its root helper",
        "[4/6]  Writing the first policy  your signing key is the only signer",
        "[5/6]  Enrolling                 its certificate is installed",
        "[6/6]  Waiting for web-1         it connects out to Horizon",
    ] {
        assert!(
            typist.said.iter().any(|l| l == line),
            "{line}\n{:#?}",
            typist.said
        );
    }
    assert!(
        typist
            .said
            .iter()
            .any(|l| l.starts_with("web-1 is enrolled."))
    );

    // The name is taken: sw stops before it connects.
    let mut server = Pretend::new(&world, 80, true);
    let taken = add(&mut typist, &mut server, &args);
    assert!(
        matches!(&taken, Err(Fail::Refused(why)) if why.contains("--replace")),
        "{taken:?}"
    );
    assert!(server.calls.is_empty());

    // Added again: the server keeps the policy that root has hardened, and its owner file, and the pin changes.
    let mut hardened = Policy::first("web-1", "admin-ops", Some(&hardware));
    hardened.policy_version = 4;
    hardened.environments[0].signers = 2;
    server.policy = Some(hardened.to_bytes().unwrap());
    server.owner = true;
    typist.said.clear();
    args.replace = true;
    args.release = None;
    args.key = None;
    args.fingerprint = Some(host_key());
    add(&mut typist, &mut server, &args).unwrap();
    assert_eq!(
        server.calls,
        ["host_key", "look", "begin web-1 true -", "finish"]
    );
    let [call, _, _, _, policy] = server.finished.as_slice() else {
        panic!("{} parts", server.finished.len());
    };
    assert_eq!(Hcall::parse(call).unwrap().owner, Some(false));
    assert_eq!(*policy, hardened.to_bytes().unwrap());
    assert_eq!(
        pin_of(&folder, "web-1").unwrap().report_key,
        server.report_key()
    );
    for words in [
        "[4/6]  Keeping its policy        version 4, as it is",
        "replaces the report key",
        "Its policy does not list your signing key.",
    ] {
        assert!(
            typist.said.iter().any(|l| l.contains(words)),
            "{words}\n{:#?}",
            typist.said
        );
    }

    // An owner key that is named replaces the owner file, and the policy still stays.
    args.owner_key = Some(hardware_file.display().to_string());
    add(&mut typist, &mut server, &args).unwrap();
    let [call, _, _, _, owner, policy] = server.finished.as_slice() else {
        panic!("{} parts", server.finished.len());
    };
    assert_eq!(Hcall::parse(call).unwrap().owner, Some(true));
    assert_eq!(
        OwnerFile::parse(owner).unwrap().keys,
        std::slice::from_ref(&hardware)
    );
    assert_eq!(*policy, hardened.to_bytes().unwrap());
    args.owner_key = None;

    // A policy that does not read, or is for another server, stops sw before anything changes.
    let mut elsewhere = hardened.clone();
    elsewhere.applies_to = Star::Only(vec!["web-2".to_owned()]);
    for (held, words) in [
        (b"format = starwalk-policy\n".to_vec(), "does not read"),
        (elsewhere.to_bytes().unwrap(), "is not for web-1"),
    ] {
        server.policy = Some(held);
        server.calls.clear();
        let stopped = add(&mut typist, &mut server, &args);
        assert!(
            matches!(&stopped, Err(Fail::Refused(why)) if why.contains(words) && why.contains("Nothing was changed")),
            "{stopped:?}"
        );
        assert_eq!(server.calls, ["host_key", "look"]);
    }
    server.policy = Some(hardened.to_bytes().unwrap());

    // A server with no policy and no owner file gets the first one. The software key that signs in is no
    // signer and no owner.
    let mut server = Pretend::new(&world, 80, true);
    typist.said.clear();
    add(&mut typist, &mut server, &args).unwrap();
    let [call, _, _, _, policy] = server.finished.as_slice() else {
        panic!("{} parts", server.finished.len());
    };
    assert_eq!(Hcall::parse(call).unwrap().owner, Some(false));
    assert!(Policy::parse(policy).unwrap().signers.is_empty());
    assert!(
        typist
            .said
            .iter()
            .any(|l| l
                .contains("Nobody can sign for it yet: your signing key is not a security key.")),
        "{:#?}",
        typist.said
    );

    // Another Admin, who has no pin yet, compares the key and pins it.
    std::fs::remove_file(folder.path().join("nodes").join("web-1")).unwrap();
    let pin = |typist: &mut Typist| {
        let mut result = Ok(());
        cx(typist, &mut |cx| result = node::pin(cx, "web-1"));
        result
    };
    typist.answers.push_back("no".to_owned());
    assert!(matches!(pin(&mut typist), Err(Fail::Ended(_))));
    assert!(pin_of(&folder, "web-1").is_none());
    typist.said.clear();
    typist.answers.push_back("yes".to_owned());
    pin(&mut typist).unwrap();
    assert_eq!(
        pin_of(&folder, "web-1").unwrap().report_key,
        server.report_key()
    );
    assert!(
        typist
            .said
            .iter()
            .any(|l| l.contains("starwalk-node-priv key | ssh-keygen -lf -")),
        "{:?}",
        typist.said
    );
    pin(&mut typist).unwrap();
    assert!(typist.said.iter().any(|l| l.contains("is pinned already")));

    // Cut off, once its name is typed.
    let revoke = |typist: &mut Typist, node: &str| {
        let mut result = Ok(());
        cx(typist, &mut |cx| result = node::revoke(cx, node));
        result
    };
    typist.answers.push_back("web-2".to_owned());
    assert!(matches!(revoke(&mut typist, "web-1"), Err(Fail::Ended(_))));
    assert!(matches!(
        registry::look(&world.layout, "web-1"),
        registry::Lookup::Active(_)
    ));
    typist.answers.push_back("web-1".to_owned());
    revoke(&mut typist, "web-1").unwrap();
    assert!(matches!(
        registry::look(&world.layout, "web-1"),
        registry::Lookup::Revoked(_)
    ));
    typist.answers.push_back("edge-1".to_owned());
    let none = revoke(&mut typist, "edge-1");
    assert!(
        matches!(&none, Err(Fail::Failed(why)) if why.contains("no server named edge-1")),
        "{none:?}"
    );
    drop(web);
    let _ = std::fs::remove_dir_all(work);
}
