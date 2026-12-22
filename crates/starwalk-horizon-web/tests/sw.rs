//! `sw` against the real web process (C8 3.1, 4 and 5.2): the package unlocked once, a sign in with a key that
//! `ssh-keygen` signs for, a proposal listed, shown in full and signed, and the files that `sw` keeps and when
//! they go. The signing is real OpenSSH with a software key, which Horizon takes where its switch is on.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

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
use sw_cli::tty::Tty;
use sw_docs::{Action, Deploy, Icall, Intent, Op};
use sw_horizon::outbox;
use sw_sig::{Namespace, Require, verify};
use sw_store::{NewProposal, Role, State};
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
}

impl Tty for Typist {
    fn passphrase(&mut self, _prompt: &str) -> io::Result<Zeroizing<String>> {
        self.asked += 1;
        Ok(Zeroizing::new(self.passphrase.clone()))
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
