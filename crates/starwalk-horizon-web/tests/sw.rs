//! `sw` against the real web process (C8 3.1, 4 and 5.2): the package unlocked once, a sign in with a key that
//! `ssh-keygen` signs for, a proposal listed, shown in full and signed, and the files that `sw` keeps and when
//! they go. The signing is real OpenSSH with a software key, which Horizon takes where its switch is on. Then
//! `sw node add`, `update`, `pin` and `revoke` with the real issuer, and a server that is pretended.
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

use common::{Wanted, World, answer_click, answer_logs_2, answer_read, config, now, sha256};
use starwalk_horizon_web::{Clock, Timing};
use sw_cli::Fail;
use sw_cli::click::{self, Order};
use sw_cli::commands::{self, Cx, LoginArgs, system_now};
use sw_cli::folder::Folder;
use sw_cli::journal::LogsArgs;
use sw_cli::node::{self, AddArgs, HostKey, Look, Root, Server, Wait};
use sw_cli::release::Release;
use sw_cli::tty::Tty;
use sw_cli::update::{self, UpdateArgs};
use sw_cli::{bundle, journal};
use sw_docs::hcall::Direction;
use sw_docs::policy::Star;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::Policy;
use sw_docs::v2::wire::Read;
use sw_docs::v2::{self, Action as Press};
use sw_docs::{
    Enrol, Icall, NodeConf, Op, OwnerFile, Receipt, ReceiptKind, ReceiptSignature, Report,
    ReportApp, SessionDoc, SwNode,
};
use sw_horizon::{outbox, registry};
use sw_release::Version;
use sw_sig::{Namespace, Require, verify};
use sw_store::{Role, State};
use sw_testkit::TestKey;
use sw_text::{Image, PublicKey};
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

    fn alarm(&mut self, line: &str) {
        self.said.push(format!("RED {line}"));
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

fn wanted(id: &str, lasts: u64) -> Wanted<'_> {
    Wanted {
        id,
        node: "app-1",
        app: "shop",
        environment: "production",
        generation: 3,
        created: now(),
        lasts,
        proposer: "admin-dev",
        reason: "Ship the fix",
        image: "registry.example.com/shop",
        file: None,
    }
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
    let bytes = wanted(ID, 3000).hold(&world);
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
        "image = registry.example.com/shop\n",
        "health = tcp 8080",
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

    // An hour on, the session has ended. The key signs again, and the passphrase is not asked for.
    let token = std::fs::read(folder.path().join("session")).unwrap();
    LATER.fetch_add(3601, Ordering::SeqCst);
    commands::proposals(&mut make_with(&folder, &mut typist)).unwrap();
    assert_eq!(typist.asked, 2, "the passphrase once, until sw logout");
    let next = std::fs::read(folder.path().join("session")).unwrap();
    assert_ne!(next, token, "a new session");
    LATER.store(0, Ordering::SeqCst);

    // A session that Horizon no longer takes is forgotten, and the next command signs in with the key alone.
    let mut gone = SessionDoc::parse(&next).unwrap();
    gone.token = ID.to_owned();
    gone.expires = now() + 600;
    std::fs::write(folder.path().join("session"), gone.to_bytes().unwrap()).unwrap();
    let ended = commands::proposals(&mut make_with(&folder, &mut typist));
    assert!(
        matches!(&ended, Err(Fail::Failed(why)) if why.contains("no longer takes your sign in")),
        "{ended:?}"
    );
    assert!(!folder.path().join("session").exists());
    commands::proposals(&mut make_with(&folder, &mut typist)).unwrap();
    assert_eq!(typist.asked, 2);
    // A session that an earlier `sw` wrote is no session, and no reason to stop.
    let held = std::fs::read_to_string(folder.path().join("session")).unwrap();
    let old = held.replace("version = 2", "version = 1");
    assert_ne!(held, old);
    std::fs::write(folder.path().join("session"), old).unwrap();
    commands::proposals(&mut make_with(&folder, &mut typist)).unwrap();
    assert_eq!(typist.asked, 2, "the key alone signs in again");
    let held = std::fs::read(folder.path().join("session")).unwrap();
    assert!(SessionDoc::parse(&held).is_ok());
    // A package that is given is opened with its passphrase, also while signed in.
    commands::login(&mut make_with(&folder, &mut typist), &args).unwrap();
    assert_eq!(typist.asked, 3);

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

/// Several that came in one list: `sw` shows all of them and signs the list once. When one of them waits no more, the
/// other is signed alone. What Horizon changed on the way is not signed.
#[test]
fn sw_approves_a_list_and_nothing_that_was_changed() {
    let world = World::new("sw-list");
    let (package, passphrase) = package_for(&world, "admin-ops", Role::Admin);
    let work = std::env::temp_dir().join(format!("sw-list-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    let (key_file, key) = make_key(&work);
    let line = key.to_string();
    world.people().add_key("admin-ops", &line, now()).unwrap();
    let mut cfg = config();
    cfg.software_keys = true;
    let web = world.web_with(Timing::default(), Clock::default(), cfg);
    let package_path = work.join("starwalk-access-admin-ops.p12");
    std::fs::write(&package_path, &package).unwrap();
    let folder = Folder::open(work.join("config").join("starwalk")).unwrap();
    let mut typist = Typist {
        passphrase,
        asked: 0,
        said: Vec::new(),
        shown: String::new(),
        answers: VecDeque::new(),
    };
    let args = LoginArgs {
        horizon: Some(format!("127.0.0.1:{}", web.address().port())),
        package: Some(package_path),
        key: Some(key_file),
    };
    commands::login(&mut make_with(&folder, &mut typist), &args).unwrap();

    // Two lists of two, as somebody sent them. The ids start with the digit of the list.
    let send = |ids: [&str; 2], blog_made: u64| {
        let shop = Wanted {
            file: Some(b"greeting = hello"),
            ..wanted(ids[0], 3000)
        };
        let blog = Wanted {
            app: "blog",
            created: blog_made,
            ..wanted(ids[1], 2000)
        };
        let texts = [shop.text(), blog.text()];
        let digests = [sha256(&texts[0]), sha256(&texts[1])];
        let list = v2::approval::List {
            approvals: digests.into_iter().collect(),
        };
        let list = list.to_bytes().unwrap();
        let first = sw_store::NewProposal {
            id: ids[0],
            node: "app-1",
            app: Some("shop"),
            docker: None,
            environment: Some("production"),
            action: "deploy",
            proposer: "admin-dev",
            created: shop.created,
            expires: shop.created + shop.lasts,
            intent: &texts[0],
            digest: &digests[0],
            generation: 3,
            files: shop.file,
        };
        let second = sw_store::NewProposal {
            id: ids[1],
            app: Some("blog"),
            created: blog.created,
            expires: blog.created + blog.lasts,
            intent: &texts[1],
            digest: &digests[1],
            files: None,
            ..first
        };
        let beside = sw_store::Beside {
            list: Some((&sha256(&list), &list)),
            ..sw_store::Beside::default()
        };
        let both = [first, second];
        world.people().add_proposals(&both, &beside, now()).unwrap();
        (texts, list)
    };
    let first = ["1aaaaaaaaaaaaaaaaaaaaaaaaa", "1bbbbbbbbbbbbbbbbbbbbbbbbb"];
    let second = ["2aaaaaaaaaaaaaaaaaaaaaaaaa", "2bbbbbbbbbbbbbbbbbbbbbbbbb"];
    let (texts, list) = send(first, now());

    commands::approve(&mut make_with(&folder, &mut typist), "1aaaaaaa", None).unwrap();
    for words in [
        "One signature is for all 2 of these.",
        "Proposal 1aaaaaaa: deploy shop to app-1 (production)",
        "Proposal 1bbbbbbb: deploy blog to app-1 (production)",
        "format = starwalk-list",
        // The soonest to end.
        "Expires in 33 minutes.",
    ] {
        assert!(typist.shown.contains(words), "{words}\n{}", typist.shown);
    }
    assert!(
        typist
            .said
            .iter()
            .any(|l| l == "It counts for 1bbbbbbb as well."),
        "{:?}",
        typist.said
    );
    for (id, text) in first.iter().zip(&texts) {
        let held = world.people().signatures(id).unwrap();
        assert_eq!(held.len(), 1, "{id}");
        assert!(held[0].over_list);
        let keys = [key.blob()];
        let over = |message: &[u8], namespace| {
            verify(&held[0].signature, message, namespace, &keys, Require::Any)
        };
        assert!(over(&list, Namespace::List).is_ok());
        assert!(over(text, Namespace::Intent).is_err());
    }

    // One of the second list has ended. The other is still good by itself.
    let (texts, _) = send(second, now() - 2000);
    typist.shown.clear();
    commands::approve(&mut make_with(&folder, &mut typist), "2aaaaaaa", None).unwrap();
    assert!(!typist.shown.contains("One signature is for all"));
    assert!(
        typist
            .said
            .iter()
            .any(|l| l.contains("You sign this one alone")),
        "{:?}",
        typist.said
    );
    let held = world.people().signatures(second[0]).unwrap();
    assert!(!held[0].over_list);
    let keys = [key.blob()];
    // The server gets this one without the list, because no signature is over it.
    let names = outbox::list(&world.layout, "app-1").unwrap();
    let name = names.iter().find(|name| name.id == second[0]).unwrap();
    let frame = outbox::read(&world.layout, "app-1", name).unwrap().unwrap();
    let header = v2::wire::Work::parse(&frame.parts[0]).unwrap();
    assert_eq!((header.parts.list, header.parts.signatures), (None, 1));
    assert_eq!(
        frame.parts.len(),
        4,
        "the header, the approval, its file, one signature"
    );
    let signature = &held[0].signature;
    assert!(verify(signature, &texts[0], Namespace::Intent, &keys, Require::Any).is_ok());

    // Horizon's list says one thing and the approval another. Nothing is shown and nothing is signed.
    type Lie = fn(&mut sw_store::NewProposal<'_>);
    let lies: [(&str, Lie); 9] = [
        ("another id", |it| it.id = "3zaaaaaaaaaaaaaaaaaaaaaaaa"),
        ("another app", |it| it.app = Some("blog")),
        ("another server", |it| it.node = "web-1"),
        ("another environment", |it| it.environment = Some("staging")),
        ("another action", |it| it.action = "remove"),
        ("another person", |it| it.proposer = "admin-ops"),
        ("another end", |it| it.expires += 60),
        ("another digest", |it| it.digest = &[5; 32]),
        ("a file that it does not name", |it| it.files = Some(b"x")),
    ];
    for (n, (what, lie)) in lies.into_iter().enumerate() {
        let id = format!("3{n}aaaaaaaaaaaaaaaaaaaaaaaa");
        let honest = wanted(&id, 3000);
        let text = honest.text();
        let digest = sha256(&text);
        let mut row = sw_store::NewProposal {
            id: &id,
            node: "app-1",
            app: Some("shop"),
            docker: None,
            environment: Some("production"),
            action: "deploy",
            proposer: "admin-dev",
            created: honest.created,
            expires: honest.created + honest.lasts,
            intent: &text,
            digest: &digest,
            generation: 3,
            files: None,
        };
        lie(&mut row);
        world
            .people()
            .add_proposals(&[row], &sw_store::Beside::default(), now())
            .unwrap();
        typist.shown.clear();
        let short = &row.id[..8];
        let refused = commands::approve(&mut make_with(&folder, &mut typist), short, None);
        assert!(
            matches!(&refused, Err(Fail::Refused(why)) if why.contains("Do not sign it")),
            "{what}: {refused:?}"
        );
        assert_eq!(typist.shown, "", "{what}");
        assert!(world.people().signatures(row.id).unwrap().is_empty());
    }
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
    /// The version of its software.
    version: Option<Version>,
    calls: Vec<String>,
    node: String,
    finished: Vec<Vec<u8>>,
    /// What the server has in /etc/starwalk-node.
    policy: Option<Vec<u8>>,
    owner: bool,
    horizon: bool,
    /// What its agent sends to Horizon while and after root installs an update.
    after: Option<&'a (dyn Fn() + Sync)>,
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
            version: installed.then(|| Version::parse(env!("CARGO_PKG_VERSION")).unwrap()),
            calls: Vec::new(),
            node: String::new(),
            finished: Vec::new(),
            policy: None,
            owner: false,
            horizon: false,
            after: None,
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
            node: Some(self.node.clone()).filter(|node| !node.is_empty()),
            installed: self.installed,
            version: self.version.clone(),
            horizon: self.horizon,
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

    fn update(&mut self, _root: Root, release: &Release) -> Result<(), Fail> {
        self.calls.push(format!("update {}", release.name));
        if let Some(after) = self.after {
            after();
        }
        Ok(())
    }

    fn swn(&mut self, _root: Root, words: &[&str]) -> Result<String, Fail> {
        self.calls.push(format!("swn {}", words.join(" ")));
        Ok("photos is stopped.\n".to_owned())
    }

    fn finish(&mut self, _root: Root, frame: &[u8]) -> Result<(), Fail> {
        self.calls.push("finish".to_owned());
        let frame = sw_frame::parse(frame, &sw_frame::v2::ROOT_DOOR).unwrap();
        assert_eq!(frame.ftype, Verb::EnrolFinish.type_byte());
        self.finished = frame.parts;
        // As the helper does: the policy is written, and an owner file only when one is sent.
        self.policy = self.finished.last().cloned();
        self.owner |= owner_comes(&self.finished[0]) == Some(true);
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
            max_validity: Some(3600),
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
            .put_report(&sw_store::ReportRow {
                node: &self.node,
                epoch: u32::from(self.seed),
                seq: 1,
                received: now(),
                document: &report,
                signature: &signature,
                readings: &[],
            })
            .unwrap();
        Ok(())
    }
}

/// Whether an owner file comes with the end of an enrolment, as its call says.
fn owner_comes(call: &[u8]) -> Option<bool> {
    let call = Hcall::parse(call, Verb::EnrolFinish, Direction::Request);
    call.unwrap().owner
}

/// No network and no `cosign`: nothing in these tests downloads.
struct Offline;

impl sw_release::Tools for Offline {
    fn fetch(&self, url: &str, _: &Path, _: u64) -> Result<(), sw_release::Refusal> {
        panic!("{url} was asked for");
    }

    fn cosign_present(&self) -> bool {
        false
    }

    fn cosign_verify(&self, _: &Path, _: &str, _: &Path) -> Result<bool, sw_release::Refusal> {
        Ok(false)
    }
}

/// A release folder of made up files, as `cargo xtask package` lays one out.
fn release_folder(work: &Path) -> PathBuf {
    release_of(work, "0.1.0")
}

/// The same of another version.
fn release_of(work: &Path, version: &str) -> PathBuf {
    let folder = work.join(format!("release-{version}"));
    std::fs::create_dir_all(&folder).unwrap();
    let mut sums = String::new();
    let archive = format!("starwalk-{version}-aarch64.tar.gz");
    for (name, bytes) in [
        (archive.as_str(), b"an archive".as_slice()),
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
            result = node::add_on(cx, server, &Offline, args, wait);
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
    assert_eq!(owner_comes(call), Some(true));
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
    assert_eq!(owner_comes(call), Some(false));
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
    assert_eq!(owner_comes(call), Some(true));
    assert_eq!(
        OwnerFile::parse(owner).unwrap().keys,
        std::slice::from_ref(&hardware)
    );
    assert_eq!(*policy, hardened.to_bytes().unwrap());
    args.owner_key = None;

    // A policy of 0.1.0. A no keeps it byte for byte. A yes writes the new form with the daily clicks, and keeps the
    // people, the limits and how many have to sign.
    let old = include_bytes!("../../../docs/contracts/examples/policy");
    let mut old = sw_docs::Policy::parse(old).unwrap();
    old.applies_to = Star::Only(vec!["web-1".to_owned()]);
    let before = old.to_bytes().unwrap();
    for (answer, clicks) in [("no", false), ("yes", true)] {
        server.policy = Some(before.clone());
        typist.said.clear();
        typist.answers.push_back(answer.to_owned());
        add(&mut typist, &mut server, &args).unwrap();
        let sent = server.finished.last().unwrap();
        let questions = typist
            .said
            .iter()
            .filter(|l| l.contains("Allow the daily clicks here, as on a new server?"));
        assert_eq!(questions.count(), 1);
        if !clicks {
            assert_eq!(*sent, before);
            continue;
        }
        let was = Policy::read(&before).unwrap();
        let now = Policy::parse(sent).unwrap();
        assert_eq!(now.policy_version, was.policy_version + 1);
        assert_eq!(
            (&now.signers, &now.registries, now.max_validity),
            (&was.signers, &was.registries, was.max_validity)
        );
        assert_eq!(now.memory_mb_per_app, was.memory_mb_per_app);
        for (now, was) in now.environments.iter().zip(&was.environments) {
            assert_eq!(
                (&now.name, now.signers, now.verify_required),
                (&was.name, was.signers, was.verify_required)
            );
            assert!(was.clicks.is_empty() && now.clicks.len() == 6, "{now:?}");
        }
        assert!(now.environments.iter().any(|e| e.signers > 1));
        assert!(
            typist
                .said
                .iter()
                .any(|l| l.contains("Changing its policy") && l.contains("with the daily clicks")),
            "{:#?}",
            typist.said
        );
    }

    // Older software, or one that does not say its version, is replaced, and the policy stays. Newer software stays,
    // and nothing begins.
    let here = server.version.clone();
    server.policy = Some(hardened.to_bytes().unwrap());
    args.release = Some(release.clone());
    for older in [Version::parse("0.1.0"), None] {
        server.version = older;
        server.calls.clear();
        typist.said.clear();
        add(&mut typist, &mut server, &args).unwrap();
        assert_eq!(
            server.calls,
            [
                "host_key",
                "look",
                "begin web-1 true starwalk-0.1.0-aarch64",
                "finish"
            ]
        );
        assert_eq!(
            *server.finished.last().unwrap(),
            hardened.to_bytes().unwrap()
        );
        let line = "[3/6]  Updating the agent        its rules and its apps stay";
        assert!(
            typist.said.iter().any(|l| l == line),
            "{line}\n{:#?}",
            typist.said
        );
    }
    server.version = Version::parse("99.0.0");
    server.calls.clear();
    let newer = add(&mut typist, &mut server, &args);
    assert!(
        matches!(&newer, Err(Fail::Refused(why)) if why.contains("newer software than this sw")),
        "{newer:?}"
    );
    assert_eq!(server.calls, ["host_key", "look"]);
    server.version = here;
    args.release = None;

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
    assert_eq!(owner_comes(call), Some(false));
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

/// What an updated server writes when somebody stopped an app.
fn click_receipt_of(key: &TestKey, epoch: u32, rseq: u32, prev: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let bytes = include_bytes!("../../../docs/contracts/examples/wire/receipt-click");
    let mut receipt = v2::receipt::Receipt::parse(bytes).unwrap();
    receipt.node = "web-1".to_owned();
    (receipt.epoch, receipt.rseq, receipt.prev) = (epoch, rseq, prev);
    receipt.time = now();
    receipt.action = Some(Press::Stop);
    receipt.by = Some("admin-ops".to_owned());
    (receipt.copy, receipt.undo_until) = (None, None);
    let bytes = receipt.to_bytes().unwrap();
    let signature = key.sign_software(Namespace::Report, &bytes).unwrap();
    (bytes, signature)
}

/// What a pretended server writes and signs: receipts in a chain, and reports that name the newest one. Its
/// report key is the one `Pretend` enrolled with.
struct Signs<'a> {
    world: &'a World,
    key: TestKey,
}

impl Signs<'_> {
    /// Stores receipt `rseq` of `epoch`, signed with `key`, and gives the digest that the next one names.
    fn receipt(&self, key: &TestKey, epoch: u32, rseq: u32, prev: [u8; 32]) -> [u8; 32] {
        let (document, signature) = receipt_of(key, epoch, rseq, prev);
        self.store(epoch, rseq, &document, &signature);
        sha256(&document)
    }

    fn store(&self, epoch: u32, rseq: u32, document: &[u8], signature: &[u8]) {
        sw_store::View::open(&self.world.layout.view_db())
            .unwrap()
            .put_receipt(&sw_store::ReceiptRow {
                node: "web-1",
                epoch,
                rseq,
                received: now(),
                kind: "intent",
                reference: Some(ID),
                app: Some("shop"),
                item: &[0; 32],
                document,
                signature,
            })
            .unwrap();
    }

    /// Stores a report that names receipt `rseq` with this digest. It was signed `age` seconds ago.
    fn report(&self, epoch: u32, seq: u32, rseq: u32, rdigest: [u8; 32], age: u64) {
        let at = now() - age;
        let report = Report {
            node: "web-1".to_owned(),
            epoch,
            seq,
            time: at,
            rseq,
            rdigest,
            agent_version: (0, 1, 0),
            policy_version: 1,
            policy_digest: [0; 32],
            policy_source: "local".to_owned(),
            max_validity: Some(3600),
            state: "ok".to_owned(),
            clock_synced: true,
            cert_expires: at + 90 * 86_400,
            uptime: 10,
            os: "Debian GNU/Linux 13".to_owned(),
            kernel: "6.12".to_owned(),
            arch: "aarch64".to_owned(),
            runtime: "podman 5.4.2".to_owned(),
            cpu_percent: 1,
            memory_percent: 2,
            disk_percent: 3,
            apps: vec![ReportApp {
                name: "shop".to_owned(),
                environment: "production".to_owned(),
                generation: 1,
                image: Image {
                    registry: "registry.example.com".to_owned(),
                    path: "shop".to_owned(),
                    digest: [7; 32],
                },
                state: "running".to_owned(),
                since: at,
                restarts: 0,
                port: Some(20000),
            }],
        }
        .to_bytes()
        .unwrap();
        self.put(&self.key, epoch, seq, &report);
    }

    /// The same from an updated server.
    fn report_2(&self, epoch: u32, seq: u32, rseq: u32, rdigest: [u8; 32]) {
        let bytes = include_bytes!("../../../tests/vectors/report-2/valid-report.in");
        let mut report = v2::report::Report::parse(bytes).unwrap();
        report.node = "web-1".to_owned();
        (report.epoch, report.seq, report.time) = (epoch, seq, now());
        (report.rseq, report.rdigest) = (rseq, rdigest);
        self.put(&self.key, epoch, seq, &report.to_bytes().unwrap());
    }

    fn put(&self, key: &TestKey, epoch: u32, seq: u32, report: &[u8]) {
        let signature = key.sign_software(Namespace::Report, report).unwrap();
        sw_store::View::open(&self.world.layout.view_db())
            .unwrap()
            .put_report(&sw_store::ReportRow {
                node: "web-1",
                epoch,
                seq,
                received: now(),
                document: report,
                signature: &signature,
                readings: &[],
            })
            .unwrap();
    }
}

type Act<'a> = &'a mut dyn FnMut(&mut Cx<'_>) -> Result<(), Fail>;

/// `sw start`, `stop`, `restart` and `lock` through Horizon, and the same over SSH.
fn clicks(
    world: &World,
    server: &mut Pretend<'_>,
    typist: &mut Typist,
    run: &dyn Fn(&mut Typist, Act<'_>) -> Result<(), Fail>,
) {
    let order = |verb, what: &str| Order::new(verb, what).unwrap();
    let mut press = |verb, what: &str, code: Option<&'static str>| {
        let order = order(verb, what);
        std::thread::scope(|scope| {
            let node = scope.spawn(|| answer_click(&world.layout, "web-1", code));
            let result = run(typist, &mut |cx| click::click(cx, &order));
            let click = node.join().unwrap();
            assert_eq!((click.verb, click.by.as_str()), (verb, "admin-ops"));
            (result, typist.said.join("\n"))
        })
    };
    for (verb, what, says) in [
        (Press::Stop, "web-1/photos", "web-1 is stopping photos."),
        (Press::Start, "web-1/photos", "web-1 is starting photos."),
        (
            Press::Restart,
            "web-1/photos",
            "web-1 is restarting photos.",
        ),
        (Press::Lock, "web-1", "web-1 is locked."),
    ] {
        let (result, said) = press(verb, what, None);
        result.unwrap();
        assert!(said.contains(says), "{said}");
    }
    for (verb, code, says) in [
        (
            Press::Stop,
            "nothing_to_do",
            "photos is stopped, or it is starting",
        ),
        (Press::Restart, "locked", "sw unlock web-1 --ssh"),
        (Press::Start, "unknown_app", "no app photos on web-1"),
    ] {
        let (result, _) = press(verb, "web-1/photos", Some(code));
        assert!(
            matches!(&result, Err(Fail::Failed(why)) if why.contains(says)),
            "{result:?}"
        );
    }
    // No click ends a lock, and none is sent.
    let unlock = order(Press::Unlock, "web-1");
    let refused = run(typist, &mut |cx| click::click(cx, &unlock));
    assert!(
        matches!(&refused, Err(Fail::Refused(why)) if why.contains("--ssh")),
        "{refused:?}"
    );

    // Over SSH: only after a yes to the host key, and only on the server with that name.
    let mut over = |order: &Order, answers: &[&str], server: &mut Pretend<'_>| {
        server.calls.clear();
        typist.answers = answers.iter().map(|a| (*a).to_owned()).collect();
        let result = run(typist, &mut |cx| click::on(cx, order, server));
        (result, server.calls.join(", "), typist.said.join("\n"))
    };
    let stop = order(Press::Stop, "web-1/photos");
    let (result, calls, said) = over(&stop, &["yes"], server);
    result.unwrap();
    assert_eq!(calls, "host_key, look, swn stop photos");
    assert!(said.contains("photos is stopped."), "{said}");
    let (result, calls, _) = over(&unlock, &["yes"], server);
    result.unwrap();
    assert_eq!(calls, "host_key, look, swn unlock");
    let (result, calls, _) = over(&stop, &["no"], server);
    assert!(matches!(result, Err(Fail::Ended(_))), "{result:?}");
    assert_eq!(calls, "host_key");
    let (result, calls, _) = over(&order(Press::Stop, "web-2/photos"), &["yes"], server);
    assert!(
        matches!(&result, Err(Fail::Refused(why)) if why.contains("is not web-2")),
        "{result:?}"
    );
    assert_eq!(calls, "host_key, look");
    // Damaged rules do not keep an app running that somebody wants to stop.
    let policy = server.policy.replace(b"damaged".to_vec());
    let (result, calls, _) = over(&stop, &["yes", "yes"], server);
    result.unwrap();
    assert_eq!(calls, "host_key, look, swn stop photos");
    let (result, _, _) = over(&stop, &["yes", "no"], server);
    assert!(matches!(result, Err(Fail::Ended(_))), "{result:?}");
    server.policy = policy;
}

type Shown = (Result<(), Fail>, String, String);
type Change<'a> = &'a (dyn Fn(&mut Read, &mut Vec<u8>) + Sync);

/// `sw logs` of a server that has been updated: times, containers, a search and the way back.
fn updated_logs(world: &World, signs: &Signs<'_>, logs: &mut dyn FnMut(&LogsArgs) -> Shown) {
    let report =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/report-2/valid-report.in");
    signs.put(&signs.key, 90, 1, &std::fs::read(report).unwrap());
    // One line a second, the last one a minute ago.
    let last = now() - 60;
    let file: String = (0..30)
        .map(|n| {
            let time = sw_journal::lines::utc((last - 29 + n, 5));
            let what = if n % 3 == 0 { "an ERROR" } else { "fine" };
            format!("{time} stdout F {what} {n} \u{1b}[0m\n")
        })
        .collect();
    let mut ask = |args: &LogsArgs, change: Change<'_>| {
        std::thread::sleep(std::time::Duration::from_millis(2100));
        std::thread::scope(|scope| {
            let node = scope.spawn(|| {
                answer_logs_2(&world.layout, "web-1", &signs.key, &file, change);
            });
            let shown = logs(args);
            node.join().unwrap();
            shown
        })
    };
    let args = LogsArgs {
        container: Some("server".to_owned()),
        lines: Some(4),
        find: Some("error".to_owned()),
        ..LogsArgs::default()
    };
    let honest = |_: &mut Read, _: &mut Vec<u8>| {};
    let (result, said, shown) = ask(&args, &honest);
    result.unwrap();
    let line = |n: u64| {
        let time = sw_journal::lines::utc((last - 29 + n, 5));
        format!("{time} server an ERROR {n} ?[0m\n")
    };
    assert_eq!(shown, [line(18), line(21), line(24), line(27)].concat());
    assert!(said.contains("web-1, photos: 4 lines"), "{said}");

    // What it says to type next leads to the lines before.
    let age = said.rsplit("--before ").next().unwrap();
    let older = LogsArgs {
        before: Some(journal::age(age).unwrap()),
        lines: Some(100),
        ..args.clone()
    };
    let (result, said, shown) = ask(&older, &honest);
    result.unwrap();
    let before = [0, 3, 6, 9, 12, 15, 18].map(line).concat();
    assert!(shown.starts_with(&before), "{shown}");
    assert!(!said.contains("--before"), "{said}");

    // The lines of the try that failed go alone.
    let failed = LogsArgs {
        failed: true,
        ..LogsArgs::default()
    };
    assert!(ask(&failed, &honest).0.is_ok());

    // True lines of the server that are no answer to this question, and lines that it did not sign.
    let other = |read: &mut Read, _: &mut Vec<u8>| read.lines.find = None;
    let changed = |_: &mut Read, body: &mut Vec<u8>| {
        if let Some(byte) = body.iter_mut().rev().nth(1) {
            *byte = b'x';
        }
    };
    let cases: [(Change<'_>, &str); 2] = [
        (&other, "an answer to another question"),
        (&changed, "is not what web-1 signed"),
    ];
    for (change, expected) in cases {
        let (result, _, shown) = ask(&args, change);
        assert!(
            matches!(&result, Err(Fail::Failed(why)) if why.contains(expected)),
            "{result:?}"
        );
        assert_eq!(shown, "");
    }

    // What Horizon or sw refuses by itself.
    let none = LogsArgs {
        container: Some("cache".to_owned()),
        ..LogsArgs::default()
    };
    let both = LogsArgs {
        failed: true,
        find: Some("x".to_owned()),
        ..LogsArgs::default()
    };
    let turned = LogsArgs {
        since: Some(60),
        before: Some(3600),
        ..LogsArgs::default()
    };
    for (args, expected) in [
        (none, "has a container cache"),
        (both, "goes with --container only"),
        (turned, "further back than --before"),
    ] {
        let result = logs(&args).0;
        assert!(
            matches!(&result, Err(Fail::Failed(why) | Fail::Usage(why)) if why.contains(expected)),
            "{result:?}"
        );
    }
}

fn receipt_of(key: &TestKey, epoch: u32, rseq: u32, prev: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let document = Receipt {
        node: "web-1".to_owned(),
        epoch,
        rseq,
        prev,
        time: now(),
        kind: ReceiptKind::Intent,
        digest: [7; 32],
        reference: Some(ID.to_owned()),
        result: "applied".to_owned(),
        code: "ok".to_owned(),
        policy_version: 1,
        app: Some("shop".to_owned()),
        generation: Some(rseq),
        signatures: vec![ReceiptSignature {
            key: Some([3; 32]),
            person: Some("admin-ops".to_owned()),
            flags: Some(5),
            counter: Some(1),
            result: "counted".to_owned(),
        }],
    }
    .to_bytes()
    .unwrap();
    let signature = key.sign_software(Namespace::Report, &document).unwrap();
    (document, signature)
}

/// `sw receipts`, `sw logs` and `sw bundle submit` against the real web process, with a server that is
/// pretended.
/// Horizon, and an Admin who has signed in to it with `sw`.
struct Desk {
    web: starwalk_horizon_web::Handle,
    world: World,
    work: PathBuf,
    folder: Folder,
}

impl Desk {
    fn new(name: &str) -> (Desk, Typist) {
        let mut world = World::new(name);
        world.serve_issuer();
        let (package, passphrase) = package_for(&world, "admin-ops", Role::Admin);
        let work = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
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
            passphrase,
            asked: 0,
            said: Vec::new(),
            shown: String::new(),
            answers: VecDeque::new(),
        };
        let desk = Desk {
            web,
            world,
            work,
            folder,
        };
        let login = LoginArgs {
            horizon: Some(format!("127.0.0.1:{}", desk.web.address().port())),
            package: Some(package_path),
            key: Some(key_file),
        };
        desk.run(&mut typist, &mut |cx| {
            commands::login(cx, &login).map(|_| ())
        })
        .unwrap();
        (desk, typist)
    }

    /// One command of `sw`. What it said is kept for the test, without what the one before it said.
    fn run(&self, typist: &mut Typist, act: Act<'_>) -> Result<(), Fail> {
        typist.said.clear();
        typist.shown.clear();
        act(&mut Cx {
            folder: self.folder.clone(),
            tty: typist,
            now: system_now,
            keygen: Some(ssh_keygen()),
        })
    }

    /// Adds web-1, a server that is pretended. Its report key is the test key 71.
    fn add<'a>(&'a self, typist: &mut Typist, wait: Wait) -> Pretend<'a> {
        let args = AddArgs {
            destination: "you@10.0.0.33".to_owned(),
            node: "web-1".to_owned(),
            release: Some(release_folder(&self.work)),
            ..AddArgs::default()
        };
        let mut server = Pretend::new(&self.world, 70, false);
        typist.answers.push_back("yes".to_owned());
        self.run(typist, &mut |cx| {
            node::add_on(cx, &mut server, &Offline, &args, wait)
        })
        .unwrap();
        server.installed = true;
        server
    }
}

#[test]
fn sw_checks_receipts_and_logs_and_submits_bundles() {
    let (desk, mut typist) = Desk::new("sw-journal");
    let (world, work, folder) = (&desk.world, &desk.work, &desk.folder);
    let run = |typist: &mut Typist, act: Act<'_>| desk.run(typist, act);
    let soon = Wait {
        every: std::time::Duration::from_millis(20),
        most: std::time::Duration::from_millis(300),
    };
    let receipts = |typist: &mut Typist, all: bool| {
        run(typist, &mut |cx| journal::receipts(cx, "web-1", all, soon))
    };
    // Nothing is shown of a server that is not pinned.
    let unpinned = receipts(&mut typist, false);
    assert!(
        matches!(&unpinned, Err(Fail::Refused(why)) if why.contains("sw node pin web-1")),
        "{unpinned:?}"
    );

    let mut server = desk.add(&mut typist, soon);
    let signs = Signs {
        world,
        key: TestKey::new(71).unwrap(),
    };
    let other = TestKey::new(99).unwrap();
    let pin = || pin_of(folder, "web-1").unwrap();

    // No receipt yet. The same report a second time says nothing new, and no newer one comes.
    receipts(&mut typist, false).unwrap();
    assert_eq!(typist.shown, "web-1: ok\n");
    assert!(typist.said.iter().any(|l| l == "No new receipts."));
    assert_eq!(
        (pin().epoch, pin().rseq, pin().seq),
        (Some(70), None, Some(1))
    );
    let again = receipts(&mut typist, false);
    assert!(
        matches!(&again, Err(Fail::Failed(why)) if why == "web-1: stale"),
        "{again:?}"
    );
    assert!(
        typist
            .said
            .iter()
            .any(|l| l.starts_with("Waiting for the next report"))
    );

    // Two receipts, shown once.
    let first = signs.receipt(&signs.key, 70, 1, [0; 32]);
    let second = signs.receipt(&signs.key, 70, 2, first);
    signs.report(70, 2, 2, second, 0);
    receipts(&mut typist, false).unwrap();
    let lines: Vec<&str> = typist.shown.lines().collect();
    assert_eq!(lines.len(), 3, "{}", typist.shown);
    assert!(
        lines[0].starts_with("    1  ")
            && lines[0]
                .ends_with("applied  shop generation 1 intent 7k2f9qxm, signed by admin-ops"),
        "{}",
        lines[0]
    );
    assert!(lines[1].starts_with("    2  "));
    assert_eq!(lines[2], "web-1: ok");
    assert_eq!((pin().rseq, pin().rdigest), (Some(2), Some(second)));
    signs.report(70, 3, 2, second, 0);
    receipts(&mut typist, false).unwrap();
    assert_eq!(typist.shown, "web-1: ok\n");
    signs.report(70, 4, 2, second, 0);
    receipts(&mut typist, true).unwrap();
    assert_eq!(typist.shown.lines().count(), 3);

    // Receipt 3 is held back: the report names receipt 4, and the chain breaks. The place does not move.
    let (third, third_signature) = receipt_of(&signs.key, 70, 3, second);
    let fourth = signs.receipt(&signs.key, 70, 4, sha256(&third));
    signs.report(70, 5, 4, fourth, 0);
    let gap = receipts(&mut typist, false);
    assert!(
        matches!(&gap, Err(Fail::Failed(why)) if why == "web-1: gap"),
        "{gap:?}"
    );
    assert_eq!(pin().rseq, Some(2));
    signs.store(70, 3, &third, &third_signature);
    signs.report(70, 6, 4, fourth, 0);
    receipts(&mut typist, false).unwrap();
    assert_eq!(typist.shown.lines().count(), 3);
    assert_eq!(pin().rseq, Some(4));

    // A report that was signed long ago.
    signs.report(70, 7, 4, fourth, 700);
    let old = receipts(&mut typist, false);
    assert!(
        matches!(&old, Err(Fail::Failed(why)) if why == "web-1: stale"),
        "{old:?}"
    );

    // A bundle that was sent and that the server does not run yet: `behind`.
    let owner = TestKey::new(60).unwrap();
    let mut policy = Policy::first("web-1", "admin-ops", Some(&owner.hardware().unwrap()));
    policy.policy_version = 9;
    let policy = policy.to_bytes().unwrap();
    let policy_file = work.join("policy");
    std::fs::write(&policy_file, &policy).unwrap();
    let good = work.join("policy.sig");
    std::fs::write(
        &good,
        owner
            .sign_hardware(Namespace::Policy, &policy, 1, 1)
            .unwrap(),
    )
    .unwrap();
    let wrong = work.join("wrong.sig");
    std::fs::write(
        &wrong,
        owner
            .sign_hardware(Namespace::Policy, b"another", 1, 1)
            .unwrap(),
    )
    .unwrap();
    let submit = |typist: &mut Typist, file: &Path, signature: &Path| {
        run(typist, &mut |cx| {
            bundle::submit(cx, file, &[signature.to_path_buf()])
        })
    };
    let refused = submit(&mut typist, &policy_file, &wrong);
    assert!(
        matches!(&refused, Err(Fail::Refused(why)) if why.contains("not a signature of this policy")),
        "{refused:?}"
    );
    let not_one = submit(&mut typist, &wrong, &good);
    assert!(
        matches!(&not_one, Err(Fail::Refused(why)) if why.contains("cannot be used as a policy: line 1")),
        "{not_one:?}"
    );
    assert_eq!(pin().bundle, None);
    submit(&mut typist, &policy_file, &good).unwrap();
    assert_eq!(pin().bundle, Some(9));
    assert_eq!(outbox::list(&world.layout, "web-1").unwrap().len(), 1);
    signs.report(70, 8, 4, fourth, 0);
    let behind = receipts(&mut typist, false);
    assert!(
        matches!(&behind, Err(Fail::Failed(why)) if why == "web-1: behind"),
        "{behind:?}"
    );
    let mut told = pin();
    told.bundle = None;
    std::fs::write(
        folder.path().join("nodes").join("web-1"),
        told.to_bytes().unwrap(),
    )
    .unwrap();

    // A new journal is taken only when the server's name is typed.
    let start = signs.receipt(&signs.key, 80, 1, [0; 32]);
    signs.report(80, 1, 1, start, 0);
    typist.answers.push_back("no".to_owned());
    let refused = receipts(&mut typist, false);
    assert!(
        matches!(&refused, Err(Fail::Failed(why)) if why == "web-1: restart"),
        "{refused:?}"
    );
    assert_eq!((pin().epoch, pin().rseq), (Some(70), Some(4)));
    typist.answers.push_back("web-1".to_owned());
    receipts(&mut typist, false).unwrap();
    assert_eq!(typist.shown.lines().count(), 2);
    assert_eq!((pin().epoch, pin().rseq), (Some(80), Some(1)));

    // The logs: shown only when they are what the pinned key signed.
    let logs = |typist: &mut Typist| {
        run(typist, &mut |cx| {
            let args = LogsArgs {
                lines: Some(10),
                since: Some(900),
                ..LogsArgs::default()
            };
            journal::logs(cx, "web-1", "shop", &args)
        })
    };
    signs.report(80, 2, 1, start, 0);
    let lines = b"GET /healthz 200\n\x1b[2Jcleared\n";
    for (key, sent, age, expected) in [
        (&signs.key, lines.as_slice(), 0, ""),
        (&other, lines.as_slice(), 0, "not signed by the key"),
        (
            &signs.key,
            b"other lines\n".as_slice(),
            0,
            "is not what web-1 signed",
        ),
        (&signs.key, lines.as_slice(), 700, "stale"),
    ] {
        let layout = world.layout.clone();
        let result = std::thread::scope(|scope| {
            let answer = scope.spawn(|| answer_read(&layout, "web-1", key, lines, sent, age));
            let result = logs(&mut typist);
            answer.join().unwrap();
            result
        });
        if expected.is_empty() {
            result.unwrap();
            assert_eq!(typist.shown, "GET /healthz 200\n?[2Jcleared\n");
            assert!(
                typist
                    .said
                    .iter()
                    .any(|l| l.starts_with("web-1, shop: 2 lines")),
                "{:?}",
                typist.said
            );
        } else {
            assert!(
                matches!(&result, Err(Fail::Failed(why)) if why.contains(expected)),
                "{expected}: {result:?}"
            );
            assert_eq!(typist.shown, "", "{expected}");
        }
    }
    let unknown = run(&mut typist, &mut |cx| {
        journal::logs(cx, "web-1", "nothing", &LogsArgs::default())
    });
    assert!(
        matches!(&unknown, Err(Fail::Failed(why)) if why.contains("no server web-1 with an app nothing")),
        "{unknown:?}"
    );

    // A server with 0.1.0 cannot search, and nothing is shown in its place.
    let search = LogsArgs {
        find: Some("GET".to_owned()),
        ..LogsArgs::default()
    };
    let older = run(&mut typist, &mut |cx| {
        journal::logs(cx, "web-1", "shop", &search)
    });
    assert!(
        matches!(&older, Err(Fail::Failed(why)) if why.contains("web-1 has older software")),
        "{older:?}"
    );

    let order = Order::new(Press::Stop, "web-1/shop").unwrap();
    let older = run(&mut typist, &mut |cx| click::click(cx, &order));
    assert!(
        matches!(&older, Err(Fail::Failed(why)) if why.contains("takes no clicks")),
        "{older:?}"
    );

    // The server is updated and goes on in the same journal. A receipt of a click, held back at first.
    let (stopped, signature) = click_receipt_of(&signs.key, 80, 2, start);
    let second = sha256(&stopped);
    signs.report_2(80, 3, 2, second);
    let gap = receipts(&mut typist, false);
    assert!(
        matches!(&gap, Err(Fail::Failed(why)) if why == "web-1: gap"),
        "{gap:?}"
    );
    signs.store(80, 2, &stopped, &signature);
    signs.report_2(80, 4, 2, second);
    receipts(&mut typist, false).unwrap();
    let lines: Vec<&str> = typist.shown.lines().collect();
    assert_eq!(lines.len(), 2, "{}", typist.shown);
    assert!(
        lines[0].starts_with("    2  ")
            && lines[0].ends_with("applied  stop photos, clicked in Horizon as admin-ops"),
        "{}",
        lines[0]
    );
    assert_eq!((pin().rseq, pin().rdigest), (Some(2), Some(second)));
    // From the start: one receipt of each version. And its report is enough to pin it.
    signs.report_2(80, 5, 2, second);
    receipts(&mut typist, true).unwrap();
    assert_eq!(typist.shown.lines().count(), 3, "{}", typist.shown);
    run(&mut typist, &mut |cx| node::pin(cx, "web-1")).unwrap();
    assert!(typist.said[0].contains("web-1 is pinned already"));

    // A report of newer software, which this sw cannot read. It is no forgery when the pinned key signed it.
    let newer = b"format = starwalk-report\nversion = 3\n";
    for (seq, key, expected) in [
        (6, &signs.key, "the server has newer software"),
        (7, &other, "web-1: forged"),
    ] {
        signs.put(key, 80, seq, newer);
        let found = receipts(&mut typist, false);
        assert!(
            matches!(&found, Err(Fail::Failed(why)) if why.contains(expected)),
            "{found:?}"
        );
        assert_eq!(pin().rseq, Some(2));
    }

    // A receipt that another key signed. Nothing is kept of what was seen with it.
    let (forged, signature) = receipt_of(&other, 80, 3, second);
    signs.store(80, 3, &forged, &signature);
    signs.report(80, 8, 3, sha256(&forged), 0);
    let found = receipts(&mut typist, false);
    assert!(
        matches!(&found, Err(Fail::Failed(why)) if why == "web-1: forged"),
        "{found:?}"
    );
    assert_eq!(typist.shown, "");
    assert_eq!(
        (pin().epoch, pin().rseq, pin().seq),
        (Some(80), Some(2), Some(5))
    );

    updated_logs(world, &signs, &mut |typist_args| {
        let result = run(&mut typist, &mut |cx| {
            journal::logs(cx, "web-1", "photos", typist_args)
        });
        (result, typist.said.join("\n"), typist.shown.clone())
    });
    clicks(world, &mut server, &mut typist, &run);
    drop(server);
    let work = desk.work.clone();
    drop(desk);
    let _ = std::fs::remove_dir_all(work);
}

/// `sw node update`: newer software on the enrolled server and nothing else, and only the server's own signed report
/// says that it worked.
#[test]
fn sw_updates_a_server() {
    let (desk, mut typist) = Desk::new("sw-update");
    let soon = Wait {
        every: std::time::Duration::from_millis(100),
        most: std::time::Duration::from_millis(400),
    };
    let server = &mut desk.add(&mut typist, soon);
    let (work, layout) = (desk.work.as_path(), &desk.world.layout);
    let signs = Signs {
        world: &desk.world,
        key: TestKey::new(71).unwrap(),
    };
    let own = env!("CARGO_PKG_VERSION");
    let new = Version::parse(own).unwrap().base().unwrap();
    let old = (0, 1, 0);
    let forger = TestKey::new(99).unwrap();
    // The next report of the server, with the version that it has.
    let seq = AtomicU64::new(0);
    let report = |key: &TestKey, version| {
        let seq = u32::try_from(seq.fetch_add(1, Ordering::Relaxed) + 1).unwrap();
        let bytes = include_bytes!("../../../tests/vectors/report-2/valid-report.in");
        let mut report = v2::report::Report::parse(bytes).unwrap();
        report.node = "web-1".to_owned();
        (report.epoch, report.seq, report.time) = (95, seq, now());
        report.agent_version = version;
        signs.put(key, 95, seq, &report.to_bytes().unwrap());
    };
    let right = UpdateArgs {
        destination: "you@10.0.0.33".to_owned(),
        node: "web-1".to_owned(),
        release: Some(release_of(work, own)),
        ..UpdateArgs::default()
    };
    let mut update = |args: &UpdateArgs,
                      answers: &[&str],
                      server: &mut Pretend<'_>,
                      after: &(dyn Fn() + Sync)| {
        server.calls.clear();
        typist.answers = answers.iter().map(|a| (*a).to_owned()).collect();
        let mut server = Pretend {
            after: Some(after),
            calls: Vec::new(),
            finished: Vec::new(),
            policy: server.policy.clone(),
            version: server.version.clone(),
            node: server.node.clone(),
            ..*server
        };
        let result = desk.run(&mut typist, &mut |cx| {
            update::update_on(cx, &mut server, &Offline, args, soon)
        });
        (result, server.calls.join(", "), typist.said.join("\n"))
    };
    let refused = |result: &Result<(), Fail>, says: &str| {
        assert!(
            matches!(result, Err(Fail::Refused(why)) if why.contains(says)),
            "{says}: {result:?}"
        );
    };
    let failed = |result: &Result<(), Fail>, says: &str| {
        assert!(
            matches!(result, Err(Fail::Failed(why)) if why.contains(says)),
            "{says}: {result:?}"
        );
    };
    let quiet = || {};
    let all = format!("host_key, look, update starwalk-{own}-aarch64");
    let enrolled = || std::fs::read(layout.registry().join("web-1")).unwrap();
    let record = enrolled();

    // The update works when a report of the pinned key names the new version, and changes nothing in Horizon.
    server.version = Version::parse("0.1.0");
    report(&signs.key, old);
    let works = || report(&signs.key, new);
    let (result, calls, said) = update(&right, &["yes"], server, &works);
    result.unwrap();
    assert_eq!(calls, all);
    assert!(said.contains(&format!("web-1 runs {own}.")), "{said}");
    assert!(!said.contains("--replace"), "{said}");
    assert_eq!(enrolled(), record);
    // A server that began with 0.1.0 keeps its old rules, and sw says what that means.
    let policy = server.policy.clone();
    server.policy = Some(include_bytes!("../../../docs/contracts/examples/policy").to_vec());
    report(&signs.key, old);
    let (result, _, said) = update(&right, &["yes"], server, &works);
    result.unwrap();
    assert!(said.contains("no click works there yet"), "{said}");
    server.policy = policy;
    // Software that does not say its version is older.
    server.version = None;
    report(&signs.key, old);
    let (result, calls, _) = update(&right, &["yes"], server, &works);
    result.unwrap();
    assert_eq!(calls, all);

    // The same version, newer software, and a release that is older than the server's or newer than this sw.
    server.version = Version::parse(own);
    let (result, calls, said) = update(&right, &["yes"], server, &quiet);
    result.unwrap();
    assert_eq!(calls, "host_key, look");
    assert!(said.contains("Nothing to do"), "{said}");
    server.version = Version::parse("99.0.0");
    let (result, calls, _) = update(&right, &["yes"], server, &quiet);
    refused(&result, "newer software");
    assert_eq!(calls, "host_key, look");
    server.version = Version::parse("0.1.1");
    let with = |version: &str| UpdateArgs {
        release: Some(release_of(work, version)),
        ..right.clone()
    };
    let (result, calls, _) = update(&with("0.1.0"), &["yes"], server, &quiet);
    refused(&result, "newer software than 0.1.0");
    assert_eq!(calls, "host_key, look");
    let (result, calls, _) = update(&with("99.0.0"), &["yes"], server, &quiet);
    refused(&result, "Install the newer sw");
    assert_eq!(calls, "");

    // Not the server that was meant: nothing is sent.
    let (result, calls, _) = update(&right, &["no"], server, &quiet);
    assert!(matches!(result, Err(Fail::Ended(_))), "{result:?}");
    assert_eq!(calls, "host_key");
    let another = UpdateArgs {
        fingerprint: Some("b".repeat(43)),
        ..right.clone()
    };
    let (result, calls, _) = update(&another, &[], server, &quiet);
    refused(&result, "not the one you gave");
    assert_eq!(calls, "host_key");
    let unpinned = UpdateArgs {
        node: "web-2".to_owned(),
        ..right.clone()
    };
    let (result, calls, _) = update(&unpinned, &["yes"], server, &quiet);
    refused(&result, "sw node pin web-2");
    assert_eq!(calls, "");
    for (node, installed, horizon, says) in [
        ("web-2", true, false, "is web-2, not web-1"),
        ("", true, false, "is not enrolled"),
        ("web-1", false, false, "is not enrolled"),
        ("web-1", true, true, "runs Horizon"),
    ] {
        node.clone_into(&mut server.node);
        (server.installed, server.horizon) = (installed, horizon);
        let (result, calls, _) = update(&right, &["yes"], server, &works);
        refused(&result, says);
        assert_eq!(calls, "host_key, look", "{says}");
    }
    "web-1".clone_into(&mut server.node);
    (server.installed, server.horizon) = (true, false);

    // The server goes on reporting its old version, or another key signs the good news.
    report(&signs.key, old);
    let still = || report(&signs.key, old);
    let (result, calls, _) = update(&right, &["yes"], server, &still);
    failed(&result, "Horizon shows no report");
    assert_eq!(calls, all);
    let forged = || report(&forger, new);
    let (result, calls, said) = update(&right, &["yes"], server, &forged);
    failed(&result, "web-1: forged");
    assert_eq!(calls, all);
    assert!(said.contains("RED forged"), "{said}");
    // And when it is so before the update, nothing is sent.
    let (result, calls, said) = update(&right, &["yes"], server, &quiet);
    failed(&result, "web-1: forged");
    assert_eq!(calls, "");
    assert!(said.contains("RED forged"), "{said}");

    // From a release candidate. A report names no candidate, so one that was made before the end does not count.
    server.version = Version::parse(&format!("{own}-rc.1"));
    report(&signs.key, new);
    let (result, _, _) = update(&right, &["yes"], server, &works);
    failed(&result, "Horizon shows no report");
    std::thread::scope(|scope| {
        let (result, _, _) = update(&right, &["yes"], server, &|| {
            scope.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(150));
                works();
            });
        });
        result.unwrap();
    });
}
