//! `sw` behind StarWalk's window, against the real web process (C8 4.1 and 5.2, C10 3.4). The window is pretended: it
//! sends the link and the forms that a person sends, and reads the pages. The buttons in Horizon, the certificate, the
//! signature of `ssh-keygen` and what Horizon does with it are real.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::io::Write as _;
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread::JoinHandle;
use std::time::Duration;

use common::desk::{Typist, make_key, package_for, ssh_keygen};
use common::visitor::{Visitor, person_of, pressed_open, with_password};
use common::{Wanted, World, config, now, sha256};
use starwalk_horizon_web::{Clock, Handle, Timing};
use sw_cli::Fail;
use sw_cli::app::{self, AddApp, RemoveApp};
use sw_cli::commands::{Cx, system_now};
use sw_cli::folder::Folder;
use sw_cli::window::{Setup, run};
use sw_docs::v2::approval::{Approval, Ask, Change as Act, Data, Deploy, List, Mount, Power, What};
use sw_docs::v2::changes::{Asked, Change, Changes};
use sw_docs::v2::facts::{Facts, Image};
use sw_docs::v2::open::{Address, Window};
use sw_docs::v2::policy::{Environment, Set};
use sw_docs::v2::report::{Report, Updates};
use sw_docs::{SwConf, SwNode};
use sw_frame::read_frame;
use sw_frame::window::{FromWindow, Page, TO_WINDOW};
use sw_sig::{Namespace, Require, verify};
use sw_store::Role;
use sw_testkit::TestKey;
use sw_text::{InnerPort, PublicKey, Scalar};

const ID: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";
const RELEASE: &str = env!("CARGO_PKG_VERSION");

/// The window on the person's computer.
struct Pretend {
    stream: UnixStream,
    number: u32,
    page: String,
    sw: JoinHandle<Result<(), Fail>>,
}

impl Pretend {
    /// Starts `sw`, says which release this is, and gives it the link.
    fn open(folder: &Folder, release: &str, link: &str) -> Pretend {
        Pretend::with(folder, release, link, ssh_keygen())
    }

    fn with(folder: &Folder, release: &str, link: &str, keygen: PathBuf) -> Pretend {
        let (mine, its) = UnixStream::pair().unwrap();
        mine.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let setup = Setup {
            folder: folder.clone(),
            now: system_now,
            keygen: Some(keygen),
            // The key of these tests has no passphrase, so nothing asks for one.
            helper: PathBuf::from("/usr/bin/false"),
        };
        let from = its.try_clone().unwrap();
        let sw = std::thread::spawn(move || run(&setup, from, its));
        let about = Window {
            release: release.to_owned(),
        };
        let mut window = Pretend {
            stream: mine,
            number: 0,
            page: String::new(),
            sw,
        };
        window.say(FromWindow::Open {
            window: about.to_bytes().unwrap(),
            link: link.as_bytes().to_vec(),
        });
        window.look();
        window
    }

    fn say(&mut self, what: FromWindow) {
        self.stream.write_all(&what.to_bytes().unwrap()).unwrap();
    }

    /// The next page that is not only a wait.
    fn look(&mut self) {
        loop {
            let frame = read_frame(&mut self.stream, &TO_WINDOW).unwrap();
            let page = Page::read(frame).unwrap();
            assert_eq!(page.number, self.number + 1, "one higher each time");
            self.number = page.number;
            self.page = String::from_utf8(page.html).unwrap();
            if !self.page.contains("<main class=\"soon\">") {
                return;
            }
        }
    }

    fn send(&mut self, page: u32, body: &str) {
        self.say(FromWindow::Form {
            page,
            body: body.as_bytes().to_vec(),
        });
    }

    /// Presses a button on the page that is shown, and waits for the next page.
    fn press(&mut self, body: &str) {
        self.send(self.number, body);
        self.look();
    }

    /// The person closes the window, or presses the button for it.
    fn close(self) {
        drop(self.stream);
        self.sw.join().unwrap().unwrap();
    }

    fn says(&self, words: &str) {
        assert!(self.page.contains(words), "{words}\n{}", self.page);
    }
}

/// A person with a browser, and what the installer and `sw login` left on their computer.
struct Desk {
    world: World,
    /// Horizon runs as long as this is there.
    web: Handle,
    visitor: Visitor,
    csrf: String,
    folder: Folder,
    passphrase: String,
    key: PublicKey,
    work: PathBuf,
}

impl Desk {
    fn new(name: &str) -> Desk {
        let world = World::new(name);
        let (package, passphrase) = package_for(&world, "admin-ops", Role::Admin);
        with_password(&world, "admin-ops");
        let work = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).unwrap();
        let (key_file, key) = make_key(&work);
        let line = key.to_string();
        world.people().add_key("admin-ops", &line, now()).unwrap();
        let mut cfg = config();
        cfg.software_keys = true;
        let web = world.web_with(Timing::default(), Clock::default(), cfg);
        let person = person_of(&package, &passphrase);
        let mut visitor = Visitor::new(&world, web.address(), &person);
        let csrf = visitor.signed_in();
        let folder = Folder::open(work.join("starwalk")).unwrap();
        let conf = SwConf {
            horizon: "127.0.0.1".to_owned(),
            people_port: web.address().port(),
            person: "admin-ops".to_owned(),
            key: Some(key_file),
        };
        folder.write("sw.conf", &conf.to_bytes().unwrap()).unwrap();
        folder.write("package.p12", &package).unwrap();
        Desk {
            world,
            web,
            visitor,
            csrf,
            folder,
            passphrase,
            key,
            work,
        }
    }

    /// The button of a request in Horizon, and the window that it opens.
    fn pressed(&mut self, short: &str) -> Pretend {
        let link = self.link(short);
        Pretend::open(&self.folder, RELEASE, &link)
    }

    fn link(&mut self, short: &str) -> String {
        let code = pressed_open(&mut self.visitor, &self.csrf, short);
        format!("starwalk:127.0.0.1/{code}")
    }

    fn unlock(&self) -> String {
        format!("do=answer&secret={}", self.passphrase)
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

fn wanted<'a>(id: &'a str, app: &'a str) -> Wanted<'a> {
    Wanted {
        id,
        node: "app-1",
        app,
        environment: "production",
        generation: 3,
        created: now(),
        lasts: 3000,
        proposer: "admin-dev",
        reason: "Ship the fix",
        image: "registry.example.com/shop",
        file: None,
    }
}

/// C8 4.1 and 5.2: the button in Horizon, the passphrase of the package once, the request in full, a press, and the
/// signature is with Horizon.
#[test]
fn a_request_is_approved_in_the_window() {
    let mut desk = Desk::new("window");
    let bytes = wanted(ID, "shop").hold(&desk.world);
    let mut window = desk.pressed("7k2f9qxm");

    // Nothing has unlocked the package on this computer yet.
    window.says("Unlock StarWalk");
    window.press("do=answer&secret=not-the-five-words-of-it");
    window.says("That is not the passphrase");
    assert!(!desk.folder.path().join("identity.pem").exists());
    window.press(&desk.unlock());
    assert!(desk.folder.path().join("identity.pem").exists());
    // The session of a link is never written down.
    assert!(!desk.folder.path().join("session").exists());

    let digest: String = sha256(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    for words in [
        "Approval request from admin-dev",
        "Deploy shop to app-1, in the environment production.",
        "You never allowed images of registry.example.com/shop before.",
        "web runs registry.example.com/shop, ",
        "<b>Reason: </b>Ship the fix",
        "Nobody yet",
        "<dt>Ends</dt><dd>In ",
        &format!("sha256:{digest}"),
        "format = starwalk-intent",
        "image = registry.example.com/shop",
        "health = tcp 8080",
        "reason = Ship the fix",
        "You sign as admin-ops.",
    ] {
        window.says(words);
    }
    assert!(desk.world.people().signatures(ID).unwrap().is_empty());

    // A press on a page that is gone does nothing. The one on this page signs.
    let before = window.number;
    window.send(before - 1, "do=approve");
    window.send(before, "do=approve");
    window.look();
    window.says("Touch your security key to approve");
    assert_eq!(window.number, before + 1);
    window.look();
    window.says("Horizon has your signature and sends it to app-1.");
    let held = desk.world.people().signatures(ID).unwrap();
    assert_eq!(held.len(), 1);
    let keys = [desk.key.blob()];
    let good = verify(
        &held[0].signature,
        &bytes,
        Namespace::Intent,
        &keys,
        Require::Any,
    );
    assert!(good.is_ok());
    window.send(window.number, "do=close");
    window.sw.join().unwrap().unwrap();

    // Next time there is no passphrase. The request shows whose key signed, and the same key does not sign twice.
    let mut again = desk.pressed("7k2f9qxm");
    again.says("Approval request from admin-dev");
    again.says("SHA256:");
    again.press("do=approve");
    again.look();
    again.says("That key has signed this proposal already");
    again.close();
}

/// C8 5.2: several that came in one list are all shown, and signed with one signature over the list.
#[test]
fn a_list_is_approved_in_the_window() {
    let mut desk = Desk::new("window-list");
    let ids = ["1aaaaaaaaaaaaaaaaaaaaaaaaa", "1bbbbbbbbbbbbbbbbbbbbbbbbb"];
    let both = [wanted(ids[0], "shop"), wanted(ids[1], "blog")];
    let texts = [both[0].text(), both[1].text()];
    let digests = [sha256(&texts[0]), sha256(&texts[1])];
    let list = List {
        approvals: digests.into_iter().collect(),
    };
    let list = list.to_bytes().unwrap();
    let new = |n: usize| sw_store::NewProposal {
        id: ids[n],
        node: "app-1",
        app: Some(both[n].app),
        docker: None,
        environment: Some("production"),
        action: "deploy",
        proposer: "admin-dev",
        created: both[n].created,
        expires: both[n].created + both[n].lasts,
        intent: &texts[n],
        digest: &digests[n],
        generation: 3,
        files: None,
    };
    let digest = sha256(&list);
    let beside = sw_store::Beside {
        list: Some((&digest, &list)),
        ..sw_store::Beside::default()
    };
    let new = [new(0), new(1)];
    let mut people = desk.world.people();
    people.add_proposals(&new, &beside, now()).unwrap();
    drop(people);

    let mut window = desk.pressed("1aaaaaaa");
    window.press(&desk.unlock());
    for words in [
        "One signature is for all 2 of these.",
        "deploy shop to app-1",
        "deploy blog to app-1",
        "The list that you sign",
        "format = starwalk-list",
    ] {
        window.says(words);
    }
    window.press("do=approve");
    window.look();
    window.says("Approved");
    for id in ids {
        let held = desk.world.people().signatures(id).unwrap();
        assert_eq!(held.len(), 1, "{id}");
        assert!(held[0].over_list);
        let keys = [desk.key.blob()];
        let signature = &held[0].signature;
        assert!(verify(signature, &list, Namespace::List, &keys, Require::Any).is_ok());
    }
    window.close();
}

/// C10 3.4: the window is closed, and everything ends. Nothing is signed, whatever was on the screen.
#[test]
fn a_closed_window_signs_nothing() {
    let mut desk = Desk::new("window-closed");
    wanted(ID, "shop").hold(&desk.world);
    // At the passphrase, and then at the request.
    let window = desk.pressed("7k2f9qxm");
    window.says("Unlock StarWalk");
    window.close();
    let mut window = desk.pressed("7k2f9qxm");
    window.press(&desk.unlock());
    window.says("Approval request from admin-dev");
    window.close();
    // With the button for it.
    let mut window = desk.pressed("7k2f9qxm");
    window.says("Approval request from admin-dev");
    window.send(window.number, "do=close");
    window.sw.join().unwrap().unwrap();
    assert!(desk.world.people().signatures(ID).unwrap().is_empty());

    // A link works once.
    let link = desk.link("7k2f9qxm");
    Pretend::open(&desk.folder, RELEASE, &link).close();
    let used = Pretend::open(&desk.folder, RELEASE, &link);
    used.says("This link was used already");
    used.close();
}

/// C8 4.1: a link that names another Horizon shows both addresses, and `sw` connects to nothing.
#[test]
fn link_to_another_horizon() {
    let work = std::env::temp_dir().join(format!("window-other-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let folder = Folder::open(work.join("starwalk")).unwrap();
    let mine = TcpListener::bind("127.0.0.1:0").unwrap();
    mine.set_nonblocking(true).unwrap();
    // Before the first sign in there is no Horizon to compare with.
    let link = format!("starwalk:other.example.com/{ID}");
    let window = Pretend::open(&folder, RELEASE, &link);
    window.says("sw login");
    window.close();
    let conf = SwConf {
        horizon: "127.0.0.1".to_owned(),
        people_port: mine.local_addr().unwrap().port(),
        person: "admin-ops".to_owned(),
        key: None,
    };
    folder.write("sw.conf", &conf.to_bytes().unwrap()).unwrap();
    let window = Pretend::open(&folder, RELEASE, &link);
    window.says("other.example.com");
    window.says("127.0.0.1");
    window.says("StarWalk connected to nothing");
    window.close();
    for bad in [
        "starwalk:other.example.com",
        "https://other.example.com/",
        "starwalk:127.0.0.1/x",
    ] {
        let window = Pretend::open(&folder, RELEASE, bad);
        window.says("That link is not one of Horizon's");
        window.close();
    }
    assert!(mine.accept().is_err(), "it connected");
    let _ = std::fs::remove_dir_all(work);
}

/// C10 3.4: a window of another release gets one page, which says how to bring both to the same one.
#[test]
fn window_and_sw_of_two_versions() {
    let work = std::env::temp_dir().join(format!("window-two-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let folder = Folder::open(work.join("starwalk")).unwrap();
    let window = Pretend::open(&folder, "9.9.9", &format!("starwalk:127.0.0.1/{ID}"));
    window.says("two different versions");
    window.says("gethorizon.starwalk.tech | sh -s -- sw");
    assert!(!window.page.contains("127.0.0.1"));
    window.close();
    let _ = std::fs::remove_dir_all(work);
}

/// C8 5.2: what `ssh-keygen` says stands on the page, and one may try again. When the window is closed, the key does not
/// go on waiting to be touched.
#[test]
fn a_key_that_waits_ends_with_the_window() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut desk = Desk::new("window-key");
    wanted(ID, "shop").hold(&desk.world);
    let pid = desk.work.join("pid");
    let keygen = desk.work.join("keygen");
    let script = |text: &str| {
        std::fs::write(&keygen, format!("#!/bin/sh\n{text}\n")).unwrap();
        std::fs::set_permissions(&keygen, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    script("echo 'device not <found>' >&2; exit 1");
    let link = desk.link("7k2f9qxm");
    let mut window = Pretend::with(&desk.folder, RELEASE, &link, keygen.clone());
    window.press(&desk.unlock());
    window.press("do=approve");
    window.says("Touch your security key");
    window.look();
    window.says("It said: device not &lt;found&gt;");
    window.says("value=\"approve\"");
    // Now one that waits.
    script(&format!("echo $$ > {}; exec sleep 60", pid.display()));
    window.press("do=approve");
    window.says("Touch your security key");
    let until = std::time::Instant::now() + Duration::from_secs(10);
    let waits = loop {
        let text = std::fs::read_to_string(&pid).unwrap_or_default();
        if text.ends_with('\n') {
            break text.trim().to_owned();
        }
        assert!(std::time::Instant::now() < until, "it did not start");
        std::thread::sleep(Duration::from_millis(10));
    };
    let runs = || {
        let seen = std::process::Command::new("ps")
            .args(["-p", &waits])
            .output();
        seen.unwrap().status.success()
    };
    assert!(runs());
    let closed = std::time::Instant::now();
    window.close();
    assert!(closed.elapsed() < Duration::from_secs(5));
    assert!(!runs());
    assert!(desk.world.people().signatures(ID).unwrap().is_empty());
}

/// C2 7: what the window says is made from the bytes that get signed. What is new stands beside the approval that they
/// name by its digest, and Horizon can hold that text back but not put another one in its place.
#[test]
fn window_says_what_the_bytes_say() {
    const BEFORE: [&str; 2] = ["2aaaaaaaaaaaaaaaaaaaaaaaaa", "2bbbbbbbbbbbbbbbbbbbbbbbbb"];
    const SECOND: &str = "4ddddddddddddddddddddddddd";
    const LATER: &str = "3ccccccccccccccccccccccccc";
    let mut desk = Desk::new("window-says");
    let hold = |world: &World, id: &str, text: &[u8], digest: &[u8; 32]| {
        let new = sw_store::NewProposal {
            id,
            node: "app-1",
            app: Some("shop"),
            docker: None,
            environment: Some("production"),
            action: "deploy",
            proposer: "admin-dev",
            created: now(),
            expires: now() + 3000,
            intent: text,
            digest,
            generation: 3,
            files: None,
        };
        let mut people = world.people();
        people
            .add_proposals(&[new], &sw_store::Beside::default(), now())
            .unwrap();
    };
    let before = BEFORE.map(|id| wanted(id, "shop").text());
    // The next one, for more, with a letter that looks like another one.
    let next = |id: &str, before: &[u8]| {
        let hex: String = sha256(before).iter().map(|b| format!("{b:02x}")).collect();
        let text = String::from_utf8(wanted(id, "shop").text()).unwrap();
        let text = text
            .replace(
                "\ncreated = ",
                &format!("\nbase = sha256:{hex}\ncreated = "),
            )
            .replace("updates = show", "updates = self")
            .replace("rights = usual\n", "rights = usual\naccess = all-rights\n")
            .replace(
                "health = tcp 8080\n",
                "health = tcp 8080\nsetting = HOST=\\u{430}pp.example.com\n",
            );
        text.into_bytes()
    };
    let text = next(ID, &before[0]);
    hold(&desk.world, ID, &text, &sha256(&text));

    // Horizon does not say what was there before.
    let mut window = desk.pressed("7k2f9qxm");
    window.press(&desk.unlock());
    window.says("What is new cannot be shown.");
    assert!(!window.page.contains("<table"));
    window.close();

    // It says something else.
    let lie = String::from_utf8(before[0].clone())
        .unwrap()
        .replace("updates = show", "updates = self");
    hold(&desk.world, BEFORE[0], lie.as_bytes(), &sha256(&before[0]));
    let window = desk.pressed("7k2f9qxm");
    window.says("the approval before it is another one. Do not sign it");
    assert!(!window.page.contains("value=\"approve\""));
    window.close();
    assert!(desk.world.people().signatures(ID).unwrap().is_empty());

    // It gives the text.
    hold(&desk.world, BEFORE[1], &before[1], &sha256(&before[1]));
    let text = next(SECOND, &before[1]);
    hold(&desk.world, SECOND, &text, &sha256(&text));
    let mut window = desk.pressed(&SECOND[..8]);
    for words in [
        "<th scope=\"row\">Updates</th><td><span>by a click</span></td><td><span>by itself, at night</span></td>",
        "<th scope=\"row\">web: Access all-rights</th><td><i>none</i></td><td><span>yes</span></td>",
        "<th scope=\"row\">web: Setting HOST</th><td><i>none</i></td><td><span><mark>\u{430}</mark>pp.example.com</span></td>",
        "Careful: </b>web has all rights inside its container.",
        "It updates by itself at night, within these versions.",
        "Careful: </b>You never allowed images of registry.example.com/shop before.",
        "<summary>Signed document<small>",
    ] {
        window.says(words);
    }
    // Nothing is kept about a request that was only looked at.
    let allowed = desk.folder.path().join("allowed");
    assert!(!allowed.exists());
    window.press("do=approve");
    window.look();
    window.says("Horizon has your signature");
    window.close();
    let kept = std::fs::read_to_string(&allowed).unwrap();
    assert!(kept.ends_with("\npublisher = registry.example.com/shop\n"));

    // The same publisher is no news any more, and its new image is.
    let later = String::from_utf8(next(LATER, &before[1])).unwrap();
    let later = later.replace("version = 1.2.3", "version = 1.2.4");
    hold(
        &desk.world,
        LATER,
        later.as_bytes(),
        &sha256(later.as_bytes()),
    );
    let window = desk.pressed(&LATER[..8]);
    window.says("web: Version");
    window.says("<span>1.2.4, sha256:");
    assert!(!window.page.contains("You never allowed"));
    window.close();
}

/// A server that Horizon knows and this computer pinned: `app-1`, with a report that it signs.
struct Server {
    key: TestKey,
    seq: u32,
}

impl Server {
    fn new(desk: &Desk) -> Server {
        let key = TestKey::new(9).unwrap();
        let public = key.software().unwrap();
        starwalk_horizon_web::nodes::enrol(
            &desk.world.layout,
            "app-1",
            public.clone(),
            "admin-ops",
            now(),
        )
        .unwrap();
        let mut server = Server { key, seq: 0 };
        server.pinned(desk, public);
        server.reports(desk, &|_| {});
        server
    }

    fn pinned(&self, desk: &Desk, report_key: PublicKey) {
        let pin = SwNode {
            node: "app-1".to_owned(),
            report_key,
            pinned: now(),
            epoch: None,
            rseq: None,
            rdigest: None,
            seq: None,
            bundle: None,
        };
        let nodes = desk.folder.sub("nodes").unwrap();
        nodes.write("app-1", &pin.to_bytes().unwrap()).unwrap();
    }

    fn sign(&self, document: &[u8]) -> Vec<u8> {
        self.key.sign_software(Namespace::Report, document).unwrap()
    }

    fn report(seq: u32) -> Report {
        let bytes = include_bytes!("../../../tests/vectors/report-2/valid-report.in");
        let mut report = Report::parse(bytes).unwrap();
        report.node = "app-1".to_owned();
        (report.epoch, report.seq, report.time) = (1, seq, now());
        report.registries = vec!["docker.io".to_owned()];
        report.environments = vec![
            Environment::new("production", Set::Normal),
            Environment::new("strict", Set::Strict),
        ];
        report.max_validity = Some(3600);
        report.home_address = Scalar::Subnet.parse("10.0.0.5/24").unwrap().as_subnet();
        report
    }

    /// The next report, with something in it changed.
    fn reports(&mut self, desk: &Desk, change: &dyn Fn(&mut Report)) {
        self.seq += 1;
        let mut report = Server::report(self.seq);
        change(&mut report);
        let document = report.to_bytes().unwrap();
        self.put(desk, &document, &self.sign(&document));
    }

    fn put(&self, desk: &Desk, document: &[u8], signature: &[u8]) {
        sw_store::View::open(&desk.world.layout.view_db())
            .unwrap()
            .put_report(&sw_store::ReportRow {
                node: "app-1",
                epoch: 1,
                seq: self.seq,
                received: now(),
                document,
                signature,
                readings: &[],
            })
            .unwrap();
    }

    /// Answers the next question about an image, as the server does and Horizon passes it on.
    fn answers(&self, desk: &Desk, found: Result<Image, &str>, change: &dyn Fn(&mut Facts)) {
        let layout = &desk.world.layout;
        let until = std::time::Instant::now() + Duration::from_secs(20);
        let question = loop {
            if let Some(question) = common::next_question(layout, "app-1") {
                break question;
            }
            assert!(std::time::Instant::now() < until, "nobody asked");
            std::thread::sleep(Duration::from_millis(20));
        };
        let (source, asked) = question.image.unwrap();
        let mut facts = Facts {
            node: "app-1".to_owned(),
            id: question.id.clone(),
            time: now(),
            source,
            asked,
            found: found.map(Box::new).map_err(str::to_owned),
        };
        change(&mut facts);
        let document = facts.to_bytes().unwrap();
        sw_store::View::open(&layout.view_db())
            .unwrap()
            .put_facts(
                "app-1",
                &question.id,
                now(),
                &document,
                &self.sign(&document),
            )
            .unwrap();
    }
}

fn nginx() -> Image {
    let line = Scalar::Line.parse("1.*.*").unwrap();
    let port = |port| InnerPort { port, udp: false };
    Image {
        line: line.as_line().cloned(),
        version: "1.29.4".to_owned(),
        digest: [1; 32],
        made: Some(now() - 40 * 86_400),
        first_seen: now(),
        size_mb: Some(60),
        ports: vec![port(80)],
        folders: Vec::new(),
        user: None,
        health: false,
        link: None,
        before: None,
    }
}

impl Desk {
    /// Fills in the page that adds an app, and gives the link that it goes on to.
    fn adds(&mut self, image: &str, name: &str, port: &str) -> String {
        let fields = [
            ("image", image),
            ("name", name),
            ("port", port),
            ("server", "app-1"),
        ];
        self.goes_on("/add-app", &fields)
    }

    /// Presses a button of a page that goes on to the window, and gives the link.
    fn goes_on(&mut self, to: &str, fields: &[(&str, &str)]) -> String {
        let csrf = self.csrf.clone();
        let mut all = vec![("csrf", csrf.as_str())];
        all.extend_from_slice(fields);
        let page = self.visitor.post(to, &all);
        assert_eq!(page.status, 200, "{}", page.text());
        let page = page.text();
        let address = page.split("content=\"0;url=").nth(1).unwrap();
        let address = address.split('"').next().unwrap();
        assert!(Address::parse(address).is_ok());
        address.to_owned()
    }

    /// What this person chose for the app `web` that is there.
    fn chooses(&self, from: [u8; 32], changes: Vec<Change>) {
        let list = Changes {
            node: "app-1".to_owned(),
            app: "web".to_owned(),
            approval: Some(from),
            by: "admin-ops".to_owned(),
            time: now(),
            changes,
        };
        let list = list.to_bytes().unwrap();
        let new = sw_store::NewChanges {
            person: "admin-ops",
            node: "app-1",
            app: "web",
            list: &list,
            digest: &sha256(&list),
        };
        assert!(self.world.people().put_changes(&new, now()).unwrap());
    }

    fn list_is_there(&self) -> bool {
        let people = self.world.people();
        people
            .changes("admin-ops", "app-1", "web")
            .unwrap()
            .is_some()
    }

    /// The newest request in Horizon for the app `web`, with its only signature.
    fn sent(&self) -> (Approval, Vec<u8>) {
        let people = self.world.people();
        let mut all = people.proposals(now(), 10).unwrap();
        all.retain(|one| one.app.as_deref() == Some("web"));
        all.sort_by_key(|one| one.generation);
        let last = all.pop().unwrap();
        let held = people.signatures(&last.id).unwrap();
        assert_eq!(held.len(), 1);
        let keys = [self.key.blob()];
        let good = verify(
            &held[0].signature,
            &last.intent,
            Namespace::Intent,
            &keys,
            Require::Any,
        );
        assert!(good.is_ok());
        (Approval::parse(&last.intent).unwrap(), last.intent)
    }

    fn sent_nothing(&self) {
        assert!(self.world.people().proposals(now(), 10).unwrap().is_empty());
    }
}

/// C8 5 and `changes_stand_beside_what_holds_now`: a new app from the page in Horizon to the signature, and then a
/// change of it, also after somebody else has changed it.
#[test]
fn changes_stand_beside_what_holds_now() {
    let mut desk = Desk::new("window-add");
    let mut server = Server::new(&desk);
    let link = desk.adds("nginx", "web", "");
    assert!(desk.list_is_there());
    let (mine, its) = (&desk, &server);
    let mut window = std::thread::scope(|all| {
        all.spawn(|| its.answers(mine, Ok(nginx()), &|_| {}));
        let mut window = Pretend::open(&mine.folder, RELEASE, &link);
        window.says("Unlock StarWalk");
        window.press(&mine.unlock());
        window
    });
    for words in [
        "Add web to app-1",
        "In the environment production.",
        "<small>Official image. It starts with 1.29.4.</small>",
        "value=\"environment production\" aria-pressed=\"true\"",
        "value=\"open home\" aria-pressed=\"true\">In my network, at 10.0.0.5<",
        "image = docker.io/library/nginx",
        "version = 1.29.4",
        "open = home",
        "You sign as admin-ops.",
    ] {
        window.says(words);
    }
    // The rules of the other environment say no. The page says why, and what was there stays.
    window.press("do=environment+strict");
    window.says("In strict ");
    window.says("In the environment production.");
    window.says("value=\"approve\"");
    // Each choice is a new text, and a press on the page before it signs nothing.
    let before = window.number;
    window.press("do=open+server");
    window.says("value=\"open server\" aria-pressed=\"true\"");
    assert!(!window.page.contains("open = home"));
    window.send(before, "do=approve");
    window.press("do=approve");
    window.says("Touch your security key to approve");
    window.look();
    window.says("Horizon has your approval and sends it to app-1.");
    window.close();
    let (approval, text) = desk.sent();
    let Ask::App(of, Act::Deploy(deploy)) = &approval.ask else {
        panic!("{approval:?}");
    };
    assert_eq!((of.generation, of.base), (1, None));
    assert_eq!(deploy.containers[0].digest, Some([1; 32]));
    assert_eq!(
        (&deploy.page, deploy.open_home),
        (&Some(("web".to_owned(), 80)), false)
    );
    assert!(!desk.list_is_there(), "it was carried out");

    // It runs, and this person wants something else.
    let base = sha256(&text);
    let runs = |base: [u8; 32]| {
        move |report: &mut Report| {
            let mut app = report.apps[0].clone();
            (app.name, app.environment) = ("web".to_owned(), "production".to_owned());
            (app.generation, app.approval) = (4, Some(base));
            app.containers.truncate(1);
            app.containers[0].name = "web".to_owned();
            report.apps = vec![app];
        }
    };
    server.reports(&desk, &runs(base));
    let access = Change::Access {
        container: "web".to_owned(),
        access: Asked::Vpn,
        wanted: true,
    };
    let chosen = || {
        vec![
            Change::Updates(Updates::SelfDone),
            Change::Memory(Some(512)),
            access.clone(),
        ]
    };
    // It began from an approval that is not in force any more.
    desk.chooses([9; 32], chosen());
    let app = desk.visitor.get("/apps/app-1/web").text();
    assert!(app.contains("You have changes that are not approved yet"));
    let link = desk.goes_on("/apps/app-1/web/changes", &[]);
    let mut window = Pretend::open(&desk.folder, RELEASE, &link);
    for words in [
        "Change web",
        "You changed web after you had begun this, with an approval of ",
        "The access vpn is left out.",
        "<th scope=\"row\">Updates</th><td><span>by a click</span></td><td><span>by itself, at night</span></td>",
        "512",
    ] {
        window.says(words);
    }
    window.press("do=approve");
    window.look();
    window.says("Approved");
    window.close();
    let (approval, _) = desk.sent();
    let Ask::App(of, Act::Deploy(deploy)) = &approval.ask else {
        panic!("{approval:?}");
    };
    assert_eq!((of.generation, of.base), (5, Some(base)));
    assert_eq!(
        (deploy.updates, deploy.memory_mb),
        (Updates::SelfDone, Some(512))
    );
    assert!(!deploy.containers[0].access.contains(&Power::Vpn));
    assert_eq!(deploy.containers[0].digest, None, "what runs stays");
    assert!(!desk.list_is_there());
}

/// `page_takes_no_password` and C7 8: who may add an app, and what the page says to what does not fit. What fits is kept
/// for this person alone, and nothing goes to a server.
#[test]
fn page_takes_no_password() {
    let mut desk = Desk::new("window-page");
    // Without a server there is nowhere to add one.
    let none = desk.visitor.get("/add-app").text();
    assert!(none.contains("No server can take an app now"));
    assert!(!none.contains("name=\"image\""));
    let mut server = Server::new(&desk);
    let page = desk.visitor.get("/add-app?server=app-1").text();
    for words in [
        "name=\"image\"",
        "name=\"memory\"",
        "value=\"app-1\" checked",
        "Continue in StarWalk",
        "docker.io",
    ] {
        assert!(page.contains(words), "{words}");
    }
    // It asks for no password and has no place for one: these fields, and nothing for a setting.
    assert!(!page.contains("type=\"password\"") && !page.contains("name=\"setting"));
    // Without a rule that asks for it there is no field for the memory.
    server.reports(&desk, &|report| {
        report.environments = vec![Environment::new("production", Set::Normal)];
    });
    assert!(
        !desk
            .visitor
            .get("/add-app")
            .text()
            .contains("name=\"memory\"")
    );

    let csrf = desk.csrf.clone();
    let good = ["nginx", "web", "8080", "512", "app-1"];
    let names = ["image", "name", "port", "memory", "server"];
    for (at, value, words) in [
        (0, "", "Type the name of an image"),
        (0, "docker run nginx", "Only the name of the image"),
        (
            0,
            "https://hub.docker.com/_/nginx",
            "Only the name of the image",
        ),
        (1, "", "lowercase letters"),
        (1, "Web", "lowercase letters"),
        (1, "../x", "lowercase letters"),
        (2, "0", "from 1 to 65535"),
        (2, "http", "from 1 to 65535"),
        (3, "1", "at least 16"),
        (3, "much", "at least 16"),
        (4, "web-9", "Choose a server"),
        (4, "", "Choose a server"),
    ] {
        let mut fields = vec![("csrf", csrf.as_str())];
        fields.extend(names.into_iter().zip(good));
        fields[at + 1].1 = value;
        let page = desk.visitor.post("/add-app", &fields);
        assert_eq!(page.status, 422, "{value}");
        assert!(page.text().contains(words), "{value}: {words}");
    }
    assert!(!desk.list_is_there());
    // An extra field, as from another page, is no way in either.
    let mut fields = vec![("csrf", csrf.as_str()), ("setting", "DB_PASSWORD=x1")];
    fields.extend(names.into_iter().zip(good));
    assert_eq!(desk.visitor.post("/add-app", &fields).status, 200);
    let list = desk.world.people().changes("admin-ops", "app-1", "web");
    let list = Changes::parse(&list.unwrap().unwrap()).unwrap();
    assert_eq!((list.by.as_str(), list.approval), ("admin-ops", None));
    assert_eq!(list.changes.len(), 3);
    assert!(!format!("{:?}", list.changes).contains("PASSWORD"));
    desk.sent_nothing();
    assert!(common::next_question(&desk.world.layout, "app-1").is_none());

    // A Viewer sees no way to it and has none.
    let (package, passphrase) = package_for(&desk.world, "viewer-one", Role::Viewer);
    with_password(&desk.world, "viewer-one");
    let person = person_of(&package, &passphrase);
    let mut viewer = Visitor::new(&desk.world, desk.web.address(), &person);
    let csrf = viewer.signed_in();
    assert!(!viewer.get("/apps").text().contains("/add-app"));
    assert_eq!(viewer.get("/add-app").status, 403);
    assert_eq!(viewer.post("/add-app", &[("csrf", &csrf)]).status, 403);
    let go_on = viewer.post("/apps/app-1/web/changes", &[("csrf", &csrf)]);
    assert_eq!(go_on.status, 403);
}

/// The app `web` as it runs with this approval.
fn running(base: [u8; 32]) -> impl Fn(&mut Report) {
    move |report| {
        let mut app = report.apps[0].clone();
        (app.name, app.environment) = ("web".to_owned(), "production".to_owned());
        (app.generation, app.approval) = (4, Some(base));
        app.containers.truncate(1);
        app.containers[0].name = "web".to_owned();
        report.apps = vec![app];
    }
}

/// An approval of `web` that Horizon holds, with something in it changed. Gives its digest.
fn holds(desk: &Desk, id: &str, change: &dyn Fn(&mut Deploy)) -> [u8; 32] {
    let first = Wanted {
        image: "docker.io/library/nginx",
        ..wanted(id, "web")
    };
    let mut approval = Approval::parse(&first.text()).unwrap();
    let Ask::App(_, Act::Deploy(deploy)) = &mut approval.ask else {
        panic!("{approval:?}");
    };
    change(deploy);
    let text = approval.to_bytes().unwrap();
    let digest = sha256(&text);
    let new = sw_store::NewProposal {
        id,
        node: "app-1",
        app: Some("web"),
        docker: None,
        environment: Some("production"),
        action: "deploy",
        proposer: first.proposer,
        created: first.created,
        expires: first.created + first.lasts,
        intent: &text,
        digest: &digest,
        generation: first.generation,
        files: None,
    };
    let beside = sw_store::Beside::default();
    let mut people = desk.world.people();
    people.add_proposals(&[new], &beside, now()).unwrap();
    digest
}

const SETTINGS: &str = "/apps/app-1/web/settings";

/// The form of the settings page, with some of its fields typed over and the button that is pressed.
fn tunes(
    desk: &mut Desk,
    from: [u8; 32],
    button: &str,
    typed: &[(&str, &str)],
) -> common::visitor::Answer {
    let hex: String = from.iter().map(|byte| format!("{byte:02x}")).collect();
    let csrf = desk.csrf.clone();
    let mut fields = vec![
        ("csrf", csrf.as_str()),
        ("approval", hex.as_str()),
        ("do", button),
        ("v web DB_PASSWORD", "x1"),
        ("v web GREETING", "hello"),
        ("k web", ""),
        ("n web", ""),
        ("memory", ""),
        ("updates", "show"),
        ("wait", "3"),
    ];
    let names: Vec<String> = (0..30).map(|n| format!("v web V{n:02}")).collect();
    fields.extend(names.iter().map(|name| (name.as_str(), "1")));
    for (name, value) in typed {
        fields.retain(|(held, _)| held != name);
        fields.push((name, value));
    }
    desk.visitor.post(SETTINGS, &fields)
}

/// docs/ui-plan.md section 8.3 and C8 5: what is chosen on the settings page of an app is a draft of this person, holds
/// only what is new, takes no password, and becomes an approval in the window.
#[test]
fn settings_of_an_app_are_a_draft() {
    let mut desk = Desk::new("window-tune");
    let mut server = Server::new(&desk);
    let base = holds(&desk, ID, &|deploy| {
        let web = &mut deploy.containers[0];
        let mut set =
            |name: &str, value: &str| web.settings.insert(name.to_owned(), value.to_owned());
        set("GREETING", "hello");
        set("DB_PASSWORD", "x1");
        set("MOTD", "two\nlines");
        for n in 0..30 {
            set(&format!("V{n:02}"), "1");
        }
        web.access = vec![Power::AllRights, Power::Vpn];
    });
    server.reports(&desk, &running(base));
    let page = desk.visitor.get(SETTINGS).text();
    for words in [
        "name=\"v web GREETING\" value=\"hello\"",
        "value=\"Several lines\" disabled",
        "name=\"x web vpn\"",
        "<option value=\"\" selected>No limit</option>",
        "value=\"show\" checked",
        "name=\"wait\" value=\"3\"",
        "Continue in StarWalk",
        "Takes connections at port 8080",
        "class=\"changes\"",
    ] {
        assert!(page.contains(words), "{words}: {page}");
    }
    assert!(!page.contains("v web MOTD") && !page.contains("Discard"));
    let app = desk.visitor.get("/apps/app-1/web").text();
    assert!(app.contains("href=\"/apps/app-1/web/settings\""));

    // Changes for an app of this name that was not there yet are not about this one.
    let before = Changes {
        node: "app-1".to_owned(),
        app: "web".to_owned(),
        approval: None,
        by: "admin-ops".to_owned(),
        time: now(),
        changes: vec![Change::WaitDays(9)],
    };
    let before = before.to_bytes().unwrap();
    let new = sw_store::NewChanges {
        person: "admin-ops",
        node: "app-1",
        app: "web",
        list: &before,
        digest: &sha256(&before),
    };
    assert!(desk.world.people().put_changes(&new, now()).unwrap());
    let page = desk.visitor.get(SETTINGS).text();
    assert!(!page.contains("Discard") && page.contains("name=\"wait\" value=\"3\""));

    // Nothing new is no draft.
    assert_eq!(tunes(&mut desk, base, "save", &[]).status, 303);
    assert!(!desk.list_is_there());
    assert!(
        desk.visitor
            .get(SETTINGS)
            .text()
            .contains("Nothing is changed yet")
    );

    // What does not fit is said where it stands, and nothing is kept. A password is not even sent back.
    let password = [("k web", "API_TOKEN"), ("n web", "s3cr3t-of-mine")];
    let cases: [(&[(&str, &str)], &str); 7] = [
        (&password, "This looks like a password."),
        (
            &[("v web DB_PASSWORD", "s3cr3t-of-mine")],
            "This looks like a password.",
        ),
        (&[("k web", "A B"), ("n web", "1")], "A name has letters"),
        (&[("n web", "1")], "Type a name for it."),
        (
            &[("k web", "GREETING"), ("n web", "1")],
            "It is there already.",
        ),
        (&[("wait", "31")], "A number of days from 0 to 30."),
        (&[("wait", "soon")], "A number of days from 0 to 30."),
    ];
    for (typed, words) in cases {
        let page = tunes(&mut desk, base, "continue", typed);
        assert_eq!(page.status, 422, "{words}");
        let page = page.text();
        assert!(page.contains(words), "{words}");
        assert!(page.contains("Your changes were not saved") && !page.contains("Discard"));
        assert!(!page.contains("s3cr3t-of-mine"));
        assert!(!desk.list_is_there(), "{words}");
    }

    // A draft holds only what is new, and comes back as it was typed.
    let typed = [
        ("v web GREETING", "good day"),
        ("d web DB_PASSWORD", "yes"),
        ("k web", "TZ"),
        ("n web", "Europe/Berlin"),
        ("x web vpn", "yes"),
        ("memory", "512"),
        ("updates", "self"),
        ("wait", "5"),
        // Nothing of this is on the page, or can be typed there.
        ("v web MOTD", "x"),
        ("v db GREETING", "x"),
        ("setting", "x"),
    ];
    assert_eq!(tunes(&mut desk, base, "save", &typed).status, 303);
    let list = desk.world.people().changes("admin-ops", "app-1", "web");
    let list = Changes::parse(&list.unwrap().unwrap()).unwrap();
    assert_eq!((list.by.as_str(), list.approval), ("admin-ops", Some(base)));
    let set = |name: &str, value: Option<&str>| Change::Setting {
        container: "web".to_owned(),
        name: name.to_owned(),
        value: value.map(str::to_owned),
    };
    let no_vpn = Change::Access {
        container: "web".to_owned(),
        access: Asked::Vpn,
        wanted: false,
    };
    assert_eq!(
        list.changes,
        [
            Change::Updates(Updates::SelfDone),
            Change::WaitDays(5),
            Change::Memory(Some(512)),
            set("DB_PASSWORD", None),
            set("GREETING", Some("good day")),
            set("TZ", Some("Europe/Berlin")),
            no_vpn,
        ]
    );
    let page = desk.visitor.get(SETTINGS).text();
    for words in [
        "class=\"changes on\"",
        "Discard",
        "value=\"good day\"",
        "name=\"v web TZ\" value=\"Europe/Berlin\"",
        "name=\"d web DB_PASSWORD\" value=\"yes\" checked",
        "name=\"x web vpn\" value=\"yes\" checked",
        "name=\"x web all-rights\" value=\"yes\" aria-label",
        "<option value=\"512\" selected>",
        "value=\"self\" checked",
    ] {
        assert!(page.contains(words), "{words}: {page}");
    }
    assert_eq!(tunes(&mut desk, base, "discard", &typed).status, 303);
    assert!(!desk.list_is_there());

    // The page was made from this approval, and another one is in force by now.
    let newer = holds(&desk, "5k2f9qxm4a8b6c3d5e1g0h2j4n", &|deploy| {
        deploy.memory_mb = Some(300);
        let web = &mut deploy.containers[0];
        web.settings.insert("GREETING".to_owned(), "hi".to_owned());
        web.settings
            .insert("MOTD".to_owned(), "two\nlines".to_owned());
    });
    server.reports(&desk, &running(newer));
    assert_eq!(tunes(&mut desk, base, "save", &typed[..1]).status, 303);
    let page = desk.visitor.get(SETTINGS).text();
    assert!(page.contains("web was changed after you had begun"));
    assert!(
        page.contains("value=\"good day\"") && page.contains("<option value=\"300\" selected>")
    );
    // Neither an approval that nobody knows nor the one of another app is a base.
    let other = Wanted {
        image: "docker.io/library/nginx",
        ..wanted("4k2f9qxm4a8b6c3d5e1g0h2j4n", "db")
    };
    let other = sha256(&other.hold(&desk.world));
    for unknown in [[7; 32], other] {
        assert_eq!(tunes(&mut desk, unknown, "save", &typed).status, 303);
        let page = desk.visitor.get(SETTINGS).text();
        assert!(page.contains("Your changes were not saved"), "{page}");
    }

    // The rules of the server ask for more days than the app has.
    server.reports(&desk, &|report| {
        running(newer)(report);
        report.environments[0].wait_days_min = 4;
    });
    let page = tunes(&mut desk, newer, "save", &[]);
    assert_eq!(page.status, 422);
    assert!(page.text().contains("A number of days from 4 to 30."));
    server.reports(&desk, &running(newer));

    // Only this form is longer than others.
    let csrf = desk.csrf.clone();
    let names: Vec<String> = (0..17).map(|n| format!("f{n}")).collect();
    let mut many: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "1")).collect();
    many.push(("csrf", &csrf));
    assert_eq!(desk.visitor.post("/apps/app-1/web", &many).status, 400);
    let large = "x".repeat(4000);
    let large: Vec<_> = names[..9]
        .iter()
        .map(|name| (name.as_str(), &*large))
        .collect();
    assert_eq!(desk.visitor.post("/apps/app-1/web", &large).status, 413);
    assert_eq!(desk.visitor.post(SETTINGS, &large).status, 403);
    let huge: Vec<_> = (0..70).map(|n| format!("v web W{n}")).collect();
    let word = "x".repeat(1000);
    let huge: Vec<_> = huge.iter().map(|name| (name.as_str(), &*word)).collect();
    assert_eq!(desk.visitor.post(SETTINGS, &huge).status, 413);
    // The reason arrives also when much more was on its way than a connection holds.
    let word = "x".repeat(900_000);
    let mut refused = |path: &str| desk.visitor.post(path, &[("f", word.as_str())]).status;
    assert_eq!((refused(SETTINGS), refused("/api/v1/bundles")), (413, 400));

    // On to the window, and the signature.
    let hex: String = newer.iter().map(|byte| format!("{byte:02x}")).collect();
    let fields = [
        ("approval", hex.as_str()),
        ("do", "continue"),
        ("v web GREETING", "good day"),
        ("memory", "512"),
        ("updates", "show"),
        ("wait", "3"),
    ];
    let link = desk.goes_on(SETTINGS, &fields);
    let mut window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("Unlock StarWalk");
    window.press(&desk.unlock());
    for words in ["Change web", "Setting GREETING", "good day", "300", "512"] {
        window.says(words);
    }
    window.press("do=approve");
    window.look();
    window.says("Approved");
    window.close();
    let (approval, _) = desk.sent();
    let Ask::App(of, Act::Deploy(deploy)) = &approval.ask else {
        panic!("{approval:?}");
    };
    assert_eq!((of.generation, of.base), (5, Some(newer)));
    assert_eq!(deploy.memory_mb, Some(512));
    let settings = &deploy.containers[0].settings;
    assert_eq!(
        (settings["GREETING"].as_str(), settings["MOTD"].as_str()),
        ("good day", "two\nlines")
    );
    assert!(!desk.list_is_there());

    // An app that `sw` cannot write yet, one that nobody can read, and one that is not there.
    let folders = holds(&desk, "6k2f9qxm4a8b6c3d5e1g0h2j4n", &|deploy| {
        deploy.data.insert(
            "html".to_owned(),
            Data {
                copy: true,
                from_docker: None,
            },
        );
        deploy.containers[0].mounts = vec![Mount {
            what: What::Data("html".to_owned()),
            write: true,
            path: "/usr/share/nginx/html".to_owned(),
        }];
    });
    for (approval, words) in [
        (folders, "It has files or folders"),
        ([9; 32], "Horizon has no approval of this app"),
    ] {
        server.reports(&desk, &running(approval));
        let page = desk.visitor.get(SETTINGS).text();
        assert!(
            page.contains(words) && !page.contains("name=\"updates\""),
            "{words}"
        );
        assert_eq!(tunes(&mut desk, approval, "save", &typed).status, 200);
        assert!(!desk.list_is_there());
    }
    assert_eq!(desk.visitor.get("/apps/app-1/shop/settings").status, 404);

    // A Viewer has no such tab.
    let (package, passphrase) = package_for(&desk.world, "viewer-one", Role::Viewer);
    with_password(&desk.world, "viewer-one");
    let person = person_of(&package, &passphrase);
    let mut viewer = Visitor::new(&desk.world, desk.web.address(), &person);
    let csrf = viewer.signed_in();
    assert!(!viewer.get("/apps/app-1/web").text().contains("/settings\""));
    assert_eq!(viewer.get(SETTINGS).status, 403);
    assert_eq!(viewer.post(SETTINGS, &[("csrf", &csrf)]).status, 403);
}

/// What `ssh-keygen -l` prints of a key, as a form of the window sends it.
fn pasted(key: &PublicKey) -> String {
    let print = sw_text::base64::encode(&sha256(key.blob()));
    let print = print.trim_end_matches('=').replace('+', "%2B");
    let print = print.replace('/', "%2F");
    format!("do=compare&key=256+SHA256%3A{print}+app-1+%28ED25519%29")
}

/// C6 9: a server that this computer does not know is compared once, with what the server itself prints. Only the right
/// key is kept, and then the window goes on with what the person wanted.
#[test]
fn a_server_is_compared_once_in_the_window() {
    let mut desk = Desk::new("window-compares");
    let mut server = Server::new(&desk);
    let right = server.key.software().unwrap();
    let nodes = desk.folder.sub("nodes").unwrap();
    nodes.remove("app-1").unwrap();
    let kept = || nodes.read("app-1", 512).unwrap();

    let link = desk.adds("nginx", "web", "");
    let mut window = Pretend::open(&desk.folder, RELEASE, &link);
    window.press(&desk.unlock());
    window.says("Check the key of app-1");
    window.says("starwalk-node-priv key | ssh-keygen -lf -");
    let print = sw_text::base64::encode(&sha256(right.blob()));
    let print = print.trim_end_matches('=');
    // Nothing that a person could copy from here instead of from the server.
    assert!(!window.page.contains(print), "{}", window.page);
    let other = pasted(&TestKey::new(8).unwrap().software().unwrap());
    for (body, words) in [
        ("do=compare&key=", "There is no key in this text"),
        ("do=compare&key=yes", "There is no key in this text"),
        (other.as_str(), "not the key that Horizon has for app-1"),
    ] {
        window.press(body);
        window.says(words);
        window.says("Check the key of app-1");
        assert!(!window.page.contains(print) && kept().is_none(), "{words}");
    }
    // Not now: the window ends, and nothing is kept.
    let number = window.number;
    window.send(
        number,
        &format!("{}&do=close", pasted(&right).replace("do=compare&", "")),
    );
    window.close();
    assert!(kept().is_none());

    // The right one goes on to what the person wanted, and is asked for only once.
    let link = desk.adds("nginx", "web", "");
    let mut window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("Check the key of app-1");
    std::thread::scope(|all| {
        all.spawn(|| server.answers(&desk, Ok(nginx()), &|_| {}));
        window.press(&pasted(&right));
    });
    window.says("Add web to app-1");
    window.says("value=\"approve\"");
    window.close();
    let pin = SwNode::parse(&kept().unwrap()).unwrap();
    assert_eq!((pin.report_key, pin.epoch), (right, None));
    let link = desk.adds("nginx", "web", "");
    let window = std::thread::scope(|all| {
        all.spawn(|| server.answers(&desk, Ok(nginx()), &|_| {}));
        Pretend::open(&desk.folder, RELEASE, &link)
    });
    window.says("Add web to app-1");
    window.close();

    // A report that its signature does not fit, or of another server, gives no key to compare.
    nodes.remove("app-1").unwrap();
    server.seq += 1;
    let mut report = Server::report(server.seq);
    let document = report.to_bytes().unwrap();
    server.put(&desk, &document, &server.sign(b"something else"));
    let link = desk.adds("nginx", "web", "");
    let window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("is not signed as a report of app-1");
    window.close();
    server.seq += 1;
    report.node = "app-2".to_owned();
    report.seq = server.seq;
    let document = report.to_bytes().unwrap();
    server.put(&desk, &document, &server.sign(&document));
    let link = desk.adds("nginx", "web", "");
    let window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("is not signed as a report of app-1");
    window.close();
    assert!(kept().is_none());
    desk.sent_nothing();
}

/// docs/ui-plan.md section 5 and C8 4.1: an app is removed from its page. The button does nothing by itself. The window
/// says what goes, and the key signs it there.
#[test]
fn an_app_is_removed_in_the_window() {
    const REMOVE: &str = "/apps/app-1/web/remove";
    let mut desk = Desk::new("window-removes");
    let mut server = Server::new(&desk);
    let base = holds(&desk, ID, &|_| {});
    server.reports(&desk, &running(base));
    let page = desk.visitor.get(SETTINGS).text();
    assert!(page.contains(&format!("action=\"{REMOVE}\"")), "{page}");
    assert!(page.contains("web goes offline, and its container is deleted."));

    let link = desk.goes_on(REMOVE, &[]);
    let waits = |desk: &Desk| desk.world.people().proposals(now(), 10).unwrap().len();
    assert_eq!(waits(&desk), 1, "only the one that runs");
    let mut window = Pretend::open(&desk.folder, RELEASE, &link);
    window.press(&desk.unlock());
    for words in [
        "Remove web from app-1",
        "In the environment production.",
        "web goes offline.",
        "Removes the containers and the images of web.",
        "<footer class=\"bad\">",
        ">Remove app<",
        "action = remove",
    ] {
        window.says(words);
    }
    // Not now: nothing is sent.
    window.send(window.number, "do=close");
    window.close();
    assert_eq!(waits(&desk), 1);

    let link = desk.goes_on(REMOVE, &[]);
    let mut window = Pretend::open(&desk.folder, RELEASE, &link);
    window.press("do=approve");
    window.says("Touch your security key to remove the app");
    window.look();
    window.says("Horizon has your approval and sends it to app-1.");
    window.close();
    let (approval, _) = desk.sent();
    let Ask::App(of, Act::Remove { delete: false }) = &approval.ask else {
        panic!("{approval:?}");
    };
    assert_eq!((of.generation, of.base), (5, Some(base)));

    // Data goes only when somebody chooses that, and it looks different then.
    server.reports(&desk, &|report| {
        running(base)(report);
        report.apps[0].data = vec![sw_docs::v2::report::DataFolder {
            name: "files".to_owned(),
            mb: 412,
            counted: now(),
        }];
    });
    let page = desk.visitor.get(SETTINGS).text();
    assert!(page.contains("You choose whether 412 MB of data is kept."));
    let link = desk.goes_on(REMOVE, &[]);
    let mut window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("value=\"data keep\" aria-pressed=\"true\"");
    window.says("<footer class=\"bad\">");
    window.press("do=data+delete");
    window.says("value=\"data delete\" aria-pressed=\"true\"");
    window.says("<footer class=\"bad wipes\">");
    window.says("This cannot be undone");
    window.press("do=data+keep");
    window.says("<footer class=\"bad\">");
    window.close();

    // Without the text of its approval it can still go. A server that is silent cannot be asked.
    server.reports(&desk, &running([9; 32]));
    let link = desk.goes_on(REMOVE, &[]);
    let window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("Remove web from app-1");
    window.close();
    // Gone meanwhile.
    let link = desk.goes_on(REMOVE, &[]);
    server.reports(&desk, &|report| report.apps.clear());
    let window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("so there is nothing to remove");
    window.close();
    let csrf = desk.csrf.clone();
    let mut post = |to: &str, csrf: &str| desk.visitor.post(to, &[("csrf", csrf)]).status;
    assert_eq!(post(REMOVE, &csrf), 404);
    assert_eq!(post("/apps/app-9/web/remove", &csrf), 404);
    assert_eq!(post(REMOVE, "wrong"), 403);
}

/// What the server found, what is changed before it signs that, and what the window says to it.
type Case = (Result<Image, &'static str>, fn(&mut Facts), &'static str);

/// What `sw` does not believe, and what it says before anybody touches a key. Nothing is ever signed here.
#[test]
fn a_new_app_that_cannot_be_checked() {
    let mut desk = Desk::new("window-lies");
    let mut server = Server::new(&desk);
    // Another key than the pinned one signed the report. The identity is unlocked once.
    server.pinned(&desk, TestKey::new(8).unwrap().software().unwrap());
    let link = desk.adds("nginx", "web", "");
    let mut window = Pretend::open(&desk.folder, RELEASE, &link);
    window.press(&desk.unlock());
    window.says("that app-1 did not sign");
    window.close();
    server.pinned(&desk, server.key.software().unwrap());

    // What the server says about the image.
    let folders = Image {
        folders: vec!["/data".to_owned()],
        ..nginx()
    };
    let other: fn(&mut Facts) = |facts| facts.source.path = "library/redis".to_owned();
    let old: fn(&mut Facts) = |facts| facts.time -= 600;
    let same: fn(&mut Facts) = |_| {};
    let cases: [Case; 5] = [
        (Ok(nginx()), other, "said about another image"),
        (Ok(nginx()), old, "is not of now"),
        (
            Err("not_found"),
            same,
            "found no image docker.io/library/nginx:latest",
        ),
        (Err("unreachable"), same, "cannot reach docker.io"),
        (Ok(folders), same, "keeps data in a folder"),
    ];
    for (found, change, words) in cases {
        let link = desk.adds("nginx", "web", "");
        let (mine, its) = (&desk, &server);
        let window = std::thread::scope(|all| {
            all.spawn(|| its.answers(mine, found, &change));
            Pretend::open(&mine.folder, RELEASE, &link)
        });
        window.says(words);
        assert!(!window.page.contains("value=\"approve\""), "{words}");
        window.close();
    }
    // Without any question to the server: a registry that it does not allow, and a name that was taken meanwhile.
    let link = desk.adds("ghcr.io/example/app", "web", "8080");
    let window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("swn rules registry ghcr.io");
    window.close();
    let link = desk.adds("nginx", "web", "");
    server.reports(&desk, &|report| report.apps[0].name = "web".to_owned());
    let window = Pretend::open(&desk.folder, RELEASE, &link);
    window.says("has an app called web already");
    window.close();
    desk.sent_nothing();
}

/// What `sw` said and showed in a terminal, and how the command ended.
struct Ended {
    how: Result<(), Fail>,
    said: String,
    shown: String,
}

impl Ended {
    fn refused(&self, words: &str) {
        let why = self.how.as_ref().unwrap_err().to_string();
        assert!(why.contains(words), "{words}\n{why}");
    }
}

impl Desk {
    /// The same person at a terminal of the same computer.
    fn types(
        &self,
        answers: &[&str],
        command: impl FnOnce(&mut Cx<'_>) -> Result<(), Fail>,
    ) -> Ended {
        let mut typist = Typist {
            passphrase: self.passphrase.clone(),
            asked: 0,
            said: Vec::new(),
            shown: String::new(),
            answers: answers.iter().map(|&answer| answer.to_owned()).collect(),
        };
        let how = command(&mut Cx {
            folder: self.folder.clone(),
            tty: &mut typist,
            now: system_now,
            keygen: Some(ssh_keygen()),
        });
        Ended {
            how,
            said: typist.said.join("\n"),
            shown: typist.shown,
        }
    }
}

fn web() -> AddApp {
    AddApp {
        node: "app-1".to_owned(),
        image: "nginx".to_owned(),
        name: Some("web".to_owned()),
        ..AddApp::default()
    }
}

/// C8 5.3: an app is added in a terminal, with the sentences of the window, and its buttons as options.
#[test]
fn an_app_is_added_in_a_terminal() {
    let desk = Desk::new("terminal-add");
    let mut server = Server::new(&desk);
    let added = |server: &Server, args: &AddApp| {
        std::thread::scope(|all| {
            all.spawn(|| server.answers(&desk, Ok(nginx()), &|_| {}));
            desk.types(&[], |cx| app::add(cx, args))
        })
    };
    let ended = added(&server, &web());
    assert_eq!(ended.how, Ok(()), "{}", ended.said);
    for words in [
        "Before you sign:",
        "Environment: production. Or with --environment strict: strict.",
        "Who can open it: In my network, at 10.0.0.5. Or with --only-server: Only on this server.",
        "deploy web to app-1 (production)",
        "Official image. It starts with 1.29.4.",
        "image = docker.io/library/nginx",
        "open = home",
        "which asks for 1 signer in production.",
        "Touch your key to sign as admin-ops",
    ] {
        let text = ended.shown.replace("\n    ", " ");
        assert!(text.contains(words), "{words}\n{}", ended.shown);
    }
    assert!(
        ended
            .said
            .contains("app-1 is looking for docker.io/library/nginx.")
    );
    assert!(
        ended
            .said
            .contains("Horizon has your approval and sends it to app-1.")
    );
    assert!(
        ended
            .said
            .contains("How it goes stands on the page of web in Horizon.")
    );
    let (approval, _) = desk.sent();
    let Ask::App(of, Act::Deploy(deploy)) = &approval.ask else {
        panic!("{approval:?}");
    };
    assert_eq!((of.generation, of.base), (1, None));
    assert_eq!(deploy.containers[0].digest, Some([1; 32]));
    assert_eq!(
        (&deploy.page, deploy.open_home),
        (&Some(("web".to_owned(), 80)), true)
    );

    // Each option does what the button does. One of this name was removed, so its number goes on.
    server.reports(&desk, &|report| {
        report.removed = vec![sw_docs::v2::report::RemovedApp {
            app: "web".to_owned(),
            environment: "production".to_owned(),
            generation: 6,
            time: now(),
        }];
    });
    let options = AddApp {
        port: Some("8080".to_owned()),
        page: Some("8080".to_owned()),
        memory: Some("256".to_owned()),
        only_server: true,
        ..web()
    };
    let ended = added(&server, &options);
    assert_eq!(ended.how, Ok(()), "{}", ended.said);
    let (approval, _) = desk.sent();
    let Ask::App(of, Act::Deploy(deploy)) = &approval.ask else {
        panic!("{approval:?}");
    };
    assert_eq!((of.generation, deploy.memory_mb), (7, Some(256)));
    assert_eq!(
        (&deploy.page, deploy.open_home),
        (&Some(("web".to_owned(), 8080)), false)
    );

    // An option that would change nothing is said, and nothing more is signed.
    let held = || desk.world.people().proposals(now(), 10).unwrap().len();
    let before = held();
    let strict = Some("strict".to_owned());
    let elsewhere = AddApp {
        environment: strict.clone(),
        ..web()
    };
    added(&server, &elsewhere).refused("in the environment production, and there it stays");
    let nowhere = AddApp {
        page: Some("9000".to_owned()),
        ..web()
    };
    added(&server, &nowhere).refused("add: --port 9000");
    // The rules of an environment say no, as in the window.
    let other = AddApp {
        environment: strict,
        name: Some("other".to_owned()),
        ..web()
    };
    added(&server, &other).refused("In strict ");
    // Without any question to the server.
    let alone = |args: AddApp| desk.types(&[], |cx| app::add(cx, &args));
    alone(AddApp {
        environment: Some("test".to_owned()),
        ..web()
    })
    .refused("app-1 has no environment test. It has production, strict.");
    alone(AddApp {
        image: "ghcr.io/example/app".to_owned(),
        ..web()
    })
    .refused("swn rules registry ghcr.io");
    alone(AddApp {
        page: Some("0".to_owned()),
        ..web()
    })
    .refused("--page is a port");
    alone(AddApp {
        image: "compose.yml".to_owned(),
        ..web()
    })
    .refused("Compose files");
    server.reports(&desk, &|report| report.apps[0].name = "web".to_owned());
    alone(web())
        .refused("such as: --name web-2. If you just removed it, try again in half a minute.");
    assert!(common::next_question(&desk.world.layout, "app-1").is_none());
    assert_eq!(held(), before);
}

/// C8 5.3 and C6 9: an app is removed in a terminal, on a server that this computer did not know before. Its data goes
/// only with the option for it.
#[test]
fn an_app_is_removed_in_a_terminal() {
    let desk = Desk::new("terminal-removes");
    let mut server = Server::new(&desk);
    let base = holds(&desk, ID, &|_| {});
    let data = |report: &mut Report| {
        running(base)(report);
        report.apps[0].data = vec![sw_docs::v2::report::DataFolder {
            name: "files".to_owned(),
            mb: 412,
            counted: now(),
        }];
    };
    server.reports(&desk, &data);
    let waits = || desk.world.people().proposals(now(), 10).unwrap().len();
    let removes = |answers: &[&str], delete_data: bool| {
        desk.types(answers, |cx| {
            let args = RemoveApp {
                delete_data,
                ..RemoveApp::new("app-1/web", None)?
            };
            app::remove(cx, &args)
        })
    };
    // A server that nobody compared here. Without a yes nothing goes on.
    let nodes = desk.folder.sub("nodes").unwrap();
    nodes.remove("app-1").unwrap();
    let ended = removes(&["no"], false);
    ended.refused("Nothing was pinned.");
    assert!(ended.said.contains("so compare its key once"));
    assert_eq!((ended.shown.as_str(), waits()), ("", 1));

    let ended = removes(&["yes"], false);
    assert_eq!(ended.how, Ok(()), "{}", ended.said);
    for words in [
        "web goes offline.",
        "Its data: Keep 412 MB of data on app-1. Or with --delete-data: Delete 412 MB of data and 2 backups. This cannot be undone.",
        "remove web from app-1 (production)",
        "action = remove",
    ] {
        let text = ended.shown.replace("\n    ", " ");
        assert!(text.contains(words), "{words}\n{}", ended.shown);
    }
    let (approval, _) = desk.sent();
    let Ask::App(of, Act::Remove { delete: false }) = &approval.ask else {
        panic!("{approval:?}");
    };
    assert_eq!((of.generation, of.base), (5, Some(base)));

    server.reports(&desk, &|report| {
        data(report);
        report.apps[0].generation = 5;
    });
    let ended = removes(&[], true);
    assert_eq!(ended.how, Ok(()), "{}", ended.said);
    let text = ended.shown.replace("\n    ", " ");
    assert!(text.contains("Or without --delete-data: Keep 412 MB of data on app-1."));
    let (approval, _) = desk.sent();
    assert!(matches!(
        &approval.ask,
        Ask::App(_, Act::Remove { delete: true })
    ));

    // An old report is said to be old.
    server.reports(&desk, &|report| {
        data(report);
        report.time -= 600;
    });
    let ended = removes(&[], false);
    assert!(
        ended
            .shown
            .contains("  ! What Horizon has from app-1 is 10 minutes old.")
    );

    // Gone meanwhile, a report that another key signed, and what is no name of an app.
    server.reports(&desk, &|report| report.apps.clear());
    removes(&[], false).refused("There is no app web on app-1");
    server.pinned(&desk, TestKey::new(8).unwrap().software().unwrap());
    removes(&[], false).refused("that app-1 did not sign");
    assert_eq!(waits(), 4);
    for (what, words) in [
        ("web", "sw app remove app-1/shop"),
        ("app-1/Web", "not an app's name"),
    ] {
        let why = RemoveApp::new(what, None).unwrap_err().to_string();
        assert!(why.contains(words), "{why}");
    }
}
