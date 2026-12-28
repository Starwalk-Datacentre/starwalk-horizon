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

use common::desk::{make_key, package_for, ssh_keygen};
use common::visitor::{Visitor, person_of, pressed_open, with_password};
use common::{Wanted, World, config, now, sha256};
use starwalk_horizon_web::{Clock, Handle, Timing};
use sw_cli::Fail;
use sw_cli::commands::system_now;
use sw_cli::folder::Folder;
use sw_cli::window::{Setup, run};
use sw_docs::SwConf;
use sw_docs::v2::approval::List;
use sw_docs::v2::open::Window;
use sw_frame::read_frame;
use sw_frame::window::{FromWindow, Page, TO_WINDOW};
use sw_sig::{Namespace, Require, verify};
use sw_store::Role;
use sw_text::PublicKey;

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
    _web: Handle,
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
            _web: web,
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
