#![cfg(test)]
//! Looking for new versions (C2 3.8, C10 5.1): when a server asks, what it writes down, and what its report says.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::thread::sleep;
use std::time::{Duration, Instant};

use common::{START, World, policy, quiet, until, user};
use starwalk_node_priv::server::Timing;
use starwalk_node_priv::versions::{Door, Registry};
use sw_docs::v2::approval::{Approval, Ask, Change};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::lookup::{Ask as Question, Found, Lookup, Miss, Outcome, Said, Versions};
use sw_docs::v2::policy::{Environment, Mirror, Policy, Set};
use sw_docs::v2::report::{Found as Offered, Report, Trouble, Updates};
use sw_docs::v2::{Action, Running};
use sw_frame::Frame;
use sw_sig::sha256;
use sw_text::{Source, VersionLine};

const NGINX: &str = "docker.io/library/nginx";
const DAY: u64 = 86_400;
const HOUR: u64 = 3600;
const NONE: [&str; 0] = [];

fn source(text: &str) -> Source {
    let (registry, path) = text.split_once('/').unwrap();
    Source {
        registry: registry.to_owned(),
        path: path.to_owned(),
    }
}

fn rules() -> Policy {
    let mut policy = policy();
    policy.registries = vec!["docker.io".to_owned(), "ghcr.io".to_owned()];
    for environment in &mut policy.environments {
        *environment = Environment::new(&environment.name, Set::Normal);
    }
    policy
}

/// What people approved for an app with one container, `web`, that waits three days.
fn approved(app: &str, image: &str, line: &str, tag: &str) -> Vec<u8> {
    let example =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/intent-2");
    let mut approval = Approval::parse(&fs::read(example).unwrap()).unwrap();
    let Ask::App(of, Change::Deploy(deploy)) = &mut approval.ask else {
        panic!("the example is a deploy");
    };
    app.clone_into(&mut of.name);
    deploy.containers[0].image = source(image);
    deploy.containers[0].line = Some(VersionLine::parse(line).unwrap());
    deploy.containers[0].version = Some(tag.to_owned());
    approval.to_bytes().unwrap()
}

/// Lays an app of today down, as a deploy will leave it. Its content is 1.
fn lay(world: &World, app: &str, image: &str, line: &str, tag: &str) {
    let approval = approved(app, image, line, tag);
    let digest = sha256(&approval).unwrap();
    let state = AppState {
        app: app.to_owned(),
        environment: "production".to_owned(),
        generation: 1,
        user: user(app),
        form: 2,
        approval: Some(digest),
        removed: None,
        data_kept: false,
        stopped: false,
        self_off: false,
        undo_until: None,
        docker_until: None,
        open: None,
        ports: Vec::new(),
        runs: vec![Running {
            container: "web".to_owned(),
            source: source(image),
            tag: Some(tag.to_owned()),
            digest: [1; 32],
            seen: START - 10 * DAY,
        }],
        before: Vec::new(),
        not_again: Vec::new(),
        copies: Vec::new(),
        clicked: Vec::new(),
        used: Vec::new(),
    };
    for (folder, name, bytes) in [
        ("approvals", hex(&digest), approval),
        ("apps", app.to_owned(), state.to_bytes().unwrap()),
    ] {
        let folder = world.layout.state_dir.join(folder);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join(name), bytes).unwrap();
    }
    world.ground.set(app, true);
    world.shelf.put(image, tag, 1);
}

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A server with the app `web` on nginx 1.29.4. Somebody may ask for a look as often as they like.
fn server() -> World {
    let mut world = World::enrolled();
    world.stop();
    world.write_policy(&rules());
    world.timing = Timing {
        looks: Duration::ZERO,
        ..Timing::default()
    };
    lay(&world, "web", NGINX, "1.*.*", "1.29.4");
    world.start();
    world
}

fn look(world: &World) -> Result<(), String> {
    let answer = world.agent(Verb::Look, &Hcall::default(), Vec::new())?;
    assert_eq!(answer.len(), 1);
    Ok(())
}

fn later(world: &World, seconds: u64) {
    world.system.now.fetch_add(seconds, Ordering::SeqCst);
}

/// The first report that says this. A server gives 40 a minute.
fn reports(world: &World, what: &str, is: impl Fn(&Report) -> bool) -> Report {
    for _ in 0..30 {
        let report = world.report();
        if is(&report) {
            return report;
        }
        sleep(Duration::from_millis(100));
    }
    panic!("{what}");
}

fn tags(found: &[Offered]) -> Vec<&str> {
    found.iter().map(|f| f.version.tag.as_str()).collect()
}

fn file_of(world: &World, image: &str) -> PathBuf {
    let name = hex(&sha256(image.as_bytes()).unwrap());
    world.layout.state_dir.join("versions").join(name)
}

fn seen(world: &World, image: &str) -> Versions {
    Versions::parse(&fs::read(file_of(world, image)).unwrap()).unwrap()
}

#[test]
fn a_look_finds_a_version_and_it_waits() {
    let world = server();
    world.shelf.put(NGINX, "1.29.5", 2);
    world.shelf.put(NGINX, "2.0.1", 3);
    world.shelf.put(NGINX, "3.0.0", 4);
    look(&world).unwrap();
    assert_eq!(
        world.shelf.asked(),
        [
            "tags docker.io/library/nginx 1.29.4",
            "digest docker.io/library/nginx 1.29.5",
            "digest docker.io/library/nginx 1.29.4",
            "about docker.io/library/nginx 2",
            "about docker.io/library/nginx 1",
        ]
    );
    let report = world.report();
    assert_eq!((report.looked, report.trouble.len()), (Some(START), 0));
    let app = &report.apps[0];
    assert!(app.fits);
    assert_eq!((app.updates, app.wait_days), (Some(Updates::Show), Some(3)));
    assert_eq!(tags(&app.waiting), ["1.29.5"]);
    assert_eq!(app.waiting[0].seen, START);
    assert_eq!(tags(&app.ready), NONE);
    assert_eq!(app.next[0].tag, "2.0.1");
    // What was seen is in a file of root alone.
    let file = file_of(&world, NGINX);
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
    let written = seen(&world, NGINX);
    assert_eq!((written.looked, written.code), (START, Outcome::Ok));
    assert_eq!(written.seen.len(), 2);
    // Ready in the moment when the wait is over, without another look.
    later(&world, 3 * DAY - 1);
    assert_eq!(tags(&world.reported("web").ready), NONE);
    later(&world, 1);
    let app = world.reported("web");
    assert_eq!(tags(&app.ready), ["1.29.5"]);
    assert_eq!(tags(&app.waiting), NONE);
}

/// The time lasts over a new start. Without the file the wait starts anew.
#[test]
fn a_new_start_keeps_the_first_time() {
    let mut world = server();
    world.shelf.put(NGINX, "1.29.5", 2);
    look(&world).unwrap();
    later(&world, 3 * DAY);
    world.restart();
    // Nobody knows yet whether the registry still gives it.
    assert_eq!(tags(&world.reported("web").ready), NONE);
    look(&world).unwrap();
    let app = world.reported("web");
    assert_eq!(
        (tags(&app.ready), app.ready[0].seen),
        (vec!["1.29.5"], START)
    );
    for damage in ["", "format = starwalk-versions\nversion = 1\n"] {
        world.stop();
        fs::write(file_of(&world, NGINX), damage).unwrap();
        world.start();
        look(&world).unwrap();
        let app = world.reported("web");
        assert_eq!(tags(&app.ready), NONE);
        assert_eq!(app.waiting[0].seen, START + 3 * DAY);
    }
}

/// Every 6 hours, and soon after the start.
#[test]
fn a_server_looks_by_itself() {
    let world = server();
    sleep(Duration::from_millis(300));
    assert_eq!(world.shelf.asked(), NONE);
    later(&world, 300);
    reports(&world, "no first look", |r| r.looked == Some(START + 300));
    assert_eq!(world.shelf.asked().len(), 2);
    // The second look comes after three to six hours.
    later(&world, 3 * HOUR - 300);
    sleep(Duration::from_millis(300));
    assert_eq!(world.shelf.asked(), NONE);
    later(&world, 3 * HOUR + 300);
    let at = START + 6 * HOUR + 300;
    reports(&world, "no second look", |r| r.looked == Some(at));
    world.shelf.asked();
    later(&world, 6 * HOUR - 1);
    sleep(Duration::from_millis(300));
    assert_eq!(world.shelf.asked(), NONE);
    later(&world, 1);
    reports(&world, "no third look", |r| r.looked == Some(at + 6 * HOUR));
    // A clock that was set back does not hold it off.
    world.shelf.asked();
    world.system.now.store(START, Ordering::SeqCst);
    sleep(Duration::from_millis(300));
    later(&world, 6 * HOUR);
    until("no look after the clock was set back", || {
        !world.shelf.asked().is_empty()
    });
}

/// Docker Hub says that there were too many questions: nobody asks it before the time is over, whoever wants to.
#[test]
fn a_limit_is_kept() {
    let world = server();
    world.shelf.put(NGINX, "1.29.5", 2);
    look(&world).unwrap();
    world.shelf.asked();
    world
        .shelf
        .fails("docker.io", Outcome::RegistryLimit, Some(900));
    look(&world).unwrap();
    assert_eq!(world.shelf.asked().len(), 1);
    let report = world.report();
    assert_eq!(report.trouble[0].registry, "docker.io");
    assert_eq!(report.trouble[0].trouble, Trouble::Limit);
    // What was known stays known.
    assert_eq!(tags(&report.apps[0].waiting), ["1.29.5"]);
    assert_eq!(seen(&world, NGINX).code, Outcome::RegistryLimit);
    world.shelf.works();
    look(&world).unwrap();
    later(&world, 899);
    sleep(Duration::from_millis(300));
    assert_eq!(world.shelf.asked(), NONE);
    assert_eq!(world.report().trouble.len(), 1);
    later(&world, 1);
    reports(&world, "it was not asked again", |r| r.trouble.is_empty());
    assert_eq!(world.shelf.asked().len(), 3);
}

#[test]
fn a_registry_that_does_not_answer_is_asked_again() {
    let mut world = server();
    world.stop();
    lay(
        &world,
        "photos",
        "ghcr.io/photos/server",
        "v*.*.*",
        "v2.1.0",
    );
    lay(&world, "faces", "ghcr.io/photos/faces", "v*.*.*", "v2.1.0");
    world.start();
    world.shelf.put(NGINX, "1.29.5", 2);
    world.shelf.fails("ghcr.io", Outcome::Unreachable, None);
    look(&world).unwrap();
    // One question is enough to know, and the other registry is asked.
    let asked = world.shelf.asked();
    assert_eq!(asked.iter().filter(|a| a.contains("ghcr.io")).count(), 1);
    let report = world.report();
    assert_eq!(report.trouble.len(), 1);
    assert_eq!(report.trouble[0].registry, "ghcr.io");
    assert_eq!(report.trouble[0].trouble, Trouble::Timeout);
    // Somebody who asks wants to know whether it answers again.
    world.shelf.works();
    look(&world).unwrap();
    assert_eq!(world.report().trouble, []);
    // By itself after an hour, and then only this one.
    world.shelf.fails("ghcr.io", Outcome::Unreachable, None);
    look(&world).unwrap();
    world.shelf.works();
    world.shelf.asked();
    later(&world, HOUR);
    reports(&world, "it was not asked again", |r| r.trouble.is_empty());
    let asked = world.shelf.asked();
    assert!(!asked.is_empty() && asked.iter().all(|a| a.contains("ghcr.io")));
}

#[test]
fn what_is_gone_is_said() {
    let world = server();
    world.shelf.tags.lock().unwrap().clear();
    world.shelf.put(NGINX, "1.29.5", 2);
    look(&world).unwrap();
    let report = world.report();
    assert_eq!(report.apps[0].gone[0].tag, "1.29.4");
    assert_eq!(report.trouble, []);
    world.shelf.fails("docker.io", Outcome::NotFound, None);
    look(&world).unwrap();
    let report = world.report();
    assert_eq!(report.trouble[0].trouble, Trouble::Gone);
    assert_eq!(report.apps[0].gone[0].tag, "1.29.4");
    assert_eq!(report.apps[0].waiting, []);
}

/// A list that is too long is not everything: the version that runs is asked about all the same.
#[test]
fn a_list_that_is_too_long_leaves_the_rest() {
    let world = server();
    world.shelf.fails("docker.io", Outcome::TooLarge, None);
    look(&world).unwrap();
    let asked = world.shelf.asked();
    assert_eq!(asked[1], "digest docker.io/library/nginx 1.29.4");
    let report = world.report();
    assert_eq!((report.looked, report.trouble.len()), (Some(START), 0));
    assert_eq!(seen(&world, NGINX).code, Outcome::TooLarge);
}

#[test]
fn what_wants_more_is_said_and_not_taken() {
    let world = server();
    world.shelf.put(NGINX, "1.29.5", 2);
    world.shelf.put(NGINX, "1.29.6", 3);
    world.shelf.ports.lock().unwrap().insert(3, vec![80, 443]);
    look(&world).unwrap();
    later(&world, 3 * DAY);
    look(&world).unwrap();
    let app = world.reported("web");
    assert_eq!(app.wants_more[0].tag, "1.29.6");
    assert_eq!(tags(&app.ready), ["1.29.5"]);
}

/// A clock that is not right would write down a wrong first time.
#[test]
fn nobody_looks_without_a_right_clock() {
    let mut world = server();
    world.system.synced.store(false, Ordering::SeqCst);
    world.restart();
    assert_eq!(look(&world), Err("clock".to_owned()));
    later(&world, 7 * HOUR);
    sleep(Duration::from_millis(300));
    assert_eq!(world.shelf.asked(), NONE);
    assert!(!file_of(&world, NGINX).exists());
    assert_eq!(world.report().looked, None);
}

#[test]
fn only_what_the_rules_name_is_asked() {
    let mut world = server();
    let mut rules = rules();
    rules.registries = vec!["ghcr.io".to_owned()];
    world.write_policy(&rules);
    look(&world).unwrap();
    assert_eq!(world.shelf.asked(), NONE);
    assert!(!world.reported("web").fits);
    // A mirror stands in for the registry. What is written down has the name that people approved.
    rules.registries = vec!["docker.io".to_owned()];
    rules.mirrors = vec![Mirror {
        registry: "docker.io".to_owned(),
        from: "mirror.example.com/hub".to_owned(),
    }];
    world.write_policy(&rules);
    let mirror = "mirror.example.com/hub/library/nginx";
    world.shelf.put(mirror, "1.29.4", 1);
    world.shelf.put(mirror, "1.29.5", 2);
    look(&world).unwrap();
    let asked = world.shelf.asked();
    assert_eq!(asked.len(), 5);
    assert!(asked.iter().all(|a| a.contains(mirror)), "{asked:?}");
    assert_eq!(seen(&world, NGINX).source, source(NGINX));
    assert_eq!(tags(&world.reported("web").waiting), ["1.29.5"]);
    world
        .shelf
        .fails("mirror.example.com", Outcome::Unreachable, None);
    look(&world).unwrap();
    assert_eq!(world.report().trouble[0].registry, "mirror.example.com");
    // An app of 0.1.0 has no line, so there is nothing to ask for.
    world.stop();
    let world = World::updated();
    look(&world).unwrap();
    assert_eq!(world.shelf.asked(), NONE);
}

/// While a registry takes its time, the server does everything else.
#[test]
fn nothing_waits_for_a_registry() {
    let mut world = server();
    let shelf = world.shelf.clone();
    let gate = shelf.gate.lock().unwrap();
    later(&world, 300);
    until("no question came", || {
        !shelf.asked.lock().unwrap().is_empty()
    });
    let began = Instant::now();
    assert_eq!(world.report().looked, None);
    world.press(Action::Restart, "web").unwrap();
    world.ends("web");
    // Not even its end.
    world.stop();
    assert!(began.elapsed() < Duration::from_secs(5));
    drop(gate);
}

/// The agent's own count can be taken over, so the helper counts too (C5 10).
#[test]
fn looks_are_counted() {
    let mut world = server();
    world.timing = Timing::default();
    world.restart();
    look(&world).unwrap();
    assert_eq!(look(&world), Err("busy".to_owned()));
}

/// Nobody can say what an app may be when its approval is lost or was changed, or speaks of another app.
#[test]
fn an_app_without_its_approval_is_damaged() {
    let spoil: [fn(&World, &Path); 3] = [
        |_, file| fs::remove_file(file).unwrap(),
        |_, file| {
            let text = fs::read_to_string(file).unwrap();
            fs::write(file, text.replace("wait_days = 3", "wait_days = 0")).unwrap();
        },
        // Whole, and named by the app's own file, but people approved it for another app.
        |world, file| {
            let other = approved("other", NGINX, "1.*.*", "1.29.4");
            let digest = hex(&sha256(&other).unwrap());
            fs::write(file.with_file_name(&digest), other).unwrap();
            let app = world.layout.state_dir.join("apps/web");
            let was = file.file_name().unwrap().to_str().unwrap();
            let text = fs::read_to_string(&app).unwrap();
            assert!(text.contains(was));
            fs::write(&app, text.replace(was, &digest)).unwrap();
        },
    ];
    for change in spoil {
        let mut world = server();
        world.stop();
        let folder = world.layout.state_dir.join("approvals");
        let file = fs::read_dir(folder).unwrap().next().unwrap().unwrap();
        change(&world, &file.path());
        world.start();
        look(&world).unwrap();
        assert_eq!(world.shelf.asked(), NONE);
        assert_eq!(world.report().apps, []);
        assert!(world.press(Action::Restart, "web").is_err());
    }
}

/// The report says that a version is ready. The update itself is not built yet, so no click takes it.
#[test]
fn a_click_takes_nothing_yet() {
    let mut world = server();
    world.shelf.put(NGINX, "1.29.5", 2);
    look(&world).unwrap();
    later(&world, 3 * DAY);
    assert_eq!(tags(&world.reported("web").ready), ["1.29.5"]);
    world.ground.asked();
    let refused = world.press(Action::Update, "web");
    assert_eq!(refused, Err("nothing_ready".to_owned()));
    assert_eq!(world.ground.asked(), NONE);
}

/// The door to the lookup, with a program behind it that says what the test wants.
#[test]
fn an_answer_to_another_question_is_thrown_away() {
    let world = World::empty();
    let path = world.layout.run_dir.join("lookup.sock");
    let door = Door {
        path: path.clone(),
        log: quiet,
    };
    let question = Lookup {
        ask: Question::Digest("1.29.5".to_owned()),
        source: source(NGINX),
        private: false,
    };
    let miss = |outcome| {
        Err(Miss {
            outcome,
            retry: None,
        })
    };
    // Nobody is there.
    assert_eq!(door.ask(&question), miss(Outcome::Unreachable));
    let listener = UnixListener::bind(&path).unwrap();
    let found = |said: Said| Found {
        ask: said.kind(),
        result: Ok(said),
    };
    let digest = found(Said::Digest([2; 32])).to_bytes().unwrap();
    let list = found(Said::Tags {
        left_out: 0,
        tags: vec!["1.29.5".to_owned()],
    });
    let limit = Found {
        ask: question.ask.kind(),
        result: Err(Miss {
            outcome: Outcome::RegistryLimit,
            retry: Some(60),
        }),
    };
    let cases = [
        (digest, Ok(Said::Digest([2; 32]))),
        (limit.to_bytes().unwrap(), limit.result.clone()),
        (list.to_bytes().unwrap(), miss(Outcome::BadAnswer)),
        (b"digest = 1\n".to_vec(), miss(Outcome::BadAnswer)),
    ];
    for (says, expected) in cases {
        let asked = question.to_bytes().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut got = vec![0; Frame::new(1, vec![asked.clone()]).to_bytes().unwrap().len()];
                stream.read_exact(&mut got).unwrap();
                assert!(got.ends_with(&asked));
                let answer = Frame::new(sw_frame::OK_TYPE, vec![says]);
                stream.write_all(&answer.to_bytes().unwrap()).unwrap();
            });
            assert_eq!(door.ask(&question), expected);
        });
    }
}
