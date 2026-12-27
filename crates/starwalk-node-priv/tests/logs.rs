//! C6 7.1 and C10 4.3: the log of an app, from its files to the signed answer.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::Duration;

use common::{NODE, START, World};
use starwalk_node_priv::client::{self, AGENT_SOCKET};
use starwalk_node_priv::logs::{Places, READING, answer, keep};
use starwalk_node_priv::server::Timing;
use sw_docs::hcall::Direction;
use sw_docs::nodestate::app_user;
use sw_docs::v2::Step;
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::logs::Logs;
use sw_docs::v2::wire::Lines;
use sw_journal::lines::check;
use sw_sig::sha256;

const ID: &str = "3q8d5n1w7r2t4y6b9c0e2f4g6h";

fn user_of(app: &str) -> String {
    app_user(&sha256(app.as_bytes()).unwrap())
}

fn line(second: u32, text: &str) -> String {
    format!("2026-12-26T03:15:{second:02}.123456789Z stdout F {text}\n")
}

fn call(app: &str, container: Option<&str>, lines: Lines) -> Hcall {
    Hcall {
        id: Some(ID.to_owned()),
        target: Target::App(app.to_owned()),
        container: container.map(str::to_owned),
        lines,
        ..Hcall::default()
    }
}

/// A server with the apps of 0.1.0, of which `shop` has a log.
fn server(between: Duration) -> World {
    let mut world = World::of_0_1_0();
    world.write_policy(&common::policy());
    world.timing = Timing {
        logs: between,
        ..Timing::default()
    };
    let homes = world.base.join("homes");
    *world.ground.homes.lock().unwrap() = homes.clone();
    let user = user_of("shop");
    let (id, run) = ("ab".repeat(32), homes.join(format!("{user}.run")));
    let data = homes.join(&user).join(format!(
        ".local/share/containers/storage/overlay-containers/{id}/userdata"
    ));
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join("starwalk-shop.cid"), id).unwrap();
    let log = line(1, "ready") + &line(2, "an error") + &line(3, "done \u{1b}[0m");
    fs::write(data.join("ctr.log"), log).unwrap();
    world.start();
    world.ground.asked();
    world
}

fn texts(world: &World, call: &Hcall) -> Result<(Logs, Vec<String>), String> {
    let parts = world.agent(Verb::Logs, call, Vec::new())?;
    assert_eq!(parts.len(), 4);
    let header = Logs::parse(&world.signed(&parts)).unwrap();
    assert_eq!((header.node.as_str(), header.id.as_str()), (NODE, ID));
    assert_eq!(header.time, START);
    let lines = check(&header, &parts[3]).unwrap();
    let lines = lines
        .iter()
        .map(|line| format!("{} {}", line.container.unwrap(), line.text))
        .collect();
    Ok((header, lines))
}

#[test]
fn the_log_of_an_app() {
    let world = server(Duration::ZERO);
    let (header, lines) = texts(&world, &call("shop", None, Lines::default())).unwrap();
    assert_eq!(lines, ["shop ready", "shop an error", "shop done ?[0m"]);
    assert_eq!(header.oldest.unwrap().1, 123);
    assert!(header.next.is_none() && header.container.is_none());
    // The app's user reads it, and is told the names and nothing of the question.
    let user = user_of("shop");
    assert_eq!(world.ground.asked(), [format!("read-log {user} 1 shop")]);
    // One container by name, with a search and with the way back.
    let asked = Lines {
        lines: Some(1),
        find: Some("E".to_owned()),
        slots: Some(2),
        marks: vec!["error".to_owned()],
        ..Lines::default()
    };
    let (header, lines) = texts(&world, &call("shop", Some("shop"), asked.clone())).unwrap();
    assert_eq!(lines, ["shop done ?[0m"]);
    assert_eq!(header.slots.iter().map(|s| s.lines).sum::<u32>(), 3);
    assert_eq!(header.slots.iter().map(|s| s.marked).sum::<u32>(), 1);
    let older = Lines {
        before: header.next,
        ..asked
    };
    let (_, lines) = texts(&world, &call("shop", Some("shop"), older)).unwrap();
    assert_eq!(lines, ["shop an error"]);
    // An app without a container has no lines, and that is no fault.
    let (header, lines) = texts(&world, &call("wiki", None, Lines::default())).unwrap();
    assert!(lines.is_empty() && header.oldest.is_none());
    // The lines of a try that failed: there is none.
    let failed = Lines {
        failed: true,
        ..Lines::default()
    };
    let (header, lines) = texts(&world, &call("shop", None, failed)).unwrap();
    assert!(lines.is_empty() && header.failed);
}

#[test]
fn a_log_that_the_server_does_not_have() {
    let world = server(Duration::ZERO);
    let docker = Hcall {
        target: Target::Docker([7; 32]),
        ..call("shop", None, Lines::default())
    };
    for call in [
        call("nothing", None, Lines::default()),
        call("shop", Some("db"), Lines::default()),
        docker,
    ] {
        assert_eq!(texts(&world, &call).unwrap_err(), "not_found");
    }
    // Nobody was sent to look.
    assert!(world.ground.asked().is_empty());
}

/// What the reader says is from the app's user. The helper signs only an answer to the question that was asked.
#[test]
fn a_reader_that_lies() {
    let world = server(Duration::ZERO);
    let asked = Lines {
        lines: Some(2),
        find: Some("e".to_owned()),
        ..Lines::default()
    };
    let call = call("shop", None, asked);
    let question = call.to_bytes(Verb::Logs, Direction::Request).unwrap();
    let user = user_of("shop");
    let homes = world.base.join("homes");
    let places = Places {
        home: homes.join(&user),
        runtime: homes.join(format!("{user}.run")),
    };
    let honest = answer(&question, &places, 1, &["shop"], READING).unwrap();
    let say = |said: Vec<u8>| {
        *world.ground.said.lock().unwrap() = Some(said);
        texts(&world, &call).map(|answer| answer.1.len())
    };
    assert_eq!(say(honest.clone()), Ok(2));
    let refused = |said: Vec<u8>| assert_eq!(say(said).unwrap_err(), "internal");
    // Other lines than the header counts, no header, nothing, and far too much.
    refused([honest.clone(), b"1.000 shop more\n".to_vec()].concat());
    for said in [&b""[..], b"\n\n", b"starwalk-logs", &[b'\n'; 200_000]] {
        refused(said.to_vec());
    }
    // A true answer to another question.
    let other = |change: &dyn Fn(&mut Hcall), containers: &[&str]| {
        let mut other = call.clone();
        change(&mut other);
        let question = other.to_bytes(Verb::Logs, Direction::Request).unwrap();
        answer(&question, &places, 1, containers, READING).unwrap()
    };
    refused(other(&|c| c.id = Some(ID.replace('3', "2")), &["shop"]));
    refused(other(
        &|c| c.target = Target::App("blog".to_owned()),
        &["shop"],
    ));
    refused(other(&|c| c.container = Some("shop".to_owned()), &["shop"]));
    refused(other(&|c| c.lines.lines = None, &["shop"]));
    refused(other(&|c| c.lines.find = Some("ready".to_owned()), &[]).replace_node());
    refused(other(&|c| c.lines.slots = Some(3), &["shop"]));
    // The name of a server is for the writer to give.
    refused(honest.replace_node());
}

trait ReplaceNode {
    fn replace_node(self) -> Vec<u8>;
}

impl ReplaceNode for Vec<u8> {
    fn replace_node(self) -> Vec<u8> {
        let text = String::from_utf8(self).unwrap();
        text.replacen("reader", "edge-1", 1).into_bytes()
    }
}

#[test]
fn one_log_at_a_time() {
    let world = server(Duration::from_millis(1500));
    let door = world.layout.run_dir.join(AGENT_SOCKET);
    let ask = || {
        let call = call("shop", None, Lines::default());
        let answer = client::call(&door, Verb::Logs, &call, Vec::new())?;
        let header = Logs::parse(&answer[1]).unwrap();
        Ok::<u32, String>(header.lines)
    };
    world.ground.shut(Step::Fetch);
    std::thread::scope(|scope| {
        let first = scope.spawn(ask);
        while world
            .ground
            .waiting
            .load(std::sync::atomic::Ordering::SeqCst)
            == 0
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        // While one is read, and also when its time is over, there is no second.
        assert_eq!(ask().unwrap_err(), "busy");
        std::thread::sleep(Duration::from_millis(1600));
        assert_eq!(ask().unwrap_err(), "busy");
        // A report does not wait for it.
        assert!(!world.report().apps.is_empty());
        world.ground.open();
        assert_eq!(first.join().unwrap(), Ok(3));
    });
    assert_eq!(ask(), Ok(3));
    assert_eq!(ask().unwrap_err(), "busy");
    std::thread::sleep(Duration::from_millis(1600));
    assert_eq!(ask(), Ok(3));
}

/// C2 3.9: the last 200 lines, over all files, and with long lines too.
#[test]
fn the_last_lines_are_kept() {
    let world = World::empty();
    let home = world.base.join("home");
    let logs = home.join("logs");
    fs::create_dir_all(&logs).unwrap();
    // 300 lines in two files, five in each second.
    let long = "x".repeat(990);
    let some = |from: u32, to: u32| -> String {
        let one = |n: u32| {
            let (second, part) = (n / 5, n % 5);
            let time = format!("{:02}:{:02}.{part}00000000Z", second / 60, second % 60);
            format!("2026-12-26T03:{time} stderr F {n:03} {long}\n")
        };
        (from..to).map(one).collect()
    };
    fs::write(logs.join("web.1"), some(0, 180)).unwrap();
    fs::write(logs.join("web"), some(180, 300)).unwrap();
    let kept = |check: bool, from: (u64, u16)| {
        keep(&home, "web", check, from, READING).unwrap();
        let text = fs::read_to_string(logs.join("web.failed")).unwrap();
        let numbers = text.lines().map(|line| {
            let text = line.split(" stdout F ").nth(1).unwrap();
            assert_eq!(text.len(), 994);
            text[..3].parse::<u32>().unwrap()
        });
        numbers.collect::<Vec<_>>()
    };
    assert_eq!(kept(false, (0, 0)), (100..300).collect::<Vec<_>>());
    // Only those of this try: from 03:00:50.200 on is line 252.
    let start = 1_798_254_050;
    assert_eq!(kept(false, (start, 200)), (252..300).collect::<Vec<_>>());
    // Nothing was printed since then, and what was kept before goes.
    assert!(kept(false, (start + 100, 0)).is_empty());
    // The first check has a file of its own.
    assert!(kept(true, (0, 0)).is_empty());
    fs::write(logs.join("web.check"), some(7, 9)).unwrap();
    assert_eq!(kept(true, (0, 0)), [7, 8]);

    // They are read like every other log, in the place of all the others.
    let places = Places {
        home: home.clone(),
        runtime: PathBuf::from("/nowhere"),
    };
    let failed = Lines {
        failed: true,
        ..Lines::default()
    };
    let question = call("shop", None, failed)
        .to_bytes(Verb::Logs, Direction::Request)
        .unwrap();
    for form in [1, 2] {
        let said = answer(&question, &places, form, &["web", "db"], READING).unwrap();
        let said = String::from_utf8(said).unwrap();
        let body = said.split_once("\n\n").unwrap().1;
        assert_eq!(body.lines().count(), 2);
        assert!(body.starts_with("1798254001.200 web 007 x"), "{body:.40}");
    }
    // A link in the place of the file is replaced, and not followed.
    fs::remove_file(logs.join("web.failed")).unwrap();
    symlink(logs.join("web"), logs.join("web.failed")).unwrap();
    assert_eq!(kept(true, (0, 0)), [7, 8]);
    assert_eq!(
        fs::read_to_string(logs.join("web")).unwrap(),
        some(180, 300)
    );
}

/// Once a second, for every app (C10 5).
#[test]
fn the_monitor_looks_after_the_files() {
    let world = server(Duration::ZERO);
    let looks = || {
        let named = world.ground.named.lock().unwrap();
        named.iter().filter(|app| *app == "shop").count()
    };
    let before = looks();
    std::thread::sleep(Duration::from_millis(3300));
    let more = looks() - before;
    assert!((2..=4).contains(&more), "{more}");
    assert!(
        world
            .ground
            .named
            .lock()
            .unwrap()
            .iter()
            .any(|app| app == "wiki")
    );
}

/// The files of an app of version 2 (C9 9.2 point 7).
#[test]
fn log_files_of_version_2() {
    let world = World::empty();
    let home = world.base.join("home");
    let logs = home.join("logs");
    fs::create_dir_all(&logs).unwrap();
    let places = Places {
        home,
        runtime: PathBuf::from("/nowhere"),
    };
    let question = call("shop", None, Lines::default());
    let question = question.to_bytes(Verb::Logs, Direction::Request).unwrap();
    let read = |containers: &[&str]| {
        let said = answer(&question, &places, 2, containers, READING)?;
        let said = String::from_utf8(said).unwrap();
        let body = said.split_once("\n\n").unwrap().1;
        let lines = body.lines().map(|line| line.split_once(' ').unwrap().1);
        Ok::<Vec<String>, String>(lines.map(str::to_owned).collect())
    };
    fs::write(logs.join("web.1"), line(1, "old")).unwrap();
    fs::write(logs.join("web"), line(3, "new")).unwrap();
    fs::write(logs.join("db"), line(2, "ready")).unwrap();
    let all = ["web old", "db ready", "web new"];
    assert_eq!(read(&["web", "db"]).unwrap(), all);
    // A container that never wrote a line, and one with only the older file.
    assert_eq!(read(&["web", "db", "job"]).unwrap(), all);
    fs::rename(logs.join("web"), logs.join("kept")).unwrap();
    assert_eq!(read(&["web"]).unwrap(), ["web old"]);
    // One file with both names is one file.
    fs::hard_link(logs.join("web.1"), logs.join("web")).unwrap();
    assert_eq!(read(&["web"]).unwrap(), ["web old"]);
    // Podman put a new file in the place of a full one, and nobody has looked since.
    for (name, second) in [("job", 7), ("job.0", 6), ("job.1", 5)] {
        fs::write(logs.join(name), line(second, "job")).unwrap();
    }
    assert_eq!(read(&["job"]).unwrap().len(), 3);
    // A link leads nowhere, and what is no file is not waited for.
    symlink(logs.join("kept"), logs.join("link")).unwrap();
    assert!(read(&["link"]).is_err());
    fs::create_dir(logs.join("folder")).unwrap();
    assert!(read(&["folder"]).is_err());
    assert!(answer(b"nothing", &places, 2, &["web"], READING).is_err());
}
