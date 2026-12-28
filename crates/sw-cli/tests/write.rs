//! An approval as `sw` writes it (C2 3, C8 5): from a list of changes, the server's report, and what the server found
//! out about an image or the approval in force.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use sw_cli::Fail;
use sw_cli::write::{Chosen, Place, Typed, Written};
use sw_docs::v2::approval::{Approval, Ask, Change as Act, Deploy, Health, Power, Rights};
use sw_docs::v2::changes::{Asked, Change, Changes};
use sw_docs::v2::facts::{Before, Image};
use sw_docs::v2::policy::{Access, Click, Environment, Policy, Rights as Rule, Set};
use sw_docs::v2::report::{RemovedApp, Report, Updates};
use sw_policy::v2::approval::fits;
use sw_text::{InnerPort, Scalar};

const NOW: u64 = 1_799_006_460;
const ID: &str = "5q2w8r4t6y1p9a3s7d0f5g2h4j";
const OLD: [u8; 32] = [3; 32];
const DAY: u64 = 86_400;

fn report() -> Report {
    let bytes = include_bytes!("../../../tests/vectors/report-2/valid-report.in");
    let mut report = Report::parse(bytes).unwrap();
    report.node = "app-1".to_owned();
    report.environments = vec![Environment::new("production", Set::Normal)];
    report.registries = vec!["docker.io".to_owned(), "ghcr.io".to_owned()];
    report.max_validity = Some(3600);
    report.home_address = None;
    report
}

fn port(port: u16) -> InnerPort {
    InnerPort { port, udp: false }
}

fn nginx() -> Image {
    let line = Scalar::Line.parse("1.*.*").unwrap();
    Image {
        line: line.as_line().cloned(),
        version: "1.29.4".to_owned(),
        digest: [1; 32],
        made: Some(NOW - 40 * DAY),
        first_seen: NOW,
        size_mb: Some(60),
        ports: vec![port(80)],
        folders: Vec::new(),
        user: None,
        health: false,
        link: None,
        before: None,
    }
}

fn typed(image: &str) -> Change {
    Change::Image {
        container: "web".to_owned(),
        typed: image.to_owned(),
    }
}

fn setting(name: &str, value: Option<&str>) -> Change {
    Change::Setting {
        container: "web".to_owned(),
        name: name.to_owned(),
        value: value.map(str::to_owned),
    }
}

fn access(access: Asked, wanted: bool) -> Change {
    Change::Access {
        container: "web".to_owned(),
        access,
        wanted,
    }
}

fn list(approval: Option<[u8; 32]>, changes: Vec<Change>) -> Changes {
    Changes {
        node: "app-1".to_owned(),
        app: "web".to_owned(),
        approval,
        by: "admin-ops".to_owned(),
        time: NOW,
        changes,
    }
}

fn place(report: &Report) -> Place<'_> {
    Place {
        report,
        person: "admin-ops",
        now: NOW,
    }
}

fn add(report: &Report, changes: Vec<Change>, image: &Image, chosen: &Chosen) -> Written {
    place(report)
        .new_app(&list(None, changes), image, chosen, ID.to_owned())
        .unwrap()
}

fn text(written: &Written) -> String {
    String::from_utf8(written.approval.to_bytes().unwrap()).unwrap()
}

fn deploy(approval: &Approval) -> &Deploy {
    match &approval.ask {
        Ask::App(_, Act::Deploy(deploy)) => deploy,
        _ => panic!("no deploy"),
    }
}

fn why<T: std::fmt::Debug>(refused: Result<T, Fail>) -> String {
    match refused.unwrap_err() {
        Fail::Refused(why) => why,
        other => panic!("{other:?}"),
    }
}

#[test]
fn names_of_images_as_people_type_them() {
    for (typed, source, tag) in [
        ("nginx", "docker.io/library/nginx", "latest"),
        (" nginx:1.29 ", "docker.io/library/nginx", "1.29"),
        ("grafana/grafana:12.1", "docker.io/grafana/grafana", "12.1"),
        ("docker.io/nginx", "docker.io/library/nginx", "latest"),
        ("ghcr.io/example/app", "ghcr.io/example/app", "latest"),
        (
            "ghcr.io/example/team/app:v2",
            "ghcr.io/example/team/app",
            "v2",
        ),
        (
            "registry.example.com:5000/app",
            "registry.example.com:5000/app",
            "latest",
        ),
        (
            "registry.example.com:5000/app:3",
            "registry.example.com:5000/app",
            "3",
        ),
    ] {
        let read = Typed::read(typed).unwrap();
        assert_eq!(
            (read.source.to_string().as_str(), read.tag.as_str()),
            (source, tag)
        );
    }
    for typed in [
        "",
        ":",
        "nginx:",
        "Nginx",
        "docker run nginx",
        "https://hub.docker.com/_/nginx",
        "nginx@sha256:00",
        "../nginx",
        "nginx:la test",
        "n\u{430}inx",
    ] {
        assert!(
            matches!(Typed::read(typed), Err(Fail::Refused(_))),
            "{typed}"
        );
    }
}

/// The smallest approval of C2 8, word for word but for its digest, its id and its times.
#[test]
fn typing_a_name_is_enough() {
    let written = add(
        &report(),
        vec![typed("nginx")],
        &nginx(),
        &Chosen::default(),
    );
    assert_eq!(
        text(&written),
        format!(
            "format = starwalk-intent
version = 2
id = {ID}
node = app-1
app = web
environment = production
generation = 1
created = {NOW}
expires = {}
proposer = admin-ops
action = deploy
wait_days = 3
updates = show
page = web 80

[container web]
image = docker.io/library/nginx
line = 1.*.*
version = 1.29.4
digest = sha256:{}
rights = usual
port = 80
health = tcp 80
",
            NOW + 3600,
            "01".repeat(32)
        )
    );
    assert_eq!(
        (written.notes.len(), written.choices.len(), written.signers),
        (0, 0, 1)
    );
}

#[test]
fn a_young_version_is_not_the_first_one() {
    let young = |made: u64| Image {
        made: Some(NOW - made),
        before: Some(Before {
            tag: "1.29.3".to_owned(),
            digest: [2; 32],
            made: NOW - 30 * DAY,
        }),
        ..nginx()
    };
    let version = |name: &str, image: &Image| {
        let written = add(&report(), vec![typed(name)], image, &Chosen::default());
        let version = deploy(&written.approval).containers[0].version.clone();
        let said = written.notes.first().map(|n| (n.text.clone(), n.care));
        (version.unwrap(), said)
    };
    let (first, said) = version("nginx", &young(DAY));
    assert_eq!(first, "1.29.3");
    assert_eq!(
        said.unwrap(),
        (
            "It begins with 1.29.3, and not with the newest version.".to_owned(),
            false
        )
    );
    // Old enough, and one that somebody typed in full.
    assert_eq!(
        version("nginx", &young(3 * DAY)),
        ("1.29.4".to_owned(), None)
    );
    let (first, said) = version("nginx:1.29.4", &young(DAY));
    assert_eq!(first, "1.29.4");
    assert_eq!(
        said.unwrap(),
        ("Version 1.29.4 came out 1 day ago.".to_owned(), true)
    );
    // Nothing older is known.
    let only = Image {
        before: None,
        ..young(60)
    };
    let (first, said) = version("nginx", &only);
    assert_eq!(first, "1.29.4");
    assert!(said.unwrap().1);
}

#[test]
fn what_is_left_to_choose() {
    let mut report = report();
    report
        .environments
        .push(Environment::new("staging", Set::Careful));
    report.home_address = Scalar::Subnet.parse("10.0.0.5/24").unwrap().as_subnet();
    let image = Image {
        ports: vec![
            port(22),
            port(443),
            port(3000),
            InnerPort {
                port: 53,
                udp: true,
            },
        ],
        ..nginx()
    };
    let mut chosen = Chosen::default();
    let written = add(&report, vec![typed("nginx")], &image, &chosen);
    let ways: Vec<(&str, Vec<(&str, bool)>)> = written
        .choices
        .iter()
        .map(|one| {
            (
                one.label,
                one.ways.iter().map(|w| (w.0.as_str(), w.2)).collect(),
            )
        })
        .collect();
    assert_eq!(
        ways,
        [
            (
                "Environment",
                vec![
                    ("environment production", true),
                    ("environment staging", false)
                ]
            ),
            (
                "Port of its page",
                vec![("page 22", false), ("page 443", false), ("page 3000", true)]
            ),
            (
                "Who can open it",
                vec![("open home", true), ("open server", false)]
            ),
        ]
    );
    assert_eq!(written.choices[2].ways[0].1, "In my network, at 10.0.0.5");
    // Every way does what it says, and stands as chosen afterwards.
    for word in ["environment staging", "page 443", "open server"] {
        assert!(chosen.take(word));
        let written = add(&report, vec![typed("nginx")], &image, &chosen);
        let mut all = written.choices.iter().flat_map(|one| &one.ways);
        assert!(all.any(|way| way.0 == word && way.2), "{word}");
    }
    let written = add(&report, vec![typed("nginx")], &image, &chosen);
    assert_eq!(written.approval.environment(), Some("staging"));
    let it = deploy(&written.approval);
    assert_eq!(
        (it.page.clone(), it.open_home),
        (Some(("web".to_owned(), 443)), false)
    );
    for word in ["close", "", "approve", "page x", "open", "open all"] {
        assert!(!Chosen::default().take(word), "{word}");
    }
    // A port that somebody typed is the page, and an environment that is not there is refused.
    let own = Change::Port {
        container: "web".to_owned(),
        port: port(8080),
    };
    let written = add(
        &report,
        vec![typed("nginx"), own],
        &image,
        &Chosen::default(),
    );
    assert_eq!(
        deploy(&written.approval).page,
        Some(("web".to_owned(), 8080))
    );
    let other = Chosen {
        environment: Some("dev".to_owned()),
        ..Chosen::default()
    };
    let refused = place(&report).new_app(
        &list(None, vec![typed("nginx")]),
        &image,
        &other,
        ID.to_owned(),
    );
    assert!(why(refused).contains("no environment dev"));
}

/// Said before anybody touches a key.
#[test]
fn what_cannot_be_added() {
    let report = report();
    let add = |changes: Vec<Change>, image: &Image| {
        why(place(&report).new_app(
            &list(None, changes),
            image,
            &Chosen::default(),
            ID.to_owned(),
        ))
    };
    let folders = Image {
        folders: vec!["/var/lib/data".to_owned()],
        ..nginx()
    };
    assert!(add(vec![typed("nginx")], &folders).contains("keeps data in a folder"));
    let data = Change::Data {
        container: "web".to_owned(),
        path: "/data".to_owned(),
    };
    assert!(add(vec![typed("nginx"), data], &nginx()).contains("keeps data in a folder"));
    let other = add(vec![typed("registry.example.com/app")], &nginx());
    assert!(
        other.contains("takes no images from registry.example.com"),
        "{other}"
    );
    assert!(other.contains("swn rules registry registry.example.com"));
    let second = Change::Image {
        container: "db".to_owned(),
        typed: "postgres".to_owned(),
    };
    assert!(add(vec![typed("nginx"), second], &nginx()).contains("one image"));
    assert!(add(vec![setting("TZ", Some("UTC"))], &nginx()).contains("one image"));
}

/// The app as it runs, and the approval in force.
fn running() -> (Report, Approval) {
    let mut report = report();
    let mut before = add(
        &report,
        vec![typed("nginx"), setting("TZ", Some("UTC"))],
        &nginx(),
        &Chosen::default(),
    )
    .approval;
    before.proposer = "admin-lead".to_owned();
    let mut app = report.apps[0].clone();
    app.name = "web".to_owned();
    app.environment = "production".to_owned();
    (app.generation, app.approval) = (7, Some(OLD));
    app.containers.truncate(1);
    app.containers[0].name = "web".to_owned();
    report.apps = vec![app];
    (report, before)
}

fn change(
    report: &Report,
    before: &Approval,
    from: [u8; 32],
    changes: Vec<Change>,
) -> Result<Written, Fail> {
    place(report).change(
        &list(Some(from), changes),
        before,
        &Chosen::default(),
        ID.to_owned(),
    )
}

#[test]
fn a_change_holds_all_that_was_not_changed() {
    let (report, before) = running();
    let written = change(
        &report,
        &before,
        OLD,
        vec![
            Change::Updates(Updates::SelfDone),
            Change::WaitDays(7),
            Change::Memory(Some(512)),
            Change::Cpu(Some(500)),
            setting("LANG", Some("C.UTF-8")),
            setting("TZ", None),
        ],
    )
    .unwrap();
    let expected = String::from_utf8(before.to_bytes().unwrap())
        .unwrap()
        .replace(
            "generation = 1\n",
            &format!("generation = 8\nbase = sha256:{}\n", "03".repeat(32)),
        )
        .replace("proposer = admin-lead", "proposer = admin-ops")
        .replace(
            "wait_days = 3\nupdates = show",
            "wait_days = 7\nupdates = self",
        )
        .replace(
            "page = web 80\n",
            "page = web 80\nmemory_mb = 512\ncpu_millis = 500\n",
        )
        // What runs now may be newer than what this began with.
        .replace(
            &format!("version = 1.29.4\ndigest = sha256:{}\n", "01".repeat(32)),
            "",
        )
        .replace("setting = TZ=UTC", "setting = LANG=C.UTF-8");
    assert_eq!(text(&written), expected);
    assert!(written.notes.is_empty());
}

#[test]
fn a_change_after_somebody_else_was_faster() {
    let (report, before) = running();
    let written = change(&report, &before, [9; 32], vec![Change::WaitDays(5)]).unwrap();
    assert!(written.notes[0].care);
    assert!(
        written.notes[0]
            .text
            .contains("Somebody changed web after you had begun: admin-lead")
    );
    assert!(text(&written).contains(&format!("base = sha256:{}", "03".repeat(32))));
}

/// What cannot be put in is named, and nothing of it is in the text.
#[test]
fn what_a_change_leaves_out() {
    let (report, mut before) = running();
    if let Ask::App(_, Act::Deploy(it)) = &mut before.ask {
        it.containers[0].access = vec![Power::AllRights, Power::Vpn];
    }
    let gone = Change::Setting {
        container: "db".to_owned(),
        name: "TZ".to_owned(),
        value: Some("UTC".to_owned()),
    };
    let written = change(
        &report,
        &before,
        OLD,
        vec![
            gone,
            setting("DB_PASSWORD", Some("hunter2")),
            access(Asked::Graphics, true),
            access(Asked::AllRights, false),
            access(Asked::Vpn, true),
            access(Asked::Tuner, false),
        ],
    )
    .unwrap();
    let notes: Vec<&str> = written.notes.iter().map(|one| one.text.as_str()).collect();
    assert_eq!(
        notes,
        [
            "The setting TZ of db is left out.",
            "The setting DB_PASSWORD is left out. It looks like a password.",
            "The access graphics is left out.",
        ]
    );
    let text = text(&written);
    assert!(
        !text.contains("hunter2") && !text.contains("DB_PASSWORD") && !text.contains("graphics")
    );
    assert_eq!(deploy(&written.approval).containers[0].access, [Power::Vpn]);
    // Nothing is left: there is nothing to sign, and it says why.
    let nothing = why(change(
        &report,
        &before,
        OLD,
        vec![setting("DB_PASSWORD", Some("hunter2"))],
    ));
    assert!(nothing.contains("nothing to approve") && nothing.contains("looks like a password"));
    let same = why(change(
        &report,
        &before,
        OLD,
        vec![setting("TZ", Some("UTC"))],
    ));
    assert!(same.contains("is like that already"));
}

#[test]
fn an_open_app_stays_open() {
    let (mut report, mut before) = running();
    if let Ask::App(_, Act::Deploy(it)) = &mut before.ask {
        it.open_home = true;
    }
    let open = |report: &Report| {
        let written = change(report, &before, OLD, vec![Change::WaitDays(5)]).unwrap();
        (deploy(&written.approval).open_home, written.choices.len())
    };
    // The server has no address at home for the moment, and then one.
    assert_eq!(open(&report), (true, 0));
    report.home_address = Scalar::Subnet.parse("10.0.0.5/24").unwrap().as_subnet();
    assert_eq!(open(&report), (true, 1));
    report.environments[0]
        .accesses
        .retain(|one| *one != Access::Open);
    assert_eq!(open(&report), (false, 0));
}

/// An approval in force that is of another app or another server, and one of a kind that comes later.
#[test]
fn what_cannot_be_changed() {
    let (report, before) = running();
    let days = || vec![Change::WaitDays(5)];
    let mut other = before.clone();
    other.node = "web-1".to_owned();
    assert!(why(change(&report, &other, OLD, days())).contains("not one of this app"));
    let mut other = before.clone();
    if let Ask::App(of, _) = &mut other.ask {
        of.name = "shop".to_owned();
    }
    assert!(why(change(&report, &other, OLD, days())).contains("not one of this app"));
    let photos = include_bytes!("../../../docs/contracts/examples/intent-2-photos");
    let mut photos = Approval::parse(photos).unwrap();
    if let Ask::App(of, _) = &mut photos.ask {
        of.name = "web".to_owned();
    }
    assert!(why(change(&report, &photos, OLD, days())).contains("has files or folders"));
}

/// C2 6: the server keeps the number of an app that never started, and its environment. The next try goes on from there.
#[test]
fn an_app_that_never_started_can_be_added_again() {
    let (mut there, _) = running();
    there
        .environments
        .push(Environment::new("testing", Set::Normal));
    let app = &mut there.apps[0];
    app.environment = "testing".to_owned();
    app.generation = 7;
    app.approval = None;
    app.containers.clear();
    app.ports.clear();
    let written = add(&there, vec![typed("nginx")], &nginx(), &Chosen::default());
    let of = written.approval.app().unwrap();
    assert_eq!((of.generation, of.base), (8, None));
    assert_eq!(of.environment, "testing");
    // It cannot have another environment, so there is none to choose.
    let environment = |one: &sw_cli::write::Choice| one.label == "Environment";
    assert!(!written.choices.iter().any(environment));
    // One that runs keeps its name.
    let (there, _) = running();
    let list = list(None, vec![typed("nginx")]);
    let taken = place(&there).new_app(&list, &nginx(), &Chosen::default(), ID.to_owned());
    assert!(why(taken).contains("has an app called web already"));
}

/// C6 6: a removed app is known for a day, with its environment and its number. One of another name is not touched by it.
#[test]
fn a_removed_app_can_be_added_again() {
    let (mut there, _) = running();
    there.apps.clear();
    there
        .environments
        .push(Environment::new("testing", Set::Normal));
    let gone = |app: &str, generation| RemovedApp {
        app: app.to_owned(),
        environment: "testing".to_owned(),
        generation,
        time: NOW - 60,
    };
    there.removed = vec![gone("blog", 40), gone("web", 7)];
    let chosen = Chosen {
        environment: Some(there.environments[0].name.clone()),
        ..Chosen::default()
    };
    let written = add(&there, vec![typed("nginx")], &nginx(), &chosen);
    let of = written.approval.app().unwrap();
    assert_eq!((of.generation, of.base), (8, None));
    assert_eq!(of.environment, "testing");
    let environment = |one: &sw_cli::write::Choice| one.label == "Environment";
    assert!(!written.choices.iter().any(environment));

    there.removed.pop();
    let written = add(&there, vec![typed("nginx")], &nginx(), &chosen);
    let of = written.approval.app().unwrap();
    assert_eq!((of.generation, of.base), (1, None));
    assert_eq!(Some(&of.environment), chosen.environment.as_ref());
    assert!(written.choices.iter().any(environment));
}

/// C2 3.1: what ends an app, and the choice about its data only where it has some.
#[test]
fn an_app_is_removed() {
    let (mut there, before) = running();
    let (generation, base) = (there.apps[0].generation, there.apps[0].approval);
    there.apps[0].data.clear();
    there.apps[0].copies.clear();
    let remove = |there: &Report, before: Option<&Approval>, chosen: &Chosen| {
        place(there).removal("web", before, chosen, ID.to_owned())
    };
    let mut chosen = Chosen::default();
    let written = remove(&there, Some(&before), &chosen).unwrap();
    let of = written.approval.app().unwrap();
    assert_eq!((of.generation, of.base), (generation + 1, base));
    assert!(text(&written).ends_with("action = remove\ndata = keep\n"));
    assert!(written.choices.is_empty());
    assert!(
        written.notes[0]
            .note
            .as_deref()
            .unwrap()
            .contains("none is lost")
    );
    // Without data there is nothing to delete, whatever was sent.
    assert!(chosen.take("data delete"));
    let written = remove(&there, Some(&before), &chosen).unwrap();
    assert!(text(&written).ends_with("data = keep\n"));

    // With some it says how much. It stays unless somebody chooses otherwise.
    let folder = |mb| sw_docs::v2::report::DataFolder {
        name: "files".to_owned(),
        mb,
        counted: NOW,
    };
    there.apps[0].data = vec![folder(412)];
    let written = remove(&there, None, &Chosen::default()).unwrap();
    assert!(text(&written).ends_with("data = keep\n"));
    let ways = &written.choices[0].ways;
    assert_eq!(ways[0].1, "Keep 412 MB of data on app-1");
    assert_eq!(ways[1].1, "Delete 412 MB of data. This cannot be undone");
    assert_eq!((ways[0].2, ways[1].2), (true, false));
    let written = remove(&there, None, &chosen).unwrap();
    assert!(text(&written).ends_with("data = delete\n"));
    assert!(chosen.take("data keep") && !chosen.delete && !chosen.take("data"));

    // One that is not there any more.
    there.apps.clear();
    assert!(why(remove(&there, None, &chosen)).contains("nothing to remove"));
}

/// What `sw` refuses for the server is what the server refuses: the same answer for each rule and each app.
#[test]
fn the_same_answer_as_the_server() {
    let policy = include_bytes!("../../../docs/contracts/examples/policy-2");
    let mut policy = Policy::parse(policy).unwrap();
    policy.registries = vec!["docker.io".to_owned()];
    (policy.memory_mb_per_app, policy.cpu_millis_per_app) = (None, None);
    let (mut report, before) = running();
    report.registries.clone_from(&policy.registries);
    let base = deploy(&before).clone();
    let mut apps = vec![base.clone()];
    let changes: [fn(&mut Deploy); 9] = [
        |it| it.updates = Updates::SelfDone,
        |it| it.wait_days = 0,
        |it| it.memory_mb = Some(64),
        |it| it.containers[0].rights = Rights::Only(Vec::new()),
        |it| it.containers[0].access = vec![Power::Vpn],
        |it| it.containers[0].access = vec![Power::AllRights, Power::ServerNetwork],
        |it| it.containers[0].image.registry = "ghcr.io".to_owned(),
        |it| it.containers[0].health = Some(Health::Running),
        |it| {
            it.updates = Updates::Touch;
            it.memory_mb = Some(64);
            it.containers[0].rights = Rights::Only(Vec::new());
        },
    ];
    for change in changes {
        let mut one = base.clone();
        change(&mut one);
        apps.push(one);
    }
    let mut rules: Vec<Environment> = [Set::Normal, Set::Careful, Set::Strict]
        .map(|set| Environment::new("production", set))
        .to_vec();
    rules.push(Environment {
        rights: Rule::None,
        clicks: vec![Click::Start],
        ..rules[0].clone()
    });
    let mut said = [0, 0];
    for rule in &rules {
        for app in &apps {
            let mine = place(&report).refuses(rule, app);
            assert_eq!(mine.is_none(), fits(&policy, rule, app), "{mine:?} {app:?}");
            said[usize::from(mine.is_none())] += 1;
        }
    }
    assert!(said[0] > 10 && said[1] > 10, "{said:?}");
}
