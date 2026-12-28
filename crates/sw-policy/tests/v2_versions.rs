#![cfg(test)]
//! Which version is ready (C2 3.8), by this server's own clock, and what a server asks for.

mod common;

use common::example;
use sw_docs::v2::approval::{Approval, Ask, Change, Container, Deploy, Mount, What};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::lookup::{MAX_SEEN, Outcome, Versions};
use sw_docs::v2::policy::Policy;
use sw_docs::v2::report::Found;
use sw_docs::v2::{Running, Version};
use sw_policy::Reading;
use sw_policy::v2::versions::{
    ASKED, ASKED_OLD, Market, Offer, Stand, Wanted, Wishes, behind, below, candidates, line_for,
    lowest, next_line, note, offer, tidy, wanted,
};
use sw_text::{InnerPort, Source, VersionLine};

const DAY: u64 = 86_400;
const NOW: u64 = 1_800_000_000;

fn source(text: &str) -> Source {
    let (registry, path) = text.split_once('/').unwrap();
    Source {
        registry: registry.to_owned(),
        path: path.to_owned(),
    }
}

fn line(text: &str) -> VersionLine {
    VersionLine::parse(text).unwrap()
}

fn port(port: u16) -> InnerPort {
    InnerPort { port, udp: false }
}

/// One app, what it runs, and what this server saw. It waits three days.
struct World {
    app: AppState,
    deploy: Deploy,
    policy: Policy,
    market: Market,
    clock: Reading,
}

impl World {
    /// Containers with their source, their line and the version that runs. Its content is 1.
    fn new(containers: &[(&str, &str, &str, &str)]) -> World {
        let approval = Approval::parse(example("intent-2").as_bytes()).unwrap();
        let Ask::App(_, Change::Deploy(deploy)) = approval.ask else {
            panic!("the example is a deploy");
        };
        let mut deploy = *deploy;
        let like = deploy.containers.pop().unwrap();
        let mut runs = Vec::new();
        let mut policy = Policy::parse(example("policy-2").as_bytes()).unwrap();
        policy.registries.clear();
        for (name, image, in_line, tag) in containers {
            deploy.containers.push(Container {
                name: (*name).to_owned(),
                image: source(image),
                line: Some(line(in_line)),
                ..like.clone()
            });
            policy.registries.push(source(image).registry);
            runs.push(Running {
                container: (*name).to_owned(),
                source: source(image),
                tag: Some((*tag).to_owned()),
                digest: [1; 32],
                seen: NOW - 100 * DAY,
            });
        }
        let mut world = World {
            app: AppState {
                app: "web".to_owned(),
                environment: "production".to_owned(),
                generation: 1,
                user: sw_docs::nodestate::app_user(&[7; 32]),
                form: 2,
                approval: Some([2; 32]),
                removed: None,
                data_kept: false,
                stopped: false,
                self_off: false,
                undo_until: None,
                docker_until: None,
                open: None,
                ports: Vec::new(),
                runs,
                before: Vec::new(),
                not_again: Vec::new(),
                copies: Vec::new(),
                clicked: Vec::new(),
                used: Vec::new(),
            },
            deploy,
            policy,
            market: Market::default(),
            clock: Reading {
                now: NOW,
                synchronised: true,
            },
        };
        world.wants(1, &[80], &["/data"]);
        for (_, image, _, tag) in containers {
            world.sees(image, tag, 1, 100 * DAY);
        }
        world
    }

    fn nginx() -> World {
        World::new(&[("web", "docker.io/library/nginx", "1.*.*", "1.29.4")])
    }

    /// The source gives this content for the tag now, and this server saw it first so long ago.
    fn sees(&mut self, image: &str, tag: &str, digest: u8, ago: u64) {
        let stand = self.market.stands.entry(image.to_owned()).or_default();
        stand.now.insert(tag.to_owned(), [digest; 32]);
        let seen = self.market.seen.entry(image.to_owned());
        let versions = seen.or_insert_with(|| empty(image));
        let then = Reading {
            now: self.clock.now - ago,
            synchronised: true,
        };
        note(versions, tag, [digest; 32], then);
    }

    fn wants(&mut self, digest: u8, ports: &[u16], folders: &[&str]) {
        let wishes = Wishes {
            ports: ports.iter().map(|p| port(*p)).collect(),
            folders: folders.iter().map(|f| (*f).to_owned()).collect(),
        };
        self.market.wishes.insert([digest; 32], Some(wishes));
    }

    fn offer(&self) -> Offer {
        let (app, deploy) = (&self.app, &self.deploy);
        offer(app, deploy, &self.policy, &self.market, self.clock)
    }

    fn ready(&self) -> Vec<String> {
        tags(&self.offer().ready)
    }

    fn waiting(&self) -> Vec<String> {
        tags(&self.offer().waiting)
    }
}

fn empty(image: &str) -> Versions {
    Versions {
        source: source(image),
        looked: NOW,
        code: Outcome::Ok,
        seen: Vec::new(),
    }
}

fn tags(found: &[Found]) -> Vec<String> {
    let row = |f: &Found| format!("{} {}", f.version.container, f.version.tag);
    found.iter().map(row).collect()
}

const NGINX: &str = "docker.io/library/nginx";
const NONE: [&str; 0] = [];

#[test]
fn version_waits_by_our_own_clock() {
    let mut world = World::nginx();
    assert_eq!(world.offer(), Offer::default());
    world.wants(2, &[80], &["/data"]);
    world.sees(NGINX, "1.29.5", 2, 3 * DAY - 1);
    assert_eq!(world.ready(), NONE);
    assert_eq!(world.waiting(), ["web 1.29.5"]);
    world.clock.now += 1;
    assert_eq!(world.ready(), ["web 1.29.5"]);
    assert_eq!(world.waiting(), NONE);
    // A clock that is not right ends no wait, and neither does one that went back.
    world.clock.synchronised = false;
    assert_eq!(world.ready(), NONE);
    world.clock.synchronised = true;
    world.clock.now -= 50 * DAY;
    assert_eq!(world.ready(), NONE);
    assert_eq!(world.waiting(), ["web 1.29.5"]);
    // Nothing is written down by a clock that is not right.
    let mut versions = empty(NGINX);
    let wrong = Reading {
        now: 5,
        synchronised: false,
    };
    note(&mut versions, "1.29.6", [3; 32], wrong);
    assert_eq!(versions.seen, []);
    // Without a first time nothing is ready, also when nobody has to wait.
    world.deploy.wait_days = 0;
    let stand = world.market.stands.get_mut(NGINX).unwrap();
    stand.now.insert("1.29.6".to_owned(), [2; 32]);
    world.clock.now = NOW;
    assert_eq!(world.ready(), ["web 1.29.5"]);
}

#[test]
fn new_content_starts_to_wait_again() {
    let mut world = World::nginx();
    world.wants(2, &[], &[]);
    world.wants(3, &[], &[]);
    world.sees(NGINX, "1.29.5", 2, 10 * DAY);
    assert_eq!(world.ready(), ["web 1.29.5"]);
    world.sees(NGINX, "1.29.5", 3, 0);
    assert_eq!(world.ready(), NONE);
    assert_eq!(world.offer().waiting[0].version.digest, [3; 32]);
    assert_eq!(world.offer().waiting[0].seen, NOW);
    // The version that runs gets new content: this waits too.
    let mut world = World::nginx();
    world.wants(4, &[], &[]);
    world.sees(NGINX, "1.29.4", 4, 0);
    assert_eq!(world.waiting(), ["web 1.29.4"]);
    world.clock.now += 3 * DAY;
    assert_eq!(world.ready(), ["web 1.29.4"]);
    // A second look does not change the first time.
    let before = world.market.seen[NGINX].clone();
    world.sees(NGINX, "1.29.4", 4, 0);
    assert_eq!(world.market.seen[NGINX], before);
}

#[test]
fn failed_version_is_not_taken_by_a_click() {
    let mut world = World::nginx();
    for (digest, tag) in [(2, "1.29.5"), (3, "1.29.6")] {
        world.wants(digest, &[], &[]);
        world.sees(NGINX, tag, digest, 10 * DAY);
    }
    assert_eq!(world.ready(), ["web 1.29.6"]);
    world.app.not_again.push(Version {
        container: "web".to_owned(),
        tag: "1.29.6".to_owned(),
        digest: [3; 32],
    });
    assert_eq!(world.ready(), ["web 1.29.5"]);
    // Another content of the same name is another version.
    world.wants(4, &[], &[]);
    world.sees(NGINX, "1.29.6", 4, 10 * DAY);
    assert_eq!(world.ready(), ["web 1.29.6"]);
}

#[test]
fn version_that_wants_more_is_not_taken() {
    for (ports, folders) in [(&[80, 443][..], &[][..]), (&[], &["/data", "/more"])] {
        let mut world = World::nginx();
        world.wants(2, &[80], &["/data"]);
        world.wants(3, ports, folders);
        world.sees(NGINX, "1.29.5", 2, 10 * DAY);
        world.sees(NGINX, "1.29.6", 3, 10 * DAY);
        let offer = world.offer();
        assert_eq!(tags(&offer.ready), ["web 1.29.5"]);
        assert_eq!(offer.wants_more[0].tag, "1.29.6");
        assert_eq!(offer.wants_more.len(), 1);
        // What people gave the app already is not more.
        let container = &mut world.deploy.containers[0];
        container.ports = vec![port(443)];
        container.mounts.push(Mount {
            what: What::Data("more".to_owned()),
            write: true,
            path: "/more".to_owned(),
        });
        assert_eq!(world.ready(), ["web 1.29.6"]);
        assert_eq!(world.offer().wants_more, []);
    }
}

/// Nobody guesses what an image wants.
#[test]
fn an_unknown_image_is_asked_about_first() {
    let mut world = World::nginx();
    world.market.wishes.clear();
    world.sees(NGINX, "1.29.5", 2, 10 * DAY);
    world.sees(NGINX, "1.29.6", 3, 10 * DAY);
    world.sees(NGINX, "1.29.7", 4, DAY);
    let offer = world.offer();
    assert_eq!(offer.ready, []);
    // The highest that waits, what runs, and the highest that is old enough.
    let asked: Vec<u8> = offer.ask.iter().map(|(_, digest)| digest[0]).collect();
    assert_eq!(asked, [4, 1, 3]);
    // When nobody can say what it wants, it is not taken.
    world.wants(1, &[80], &[]);
    world.wants(2, &[80], &[]);
    world.market.wishes.insert([3; 32], None);
    assert_eq!(world.ready(), ["web 1.29.5"]);
    // When the registry has no word about what runs, the approval says what the app has.
    world.market.wishes.insert([1; 32], None);
    world.wants(2, &[80, 81], &[]);
    assert_eq!(world.ready(), NONE);
    world.wants(2, &[80], &[]);
    assert_eq!(world.ready(), ["web 1.29.5"]);
}

#[test]
fn images_of_one_publisher_move_together() {
    const SERVER: &str = "ghcr.io/photos/server";
    const FACES: &str = "ghcr.io/photos/faces";
    let two = |a, b| {
        World::new(&[
            ("server", a, "v*.*.*", "v2.1.0"),
            ("faces", b, "v*.*.*", "v2.1.0"),
        ])
    };
    let mut world = two(SERVER, FACES);
    world.wants(2, &[], &[]);
    world.wants(3, &[80, 81], &[]);
    // One of them is there and the other one is not.
    world.sees(SERVER, "v2.2.0", 2, 10 * DAY);
    assert_eq!(world.offer(), Offer::default());
    // The younger one decides.
    world.sees(FACES, "v2.2.0", 2, DAY);
    assert_eq!(world.ready(), NONE);
    assert_eq!(world.waiting(), ["faces v2.2.0", "server v2.2.0"]);
    world.clock.now += 2 * DAY;
    assert_eq!(world.ready(), ["faces v2.2.0", "server v2.2.0"]);
    // One that wants more holds both.
    world.sees(SERVER, "v2.3.0", 2, 5 * DAY);
    world.sees(FACES, "v2.3.0", 3, 5 * DAY);
    assert_eq!(world.ready(), ["faces v2.2.0", "server v2.2.0"]);
    // One that failed holds both.
    world.app.not_again.push(Version {
        container: "faces".to_owned(),
        tag: "v2.2.0".to_owned(),
        digest: [2; 32],
    });
    assert_eq!(world.ready(), NONE);
    // One that has no line holds both.
    world.app.not_again.clear();
    world.deploy.containers[0].line = None;
    assert_eq!(world.ready(), NONE);

    // Others move alone: the official images, another publisher, another registry, another version.
    let mut others = vec![
        two("docker.io/library/server", "docker.io/library/faces"),
        two(SERVER, "ghcr.io/other/faces"),
        two(SERVER, "quay.io/photos/faces"),
    ];
    let mut apart = two(SERVER, FACES);
    apart.app.runs[1].tag = Some("v2.0.0".to_owned());
    others.push(apart);
    for mut world in others {
        let image = world.app.runs[0].source.to_string();
        world.wants(2, &[], &[]);
        world.sees(&image, "v2.2.0", 2, 10 * DAY);
        let ready = world.ready();
        assert!(ready.contains(&"server v2.2.0".to_owned()), "{image}");
        assert!(!ready.contains(&"faces v2.2.0".to_owned()), "{image}");
    }
}

#[test]
fn next_line_is_the_next_not_the_newest() {
    let next = |of: &str, tags: &[&str]| {
        let tags: Vec<String> = tags.iter().map(|t| (*t).to_owned()).collect();
        next_line(&line(of), &tags).map(|(line, tag)| format!("{line} {tag}"))
    };
    let postgres = [
        "15.9-alpine",
        "16.4-alpine",
        "17.2-alpine",
        "17.10-alpine",
        "17.11",
        "17.11-alpine3.20",
        "18.1-alpine",
        "17-alpine",
        "latest",
    ];
    let found = next("16.*-alpine", &postgres);
    assert_eq!(found.as_deref(), Some("17.*-alpine 17.10-alpine"));
    assert_eq!(next("18.*-alpine", &postgres), None);
    let two = ["1.28.9", "1.30.1", "1.31.0", "2.0.1"];
    assert_eq!(next("1.29.*", &two).as_deref(), Some("1.30.* 1.30.1"));
    assert_eq!(next("1.31.*", &two).as_deref(), Some("2.0.* 2.0.1"));
    // There is nothing beyond a line that holds every number, or one without any.
    assert_eq!(next("*.*.*", &two), None);
    assert_eq!(next("latest", &["latest", "stable"]), None);
    assert_eq!(next("8", &["7", "9", "10"]).as_deref(), Some("9 9"));

    let mut world = World::nginx();
    let stand = world.market.stands.get_mut(NGINX).unwrap();
    let after = (line("2.*.*"), "2.0.1".to_owned());
    stand.next.insert("1.*.*".to_owned(), after);
    let offer = world.offer();
    assert_eq!(offer.next[0].container, "web");
    assert_eq!(offer.next[0].tag, "2.0.1");
    assert_eq!(offer.ready, []);
}

/// Each rule about the source itself, one at a time.
#[test]
fn only_what_the_registry_gives_and_the_rules_allow() {
    let good = || {
        let mut world = World::nginx();
        world.wants(2, &[], &[]);
        world.sees(NGINX, "1.29.5", 2, 10 * DAY);
        world
    };
    assert_eq!(good().ready(), ["web 1.29.5"]);
    assert_eq!(wanted(&good().app, &good().deploy, &good().policy).len(), 1);
    type Spoil = (&'static str, fn(&mut World));
    let spoil: [Spoil; 7] = [
        ("it is no longer there", |w| {
            w.market.stands.get_mut(NGINX).unwrap().now.remove("1.29.5");
        }),
        ("nobody asked yet", |w| w.market.stands.clear()),
        ("the registry is not allowed", |w| {
            w.policy.registries.clear()
        }),
        ("the container has no line", |w| {
            w.deploy.containers[0].line = None
        }),
        ("an app of 0.1.0", |w| w.app.form = 1),
        ("the app was removed", |w| w.app.removed = Some(NOW)),
        ("what runs has no name", |w| w.app.runs[0].tag = None),
    ];
    for (why, change) in spoil {
        let mut world = good();
        change(&mut world);
        assert_eq!(world.offer(), Offer::default(), "{why}");
    }
    for (tag, why) in [("1.29.3", "lower"), ("2.0.0", "not in the line")] {
        let mut world = World::nginx();
        world.wants(2, &[], &[]);
        world.sees(NGINX, tag, 2, 10 * DAY);
        assert_eq!(world.offer(), Offer::default(), "{why}");
    }
    let mut world = good();
    let stand = world.market.stands.get_mut(NGINX).unwrap();
    stand.now.remove("1.29.4");
    stand.gone.insert("1.29.4".to_owned());
    assert_eq!(world.offer().gone[0].tag, "1.29.4");
    assert_eq!(world.ready(), ["web 1.29.5"]);
}

#[test]
fn a_server_asks_for_few_versions() {
    let wanted = Wanted {
        source: source(NGINX),
        line: line("1.*"),
        tag: "1.5".to_owned(),
        wait: 30 * DAY,
    };
    let tags: Vec<String> = (0..60).map(|n| format!("1.{n}")).collect();
    let mut versions = empty(NGINX);
    let asked = candidates(&wanted, &tags, &versions.seen, NOW);
    assert_eq!(asked.len(), ASKED + 1);
    assert_eq!((asked[0], asked[ASKED]), ("1.59", "1.5"));
    // One new version a day, and a wait of 30 days: the highest that is old enough is asked too.
    for n in 6..60 {
        let then = Reading {
            now: NOW - (59 - n) * DAY,
            synchronised: true,
        };
        note(&mut versions, &format!("1.{n}"), [9; 32], then);
    }
    let asked = candidates(&wanted, &tags, &versions.seen, NOW);
    assert_eq!(asked.len(), ASKED + ASKED_OLD + 1);
    assert_eq!(asked[ASKED..], ["1.29", "1.28", "1.5"]);

    // Where a list starts: the lowest that runs, by its numbers.
    let runs = ["v2.10.0", "v2.9.1", "v10.0.0"];
    assert_eq!(lowest(runs.into_iter()), Some("v2.9.1"));
    assert_eq!(lowest([].into_iter()), None);
}

/// The file never gets too long, and what counts is never what goes.
#[test]
fn the_oldest_that_nobody_needs_goes_first() {
    let mut versions = empty(NGINX);
    let mut stand = Stand::default();
    for n in 0..300_u64 {
        let then = Reading {
            now: NOW + n,
            synchronised: true,
        };
        note(&mut versions, &format!("1.{n}"), [1; 32], then);
    }
    stand.now.insert("1.0".to_owned(), [1; 32]);
    stand.now.insert("1.1".to_owned(), [2; 32]);
    tidy(&mut versions, &stand);
    assert_eq!(versions.seen.len(), MAX_SEEN);
    let has = |tag: &str| versions.seen.iter().any(|seen| seen.tag == tag);
    assert!(has("1.0") && has("1.299") && has("1.45"));
    assert!(!has("1.1") && !has("1.44"));
    let bytes = versions.to_bytes().unwrap();
    assert_eq!(Versions::parse(&bytes).unwrap(), versions);
}

/// The table of C1 3.4.2, and what registries give beside it.
#[test]
fn a_typed_name_becomes_a_line() {
    for (typed, tag, line) in [
        ("16-alpine", "16.9-alpine", "16.*-alpine"),
        ("latest", "1.29.4", "1.*.*"),
        ("2026.11.1", "2026.11.1", "*.*.*"),
        ("nightly", "nightly", "nightly"),
        // The numbers that somebody typed stay.
        ("1.29", "1.29.4", "1.29.*"),
        ("2026.11", "2026.11.1", "2026.11.*"),
        ("1.29.4", "1.29.4", "1.*.*"),
        ("v2", "v2.7.0", "v2.*.*"),
        ("release", "v2.7.0", "v2.*.*"),
        ("alpine3.22", "1.29.4-alpine3.22", "1.*.*-alpine3.22"),
        ("16.9-alpine3.22", "16.9-alpine3.22", "16.*-alpine3.22"),
        // One number is a name that moves, or a version that does not.
        ("16", "16", "16"),
        ("2022-latest", "2022-latest", "2022-latest"),
        (
            "2022-CU14-ubuntu-22.04",
            "2022-CU14-ubuntu-22.04",
            "2022-CU14-ubuntu-22.04",
        ),
        ("sha-3f2a91c", "sha-3f2a91c", "sha-3f2a91c"),
        // A day in a name.
        (
            "RELEASE.2026-12-03T21-11-05Z",
            "RELEASE.2026-12-03T21-11-05Z",
            "RELEASE.*-*-*T*-*-*Z",
        ),
        // More than a line can hold is a name.
        (
            "1.2.3.4.5.6.7.8.9.10",
            "1.2.3.4.5.6.7.8.9.10",
            "1.2.3.4.5.6.7.8.9.10",
        ),
    ] {
        let made = line_for(typed, tag).unwrap();
        assert_eq!(made.as_str(), line, "{typed}");
        assert!(made.holds(tag), "{typed}");
    }
}

#[test]
fn what_may_stand_behind_a_name() {
    let tags: Vec<String> = [
        "1",
        "1.28.1",
        "1.29",
        "1.29.3",
        "1.29.4",
        "1.29.4-alpine",
        "1.29.3-alpine",
        "1.29-alpine",
        "1.29.4-alpine-slim",
        "1.29.4-perl",
        "10.0.1",
        "16",
        "16.10-alpine",
        "16.9-alpine",
        "16.9-alpine3.22",
        "16.9beta1",
        "17.1-alpine",
        "20261203",
        "alpine",
        "latest",
        "99999999999999999999.1",
        "1.29.5-rc.1",
    ]
    .iter()
    .map(|tag| (*tag).to_owned())
    .collect();
    let of = |typed: &str| behind(typed, &tags).join(" ");
    assert_eq!(of("16-alpine"), "16.10-alpine 16.9-alpine");
    assert_eq!(of("1"), "1.29.4 1.29.3 1.29");
    assert_eq!(of("1.29"), "1.29.4 1.29.3");
    assert_eq!(of("latest"), "10.0.1 1.29.4 1.29.3");
    assert_eq!(of("alpine"), "17.1-alpine 16.10-alpine 16.9-alpine");
    assert_eq!(
        of("mainline-alpine-slim"),
        "1.29.4-alpine-slim 10.0.1 1.29.4"
    );
    // A whole version is what it is.
    for whole in ["1.29.4", "1.29.4-perl", "16.9-alpine", "sha-3f2a91c"] {
        assert_eq!(of(whole), "", "{whole}");
    }
    let lower = |line: &str, tag: &str| {
        let line = VersionLine::parse(line).unwrap();
        below(&line, tag, &tags).join(" ")
    };
    assert_eq!(lower("1.*.*", "1.29.4"), "1.29.3 1.28.1");
    assert_eq!(lower("16.*-alpine", "16.10-alpine"), "16.9-alpine");
    assert_eq!(lower("latest", "latest"), "");
}
