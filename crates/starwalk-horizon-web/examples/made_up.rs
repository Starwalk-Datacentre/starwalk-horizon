//! Horizon with made up servers, to try the pages: `cargo run -p starwalk-horizon-web --example made_up`.
//!
//! The web process and its certificates are the real ones, in a temporary folder that goes when the program ends. The
//! servers are played by this program: they report, and they do what is pressed. So that a browser needs no certificate,
//! a small door on 127.0.0.1 holds the admin's certificate and session and passes requests on. That door is why this is
//! an example and nothing that is installed: whoever reaches it is the admin of the made up servers.
//!
//! Options: `--port N`, by default 8787. `--apps N` puts that many apps on the first server. `--images FILE` shows the
//! icons that real images get. A line is an app and its image, such as `notes registry.example.com/notes`, or a server
//! and its system after an equals sign, such as `web-1 = Linux 6`. An app that is not there yet is added. `--open N`
//! keeps a log that follows open for that many seconds, by default 300, before it goes on as a fresh page. After signing
//! out the sign in page stays, and it takes the password that the program prints. `--new` shows Horizon to a new user,
//! who has a certificate and an activation code and no password yet.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use common::{Browser, TLS13, World, now, sha256};
use rustls::ClientConfig;
use starwalk_horizon_issuer as issuer;
use starwalk_horizon_web::{Timing, nodes};
use sw_docs::v2::Action;
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::policy::{Access, Environment, Set};
use sw_docs::v2::receipt::{Kind, Receipt};
use sw_docs::v2::report::{App, Container, Doing, Report};
use sw_docs::v2::wire::{Read, ReadKind};
use sw_docs::v2::{Running, State};
use sw_docs::{Deploy, Icall, Intent, Op};
use sw_horizon::{Layout, outbox};
use sw_journal::lines;
use sw_sig::Namespace;
use sw_store::{
    Answered, Bundle, Change, Health, How, NewProposal, PersonEvent, Reading, ReceiptRow,
    ReportRow, Role, State as Stands, Usage, View,
};
use sw_testkit::TestKey;
use sw_text::{Image, Source};

const PASSWORD: &str = "tulip-orbit-quartz-lamp";
const CODE: &str = "MADE-UPAB";
const MINUTE: u64 = 60;
const HOUR: u64 = 3600;
const DAY: u64 = 86_400;
/// How long an action takes here.
const ACTION: u64 = 5;
/// Nobody is root on a made up server, so a lock ends by itself.
const LOCKED: u64 = 90;

/// A number that looks random and is the same each time.
fn noise(seed: u64) -> u64 {
    let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// A value around `middle` that moves slowly with the time, and is higher in the afternoon.
fn wave(middle: u32, seed: u64, at: u64) -> u32 {
    let step = 7 * MINUTE;
    let part = |n: u64| i64::try_from(noise(seed ^ (n * 7919)) % 1000).unwrap() - 500;
    let (from, inside) = (at / step, i64::try_from(at % step).unwrap());
    let step = i64::try_from(step).unwrap();
    let smooth = (part(from) * (step - inside) + part(from + 1) * inside) / step;
    let hour = i64::try_from(at % DAY / HOUR).unwrap();
    let noon = 300 - (hour - 15).abs() * 40;
    let middle = i64::from(middle);
    u32::try_from((middle + middle * (smooth + noon) / 1400).max(0)).unwrap()
}

/// An app that this program plays.
struct Play {
    app: App,
    cpu: u32,
    memory: u32,
    seed: u64,
    /// What is being done, until when, and by whom with which click.
    doing: Option<(Action, u64, String, String)>,
}

struct Server {
    name: &'static str,
    key: TestKey,
    report: Report,
    apps: Vec<Play>,
    load: u32,
    memory: u32,
    disk: u32,
    /// Since when it is silent.
    silent: Option<u64>,
    /// The next report is due.
    due: u64,
}

fn app(
    name: &str,
    state: State,
    since: u64,
    parts: &[(&str, &str, &str, u32, u32)],
    port: u16,
) -> Play {
    let containers: Vec<Container> = parts
        .iter()
        .map(|(part, path, tag, _, _)| Container {
            name: (*part).to_owned(),
            state,
            since,
            restarts: if state == State::Failed { 6 } else { 0 },
            cpu_millis: 0,
            memory_mb: 0,
            source: Source {
                registry: "registry.example.com".to_owned(),
                path: (*path).to_owned(),
            },
            tag: Some((*tag).to_owned()),
            digest: sha256(format!("{path}:{tag}").as_bytes()),
        })
        .collect();
    let mut app = template().apps.remove(1);
    app.name = name.to_owned();
    app.environment = "production".to_owned();
    app.form = 2;
    app.generation = 3;
    app.state = state;
    app.since = since;
    app.ports.iter_mut().for_each(|published| {
        published.container = containers[0].name.clone();
        published.host = port;
    });
    app.containers = containers;
    Play {
        app,
        cpu: parts.iter().map(|p| p.3).sum(),
        memory: parts.iter().map(|p| p.4).sum(),
        seed: name.bytes().fold(7, |sum, b| sum * 31 + u64::from(b)),
        doing: None,
    }
}

/// A report that is valid, to begin with.
fn template() -> Report {
    Report::parse(include_bytes!(
        "../../../tests/vectors/report-2/valid-report.in"
    ))
    .unwrap()
}

impl Play {
    /// Puts the load of this moment on its containers.
    fn measure(&mut self, at: u64) -> Usage {
        // Before its state began, it ran.
        let on = at < self.app.since || matches!(self.app.state, State::Running | State::Unhealthy);
        let (cpu, memory) = if on {
            (
                wave(self.cpu, self.seed, at),
                wave(self.memory * 4, self.seed + 1, at / 6) / 4,
            )
        } else {
            (0, 0)
        };
        let n = u32::try_from(self.app.containers.len()).unwrap();
        for (place, container) in self.app.containers.iter_mut().enumerate() {
            let rest = u32::from(place == 0);
            container.cpu_millis = cpu / n + cpu % n * rest;
            container.memory_mb = memory / n + memory % n * rest;
        }
        Usage {
            cpu,
            memory,
            disk: 0,
        }
    }

    fn turn(&mut self, state: State, at: u64) {
        self.app.state = state;
        self.app.since = at;
        for container in &mut self.app.containers {
            container.state = state;
            container.since = at;
            container.restarts = 0;
        }
    }
}

impl Server {
    fn new(
        name: &'static str,
        seed: u64,
        (cores, memory_mb): (u32, u32),
        (load, memory, disk): (u32, u32, u32),
        apps: Vec<Play>,
    ) -> Server {
        let mut report = template();
        report.node = name.to_owned();
        report.epoch = 1;
        report.seq = 0;
        report.rseq = 0;
        report.cert_expires = now() + 61 * DAY;
        report.cores = cores;
        report.memory_mb = memory_mb;
        report.locked = None;
        report.trouble.clear();
        report.docker_containers.clear();
        report.docker_left_out = None;
        report.docker = sw_docs::v2::report::Docker::None;
        report.docker_environment = None;
        report.cut = false;
        report.registries = vec!["docker.io".to_owned(), "ghcr.io".to_owned()];
        report.more_devices.clear();
        report.policy_digest = sha256(name.as_bytes());
        report.environments = vec![Environment::new("production", Set::Normal)];
        Server {
            name,
            key: TestKey::new(u8::try_from(seed).unwrap()).unwrap(),
            report,
            apps,
            load,
            memory,
            disk,
            silent: None,
            due: 0,
        }
    }

    fn usage(&self, at: u64) -> Usage {
        let seed = u64::from(self.report.cores) * 131 + u64::from(self.load);
        // A disk fills up slowly, by two hundredths in five days.
        let days = u32::try_from(now().saturating_sub(at) / DAY).unwrap();
        Usage {
            cpu: wave(self.load, seed, at).min(100),
            memory: (wave(self.memory * 5, seed + 1, at / 8) / 5).min(100),
            disk: self.disk.saturating_sub(if self.disk > 80 {
                days * 9 / 10
            } else {
                days / 9
            }),
        }
    }

    /// A report as of `at`, as the listener stores it. Its old ones are only for the charts.
    fn report(&mut self, view: &mut View, at: u64) {
        let usage = self.usage(at);
        let report = &mut self.report;
        report.seq += 1;
        report.time = at;
        report.uptime = u32::try_from(23 * DAY + at % DAY).unwrap();
        report.cpu_percent = usage.cpu;
        report.memory_percent = usage.memory;
        report.disk_percent = usage.disk;
        report.disk_free_mb = (100 - usage.disk) * 2100;
        let mut held: Vec<(String, Usage, Health)> = Vec::new();
        for play in &mut self.apps {
            let used = play.measure(at);
            play.app.doing = play.doing.as_ref().map(|(action, _, _, _)| Doing {
                action: *action,
                step: None,
                step_mb: None,
            });
            // Some days were not so good.
            let bad = noise(play.seed + at / DAY).is_multiple_of(11)
                && at % DAY / HOUR == noise(play.seed + at / DAY) % 24;
            let sick =
                play.app.since <= at && matches!(play.app.state, State::Failed | State::Unhealthy);
            let health = match play.app.state {
                State::Stopped if play.app.since <= at => Health::Neither,
                _ if sick || bad => Health::Bad,
                _ => Health::Well,
            };
            held.push((play.app.name.clone(), used, health));
        }
        report.apps = self.apps.iter().map(|p| p.app.clone()).collect();
        report.apps.sort_by(|a, b| a.name.cmp(&b.name));
        let document = report.to_bytes().unwrap();
        let mut readings = vec![Reading {
            app: None,
            usage: Some(usage),
            health: Health::Well,
        }];
        readings.extend(held.iter().map(|(name, usage, health)| Reading {
            app: Some(name),
            usage: Some(*usage),
            health: *health,
        }));
        let signature = self
            .key
            .sign_software(Namespace::Report, &document)
            .unwrap();
        view.put_report(&ReportRow {
            node: self.name,
            epoch: report.epoch,
            seq: report.seq,
            received: at,
            document: &document,
            signature: &signature,
            readings: &readings,
        })
        .unwrap();
        self.due = at + 30;
    }

    fn receipt(&mut self, view: &mut View, at: u64, app: Option<&str>, what: &Did<'_>) {
        let signed = Receipt::parse(include_bytes!(
            "../../../tests/vectors/receipt-2/valid-signed.in"
        ))
        .unwrap();
        let mut receipt = Receipt::parse(include_bytes!(
            "../../../tests/vectors/receipt-2/valid-click.in"
        ))
        .unwrap();
        self.report.rseq += 1;
        receipt.node = self.name.to_owned();
        receipt.epoch = 1;
        receipt.rseq = self.report.rseq;
        receipt.time = at;
        receipt.kind = what.kind;
        receipt.action = (!matches!(what.kind, Kind::Bundle | Kind::Local)).then_some(what.action);
        receipt.by = what.by.map(str::to_owned);
        receipt.reference = what.id.map(str::to_owned);
        what.result.0.clone_into(&mut receipt.result);
        what.result.1.clone_into(&mut receipt.code);
        receipt.target = app.map_or(Target::Server, |app| Target::App(app.to_owned()));
        receipt.generation = (what.kind == Kind::Intent).then_some(3);
        receipt.signatures = what
            .approved
            .iter()
            .map(|person| {
                let mut signature = signed.signatures[0].clone();
                signature.person = Some((*person).to_owned());
                signature
            })
            .collect();
        // What runs after it, and until when an update can be taken back.
        let play = self.apps.iter().find(|play| Some(&*play.app.name) == app);
        receipt.images = play
            .filter(|_| matches!(what.action, Action::Update | Action::Deploy))
            .map(|play| {
                play.app
                    .containers
                    .iter()
                    .map(|part| Running {
                        container: part.name.clone(),
                        source: part.source.clone(),
                        tag: part.tag.clone(),
                        digest: part.digest,
                        seen: at - 6 * HOUR,
                    })
                    .collect()
            })
            .unwrap_or_default();
        receipt.copy = None;
        receipt.undo_until =
            (what.action == Action::Update && what.result.1 == "ok").then_some(at + 7 * DAY);
        let document = receipt.to_bytes().unwrap();
        let signature = self
            .key
            .sign_software(Namespace::Report, &document)
            .unwrap();
        self.report.rdigest = sha256(&document);
        view.put_receipt(&ReceiptRow {
            node: self.name,
            epoch: 1,
            rseq: receipt.rseq,
            received: at,
            kind: receipt.kind.as_str(),
            reference: receipt.reference.as_deref(),
            app,
            item: &receipt.digest,
            document: &document,
            signature: &signature,
        })
        .unwrap();
    }

    /// Takes a click or refuses it, by the same rules as a server.
    fn click(&mut self, click: &Click) -> Option<&'static str> {
        let until = now() + ACTION;
        if self.report.locked.is_some() {
            return Some("locked");
        }
        let Target::App(name) = &click.target else {
            self.report.locked = Some(now());
            return None;
        };
        let Some(play) = self.apps.iter_mut().find(|p| p.app.name == *name) else {
            return Some("unknown_app");
        };
        if play.doing.is_some() {
            return Some("busy");
        }
        let off = matches!(play.app.state, State::Stopped | State::Done);
        if (click.verb == Action::Start) != off {
            return Some("nothing_to_do");
        }
        play.doing = Some((click.verb, until, click.id.clone(), click.by.clone()));
        None
    }

    fn work(&mut self, layout: &Layout, view: &mut View) {
        if self.silent.is_some() {
            return;
        }
        for name in outbox::list(layout, self.name).unwrap() {
            let Ok(Some(frame)) = outbox::read(layout, self.name, &name) else {
                continue;
            };
            let _ = outbox::remove(layout, self.name, &name);
            if let Ok(click) = Click::parse(&frame.parts[0]) {
                let code = self.click(&click);
                let answer = Answered {
                    status: if code.is_some() {
                        "refused"
                    } else {
                        "received"
                    }
                    .to_owned(),
                    code: code.map(str::to_owned),
                };
                view.put_answer(self.name, &click.id, now(), &answer)
                    .unwrap();
                if code.is_none() && click.verb == Action::Lock {
                    let did = Did {
                        kind: Kind::Click,
                        approved: &[],
                        action: Action::Lock,
                        by: Some(&click.by),
                        id: Some(&click.id),
                        result: ("applied", "ok"),
                    };
                    self.receipt(view, now(), None, &did);
                }
                self.due = 0;
            } else if let Ok(read) = Read::parse(&frame.parts[0]) {
                match read.kind {
                    ReadKind::Logs => self.logs(view, &read),
                    _ => self.due = 0,
                }
            }
        }
        for at in 0..self.apps.len() {
            let Some((action, until, id, by)) = self.apps[at].doing.clone() else {
                continue;
            };
            if now() < until {
                continue;
            }
            let play = &mut self.apps[at];
            play.doing = None;
            play.turn(
                if action == Action::Stop {
                    State::Stopped
                } else {
                    State::Running
                },
                now(),
            );
            let name = play.app.name.clone();
            let did = Did {
                kind: Kind::Click,
                approved: &[],
                action,
                by: Some(&by),
                id: Some(&id),
                result: ("applied", "ok"),
            };
            self.receipt(view, now(), Some(&name), &did);
            self.due = now() + 1;
        }
        if self
            .report
            .locked
            .is_some_and(|since| now() >= since + LOCKED)
        {
            self.report.locked = None;
            self.due = 0;
        }
        if now() >= self.due {
            self.report(view, now());
        }
    }

    /// The lines of a log, read as a server reads them.
    fn logs(&self, view: &mut View, read: &Read) {
        let app = read.app.clone().unwrap();
        let Some(play) = self.apps.iter().find(|play| play.app.name == app) else {
            return;
        };
        let files: Vec<_> = (0_u64..)
            .zip(&play.app.containers)
            .filter(|(_, part)| {
                read.container
                    .as_ref()
                    .is_none_or(|only| *only == part.name)
            })
            .map(|(place, part)| lines::Files {
                container: part.name.clone(),
                files: vec![std::io::Cursor::new(
                    said(&play.app, place, part, play.seed, now()).into_bytes(),
                )],
            })
            .collect();
        let until = Instant::now() + Duration::from_secs(5);
        let Ok(found) = lines::read(files, &read.lines, (now(), 0), until, lines::LEAP_FROM) else {
            return;
        };
        let header = sw_docs::v2::logs::Logs {
            node: self.name.to_owned(),
            id: read.id.clone(),
            target: Target::App(app.clone()),
            container: read.container.clone(),
            failed: read.lines.failed,
            time: now(),
            lines: found.lines,
            bytes: u32::try_from(found.body.len()).unwrap(),
            next: found.next,
            oldest: found.oldest,
            counted: found.counted,
            slots: found.slots,
            body: sha256(&found.body),
        }
        .to_bytes()
        .unwrap();
        let signature = self.key.sign_software(Namespace::Report, &header).unwrap();
        view.put_logs(
            self.name,
            &app,
            &read.id,
            now(),
            &header,
            &signature,
            &found.body,
        )
        .unwrap();
    }
}

/// What a container has printed in the last day. The same lines each time it is asked, and a few new ones.
fn said(app: &App, place: u64, part: &Container, seed: u64, now: u64) -> String {
    const WEB: [&str; 9] = [
        "GET / 200 12 ms",
        "GET /api/items?page=2 200 31 ms",
        "GET /assets/app.css 304 1 ms",
        "POST /api/items 201 48 ms",
        "GET /favicon.ico 200 2 ms",
        "GET /api/items/8143 200 17 ms",
        "session of a visitor renewed",
        "warn: GET /api/reports took 1.8 s",
        "error: upstream closed the connection, trying again",
    ];
    const DATA: [&str; 9] = [
        "checkpoint starting: time",
        "checkpoint complete: wrote 118 buffers (0.7%)",
        "connection received: host=10.0.0.4 port=51722",
        "connection authorized: user=app database=app",
        "automatic vacuum of table \"app.items\": 0 pages removed",
        "disconnection: session time: 0:04:11.208",
        "checkpoint complete: wrote 64 buffers (0.4%)",
        "warn: checkpoints are occurring 28 seconds apart",
        "error: canceling statement due to statement timeout",
    ];
    const DOWN: [&str; 4] = [
        "reading settings from the environment",
        "connecting to the mail server at 10.0.0.9:587",
        "error: connect 10.0.0.9:587: connection refused",
        "fatal: no mail server, ending",
    ];
    let data = place > 0 || part.source.path.contains("postgres");
    let every = if data { 21 } else { 4 } + seed % 5;
    let bad = matches!(app.state, State::Failed | State::Unhealthy);
    let mut file = String::new();
    for step in now.saturating_sub(DAY) / every..=now / every {
        let chance = noise(seed ^ (step * 31 + place));
        let at = step * every + chance % every;
        let ended = matches!(app.state, State::Stopped | State::Done);
        if at >= now || (ended && at > app.since) || chance.is_multiple_of(7) {
            continue;
        }
        let list: &[&str] = if data { &DATA } else { &WEB };
        // Trouble is rare, and more of it comes in some quarters of an hour.
        let rough = noise(seed + at / 900).is_multiple_of(9);
        let words = if bad && at > app.since && !data {
            DOWN[usize::try_from(step % 4).unwrap()]
        } else if chance % if rough { 5 } else { 90 } == 1 {
            list[7 + usize::from(chance.is_multiple_of(3))]
        } else {
            list[usize::try_from(chance / 97 % 7).unwrap()]
        };
        let moment = (at, u16::try_from(chance % 1000).unwrap());
        file.push_str(&format!("{} stdout F {words}\n", lines::utc(moment)));
    }
    file
}

/// What a receipt says was done.
struct Did<'a> {
    kind: Kind,
    /// Who signed an approval or a policy.
    approved: &'a [&'a str],
    action: Action,
    /// Nobody, for what a server did at night.
    by: Option<&'a str>,
    id: Option<&'a str>,
    result: (&'static str, &'static str),
}

fn fleet(many: u32) -> Vec<Server> {
    let t = now();
    let mut first = vec![
        app(
            "photos",
            State::Running,
            t - 19 * DAY,
            &[
                ("server", "photos/server", "2.5.1", 310, 610),
                ("database", "library/database", "16.9", 90, 280),
            ],
            20_001,
        ),
        app(
            "shop",
            State::Running,
            t - 2 * DAY,
            &[
                ("web", "shop/web", "4.12.0", 420, 380),
                ("worker", "shop/worker", "4.12.0", 60, 210),
            ],
            20_002,
        ),
        app(
            "notes",
            State::Running,
            t - 33 * DAY,
            &[("notes", "notes/app", "1.8.3", 20, 96)],
            20_003,
        ),
        app(
            "import",
            State::Done,
            t - 9 * HOUR,
            &[("import", "shop/import", "1.0.4", 0, 0)],
            20_004,
        ),
    ];
    for n in 0..many {
        let port = 21_000 + u16::try_from(n).unwrap();
        first.push(app(
            &format!("app-{n}"),
            State::Running,
            t - DAY,
            &[("web", "many/web", "1.0.0", 30, 60)],
            port,
        ));
    }
    let second = vec![
        app(
            "blog",
            State::Failed,
            t - 11 * MINUTE,
            &[("blog", "blog/app", "5.90.2", 40, 120)],
            20_001,
        ),
        app(
            "mail",
            State::Unhealthy,
            t - 47 * MINUTE,
            &[("mail", "mail/server", "3.4.0", 80, 260)],
            20_002,
        ),
        app(
            "metrics",
            State::Running,
            t - 6 * DAY,
            &[("metrics", "metrics/server", "2.53.1", 150, 740)],
            20_003,
        ),
        app(
            "wiki",
            State::Stopped,
            t - 3 * DAY,
            &[("wiki", "wiki/app", "3.1.0", 0, 0)],
            20_004,
        ),
    ];
    let third = vec![app(
        "cache",
        State::Running,
        t - 12 * DAY,
        &[("cache", "cache/server", "7.4.1", 25, 64)],
        20_001,
    )];
    let mut edge = Server::new("edge-1", 13, (2, 4096), (12, 38, 27), third);
    edge.silent = Some(t - 14 * MINUTE);
    // Root switched one thing on there.
    if let Some(of) = edge.report.environments.first_mut() {
        of.accesses.push(Access::ServerNetwork);
        of.accesses.sort_unstable();
    }
    let mut apps = Server::new("app-1", 11, (8, 32_768), (21, 46, 34), first);
    apps.report
        .environments
        .push(Environment::new("staging", Set::Strict));
    let mut web = Server::new("web-1", 12, (4, 16_384), (33, 61, 88), second);
    let policy = bundle(4);
    web.report.policy_version = 4;
    web.report.policy_digest = sha256(policy.as_bytes());
    web.report.policy_source = "bundle".to_owned();
    web.report.environments = vec![Environment::new("production", Set::Careful)];
    vec![apps, web, edge]
}

/// A policy that the owners of web-1 signed.
fn bundle(version: u32) -> String {
    let clicks = match version {
        4 => "backup,restart,start,stop,undo",
        _ => "backup,restart,start,stop,undo,update",
    };
    format!(
        "format = starwalk-policy
version = 2
policy_version = {version}
applies_to = web-1
max_validity = 3600
registries = docker.io,ghcr.io
docker = none
devices = graphics
power_config = no
power_self_update = no
power_server_docker = no
power_server_network = no
power_software_keys = no

[environment production]
signers = 1
verify_required = no
clicks = {clicks}
accesses = all-rights,containers,device,docker,home,open,vpn
rights = usual
lend = /media,/mnt,/srv
wait_days_min = 0
memory_named = no

[signer admin-lead]
key_1 = {}
apps = *
actions = deploy,remove
",
        made_up_key(1)
    )
}

/// The bundles that Horizon was given for web-1.
fn bundles(world: &World) {
    for (version, by, ago) in [(3, "admin-lead", 40), (4, "admin-ops", 9)] {
        let policy = bundle(version).into_bytes();
        world
            .people()
            .add_bundle(
                &Bundle {
                    id: format!("bundle-{version}"),
                    digest: sha256(&policy),
                    version,
                    applies_to: "web-1".to_owned(),
                    policy,
                    signatures: Vec::new(),
                    submitter: by.to_owned(),
                    created: now() - ago * DAY,
                },
                &["web-1".to_owned()],
            )
            .unwrap();
    }
}

/// What waits for somebody: a new version of an app, and an app that is not there yet.
fn requests(world: &World) {
    let made = now() - 7 * MINUTE;
    for (id, app, path, reason) in [
        (
            "4m8t2k6wa1b2c3d4e5f6g7h8j9",
            "photos",
            "photos/server",
            "Version 3, after the backup",
        ),
        (
            "2v7n5x1ca1b2c3d4e5f6g7h8j9",
            "guestbook",
            "guestbook/server",
            "A guestbook for the new site",
        ),
    ] {
        let bytes = Intent {
            id: id.to_owned(),
            node: "app-1".to_owned(),
            app: app.to_owned(),
            environment: "production".to_owned(),
            generation: 9,
            created: made,
            expires: made + DAY,
            proposer: "operator-kim".to_owned(),
            action: sw_docs::Action::Deploy(Deploy {
                image: Image {
                    registry: "ghcr.io".to_owned(),
                    path: path.to_owned(),
                    digest: sha256(path.as_bytes()),
                },
                port: 8080,
                health: sw_text::Health::Tcp,
                health_wait: None,
                memory_mb: None,
                cpu_millis: None,
            }),
            reason: reason.to_owned(),
        }
        .to_bytes()
        .unwrap();
        world
            .people()
            .add_proposal(&NewProposal {
                id,
                node: "app-1",
                app,
                environment: "production",
                action: "deploy",
                proposer: "operator-kim",
                created: made,
                expires: made + DAY,
                intent: &bytes,
                digest: &sha256(&bytes),
                generation: 9,
            })
            .unwrap();
    }
}

/// The charts go back 30 days: points as far apart as each of them needs.
fn past(server: &mut Server, view: &mut View) {
    let end = server.silent.unwrap_or_else(now);
    let mut at = end - 30 * DAY + HOUR;
    while at < end {
        server.report(view, at);
        at += match end - at {
            0..=HOUR => MINUTE,
            3601..=DAY => 10 * MINUTE,
            _ => 2 * HOUR,
        };
    }
    server.report(view, end);
}

/// Gives apps and servers the images and systems of a file, one a line.
fn dress(servers: &mut [Server], lines: &str) {
    for (n, line) in lines.lines().filter(|line| !line.is_empty()).enumerate() {
        if let Some((name, system)) = line.split_once(" = ") {
            let server = servers.iter_mut().find(|s| s.name == name);
            server.expect("a server").report.os = system.to_owned();
            continue;
        }
        let (name, image) = line.split_once(' ').expect("an app and an image");
        let (registry, path) = image.split_once('/').expect("a registry and a path");
        let there = servers
            .iter_mut()
            .flat_map(|server| server.apps.iter_mut())
            .find(|play| play.app.name == name);
        let source = Source {
            registry: registry.to_owned(),
            path: path.to_owned(),
        };
        if let Some(play) = there {
            play.app.containers[0].source = source;
        } else {
            let port = 22_000 + u16::try_from(n).unwrap();
            let parts = [("main", path, "1.0.0", 30, 60)];
            let mut play = app(name, State::Running, now() - DAY, &parts, port);
            play.app.containers[0].source = source;
            let place = n % servers.len();
            servers[place].apps.push(play);
            servers[place]
                .apps
                .sort_by(|a, b| a.app.name.cmp(&b.app.name));
        }
    }
}

fn history(servers: &mut [Server], view: &mut View) {
    let t = now();
    let did = |action, by: Option<&'static str>, result| Did {
        kind: if by.is_some() {
            Kind::Click
        } else {
            Kind::SelfDone
        },
        approved: &[],
        action,
        by,
        id: None,
        result,
    };
    let signed = |kind, approved, result| Did {
        kind,
        approved,
        action: Action::Deploy,
        by: None,
        id: (kind == Kind::Intent).then_some("5q2w8r4t6y1p9a3s7d0f5g2h4j"),
        result,
    };
    // Each server signs one after another, so the older ones come first.
    for (server, ago, app, did) in [
        (
            0,
            12 * DAY,
            None,
            signed(Kind::Bundle, &["admin-lead"], ("installed", "ok")),
        ),
        (
            1,
            9 * DAY,
            Some("metrics"),
            did(Action::Update, Some("admin-ops"), ("applied", "ok")),
        ),
        (
            0,
            7 * DAY,
            Some("shop"),
            signed(
                Kind::Intent,
                &["admin-ops", "admin-lead"],
                ("applied", "ok"),
            ),
        ),
        (
            0,
            5 * DAY,
            Some("photos"),
            did(Action::Update, None, ("applied", "ok")),
        ),
        (
            1,
            3 * DAY,
            Some("wiki"),
            did(Action::Stop, Some("operator-kim"), ("applied", "ok")),
        ),
        (
            1,
            50 * HOUR,
            Some("wiki"),
            signed(
                Kind::Intent,
                &["operator-kim"],
                ("refused", "not_enough_signers"),
            ),
        ),
        (
            0,
            2 * DAY,
            Some("shop"),
            did(Action::Restart, Some("admin-ops"), ("applied", "ok")),
        ),
        (
            0,
            30 * HOUR,
            None,
            signed(Kind::Local, &[], ("changed", "policy_changed")),
        ),
        (
            1,
            26 * HOUR,
            Some("mail"),
            did(Action::Update, None, ("rolled_back", "health_failed")),
        ),
        (
            0,
            20 * HOUR,
            Some("photos"),
            did(Action::Update, None, ("applied", "ok")),
        ),
        (
            0,
            20 * HOUR - 90,
            Some("shop"),
            did(Action::Update, None, ("applied", "ok")),
        ),
        (
            0,
            9 * HOUR,
            Some("import"),
            did(Action::Start, Some("operator-kim"), ("applied", "ok")),
        ),
        (
            0,
            3 * HOUR,
            Some("shop"),
            did(Action::Update, Some("admin-ops"), ("failed", "pull_failed")),
        ),
        (
            1,
            38 * MINUTE,
            Some("mail"),
            did(Action::Restart, Some("operator-kim"), ("applied", "ok")),
        ),
    ] {
        servers[server].receipt(view, t - ago, app, &did);
    }
}

/// A security key made up from a number: the shape of one, held by nobody.
fn made_up_key(n: u8) -> String {
    let line = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=";
    let mut blob = sw_text::PublicKey::parse(line).unwrap().blob().to_vec();
    blob[40] ^= n;
    format!(
        "sk-ssh-ed25519@openssh.com {}",
        sw_text::base64::encode(&blob)
    )
}

/// The others who have access: one whose certificate ends soon, one who was invited, and one who has left.
fn users(world: &World) {
    let t = now();
    let mut people = world.people();
    let mut n = 0;
    for (name, role, state, since, keys) in [
        ("admin-ops", Role::Admin, Stands::Active, 0, vec!["Desk"]),
        (
            "admin-lead",
            Role::Admin,
            Stands::Active,
            120,
            vec!["Desk", "Spare in the safe"],
        ),
        (
            "admin-dev",
            Role::Operator,
            Stands::Active,
            64,
            vec!["Laptop bag"],
        ),
        (
            "operator-kim",
            Role::Operator,
            Stands::Active,
            356,
            vec!["Desk", "Spare"],
        ),
        ("auditor-lee", Role::Auditor, Stands::Active, 31, vec![]),
        ("viewer-max", Role::Viewer, Stands::Pending, 0, vec![]),
        ("operator-old", Role::Operator, Stands::Revoked, 300, vec![]),
    ] {
        n += 1;
        let made = t - since * DAY - 3 * HOUR;
        if name != "admin-ops" {
            people.add(name, role, Stands::Active, made).unwrap();
            // Its certificate opens nothing here: nobody has its key.
            let serial = format!("{n:02x}0c9a7e51d24b68a1c7e2093b5d6f84");
            people.record(&serial, &[n; 32], name, None, made).unwrap();
        }
        for (at, key) in (0_u8..).zip(keys) {
            let line = made_up_key(n * 8 + at);
            people
                .add_key(name, &line, made + u64::from(at) * DAY)
                .unwrap();
            people.name_key(&line, key).unwrap();
        }
        match state {
            Stands::Active => {}
            Stands::Pending => {
                people
                    .open_code(name, &[n; 32], made + DAY, made)
                    .map(|_| ())
                    .unwrap();
            }
            Stands::Revoked => {
                people
                    .set_state(name, Stands::Revoked, t - 6 * DAY)
                    .map(|_| ())
                    .unwrap();
            }
        }
    }
    for (ago, by, person, what, detail) in [
        (
            31 * DAY,
            Some("admin-ops"),
            "auditor-lee",
            Change::Invited,
            "auditor",
        ),
        (
            31 * DAY - HOUR,
            Some("auditor-lee"),
            "auditor-lee",
            Change::Activated,
            "",
        ),
        (
            6 * DAY,
            Some("admin-lead"),
            "operator-old",
            Change::Revoked,
            "",
        ),
        (
            2 * DAY,
            Some("admin-lead"),
            "admin-lead",
            Change::KeyAdded,
            "Spare in the safe",
        ),
        (30 * HOUR, None, "admin-dev", Change::Replaced, ""),
        (
            3 * HOUR,
            Some("admin-ops"),
            "viewer-max",
            Change::Invited,
            "viewer",
        ),
    ] {
        people
            .note(&PersonEvent {
                at: t - ago,
                by: by.map(str::to_owned),
                person: person.to_owned(),
                what,
                detail: detail.to_owned(),
            })
            .unwrap();
    }
}

/// Who signed in here in the last days, and who could not.
fn visits(world: &World) {
    let t = now();
    let serial = "3f0c9a7e51d24b68a1c7e2093b5d6f84";
    let mut people = world.people();
    for (ago, name, how) in [
        (8 * DAY, "admin-lead", How::Password),
        (3 * DAY + HOUR, "operator-kim", How::Password),
        (2 * DAY + HOUR, "admin-ops", How::Key),
        (28 * HOUR, "admin-lead", How::Password),
        (10 * HOUR, "operator-kim", How::Password),
    ] {
        people.signed_in(name, serial, how, t - ago).unwrap();
    }
    people
        .failed("operator-kim", serial, t - 10 * HOUR - 40)
        .unwrap();
}

/// The admin's browser towards the real door: the certificate and the session stay in here.
struct Admin {
    address: SocketAddr,
    config: Arc<ClientConfig>,
    cookie: Mutex<Option<String>>,
    /// Somebody signed out, or has never signed in, so the browser gets the page for it.
    out: AtomicBool,
}

impl Admin {
    fn send(&self, method: &str, path: &str, body: Option<&[u8]>) -> Option<Vec<u8>> {
        self.send_from(false, method, path, body)
    }

    /// `ours` says that a page of Horizon led to it. The search asks for that before it lets Enter act.
    fn send_from(
        &self,
        ours: bool,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
        if ours {
            request.push_str("Sec-Fetch-Site: same-origin\r\n");
        }
        if let Some(cookie) = self.cookie.lock().unwrap().as_ref() {
            request.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        if let Some(body) = body {
            request.push_str(&format!(
                "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        request.push_str("\r\n");
        let mut bytes = request.into_bytes();
        bytes.extend_from_slice(body.unwrap_or_default());
        let answer = Browser::connect(self.address, self.config.clone())?.ask_bytes(&bytes)?;
        let (head, _) = split(&answer);
        for line in head.lines() {
            if let Some(cookie) = line
                .to_ascii_lowercase()
                .strip_prefix("set-cookie: ")
                .map(|_| &line[12..])
            {
                let held = (!cookie.contains("Max-Age=0"))
                    .then(|| cookie.split(';').next().unwrap().to_owned());
                if held.is_some() {
                    self.out.store(false, Ordering::Relaxed);
                }
                *self.cookie.lock().unwrap() = held;
            }
        }
        Some(answer)
    }

    fn sign_in(&self) {
        if self.out.load(Ordering::Relaxed) {
            return;
        }
        let page = self.send("GET", "/", None).unwrap();
        let page = String::from_utf8_lossy(&page).into_owned();
        // Signed in already.
        let Some((_, rest)) = page.split_once("name=\"t\" value=\"") else {
            return;
        };
        let token = rest.split('"').next().unwrap();
        self.send(
            "POST",
            "/sign-in",
            Some(format!("t={token}&password={PASSWORD}").as_bytes()),
        );
    }

    /// Passes one request on. Only what a page needs goes in, and no cookie comes out.
    fn pass(&self, stream: &mut TcpStream, port: u16) -> Option<()> {
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .ok()?;
        let (mut got, mut buffer) = (Vec::new(), [0_u8; 4096]);
        let (head, body) = loop {
            let (head, body) = split(&got);
            let length: usize = value(&head, "content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if !head.is_empty() && body.len() >= length {
                break (head, body);
            }
            let n = stream.read(&mut buffer).ok()?;
            if n == 0 || got.len() > 64 * 1024 {
                return None;
            }
            got.extend_from_slice(&buffer[..n]);
        };
        let mut words = head.split(' ');
        let (method, path) = (words.next()?, words.next()?);
        // Another page in the same browser does not get in by a name of its own that leads here, nor with a form.
        let ours = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
        // For a form, a browser leaves the origin out or says "null" here, because Horizon asks for no referrer.
        let from_us = value(&head, "sec-fetch-site").map_or_else(
            || {
                value(&head, "origin")
                    .is_none_or(|o| ours.iter().any(|host| o == format!("http://{host}")))
            },
            |site| matches!(site.as_str(), "same-origin" | "none"),
        );
        if !value(&head, "host").is_some_and(|host| ours.contains(&host)) || !from_us {
            let _ = stream.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return None;
        }
        if (method, path) == ("POST", "/sign-out") {
            self.out.store(true, Ordering::Relaxed);
        }
        let out = self.out.load(Ordering::Relaxed);
        if method == "GET" && !out && path.split('?').next()?.ends_with("/logs") {
            return self.pass_open(stream, path);
        }
        let led = value(&head, "sec-fetch-site").is_some_and(|site| site == "same-origin");
        let ask = || self.send_from(led, method, path, (method == "POST").then_some(&body[..]));
        let mut answer = ask()?;
        if method == "GET" && !out && String::from_utf8_lossy(&answer).contains("name=\"password\"")
        {
            // The session has ended.
            self.sign_in();
            answer = ask()?;
        }
        let (head, body) = split(&answer);
        stream.write_all(outside(&head).as_bytes()).ok()?;
        stream.write_all(&body).ok()
    }

    /// Passes a page on that Horizon keeps open, piece by piece as it comes.
    fn pass_open(&self, stream: &mut TcpStream, path: &str) -> Option<()> {
        // This renews the session when it has ended.
        self.sign_in();
        let cookie = self.cookie.lock().unwrap().clone()?;
        let mut inside = Browser::connect(self.address, self.config.clone())?;
        write!(
            inside.stream,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        )
        .ok()?;
        let (mut got, mut buffer) = (Vec::new(), [0_u8; 16 * 1024]);
        let mut begun = false;
        // It ends when Horizon closes the connection, or when nobody takes it.
        loop {
            let n = inside.stream.read(&mut buffer).ok().filter(|n| *n > 0)?;
            if begun {
                stream.write_all(&buffer[..n]).ok()?;
                continue;
            }
            got.extend_from_slice(&buffer[..n]);
            let (head, body) = split(&got);
            if !head.is_empty() {
                begun = true;
                stream.write_all(outside(&head).as_bytes()).ok()?;
                stream.write_all(&body).ok()?;
            }
        }
    }
}

/// The head of an answer as the browser gets it.
fn outside(head: &str) -> String {
    let mut out = String::new();
    for line in head.lines() {
        let name = line.to_ascii_lowercase();
        if !["set-cookie:", "connection:", "strict-transport-security:"]
            .iter()
            .any(|n| name.starts_with(n))
        {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out + "Connection: close\r\n\r\n"
}

fn split(bytes: &[u8]) -> (String, Vec<u8>) {
    bytes.windows(4).position(|w| w == b"\r\n\r\n").map_or_else(
        || (String::new(), Vec::new()),
        |at| {
            (
                String::from_utf8_lossy(&bytes[..at]).into_owned(),
                bytes[at + 4..].to_vec(),
            )
        },
    )
}

fn value(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

fn main() {
    let options: Vec<String> = std::env::args().skip(1).collect();
    let number = |name: &str, otherwise: u32| {
        options
            .windows(2)
            .find(|w| w[0] == name)
            .map_or(otherwise, |w| w[1].parse().expect("a number"))
    };
    let port = u16::try_from(number("--port", 8787)).expect("a port");
    let door =
        TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("the port is in use, try --port");

    let mut world = World::new("made-up");
    world.serve_issuer();
    let person = world.person("admin-ops", true);
    let hash = sw_password::hash(PASSWORD).unwrap();
    assert!(
        world
            .people()
            .set_password("admin-ops", &hash, now())
            .unwrap()
    );
    let mut view = View::open(&world.layout.view_db()).unwrap();
    let mut servers = fleet(number("--apps", 0));
    if let Some(two) = options.windows(2).find(|w| w[0] == "--images") {
        let lines = std::fs::read_to_string(&two[1]).expect("a file to read");
        dress(&mut servers, &lines);
    }
    for server in &mut servers {
        // Its certificate, so that it can be disconnected. Its key is needed by nobody here.
        world.root(
            issuer::Door::Clients,
            issuer::Who::Web,
            Op::IssueNode,
            &Icall {
                node: Some(server.name.to_owned()),
                public_key: Some(server.key.software().unwrap()),
                ..Icall::default()
            },
        );
        nodes::enrol(
            &world.layout,
            server.name,
            server.key.software().unwrap(),
            "admin-ops",
            now() - 40 * DAY,
        )
        .unwrap();
        past(server, &mut view);
    }
    history(&mut servers, &mut view);
    users(&world);
    visits(&world);
    bundles(&world);
    requests(&world);
    std::fs::write(world.layout.setup_done(), b"").unwrap();
    let web = world.web(Timing {
        kept_open: Duration::from_secs(u64::from(number("--open", 300))),
        trouble: Duration::from_secs(2),
        ..Timing::default()
    });
    let layout = world.layout.clone();
    thread::spawn(move || {
        loop {
            for server in &mut servers {
                server.work(&layout, &mut view);
            }
            thread::sleep(Duration::from_millis(150));
        }
    });
    let new = options.iter().any(|option| option == "--new");
    let visitor = if new {
        let new = world.person("operator-new", true);
        let mut people = world.people();
        people
            .set_state("operator-new", Stands::Pending, now())
            .unwrap();
        let code = sw_password::code_digest(CODE);
        people
            .open_code("operator-new", &code, now() + DAY, now())
            .unwrap();
        println!("Activation code: {CODE}");
        new
    } else {
        println!("Password: {PASSWORD}");
        person
    };
    let admin = Arc::new(Admin {
        address: web.address(),
        config: world.client(Some(&visitor), TLS13),
        cookie: Mutex::new(None),
        out: AtomicBool::new(new),
    });
    admin.sign_in();
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, stop.clone()).unwrap();
    }
    println!("Horizon with made up servers: http://127.0.0.1:{port}\nEnd it with Ctrl C.");
    thread::spawn(move || {
        for stream in door.incoming() {
            let Ok(mut stream) = stream else { continue };
            let admin = admin.clone();
            thread::spawn(move || admin.pass(&mut stream, port));
        }
    });
    // When this ends, its folder goes with it.
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
    }
}
