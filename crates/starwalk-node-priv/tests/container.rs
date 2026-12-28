#![cfg(test)]
//! From a container that people approved to its unit (C2 3.3, C9 9.2). The units are read here as systemd reads them:
//! lines that go on, quotes, escapes, its words with `%` and its variables with `$`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use starwalk_node_priv::container::{Cannot, Place, secrets, unit, unit_name};
use starwalk_node_priv::unit::opens;
use sw_docs::v2::Published;
use sw_docs::v2::approval::{
    Approval, Ask, Change, Container, Data, Deploy, File, Health, Lent, Limited, Mount, Need,
    Power, Right, Rights, Scope, Ulimit, Until, What,
};
use sw_docs::v2::policy::Policy;
use sw_text::{InnerPort, Refusal};

const USER: &str = "swa-3f9a1c0be2d47a58";
const CONTENT: [u8; 32] = [0xab; 32];
const IMAGE: &str = "docker.io/library/nginx@sha256:abababababababababababababababababababababababababababababababab";

/// Text of the kind that turns one word into two, ends a line, or becomes an option, a variable or a word of systemd.
const NASTY: [&str; 16] = [
    "two words",
    "--privileged",
    "a\" --privileged \"b",
    "back\\slash\\",
    "\\\"",
    "%h %n %t %% %",
    "$HOME ${HOME} $$ $",
    "line\nExecStartPre=/bin/true\n[Service]\nUser=root",
    "tab\tand\rreturn",
    "{image} {user}",
    "; /bin/true",
    "'single' `back`",
    "größe 🚀 \u{fffd} \u{85}",
    " spaces ",
    "\u{1b}[31m",
    "[\"json\"]",
];

fn example() -> Deploy {
    let file =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/intent-2");
    match Approval::parse(&std::fs::read(file).unwrap()).unwrap().ask {
        Ask::App(_, Change::Deploy(deploy)) => *deploy,
        _ => panic!("the example is a deploy"),
    }
}

/// An app with one container, changed.
fn app(change: impl FnOnce(&mut Container)) -> Deploy {
    let mut deploy = example();
    change(&mut deploy.containers[0]);
    deploy
}

/// The same app with more containers beside `web`, each a copy of it without its ports.
fn with(deploy: &mut Deploy, name: &str, change: impl FnOnce(&mut Container)) {
    let mut other = example().containers.remove(0);
    name.clone_into(&mut other.name);
    other.ports.clear();
    change(&mut other);
    deploy.containers.push(other);
}

const fn tcp(port: u16) -> InnerPort {
    InnerPort { port, udp: false }
}

fn given(container: &str, inner: InnerPort, host: u16) -> Published {
    Published {
        container: container.to_owned(),
        inner,
        host,
    }
}

struct Server {
    policy: Policy,
    ports: Vec<Published>,
    trial: bool,
}

fn server() -> Server {
    let mut policy = Policy::parse(
        &std::fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/contracts/examples/policy-2"),
        )
        .unwrap(),
    )
    .unwrap();
    policy.memory_mb_per_app = None;
    policy.cpu_millis_per_app = None;
    policy.log_mb = None;
    Server {
        policy,
        ports: vec![given("web", tcp(80), 20001)],
        trial: false,
    }
}

impl Server {
    fn unit(&self, deploy: &Deploy, name: &str) -> Result<String, Cannot> {
        let place = Place {
            app: "shop",
            user: USER,
            generation: 7,
            policy: &self.policy,
            ports: &self.ports,
            trial: self.trial,
        };
        unit(&place, deploy, deploy.container(name).unwrap(), &CONTENT)
    }
}

/// The lines of a unit as systemd puts them together: section, key and value. It reads no line that begins with `#` or
/// `;`, also in the middle of one that goes on.
fn lines(unit: &str) -> Vec<(String, String, String)> {
    let (mut section, mut found) = (String::new(), Vec::new());
    let mut whole = String::new();
    for line in unit.lines() {
        if line.trim_start().starts_with(['#', ';']) {
            continue;
        }
        if let Some(begun) = line.strip_suffix('\\') {
            whole += begun;
            whole.push(' ');
            continue;
        }
        whole += line;
        let line = std::mem::take(&mut whole);
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            name.clone_into(&mut section);
        } else if !line.trim().is_empty() {
            let (key, value) = line.split_once('=').unwrap();
            found.push((section.clone(), key.to_owned(), value.to_owned()));
        }
    }
    assert!(whole.is_empty());
    found
}

fn all<'a>(lines: &'a [(String, String, String)], key: &str) -> Vec<&'a str> {
    let of_key = lines.iter().filter(|(_, k, _)| k == key);
    of_key.map(|(_, _, value)| value.as_str()).collect()
}

/// The words of a command as the program gets them. `%t` and `%N` stay as they are, and stand for themselves.
fn argv(command: &str) -> Vec<String> {
    let bytes = command.as_bytes();
    let (mut words, mut word, mut at) = (Vec::new(), None::<Vec<u8>>, 0);
    let mut quoted = false;
    while at < bytes.len() {
        let mut take = |b: u8| word.get_or_insert_default().push(b);
        match bytes[at] {
            b'"' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            b' ' if !quoted => words.extend(word.take()),
            b'\\' => {
                at += 1;
                match bytes[at] {
                    b'x' => {
                        let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap();
                        let byte = u8::from_str_radix(hex, 16).unwrap();
                        assert_ne!(byte, 0);
                        take(byte);
                        at += 2;
                    }
                    b @ (b'"' | b'\\') => take(b),
                    other => panic!("\\{}", char::from(other)),
                }
            }
            b @ (b'%' | b'$') if bytes.get(at + 1) == Some(&b) => {
                take(b);
                at += 1;
            }
            b'%' if matches!(bytes.get(at + 1), Some(b't' | b'N')) && !quoted => take(b'%'),
            b @ (b'%' | b'$' | b'\'') if !quoted => panic!("a word of systemd: {}", char::from(b)),
            b @ (b'%' | b'$') => panic!("a word of systemd inside: {}", char::from(b)),
            b => take(b),
        }
        at += 1;
    }
    assert!(!quoted);
    words.extend(word.take());
    let text = |word: Vec<u8>| String::from_utf8(word).unwrap();
    words.into_iter().map(text).collect()
}

fn started(unit: &str) -> Vec<String> {
    let lines = lines(unit);
    let all = all(&lines, "ExecStart");
    assert_eq!(all.len(), 1);
    argv(all[0])
}

/// The words before the image, and those after it.
fn both(unit: &str) -> (Vec<String>, Vec<String>) {
    let words = started(unit);
    let image = words.iter().position(|word| word == IMAGE).unwrap();
    (words[..image].to_vec(), words[image + 1..].to_vec())
}

/// Every flag, and no other (C9 9.2 point 2).
#[test]
fn a_plain_container_has_exactly_the_fixed_flags() {
    let unit = server().unit(&example(), "web").unwrap();
    let mut expected: Vec<String> = [
        "/usr/bin/podman run --name=web --cidfile=%t/%N.cid --replace --rm --cgroups=split",
        "--sdnotify=conmon -d --pull never --security-opt=no-new-privileges --cap-drop all",
        "--cap-add=chown --cap-add=dac_override --cap-add=fowner --cap-add=fsetid --cap-add=kill",
        "--cap-add=net_bind_service --cap-add=setfcap --cap-add=setgid --cap-add=setpcap",
        "--cap-add=setuid --cap-add=sys_chroot --pids-limit 2048 --oom-score-adj 1000",
        "--network=starwalk --network-alias=web --sysctl net.ipv4.ip_unprivileged_port_start=0",
        "--publish=127.0.0.1:20001:80 --log-driver k8s-file",
        "--log-opt=path=/var/lib/starwalk-apps/swa-3f9a1c0be2d47a58/logs/web",
        "--log-opt=max-size=5120k --stop-timeout=10 --no-healthcheck",
    ]
    .iter()
    .flat_map(|line| line.split(' ').map(str::to_owned))
    .collect();
    expected.push(IMAGE.to_owned());
    assert_eq!(started(&unit), expected);
    let lines = lines(&unit);
    for (section, key, value) in [
        ("Unit", "Description", "StarWalk app shop, web"),
        ("Unit", "ConditionUser", USER),
        ("Unit", "StartLimitIntervalSec", "0"),
        ("Service", "Type", "notify"),
        ("Service", "Restart", "always"),
        ("Service", "TimeoutStopSec", "40"),
        ("Install", "WantedBy", "default.target"),
    ] {
        let line = (section.to_owned(), key.to_owned(), value.to_owned());
        assert!(lines.contains(&line), "{line:?}\n{unit}");
    }
    assert_eq!(all(&lines, "After"), Vec::<&str>::new());
    assert!(!unit.contains('{') && unit.is_ascii());
}

/// Text from outside stays one word, stays behind its option, and never adds a line.
#[test]
fn no_text_becomes_anything_else() {
    let plain = lines(&server().unit(&example(), "web").unwrap());
    let nasty: Vec<String> = NASTY.iter().map(|&text| text.to_owned()).collect();
    let deploy = app(|web| {
        web.command.clone_from(&nasty);
        web.entrypoint.clone_from(&nasty);
        web.workdir = Some("/srv/$HOME %h \"x\"".to_owned());
        for (at, text) in nasty.iter().enumerate() {
            web.labels.insert(format!("label.{at:02}"), text.clone());
        }
        web.mounts = vec![Mount {
            what: What::Data("site".to_owned()),
            write: true,
            path: "/data/two words/%n/$x/\"--privileged\"/größe".to_owned(),
        }];
    });
    let unit = server().unit(&deploy, "web").unwrap();
    assert!(unit.is_ascii());
    // The unit has the lines that a plain one has, and only the command differs.
    let keys = |lines: &[(String, String, String)]| {
        let keys = lines.iter().map(|(s, k, _)| (s.clone(), k.clone()));
        keys.collect::<Vec<_>>()
    };
    assert_eq!(keys(&lines(&unit)), keys(&plain));
    let (options, command) = both(&unit);
    assert_eq!(command, nasty);
    for word in &options[1..] {
        let ours = ["never", "all", "2048", "1000", "k8s-file", "run"];
        let sysctl = "net.ipv4.ip_unprivileged_port_start=0";
        let option = word.starts_with('-') || ours.contains(&word.as_str()) || word == sysctl;
        assert!(option, "{word:?} stands by itself");
    }
    assert!(!options.contains(&"--privileged".to_owned()));
    for (at, text) in nasty.iter().enumerate() {
        assert!(options.contains(&format!("--label=label.{at:02}={text}")));
    }
    assert!(options.contains(&"--workdir=/srv/$HOME %h \"x\"".to_owned()));
    let data = format!("--volume=/var/lib/starwalk-apps/{USER}/data/site");
    let path = "/data/two words/%n/$x/\"--privileged\"/größe";
    assert!(options.contains(&format!("{data}:{path}:rw")));
    // Podman reads the entrypoint as JSON.
    let mut entrypoint = options
        .iter()
        .filter_map(|w| w.strip_prefix("--entrypoint="));
    assert_eq!(json(entrypoint.next().unwrap()), nasty);
}

/// A list of texts in JSON, read by a few lines that share nothing with the writer.
fn json(text: &str) -> Vec<String> {
    let mut chars = text
        .strip_prefix('[')
        .unwrap()
        .strip_suffix(']')
        .unwrap()
        .chars();
    let (mut list, mut one) = (Vec::new(), None::<String>);
    while let Some(c) = chars.next() {
        match (&mut one, c) {
            (None, '"') => one = Some(String::new()),
            (None, ',') => {}
            (Some(_), '"') => list.extend(one.take()),
            (Some(word), '\\') => match chars.next().unwrap() {
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    word.push(char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap());
                }
                c => word.push(c),
            },
            (Some(word), c) => word.push(c),
            (None, c) => panic!("{c}"),
        }
    }
    list
}

/// A setting is in no unit, so it is in no list of processes. Its value goes to Podman as a secret.
#[test]
fn settings_stand_in_no_unit() {
    let mut deploy = app(|web| {
        web.settings = BTreeMap::from([
            ("DB_PASSWORD".to_owned(), "tulip\norbit".to_owned()),
            ("EMPTY".to_owned(), String::new()),
            ("with.dot-dash".to_owned(), "quartz".to_owned()),
        ]);
    });
    let unit = server().unit(&deploy, "web").unwrap();
    for value in ["tulip", "orbit", "quartz"] {
        assert!(!unit.contains(value));
    }
    let (options, _) = both(&unit);
    let secret = |at: u32, name: &str| format!("--secret=web.7.{at},type=env,target={name}");
    assert!(options.contains(&secret(0, "DB_PASSWORD")));
    assert!(options.contains(&secret(2, "with.dot-dash")));
    assert!(options.contains(&"--env=EMPTY=".to_owned()));
    assert!(!unit.contains("web.7.1"));
    let web = deploy.containers.remove(0);
    let made: Vec<_> = secrets(7, &web).collect();
    assert_eq!(
        made,
        [
            ("web.7.0".to_owned(), "DB_PASSWORD", "tulip\norbit"),
            ("web.7.2".to_owned(), "with.dot-dash", "quartz"),
        ]
    );
    // Those of the approval before stay beside them, for the way back.
    assert_eq!(secrets(8, &web).next().unwrap().0, "web.8.0");
    // Podman 4.3 takes less than 64 characters.
    let mut long = web;
    long.name = "a".repeat(40);
    long.settings = BTreeMap::from([("S".repeat(128), "x".to_owned())]);
    let name = secrets(u32::MAX, &long).next().unwrap().0;
    assert!(name.len() < 60, "{name}");
}

#[test]
fn every_key_has_its_flag() {
    let mut deploy = app(|web| {
        web.called = vec!["front".to_owned(), "www".to_owned()];
        web.hostname = Some("web.example".to_owned());
        web.user = Some("1000:33".to_owned());
        web.workdir = Some("/".to_owned());
        web.entrypoint = vec![String::new()];
        web.command = vec!["serve".to_owned()];
        web.rights = Rights::Only(vec![Right::Chown, Right::Setuid]);
        web.ports = vec![
            tcp(53),
            InnerPort {
                port: 53,
                udp: true,
            },
        ];
        web.health = Some(Health::Image);
        web.memory_mb = Some(512);
        web.cpu_millis = Some(1250);
        web.shm_mb = Some(128);
        web.stop_signal = Some("SIGQUIT".to_owned());
        web.stop_wait = Some(90);
        (web.init, web.read_only, web.tty, web.stdin) = (true, true, true, true);
        web.ulimits = vec![
            Ulimit {
                of: Limited::Memlock,
                soft: None,
                hard: None,
            },
            Ulimit {
                of: Limited::Nofile,
                soft: Some(1024),
                hard: Some(65536),
            },
        ];
        web.sysctls = BTreeMap::from([(
            "net.ipv4.ip_local_port_range".to_owned(),
            "1024 65535".to_owned(),
        )]);
        web.dns = vec!["9.9.9.9".parse().unwrap(), "10.0.0.1".parse().unwrap()];
        let mount = |what, write, path: &str| Mount {
            what,
            write,
            path: path.to_owned(),
        };
        web.mounts = vec![
            mount(What::Data("site".to_owned()), false, "/a"),
            mount(What::File("conf".to_owned()), false, "/b"),
            mount(What::Lent("films".to_owned()), true, "/c"),
            mount(What::Memory(64), true, "/d"),
            mount(What::Memory(0), false, "/e"),
        ];
    });
    deploy.data = BTreeMap::from([(
        "site".to_owned(),
        Data {
            copy: true,
            from_docker: None,
        },
    )]);
    deploy.files = BTreeMap::from([(
        "conf".to_owned(),
        File {
            digest: [1; 32],
            bytes: 1,
            exec: false,
        },
    )]);
    let films = Lent {
        path: "/srv/films".to_owned(),
        user: (0, 0),
    };
    deploy.lent = BTreeMap::from([("films".to_owned(), films)]);
    let mut server = server();
    server.policy.log_mb = Some(1);
    server.ports = vec![
        given("web", tcp(53), 20001),
        given(
            "web",
            InnerPort {
                port: 53,
                udp: true,
            },
            20002,
        ),
    ];
    let unit = server.unit(&deploy, "web").unwrap();
    assert_eq!(all(&lines(&unit), "TimeoutStopSec"), ["120"]);
    let (options, command) = both(&unit);
    assert_eq!(command, ["serve"]);
    let after = options.iter().position(|w| w == "all").unwrap() + 1;
    let expected = format!(
        "--cap-add=chown|--cap-add=setuid|--pids-limit|2048|--memory=512m|--memory-swap=512m|--cpus=1.250|\
         --oom-score-adj|1000|--shm-size=128m|--ulimit=memlock=-1:-1|--ulimit=nofile=1024:65536|\
         --network=starwalk|--network-alias=web|--network-alias=front|--network-alias=www|\
         --hostname=web.example|--dns=9.9.9.9|--dns=10.0.0.1|\
         --sysctl|net.ipv4.ip_unprivileged_port_start=0|--sysctl=net.ipv4.ip_local_port_range=1024 65535|\
         --publish=127.0.0.1:20001:53|--publish=127.0.0.1:20002:53/udp|\
         --log-driver|k8s-file|--log-opt=path=/var/lib/starwalk-apps/{USER}/logs/web|--log-opt=max-size=512k|\
         --user=1000:33|--workdir=/|--entrypoint=|--stop-signal=SIGQUIT|--stop-timeout=90|--init|\
         --read-only|--read-only-tmpfs=false|--tty|--interactive|--health-interval=disable|\
         --volume=/var/lib/starwalk-apps/{USER}/data/site:/a:ro|\
         --volume=/var/lib/starwalk-apps/{USER}/files/conf:/b:ro|\
         --volume=/var/lib/starwalk-lent/{USER}/films:/c:rw|--tmpfs=/d:rw,size=64m|--tmpfs=/e:ro"
    );
    assert_eq!(options[after..], expected.split('|').collect::<Vec<_>>());
    // No right at all, and an image without a registry, which Podman knows by its id.
    let deploy = app(|web| {
        web.rights = Rights::Only(Vec::new());
        (web.line, web.digest, web.image_id) = (None, None, Some(CONTENT));
    });
    let words = started(&self::server().unit(&deploy, "web").unwrap());
    assert!(!words.iter().any(|word| word.starts_with("--cap-add")));
    assert_eq!(words.last().unwrap(), &"ab".repeat(32));
}

/// Beside the ones that run: another name, network, port and log, and an end by itself (C2 3.1).
#[test]
fn a_first_check_touches_nothing_that_runs() {
    let mut server = server();
    let mut deploy = app(|web| web.health_wait = Some(60));
    with(&mut deploy, "db", |_| {});
    deploy.containers[0].needs = vec![Need {
        container: "db".to_owned(),
        until: Until::Healthy,
    }];
    let kept = [
        server.unit(&deploy, "web").unwrap(),
        server.unit(&deploy, "db").unwrap(),
    ];
    (server.trial, server.ports) = (true, vec![given("web", tcp(80), 20900)]);
    let trial = server.unit(&deploy, "web").unwrap();
    let (options, _) = both(&trial);
    for word in [
        "--name=web.check",
        "--network=starwalk-check",
        "--network-alias=web",
        "--publish=127.0.0.1:20900:80",
    ] {
        assert!(options.contains(&word.to_owned()), "{word}");
        assert_eq!(kept[0].contains(word), word == "--network-alias=web");
    }
    assert!(trial.contains("/logs/web.check"));
    let lines = lines(&trial);
    assert_eq!(all(&lines, "Restart"), ["no"]);
    assert_eq!(all(&lines, "RuntimeMaxSec"), ["1860"]);
    assert_eq!(all(&lines, "WantedBy"), Vec::<&str>::new());
    assert_eq!(all(&lines, "After"), ["starwalk-shop.db.check.service"]);
    // Short of memory, the kernel ends the one on trial first, also when others need it.
    let db = server.unit(&deploy, "db").unwrap();
    assert!(started(&db).contains(&"1000".to_owned()));
    assert!(started(&kept[1]).contains(&"200".to_owned()));
    assert_eq!(unit_name("shop", "web", true), "starwalk-shop.web.check");
}

#[test]
fn one_that_runs_once_is_not_started_with_the_server() {
    let mut deploy = app(|web| {
        web.needs = vec![
            Need {
                container: "db".to_owned(),
                until: Until::Started,
            },
            Need {
                container: "move".to_owned(),
                until: Until::Done,
            },
        ];
    });
    with(&mut deploy, "db", |_| {});
    with(&mut deploy, "move", |one| {
        (one.once, one.health) = (true, None)
    });
    let unit = server().unit(&deploy, "move").unwrap();
    let lines = lines(&unit);
    assert_eq!(all(&lines, "Type"), ["oneshot"]);
    assert_eq!(all(&lines, "TimeoutStartSec"), ["1800"]);
    assert_eq!(all(&lines, "Restart"), Vec::<&str>::new());
    assert_eq!(all(&lines, "WantedBy"), Vec::<&str>::new());
    let words = started(&unit);
    assert!(words.contains(&"--sdnotify=ignore".to_owned()) && !words.contains(&"-d".to_owned()));
    // Its end is awaited by the helper. A start of the server would wait for ever.
    let web = server().unit(&deploy, "web").unwrap();
    assert_eq!(
        all(&self::lines(&web), "After"),
        ["starwalk-shop.db.service"]
    );
}

/// The one whose network it is opens the ports, however many share it.
#[test]
fn a_shared_network_has_one_owner() {
    let mut deploy = example();
    with(&mut deploy, "vpn", |_| {});
    with(&mut deploy, "side", |side| {
        side.network_of = Some("web".to_owned())
    });
    deploy.containers[0].network_of = Some("vpn".to_owned());
    let vpn = started(&server().unit(&deploy, "vpn").unwrap());
    assert!(vpn.contains(&"--publish=127.0.0.1:20001:80".to_owned()));
    let unit = server().unit(&deploy, "web").unwrap();
    let web = started(&unit);
    assert!(web.contains(&"--network=container:vpn".to_owned()));
    for not in [
        "--publish",
        "--network-alias",
        "--sysctl",
        "--hostname",
        "--dns",
    ] {
        assert!(!web.iter().any(|word| word.starts_with(not)), "{not}");
    }
    let lines = lines(&unit);
    assert_eq!(all(&lines, "BindsTo"), ["starwalk-shop.vpn.service"]);
    assert_eq!(all(&lines, "After"), ["starwalk-shop.vpn.service"]);
    // They come back with it, however it ended.
    let vpn = self::lines(&server().unit(&deploy, "vpn").unwrap());
    let both = ["starwalk-shop.web.service", "starwalk-shop.side.service"];
    assert_eq!(all(&vpn, "Upholds"), both);
    // Podman removes none that others share with, so the owner takes them along: before a start, at its end, after it.
    let before = ["-/usr/bin/podman rm -v -f -i --depend vpn"];
    assert_eq!(all(&vpn, "ExecStartPre"), before);
    let stop = "/usr/bin/podman rm -v -f -i --depend --cidfile=%t/%N.cid";
    assert_eq!(all(&vpn, "ExecStop"), [stop]);
    assert_eq!(all(&vpn, "ExecStopPost"), [format!("-{stop}")]);
    let side = server().unit(&deploy, "side").unwrap();
    assert_eq!(all(&self::lines(&side), "Upholds"), Vec::<&str>::new());
    assert!(!side.contains("--depend") && !side.contains("ExecStartPre"));
    assert_eq!(
        all(&self::lines(&side), "BindsTo"),
        ["starwalk-shop.vpn.service"]
    );
    assert!(started(&side).contains(&"--network=container:vpn".to_owned()));
    // What only the owner can have is refused, and not left out.
    let refused = Err(Cannot::Refused(Refusal::BadFormat));
    let own: [fn(&mut Container); 4] = [
        |web| web.hostname = Some("web".to_owned()),
        |web| web.called = vec!["www".to_owned()],
        |web| web.dns = vec!["9.9.9.9".parse().unwrap()],
        |web| {
            web.sysctls
                .insert("net.core.somaxconn".to_owned(), "1".to_owned());
        },
    ];
    for change in own {
        let mut deploy = deploy.clone();
        change(&mut deploy.containers[0]);
        assert_eq!(server().unit(&deploy, "web"), refused);
    }
}

/// An app with one container has the limit of the app, the lowest that is there.
#[test]
fn the_lowest_limit_counts() {
    let mut server = server();
    server.policy.memory_mb_per_app = Some(400);
    server.policy.cpu_millis_per_app = Some(500);
    let limits = |deploy: &Deploy| {
        let words = started(&server.unit(deploy, "web").unwrap());
        let limit = |w: &String| w.starts_with("--memory") || w.starts_with("--cpus");
        words.into_iter().filter(limit).collect::<Vec<_>>()
    };
    let mut deploy = app(|web| web.memory_mb = Some(600));
    let of_rules = ["--memory=400m", "--memory-swap=400m", "--cpus=0.500"];
    assert_eq!(limits(&deploy), of_rules);
    (deploy.memory_mb, deploy.cpu_millis) = (Some(300), Some(2000));
    let of_app = ["--memory=300m", "--memory-swap=300m", "--cpus=0.500"];
    assert_eq!(limits(&deploy), of_app);
    // With two, the app's user has the limit of the app, and each container only its own.
    with(&mut deploy, "db", |_| {});
    assert_eq!(limits(&deploy), ["--memory=600m", "--memory-swap=600m"]);
}

/// One thing that an approval asks for.
type Put = fn(&mut Container);

/// What this version does not do yet is refused by its name.
#[test]
fn nothing_is_left_out_in_silence() {
    let cases: [(&str, Put); 7] = [
        ("access", |web| web.access = vec![Power::AllRights]),
        ("access", |web| {
            web.access = vec![Power::Containers(Scope::Own)]
        }),
        ("docker_of", |web| web.docker_of = Some("web".to_owned())),
        ("kept", |web| web.kept_start = true),
        ("kept", |web| web.kept = vec!["DB_PASSWORD".to_owned()]),
        ("kept", |web| web.kept_labels = vec!["a".to_owned()]),
        ("kept", |web| web.health = Some(Health::Kept)),
    ];
    for (what, change) in cases {
        let unit = server().unit(&app(change), "web");
        assert_eq!(unit, Err(Cannot::NotBuilt(what)));
    }
    // A port that the server did not give is not left closed without a word.
    let mut server = server();
    server.ports.clear();
    let missing = Err(Cannot::Missing("a port on the server"));
    assert_eq!(server.unit(&example(), "web"), missing);
}

/// The unit holds no address, only what finds it at each start. Nothing else about the unit is different (C9 9.4).
#[test]
fn a_page_at_home_is_found_at_each_start() {
    let plain = server().unit(&example(), "web").unwrap();
    assert_eq!(opens(&plain), None);
    let mut deploy = example();
    deploy.open_home = true;
    let unit = server().unit(&deploy, "web").unwrap();
    let before = [
        "/usr/lib/starwalk-node/starwalk-node-priv",
        "open",
        "20001",
        "80",
        "-",
    ];
    let words = started(&unit);
    assert_eq!(words[..5], before);
    assert_eq!(words[5..], started(&plain));
    assert_eq!(opens(&unit), Some((20_001, USER)));
    // The card that the rules of the server name.
    let mut other = server();
    other.policy.home_card = Some("eth1".to_owned());
    assert_eq!(started(&other.unit(&deploy, "web").unwrap())[4], "eth1");
    // A first check has other ports, and nobody at home sees it.
    let mut trial = server();
    trial.trial = true;
    assert_eq!(opens(&trial.unit(&deploy, "web").unwrap()), None);

    // A container beside it opens nothing. When the page is in the network of another one, that one opens it.
    with(&mut deploy, "side", |_| {});
    assert_eq!(opens(&server().unit(&deploy, "side").unwrap()), None);
    deploy.containers[0].network_of = Some("side".to_owned());
    deploy.containers[0].hostname = None;
    deploy.containers[0].called.clear();
    deploy.containers[0].dns.clear();
    deploy.containers[0].sysctls.clear();
    assert_eq!(opens(&server().unit(&deploy, "web").unwrap()), None);
    let side = server().unit(&deploy, "side").unwrap();
    assert_eq!(opens(&side), Some((20_001, USER)));

    // The same number for udp is another port.
    let mut both = server();
    let udp = InnerPort {
        port: 80,
        udp: true,
    };
    both.ports.insert(0, given("web", udp, 20_009));
    let side = both.unit(&deploy, "side").unwrap();
    assert_eq!(opens(&side), Some((20_001, USER)));
    let mut server = server();
    server.ports[0].inner.udp = true;
    let missing = Err(Cannot::Missing("a port on the server"));
    assert_eq!(server.unit(&deploy, "side"), missing);
    // No text of an approval looks like it.
    let words = "x\nExecStart=/usr/lib/starwalk-node/starwalk-node-priv open 1 1 - ";
    let deploy = app(|web| web.command = vec![words.to_owned()]);
    assert_eq!(opens(&self::server().unit(&deploy, "web").unwrap()), None);
}

#[test]
fn a_path_that_podman_would_cut_is_refused() {
    for path in ["/a\nb", "/a:b", "/a,b", "/a\tb"] {
        for what in [What::Memory(1), What::Data("site".to_owned())] {
            let deploy = app(|web| {
                let path = path.to_owned();
                web.mounts = vec![Mount {
                    what,
                    write: true,
                    path,
                }];
            });
            let refused = Err(Cannot::Refused(Refusal::BadFormat));
            assert_eq!(server().unit(&deploy, "web"), refused, "{path:?}");
        }
    }
    for name in ["Web", "web x", "web.check", "web/..", "", "%n"] {
        let deploy = app(|web| name.clone_into(&mut web.name));
        let refused = Err(Cannot::Refused(Refusal::BadFormat));
        assert_eq!(server().unit(&deploy, name), refused, "{name:?}");
    }
}

/// systemd would start it, and could then answer no question about it.
#[test]
fn letters_that_are_none_are_refused() {
    let put: [fn(&mut Container, String); 5] = [
        |web, text| web.command = vec![text],
        |web, text| web.entrypoint = vec!["sh".to_owned(), text],
        |web, text| web.workdir = Some(format!("/{text}")),
        |web, text| drop(web.labels.insert("a".to_owned(), text)),
        |web, text| {
            let path = format!("/{text}");
            web.mounts = vec![Mount {
                what: What::Memory(1),
                write: true,
                path,
            }];
        },
    ];
    for put in put {
        for letter in [
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            let deploy = app(|web| put(web, format!("a{letter}")));
            let refused = Err(Cannot::Refused(Refusal::BadFormat));
            assert_eq!(server().unit(&deploy, "web"), refused);
        }
        for letter in ['\u{fdcf}', '\u{fdf0}', '\u{fffd}', '\u{1f680}'] {
            let deploy = app(|web| put(web, format!("a{letter}")));
            assert!(server().unit(&deploy, "web").is_ok());
        }
    }
}
