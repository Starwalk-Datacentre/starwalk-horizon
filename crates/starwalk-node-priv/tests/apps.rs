//! The actions of C2 3.1 and C9 9 against a stand-in node: the files are real, in a temporary
//! folder, and every program the helper would run is recorded and answered as a node would.
//! What only a real node can show is run there, and recorded in the step's transcript.
#![cfg(test)]

use std::collections::{BTreeSet, HashMap};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use starwalk_node_priv::actions::{Actions, Job, Outcome};
use starwalk_node_priv::apps::{Apps, Folders};
use starwalk_node_priv::commands::{Commands, Failed};
use starwalk_node_priv::runs::{self, Runs};
use starwalk_node_priv::seen::Spot;
use starwalk_node_priv::unit;
use sw_docs::{Action, Deploy, nodestate::app_user as user_name};
use sw_files::Owner;
use sw_sig::sha256;
use sw_text::{Health, Image, Scalar, Value};

const REGISTRY: &str = "registry.example.com";

/// What the stand-in node does, and what was asked of it.
#[derive(Default)]
struct Ground {
    ran: Vec<String>,
    /// What the last program got on its standard input.
    told: Vec<u8>,
    /// The unit a user's manager runs, and the image it was started with.
    running: HashMap<(String, String), Image>,
    images: BTreeSet<(String, [u8; 32])>,
    /// Images that never answer.
    unhealthy: BTreeSet<[u8; 32]>,
    /// Images that answer on a check port, and not on an app's own.
    fails_in_place: BTreeSet<[u8; 32]>,
    /// Images that are restarted once after their start.
    restarts: BTreeSet<[u8; 32]>,
    /// Images that do not start on an app's own port.
    no_start: BTreeSet<[u8; 32]>,
    /// Apps that end right after each start, and are started again.
    restless: BTreeSet<String>,
    /// How often such an app was looked at.
    looks: u32,
    /// The units that start with the server.
    enabled: BTreeSet<String>,
    /// The users' managers do not answer.
    no_manager: bool,
    pull_fails: bool,
    another_digest: bool,
    useradd_gives_no_ids: bool,
}

#[derive(Clone)]
struct Fake {
    folders: Folders,
    ground: Arc<Mutex<Ground>>,
}

fn me() -> Owner {
    Owner::current()
}

fn done() -> Result<Vec<u8>, Failed> {
    Ok(Vec::new())
}

fn status(code: i32) -> Result<Vec<u8>, Failed> {
    Err(Failed {
        status: Some(code),
        said: String::new(),
    })
}

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn append(path: PathBuf, line: &str) {
    let text = read(path.clone()) + line;
    std::fs::write(path, text).unwrap();
}

fn drop_lines(path: PathBuf, owner: &str) {
    let kept: String = read(path.clone())
        .lines()
        .filter(|l| l.split(':').next() != Some(owner))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(path, kept).unwrap();
}

impl Fake {
    /// The image that the unit of this name is written with.
    fn written(&self, unit_name: &str) -> Option<Image> {
        unit::image_of(&read(self.folders.units.join(unit_name)))
    }

    /// The image that serves a port: the running unit that publishes it.
    fn serving(&self, ground: &Ground, port: &str) -> Option<Image> {
        ground.running.iter().find_map(|((_, name), image)| {
            read(self.folders.units.join(name))
                .contains(&format!(" 127.0.0.1:{port}:"))
                .then(|| image.clone())
        })
    }

    fn podman(&self, user: &str, args: &[&str]) -> Result<Vec<u8>, Failed> {
        let mut ground = self.ground.lock().unwrap();
        let image = |text: &str| match Scalar::Image.parse(text) {
            Ok(Value::Image(image)) => image,
            _ => panic!("no image: {text}"),
        };
        match args {
            ["pull", .., reference] => {
                if ground.pull_fails {
                    return status(125);
                }
                ground
                    .images
                    .insert((user.to_owned(), image(reference).digest));
                done()
            }
            ["image", "inspect", _, _, reference] => {
                let mut wanted = image(reference);
                if ground.another_digest {
                    wanted.digest = [0xee; 32];
                }
                Ok(format!("{wanted}\n").into_bytes())
            }
            ["rmi", reference] => {
                ground
                    .images
                    .remove(&(user.to_owned(), image(reference).digest));
                done()
            }
            ["rm", ..] => done(),
            other => panic!("podman {other:?}"),
        }
    }

    fn user_manager(&self, user: &str, args: &[&str]) -> Result<Vec<u8>, Failed> {
        let mut ground = self.ground.lock().unwrap();
        let key = |name: &str| (user.to_owned(), name.to_owned());
        match args {
            ["start" | "restart", name] => {
                let image = self.written(name).expect("a unit");
                assert!(
                    ground.images.contains(&(user.to_owned(), image.digest)),
                    "started without its image: {name}"
                );
                if !name.ends_with(".canary.service") && ground.no_start.contains(&image.digest) {
                    return status(1);
                }
                ground.running.insert(key(name), image);
                done()
            }
            ["stop", names @ ..] => {
                for name in names {
                    ground.running.remove(&key(name));
                }
                done()
            }
            ["daemon-reload"] | ["reset-failed", _] => done(),
            ["show", "-p", "Version"] => done(),
            ["show", name, "-p", "NRestarts", "--value"] => {
                let restarted = ground
                    .running
                    .get(&key(name))
                    .is_some_and(|i| ground.restarts.contains(&i.digest));
                Ok(format!("{}\n", u8::from(restarted)).into_bytes())
            }
            ["show", _, ..] if ground.no_manager => status(1),
            ["show", name, ..] => {
                let state = if ground.running.contains_key(&key(name)) {
                    "active"
                } else {
                    "inactive"
                };
                let restarts = if ground.restless.contains(*name) {
                    ground.looks += 1;
                    ground.looks
                } else {
                    0
                };
                Ok(format!(
                    "Id={name}\nActiveState={state}\nNRestarts={restarts}\nActiveEnterTimestamp=@1800000000\n\
                     InactiveEnterTimestamp=\n"
                )
                .into_bytes())
            }
            other => panic!("systemctl --user {other:?}"),
        }
    }

    /// What the system's manager runs outside the helper's sandbox.
    fn system(&self, args: &[&str]) -> Result<Vec<u8>, Failed> {
        let etc = &self.folders.etc;
        match args {
            ["/usr/sbin/useradd", rest @ ..] => {
                let name = rest.last().unwrap();
                let owner = me();
                append(
                    etc.join("passwd"),
                    &format!(
                        "{name}:x:{}:{}::/x:/usr/sbin/nologin\n",
                        owner.uid, owner.gid
                    ),
                );
                if !self.ground.lock().unwrap().useradd_gives_no_ids {
                    let start = 100_000 + 65_536 * read(etc.join("subuid")).lines().count();
                    for file in ["subuid", "subgid"] {
                        append(etc.join(file), &format!("{name}:{start}:65536\n"));
                    }
                }
                done()
            }
            ["/usr/sbin/usermod", option, block, name] => {
                let file = if *option == "--add-subuids" {
                    "subuid"
                } else {
                    "subgid"
                };
                let (start, end) = block.split_once('-').unwrap();
                let count = end.parse::<u32>().unwrap() - start.parse::<u32>().unwrap() + 1;
                append(etc.join(file), &format!("{name}:{start}:{count}\n"));
                done()
            }
            ["/usr/sbin/userdel", name] => {
                for file in ["passwd", "subuid", "subgid"] {
                    drop_lines(etc.join(file), name);
                }
                done()
            }
            ["/usr/bin/rm", "-rf", "--one-file-system", "--", path] => {
                assert!(
                    path.starts_with(self.folders.homes.to_str().unwrap()),
                    "removed outside the homes: {path}"
                );
                std::fs::remove_dir_all(path).unwrap();
                done()
            }
            other => panic!("systemd-run {other:?}"),
        }
    }
}

impl Commands for Fake {
    fn run_with(
        &self,
        program: &str,
        args: &[&str],
        input: &[u8],
        within: Duration,
    ) -> Result<Vec<u8>, Failed> {
        self.ground.lock().unwrap().told = input.to_vec();
        assert!(!within.is_zero(), "no time left for {program}");
        self.ground
            .lock()
            .unwrap()
            .ran
            .push(format!("{program} {}", args.join(" ")));
        match (program, args) {
            ("/usr/bin/systemd-run", ["--user", machine, rest @ ..]) => {
                let user = machine
                    .strip_prefix("--machine=")
                    .unwrap()
                    .strip_suffix("@.host")
                    .unwrap();
                if rest.contains(&"read-log") {
                    return Ok(b"what the reader said".to_vec());
                }
                let at = rest.iter().position(|a| *a == "/usr/bin/podman").unwrap();
                self.podman(user, &rest[at + 1..])
            }
            ("/usr/bin/systemd-run", args) if args.last() == Some(&"--version") => {
                Ok(b"podman version 5.4.2\n".to_vec())
            }
            ("/usr/bin/systemd-run", args) if args.contains(&"health") => {
                let at = args.iter().position(|a| *a == "health").unwrap();
                let port = args[at + 1];
                let ground = self.ground.lock().unwrap();
                let app_port = port.parse::<u16>().unwrap() < 20_500;
                match self.serving(&ground, port) {
                    Some(image)
                        if !ground.unhealthy.contains(&image.digest)
                            && !(app_port && ground.fails_in_place.contains(&image.digest)) =>
                    {
                        done()
                    }
                    _ => status(1),
                }
            }
            ("/usr/bin/systemd-run", args) => {
                let at = args.iter().position(|a| a.starts_with('/')).unwrap();
                self.system(&args[at..])
            }
            ("/usr/bin/systemctl", ["--user", machine, rest @ ..]) => {
                let user = machine
                    .strip_prefix("--machine=")
                    .unwrap()
                    .strip_suffix("@.host")
                    .unwrap();
                self.user_manager(user, rest)
            }
            // The manager of the user, before the user goes.
            ("/usr/bin/systemctl", ["stop", _] | ["daemon-reload"]) => done(),
            ("/usr/bin/systemctl", ["--global", "enable", name]) => {
                self.ground
                    .lock()
                    .unwrap()
                    .enabled
                    .insert((*name).to_owned());
                done()
            }
            ("/usr/bin/systemctl", ["--global", "disable", name]) => {
                self.ground.lock().unwrap().enabled.remove(*name);
                done()
            }
            ("/usr/bin/systemctl", ["set-property" | "revert", ..])
            | ("/usr/bin/systemctl", ["--global", ..])
            | ("/usr/bin/loginctl", _) => done(),
            other => panic!("{other:?}"),
        }
    }
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Node {
    base: PathBuf,
    fake: Fake,
    apps: Apps<Fake>,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn quiet(_: &str) {}

impl Node {
    fn new() -> Node {
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("swp{}-{number}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let folders = Folders {
            units: base.join("units"),
            lib: base.join("lib"),
            homes: base.join("homes"),
            etc: base.join("etc"),
            groups: base.join("groups"),
            system: base.join("system"),
            horizon: base.join("horizon"),
            tables: base.join("tables"),
            catatonit: Vec::new(),
        };
        for folder in [
            &folders.units,
            &folders.lib.join("templates"),
            &folders.homes,
            &folders.etc,
        ] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::write(
            folders.lib.join("templates/app.service"),
            unit::APP_TEMPLATE,
        )
        .unwrap();
        let canary = folders.lib.join("templates/app-canary.service");
        std::fs::write(canary, unit::CANARY_TEMPLATE).unwrap();
        std::fs::write(folders.etc.join("passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        std::fs::write(folders.etc.join("group"), "root:x:0:\n").unwrap();
        let fake = Fake {
            folders: folders.clone(),
            ground: Arc::default(),
        };
        let apps = Apps::new(fake.clone(), folders, me(), quiet);
        Node { base, fake, apps }
    }

    fn ground(&self) -> std::sync::MutexGuard<'_, Ground> {
        self.fake.ground.lock().unwrap()
    }

    /// The commands run since the last look.
    fn ran(&self) -> Vec<String> {
        std::mem::take(&mut self.ground().ran)
    }

    fn unit(&self, name: &str) -> String {
        read(self.fake.folders.units.join(name))
    }

    fn deploy(&self, app: &str, port: u16, digest: u8) -> Outcome {
        self.apps.run(&job(app, port, deploy(digest)))
    }

    fn holds(&self, app: &str, digest: u8) -> bool {
        self.ground().images.contains(&(user_of(app), [digest; 32]))
    }
}

fn user_of(app: &str) -> String {
    user_name(&sha256(app.as_bytes()).unwrap())
}

fn image(digest: u8) -> Image {
    Image {
        registry: REGISTRY.to_owned(),
        path: "shop".to_owned(),
        digest: [digest; 32],
    }
}

fn deploy(digest: u8) -> Action {
    Action::Deploy(Deploy {
        image: image(digest),
        port: 8080,
        health: Health::Http("/healthz".to_owned()),
        health_wait: Some(5),
        memory_mb: None,
        cpu_millis: None,
    })
}

fn job(app: &str, port: u16, action: Action) -> Job {
    Job {
        id: "7k2f9qxm4a8b6c3d5e1g0h2j4n".to_owned(),
        app: app.to_owned(),
        user: user_of(app),
        port: Some(port),
        check_port: Some(20_999),
        memory_mb: 128,
        cpu_millis: Some(500),
        registries: vec![REGISTRY.to_owned()],
        action,
    }
}

/// C2 `deploy_switch`: the four steps of 3.1, a failed first check that changes nothing, a
/// failed second check that brings the old version back, and the old image kept until then.
#[test]
fn deploy_switch() {
    let node = Node::new();
    let user = user_of("shop");
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::APPLIED);
    let first = node.unit("starwalk-shop.service");
    assert!(first.contains(" --publish 127.0.0.1:20000:8080 "));
    assert_eq!(unit::image_of(&first), Some(image(1)));
    assert!(node.unit("starwalk-shop.canary.service").is_empty());
    let ran = node.ran();
    let at = |what: &str| {
        ran.iter()
            .position(|c| c.contains(what))
            .unwrap_or_else(|| panic!("never ran: {what}"))
    };
    // The pull, then the bound, then a check on a port of its own, then the switch.
    assert!(at("podman pull") < at("set-property"));
    assert!(at("set-property") < at("start starwalk-shop.canary.service"));
    assert!(at("podman pull") < at("start starwalk-shop.canary.service"));
    assert!(at("health 20999") < at("stop starwalk-shop.canary.service"));
    assert!(at("stop starwalk-shop.canary.service") < at("--global enable starwalk-shop.service"));
    assert!(at("restart starwalk-shop.service") < at("health 20000"));
    assert_eq!(ran.iter().filter(|c| c.contains("health 20000")).count(), 2);

    // A new version: the old one is not touched until the new one has passed its first check,
    // and its image is kept until the second.
    assert_eq!(node.deploy("shop", 20_000, 2), Outcome::APPLIED);
    assert_eq!(
        unit::image_of(&node.unit("starwalk-shop.service")),
        Some(image(2))
    );
    assert!(!node.holds("shop", 1) && node.holds("shop", 2));
    let ran = node.ran();
    let at = |what: &str| ran.iter().position(|c| c.contains(what)).unwrap();
    assert!(at("health 20999") < at("restart starwalk-shop.service"));
    assert!(at("restart starwalk-shop.service") < at("rmi"));
    assert!(!ran.iter().any(|c| c.contains("--global enable")));

    // A first check that fails changes nothing: no restart of what runs.
    node.ground().unhealthy.insert([3; 32]);
    let before = node.unit("starwalk-shop.service");
    assert_eq!(node.deploy("shop", 20_000, 3), Outcome::UNHEALTHY);
    assert_eq!(node.unit("starwalk-shop.service"), before);
    assert!(node.holds("shop", 2) && !node.holds("shop", 3));
    let ran = node.ran();
    assert!(
        !ran.iter()
            .any(|c| c.contains("restart starwalk-shop.service"))
    );
    assert!(node.unit("starwalk-shop.canary.service").is_empty());

    // A second check that fails: the old version is started again.
    node.ground().fails_in_place.insert([4; 32]);
    assert_eq!(node.deploy("shop", 20_000, 4), Outcome::UNHEALTHY);
    assert_eq!(node.unit("starwalk-shop.service"), before);
    let serving = node
        .ground()
        .running
        .get(&(user.clone(), "starwalk-shop.service".to_owned()))
        .cloned();
    assert_eq!(serving, Some(image(2)));
    assert!(node.holds("shop", 2) && !node.holds("shop", 4));
    // And a new version that is restarted while it is checked does not pass either.
    node.ground().restarts.insert([5; 32]);
    assert_eq!(node.deploy("shop", 20_000, 5), Outcome::UNHEALTHY);
    assert_eq!(node.unit("starwalk-shop.service"), before);

    // One that does not start on the app's port says so, and the old version is started again.
    node.ground().no_start.insert([7; 32]);
    assert_eq!(node.deploy("shop", 20_000, 7), Outcome::NOT_RUNNING);
    assert_eq!(node.unit("starwalk-shop.service"), before);
    assert!(node.holds("shop", 2) && !node.holds("shop", 7));

    // A first deploy that fails its second check leaves no unit behind.
    node.ground().fails_in_place.insert([6; 32]);
    node.ran();
    assert_eq!(node.deploy("blog", 20_001, 6), Outcome::UNHEALTHY);
    assert!(node.unit("starwalk-blog.service").is_empty());
    assert!(
        node.ran()
            .iter()
            .any(|c| c.contains("--global disable starwalk-blog.service"))
    );

    let spot = Spot::of_010("shop", &user);
    let state = |node: &Node| {
        Runs::look(&node.apps, &spot)
            .get("shop")
            .map(|now| now.state)
    };
    assert_eq!(state(&node), Some("running"));
    // An app whose manager does not answer is reported as failed, not left out.
    node.ground().no_manager = true;
    assert_eq!(state(&node), Some("failed"));
    node.ground().no_manager = false;

    // `remove` takes the units, the user and the home.
    let removal = job("shop", 20_000, Action::Remove);
    assert_eq!(node.apps.run(&removal), Outcome::APPLIED);
    assert!(node.unit("starwalk-shop.service").is_empty());
    assert!(!read(node.fake.folders.etc.join("passwd")).contains(&user));
    assert!(!node.fake.folders.homes.join(&user).exists());
    assert_eq!(state(&node), None);
    // And again, and for an app that was never deployed: nothing to take.
    assert_eq!(node.apps.run(&removal), Outcome::APPLIED);
    assert_eq!(
        node.apps.run(&job("web", 20_002, Action::Remove)),
        Outcome::APPLIED
    );
}

/// The words of `podman run` in a unit.
fn flags(unit: &str) -> Vec<String> {
    let line = unit
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart=/usr/bin/podman run "))
        .unwrap();
    line.split_ascii_whitespace().map(str::to_owned).collect()
}

/// C9 `app_unit`: exactly the fixed flags of section 9 and those systemd needs, a tag and an
/// unlisted registry refused before any file is written, and settings that only root can change.
#[test]
fn app_unit() {
    let node = Node::new();
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::APPLIED);
    let stable = node.unit("starwalk-shop.service");
    let lib = "/usr/lib/starwalk-node";
    assert!(stable.contains(&format!(
        "Environment=CONTAINERS_CONF={lib}/containers.conf"
    )));
    assert!(stable.contains(&format!(
        "Environment=CONTAINERS_REGISTRIES_CONF={lib}/registries.conf"
    )));
    assert!(stable.contains(&format!("ConditionUser={}", user_of("shop"))));
    let reference = image(1).to_string();
    let fixed = [
        // For systemd (spike S1).
        "--name",
        "sw-shop",
        "--cidfile=%t/%N.cid",
        "--replace",
        "--rm",
        "--cgroups=split",
        "--sdnotify=conmon",
        "-d",
        // C9 9 item 2.
        "--pull",
        "never",
        "--security-opt=no-new-privileges",
        "--cap-drop",
        "all",
        "--sysctl",
        "net.ipv4.ip_unprivileged_port_start=0",
        "--pids-limit",
        "256",
        "--memory=128m",
        "--memory-swap=128m",
        "--cpus=0.500",
        "--publish",
        "127.0.0.1:20000:8080",
        "--log-driver",
        "k8s-file",
        "--log-opt",
        "max-size=64k",
        "--network=pasta:--no-map-gw",
        &reference,
    ];
    assert_eq!(flags(&stable), fixed);
    // Without a CPU limit there is no `--cpus`, and Podman 4 has its own network option.
    let values = unit::Values {
        app: "shop",
        user: "swa-0123456789abcdef",
        image: &image(1),
        port: 20_999,
        container_port: 8080,
        memory_mb: 64,
        cpu_millis: None,
        network: unit::Network::of(4),
    };
    let canary = unit::render(unit::CANARY_TEMPLATE, &values).unwrap();
    let words = flags(&canary);
    assert!(!words.iter().any(|w| w.starts_with("--cpus")));
    assert!(words.contains(&"--network=slirp4netns:allow_host_loopback=false".to_owned()));
    assert!(words.contains(&"sw-shop-canary".to_owned()));
    assert!(canary.contains("Restart=no") && !canary.contains("[Install]"));
    for dangerous in [
        "--privileged",
        "--volume",
        "-v",
        "--device",
        "--network=host",
    ] {
        assert!(!words.iter().any(|w| w == dangerous), "{dangerous}");
    }
    let odd = unit::Values {
        app: "shop\nExecStart=/bin/true",
        ..values
    };
    assert!(unit::render(unit::APP_TEMPLATE, &odd).is_err());

    // A tag is no image at all.
    assert!(
        Scalar::Image
            .parse("registry.example.com/shop:latest")
            .is_err()
    );
    // A registry that the policy does not list: nothing is run and nothing is written.
    let node = Node::new();
    let mut other = job("shop", 20_000, deploy(1));
    other.registries = vec!["docker.io".to_owned()];
    assert_eq!(node.apps.run(&other), Outcome::STOPPED);
    assert!(node.ran().is_empty());
    assert!(
        std::fs::read_dir(&node.fake.folders.units)
            .unwrap()
            .next()
            .is_none()
    );

    // A pull names the root owned settings, which an app user's own files cannot change.
    let node = Node::new();
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::APPLIED);
    let lib = node.fake.folders.lib.display().to_string();
    let pull = node
        .ran()
        .into_iter()
        .find(|c| c.contains("podman pull"))
        .unwrap();
    for part in [
        format!("--setenv=CONTAINERS_CONF={lib}/containers.conf"),
        format!("--setenv=CONTAINERS_REGISTRIES_CONF={lib}/registries.conf"),
        format!("--signature-policy {lib}/containers-policy.json"),
    ] {
        assert!(pull.contains(&part), "{part} not in {pull}");
    }
    let policy = read(node.fake.folders.lib.join("containers-policy.json"));
    assert_eq!(
        policy,
        "{\"default\":[{\"type\":\"reject\"}],\"transports\":{\"docker\":{\
         \"registry.example.com\":[{\"type\":\"insecureAcceptAnything\"}]}}}\n"
    );

    // An app named like another's check once was has units of its own: a name holds no dot.
    let node = Node::new();
    assert_eq!(node.deploy("shop-canary", 20_001, 1), Outcome::APPLIED);
    assert_eq!(node.deploy("shop", 20_000, 2), Outcome::APPLIED);
    let other = node.unit("starwalk-shop-canary.service");
    assert!(other.contains(&format!("ConditionUser={}", user_of("shop-canary"))));
    // And another user's unit is never written over or taken away, wherever it is.
    let node = Node::new();
    let theirs = "ConditionUser=swa-ffffffffffffffff\nExecStart=/usr/bin/podman run x\n";
    let path = node.fake.folders.units.join("starwalk-shop.canary.service");
    std::fs::write(&path, theirs).unwrap();
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::STOPPED);
    assert_eq!(read(path.clone()), theirs);
    assert_eq!(
        node.apps.run(&job("shop", 20_000, Action::Remove)),
        Outcome::APPLIED
    );
    assert_eq!(read(path), theirs);

    // What fails before the first check says why.
    let node = Node::new();
    node.ground().pull_fails = true;
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::PULL_FAILED);
    node.ground().pull_fails = false;
    node.ground().another_digest = true;
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::DIGEST_MISMATCH);
    assert!(node.unit("starwalk-shop.service").is_empty());
}

/// C9 `app_user`: `swa-` and 16 hex characters for a name of 1 and of 40 characters, its ids
/// and home, and never one user for two apps.
#[test]
fn app_user() {
    for app in ["a", &"a".repeat(40)] {
        let user = user_of(app);
        assert_eq!(user.len(), 20);
        assert!(
            user.strip_prefix("swa-")
                .unwrap()
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        );
    }
    // A state with one user for two apps is no state (C10 6.1).
    let state = "format = starwalk-nodestate\nversion = 1\nnode = app-1\nepoch = 1\nseq = 1\n\
                 created = 1\n\n[app blog]\nenvironment = production\ngeneration = 1\n\
                 user = swa-0123456789abcdef\n\n[app shop]\nenvironment = production\n\
                 generation = 1\nuser = swa-0123456789abcdef\n";
    assert!(sw_docs::NodeState::parse(state.as_bytes()).is_err());
    let apart = state.replacen("swa-0123456789abcdef", "swa-fedcba9876543210", 1);
    assert!(sw_docs::NodeState::parse(apart.as_bytes()).is_ok());

    // The user is made with its ids and a home of its own.
    let node = Node::new();
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::APPLIED);
    let user = user_of("shop");
    let home = node.fake.folders.homes.join(&user);
    let found = std::fs::metadata(&home).unwrap();
    assert_eq!(found.permissions().mode() & 0o7777, 0o700);
    assert_eq!(found.uid(), me().uid);
    let added = node
        .ran()
        .into_iter()
        .find(|c| c.contains("useradd"))
        .unwrap();
    assert!(added.contains("--add-subids-for-system") && added.contains("/usr/sbin/nologin"));
    // Where `useradd` gives no ids, a free block from 100000 on is added.
    let node = Node::new();
    node.ground().useradd_gives_no_ids = true;
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::APPLIED);
    assert_eq!(
        read(node.fake.folders.etc.join("subuid")),
        format!("{user}:100000:65536\n")
    );
}

/// The bounds set on the slice among the commands run, without the command itself.
fn bounds(ran: &[String]) -> Vec<String> {
    let start = format!("/usr/bin/systemctl set-property user-{}.slice ", me().uid);
    ran.iter()
        .filter_map(|c| c.strip_prefix(&start).map(str::to_owned))
        .collect()
}

fn bound(memory: u32, tasks: u32, cpu: &str) -> String {
    format!("MemoryMax={memory}M MemorySwapMax=0 TasksMax={tasks} CPUQuota={cpu}")
}

/// Where the last command with these words was run.
fn last(ran: &[String], words: &str) -> usize {
    ran.iter()
        .rposition(|c| c.contains(words))
        .unwrap_or_else(|| panic!("never ran: {words}"))
}

/// C9 `slice_limits`, the part a test can show: root's bound on the user's slice covers what
/// serves, and both while a new version is checked beside it. That it holds against the app, and
/// after a restart, is shown on a real node.
#[test]
fn slice_limits() {
    let node = Node::new();
    // A first deploy: one container, bounded once its image is here and before anything runs.
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::APPLIED);
    let ran = node.ran();
    assert_eq!(bounds(&ran), [bound(192, 320, "50%")]);
    assert!(last(&ran, "podman pull") < last(&ran, "set-property"));
    assert!(last(&ran, "set-property") < last(&ran, "start starwalk-shop.canary.service"));

    // An upgrade to a larger limit: the running version's bound until the check, then both, then
    // the new one alone before it is started on the app's port.
    let mut larger = job("shop", 20_000, deploy(2));
    larger.memory_mb = 256;
    assert_eq!(node.apps.run(&larger), Outcome::APPLIED);
    let ran = node.ran();
    assert_eq!(
        bounds(&ran),
        [bound(448, 640, "100%"), bound(320, 320, "50%")]
    );
    let both = ran
        .iter()
        .position(|c| c.contains("MemoryMax=448M"))
        .unwrap();
    assert!(last(&ran, "podman pull") < both);
    assert!(both < last(&ran, "start starwalk-shop.canary.service"));
    let after = last(&ran, "MemoryMax=320M");
    assert!(last(&ran, "stop starwalk-shop.canary.service") < after);
    assert!(after < last(&ran, "restart starwalk-shop.service"));

    // A first check that fails: back to the bound of what still serves.
    node.ground().unhealthy.insert([3; 32]);
    assert_eq!(node.deploy("shop", 20_000, 3), Outcome::UNHEALTHY);
    assert_eq!(
        bounds(&node.ran()),
        [bound(448, 640, "100%"), bound(320, 320, "50%")]
    );

    // A second check that fails: the old bound again, before the old version is started.
    node.ground().fails_in_place.insert([4; 32]);
    assert_eq!(node.deploy("shop", 20_000, 4), Outcome::UNHEALTHY);
    let ran = node.ran();
    assert_eq!(
        bounds(&ran),
        [
            bound(448, 640, "100%"),
            bound(192, 320, "50%"),
            bound(320, 320, "50%")
        ]
    );
    assert!(last(&ran, "MemoryMax=320M") < last(&ran, "restart starwalk-shop.service"));

    // No CPU limit on one of the two leaves the two without one.
    let mut unbounded = job("shop", 20_000, deploy(5));
    unbounded.cpu_millis = None;
    assert_eq!(node.apps.run(&unbounded), Outcome::APPLIED);
    assert_eq!(
        bounds(&node.ran()),
        [bound(448, 640, ""), bound(192, 320, "")]
    );

    // After a restart, the bound is set back to what the unit runs.
    Actions::settle(&node.apps, "shop", &user_of("shop"));
    assert_eq!(bounds(&node.ran()), [bound(192, 320, "")]);
    Actions::settle(&node.apps, "blog", &user_of("blog"));
    assert!(node.ran().is_empty());

    // Removing the app takes the bound away with `revert`, before the user goes.
    let removal = job("shop", 20_000, Action::Remove);
    assert_eq!(node.apps.run(&removal), Outcome::APPLIED);
    let ran = node.ran();
    assert!(last(&ran, "revert") < last(&ran, "userdel"));
    assert!(last(&ran, "terminate-user") < last(&ran, "revert"));
}

/// The limits are read back from a unit as they were written.
#[test]
fn limits_of_a_unit() {
    let image = image(1);
    let values = |cpu_millis| unit::Values {
        app: "shop",
        user: "swa-0123456789abcdef",
        image: &image,
        port: 20_000,
        container_port: 8080,
        memory_mb: 96,
        cpu_millis,
        network: unit::Network::of(5),
    };
    for cpu_millis in [None, Some(50), Some(1_250), Some(64_000)] {
        let text = unit::render(unit::APP_TEMPLATE, &values(cpu_millis)).unwrap();
        assert_eq!(unit::limits_of(&text), Some((96, cpu_millis)));
    }
    assert_eq!(unit::limits_of("ExecStart=/usr/bin/podman run x\n"), None);
    assert_eq!(unit::limits_of(""), None);
}

/// What the helper of today does to an app that 0.1.0 started (C9 10.5): the unit stays byte for byte, a stop holds
/// over a start of the server, and an app that does not come up is left as somebody left it.
#[test]
fn an_app_of_0_1_0_is_started_and_stopped() {
    use sw_docs::v2::{Action as Verb, Step};

    const UNIT: &str = "starwalk-shop.service";
    let mut node = Node::new();
    assert_eq!(node.deploy("shop", 20_000, 1), Outcome::APPLIED);
    node.apps = Apps::new(node.fake.clone(), node.fake.folders.clone(), me(), quiet)
        .steady_after(Duration::from_millis(50));
    let unit = node.unit(UNIT);
    let user = user_of("shop");
    let up = |node: &Node| {
        let ground = node.ground();
        let runs = ground
            .running
            .contains_key(&(user.clone(), UNIT.to_owned()));
        (runs, ground.enabled.contains(UNIT))
    };
    let act = |node: &Node, verb: Verb, stopped: bool| {
        let steps = Mutex::new(Vec::new());
        let job = runs::Job {
            app: "shop".to_owned(),
            user: user.clone(),
            verb,
            stopped,
        };
        let outcome = Runs::act(&node.apps, &job, &|step| steps.lock().unwrap().push(step));
        (outcome, steps.into_inner().unwrap())
    };
    node.ran();
    assert_eq!(up(&node), (true, true));
    assert_eq!(act(&node, Verb::Stop, false), (Outcome::APPLIED, vec![]));
    assert_eq!(up(&node), (false, false));
    let checked = (Outcome::APPLIED, vec![Step::Check]);
    assert_eq!(act(&node, Verb::Start, true), checked);
    assert_eq!(up(&node), (true, true));
    assert_eq!(act(&node, Verb::Restart, false), checked);
    // Nothing but these programs, and never one that makes or removes a container.
    let ran = node.ran();
    assert!(
        ran.iter().all(|c| c.starts_with("/usr/bin/systemctl ")),
        "{ran:?}"
    );

    // It ends right after each start. One that ran is left to systemd, which goes on trying.
    node.ground().restless.insert(UNIT.to_owned());
    let failed = (Outcome::NOT_STARTED, vec![Step::Check]);
    assert_eq!(act(&node, Verb::Restart, false), failed);
    assert_eq!(up(&node), (true, true));
    // One that somebody had stopped is stopped again, and stays so.
    assert_eq!(act(&node, Verb::Stop, false).0, Outcome::APPLIED);
    let undone = (Outcome::NOT_RUNNING, vec![Step::Check, Step::Back]);
    assert_eq!(act(&node, Verb::Start, true), undone);
    assert_eq!(up(&node), (false, false));
    node.ground().restless.clear();

    // After a crash: back to how it was, whatever the crash left.
    assert!(node.apps.back("shop", &user, false));
    assert_eq!(up(&node), (true, true));
    assert!(node.apps.back("shop", &user, true));
    assert_eq!(up(&node), (false, false));
    assert_eq!(node.unit(UNIT), unit);

    // Another app's user, a name that is no app's user, and an app that is not there: nothing is run.
    node.ran();
    for (app, user) in [
        ("shop", user_of("blog")),
        ("shop", "root".to_owned()),
        ("blog", user_of("blog")),
    ] {
        let job = runs::Job {
            app: app.to_owned(),
            user,
            verb: Verb::Restart,
            stopped: false,
        };
        assert_eq!(Runs::act(&node.apps, &job, &|_| {}), Outcome::STOPPED);
        assert!(!node.apps.back(app, &job.user, false));
    }
    assert_eq!(node.ran(), Vec::<String>::new());
}

/// C6 6: a container that is held to half a core, and one that stands still, from files as the kernel writes them. The
/// helper finds them by the user's own number and the unit's name, and asks nobody.
#[test]
fn load_matches_the_kernel() {
    let node = Node::new();
    for (port, app) in (20_000..).zip(["busy", "idle", "off"]) {
        assert_eq!(node.deploy(app, port, 1), Outcome::APPLIED);
    }
    let passwd = read(node.base.join("etc/passwd"));
    let group = |app: &str| {
        let user = user_of(app);
        let line = passwd.lines().find(|l| l.starts_with(&user)).unwrap();
        let uid = line.split(':').nth(2).unwrap();
        // A user's manager stands in the slice of all apps since 0.2.0, and before that in the user's own.
        let slice = match app {
            "idle" => "starwalk.slice/starwalk-apps.slice".to_owned(),
            _ => format!("user.slice/user-{uid}.slice"),
        };
        node.base.join(format!(
            "groups/{slice}/user@{uid}.service/app.slice/starwalk-{app}.service"
        ))
    };
    let counts = |app: &str, cpu: u64| {
        // What Podman's own programs use beside the container is not the app's.
        for (name, cpu) in [("libpod-payload-0a", cpu), ("runtime", 60_000_000)] {
            let folder = group(app).join(name);
            std::fs::create_dir_all(&folder).unwrap();
            for (file, text) in [
                (
                    "cpu.stat",
                    format!("usage_usec {cpu}\nuser_usec 0\nsystem_usec 0\n"),
                ),
                ("memory.current", "314572800\n".to_owned()),
                (
                    "memory.stat",
                    "anon 1\nfile 104857600\ninactive_file 104857600\n".to_owned(),
                ),
            ] {
                std::fs::write(folder.join(file), text).unwrap();
            }
        }
    };
    let look = |app: &str| Runs::load(&node.apps, &Spot::of_010(app, &user_of(app))).remove(app);
    counts("busy", 7_000_000);
    counts("idle", 7_000_000);
    let before = ["busy", "idle"].map(|app| look(app).unwrap());
    counts("busy", 12_000_000);
    let after = ["busy", "idle"].map(|app| {
        let mut now = look(app).unwrap();
        now.at = before[0].at + Duration::from_secs(10);
        now
    });
    let mut idle = before[1].clone();
    idle.at = before[0].at;
    assert_eq!(after[0].since(Some(&before[0])), (500, 200));
    assert_eq!(after[1].since(Some(&idle)), (0, 200));

    // One that does not run, one that is not here, and a name that is no app's user.
    node.ran();
    assert_eq!(look("off"), None);
    assert_eq!(look("shop"), None);
    assert!(Runs::load(&node.apps, &Spot::of_010("busy", "root")).is_empty());
    assert!(node.ran().is_empty(), "no program is run for it");
}

/// The part that reads a log is started as the app's user, with the lowest priority. What is searched for goes to its
/// standard input, because every user of the server can see the arguments of a program.
#[test]
fn the_reader_of_a_log() {
    let node = Node::new();
    let user = user_of("shop");
    node.ran();
    let runs: &dyn Runs = &node.apps;
    let said = runs.read_log(&user, 1, &["shop"], b"find my-secret-word\n");
    assert_eq!(said.unwrap(), b"what the reader said");
    let ran = node.ran();
    assert_eq!(ran.len(), 1);
    let command = &ran[0];
    assert!(command.starts_with(&format!(
        "/usr/bin/systemd-run --user --machine={user}@.host "
    )));
    for part in [
        "-p Nice=19 ",
        "-p IOSchedulingClass=idle ",
        "-p NoNewPrivileges=yes ",
        "-p RuntimeMaxSec=5 ",
        "/starwalk-node-priv read-log 1 ",
    ] {
        assert!(command.contains(part), "{part} in {command}");
    }
    assert!(command.ends_with(&format!("/{user} shop")));
    assert!(!command.contains("secret"));
    assert_eq!(node.ground().told, b"find my-secret-word\n");
    // Nobody else's files are read.
    for other in ["root", "starwalk-node", ""] {
        assert_eq!(runs.read_log(other, 1, &["shop"], b"x"), None);
    }
    assert!(node.ran().is_empty());
}
