//! What an app stands on (C9 9.2 and 9.3) against a stand-in server: the files are real, in a temporary folder, and
//! each user has its own secrets, networks and images, as Podman keeps them. What only a real server can show is tried
//! there, and recorded in the step's transcript.
#![cfg(test)]
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use starwalk_node_priv::actions::Outcome;
use starwalk_node_priv::apps::{Apps, Folders, Stop};
use starwalk_node_priv::bounds::{self, Bound};
use starwalk_node_priv::commands::{Commands, Failed};
use starwalk_node_priv::container::{self, Place};
use starwalk_node_priv::filter::Order;
use starwalk_node_priv::prepare::Wanted;
use sw_docs::v2::approval::{Approval, Ask, Change, Deploy};
use sw_docs::v2::policy::{Mirror, Policy};
use sw_files::Owner;
use sw_text::Source;

const ONE: &str = "swa-0123456789abcdef";
const TWO: &str = "swa-fedcba9876543210";
const CONTENT: [u8; 32] = [0xab; 32];

/// What Podman keeps for one user.
#[derive(Default)]
struct Kept {
    secrets: BTreeMap<String, Vec<u8>>,
    networks: BTreeSet<String>,
    images: BTreeSet<String>,
}

#[derive(Default)]
struct Ground {
    /// Each program with its arguments.
    ran: Vec<Vec<String>>,
    users: BTreeMap<String, Kept>,
    /// The users whose manager runs.
    managers: BTreeSet<String>,
    filter: Option<String>,
    no_nft: bool,
    /// What a fetch prints before it fails.
    trouble: Option<&'static str>,
    /// Something else comes than what was asked for.
    other_content: bool,
    /// The creation of a secret fails after this many.
    secrets_left: Option<u32>,
}

#[derive(Clone)]
struct Fake {
    folders: Folders,
    ground: Arc<Mutex<Ground>>,
}

type Said = Result<Vec<u8>, Failed>;

fn failed(said: &str) -> Said {
    Err(Failed {
        status: Some(125),
        said: said.to_owned(),
    })
}

fn done() -> Said {
    Ok(Vec::new())
}

impl Fake {
    fn podman(&self, user: &str, args: &[&str], input: &[u8]) -> Said {
        let mut ground = self.ground.lock().unwrap();
        let (trouble, other) = (ground.trouble, ground.other_content);
        let left = ground.secrets_left;
        let kept = ground.users.entry(user.to_owned()).or_default();
        match args {
            ["network", "exists", name] if kept.networks.contains(*name) => done(),
            ["network", "exists", _] => failed(""),
            ["network", "create", name] => {
                assert!(kept.networks.insert((*name).to_owned()), "made twice");
                done()
            }
            ["network", "rm", "--force", name] => {
                kept.networks.remove(*name);
                done()
            }
            ["secret", "ls", ..] => Ok(kept
                .secrets
                .keys()
                .map(|n| format!("{n}\n"))
                .collect::<String>()
                .into_bytes()),
            ["secret", "rm", names @ ..] => {
                for name in names {
                    assert!(kept.secrets.remove(*name).is_some(), "no secret {name}");
                }
                done()
            }
            ["secret", "create", name, "-"] => {
                if left == Some(0) {
                    return failed("the power went");
                }
                let twice = kept.secrets.insert((*name).to_owned(), input.to_vec());
                assert!(twice.is_none(), "Podman makes none twice: {name}");
                ground.secrets_left = left.map(|left| left - 1);
                done()
            }
            ["pull", "--quiet", "--signature-policy", rules, reference] => {
                assert!(std::fs::read_to_string(rules).unwrap().contains("reject"));
                if let Some(said) = trouble {
                    return failed(said);
                }
                kept.images.insert((*reference).to_owned());
                done()
            }
            ["image", "inspect", _, _, reference] => {
                assert!(kept.images.contains(*reference));
                let digest = if other { "cd" } else { "ab" }.repeat(32);
                Ok(format!(
                    "sha256:{} [docker.io/library/nginx@sha256:{digest}]\n",
                    "0".repeat(64)
                )
                .into_bytes())
            }
            other => panic!("podman {other:?}"),
        }
    }

    /// `nft`, which shows what it loaded.
    fn nft(&self, args: &[&str], input: &[u8]) -> Said {
        let mut ground = self.ground.lock().unwrap();
        if ground.no_nft {
            return failed("no such file");
        }
        if args == ["-f", "-"] {
            ground.filter = Some(String::from_utf8(input.to_vec()).unwrap());
            return done();
        }
        Ok(ground.filter.clone().unwrap_or_default().into_bytes())
    }
}

impl Commands for Fake {
    fn run_with(&self, program: &str, args: &[&str], input: &[u8], within: Duration) -> Said {
        assert!(!within.is_zero());
        let words = std::iter::once(&program).chain(args);
        self.ground
            .lock()
            .unwrap()
            .ran
            .push(words.map(|word| (*word).to_owned()).collect());
        let user_of = |machine: &str| {
            let user = machine.strip_prefix("--machine=").unwrap();
            user.strip_suffix("@.host").unwrap().to_owned()
        };
        match (program, args) {
            ("/usr/bin/systemd-run", ["--user", machine, rest @ ..]) => {
                let user = user_of(machine);
                assert!(
                    self.ground.lock().unwrap().managers.contains(&user),
                    "its manager does not run"
                );
                let at = rest.iter().position(|word| *word == "--").unwrap();
                match &rest[at + 1..] {
                    ["/usr/bin/podman", args @ ..] => self.podman(&user, args, input),
                    ["/usr/bin/mkdir", "-p", "-m", "0700", folder] => {
                        std::fs::create_dir_all(folder).unwrap();
                        done()
                    }
                    other => panic!("as the user: {other:?}"),
                }
            }
            ("/usr/bin/systemd-run", args) => {
                let at = args.iter().position(|word| word.starts_with('/')).unwrap();
                match &args[at..] {
                    ["/usr/sbin/nft", args @ ..] => self.nft(args, input),
                    ["/usr/sbin/useradd", .., user] => {
                        let etc = &self.folders.etc;
                        let add = |file: &str, line: &str| {
                            let path = etc.join(file);
                            let old = std::fs::read_to_string(&path).unwrap_or_default();
                            std::fs::write(path, old + line).unwrap();
                        };
                        // Only root can give a home to another user, so all are the one that runs the test.
                        let Owner { uid, gid } = Owner::current();
                        add("passwd", &format!("{user}:x:{uid}:{gid}::/x:/bin/false\n"));
                        let start = if *user == ONE { 100_000 } else { 165_536 };
                        add("subuid", &format!("{user}:{start}:65536\n"));
                        add("subgid", &format!("{user}:{start}:65536\n"));
                        done()
                    }
                    other => panic!("systemd-run {other:?}"),
                }
            }
            ("/usr/bin/loginctl", ["enable-linger", user]) => {
                let uid = Owner::current().uid;
                let limits = self.folders.system.join(bounds::manager_file(uid));
                assert!(limits.exists(), "it would start without its limits");
                let mut ground = self.ground.lock().unwrap();
                let filter = ground.filter.clone().unwrap_or_default();
                assert!(filter.contains(&uid.to_string()), "and without the filter");
                ground.managers.insert((*user).to_owned());
                done()
            }
            ("/usr/bin/systemctl", ["is-active", "--quiet", service]) => {
                let ground = self.ground.lock().unwrap();
                assert_eq!(*service, format!("user@{}.service", Owner::current().uid));
                if !ground.managers.is_empty() {
                    done()
                } else {
                    failed("")
                }
            }
            (
                "/usr/bin/systemctl",
                ["daemon-reload"] | ["set-property", ..] | ["--user", _, "show", ..],
            ) => done(),
            other => panic!("{other:?}"),
        }
    }
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Server {
    base: PathBuf,
    fake: Fake,
    apps: Apps<Fake>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn quiet(_: &str) {}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

impl Server {
    fn new() -> Server {
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("swpre{}-{number}", std::process::id()));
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
        for folder in [&folders.lib, &folders.homes, &folders.etc, &folders.system] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::write(folders.etc.join("passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        std::fs::write(folders.etc.join("group"), "root:x:0:\n").unwrap();
        let fake = Fake {
            folders: folders.clone(),
            ground: Arc::default(),
        };
        let apps = Apps::new(fake.clone(), folders, Owner::current(), quiet);
        Server { base, fake, apps }
    }

    /// A server with the users of two apps.
    fn with_two() -> Server {
        let server = Server::new();
        for user in [ONE, TWO] {
            server.user(user, Bound::default()).unwrap();
        }
        server.ran();
        server
    }

    fn ground(&self) -> MutexGuard<'_, Ground> {
        self.fake.ground.lock().unwrap()
    }

    fn user(&self, user: &str, bound: Bound) -> Result<u32, Stop> {
        self.apps.make_user(soon(), user, bound, &Order::default())
    }

    /// What ran since the last look, one line for each.
    fn ran(&self) -> Vec<String> {
        let ran = std::mem::take(&mut self.ground().ran);
        ran.iter().map(|words| words.join(" ")).collect()
    }

    fn secrets(&self, user: &str) -> Vec<String> {
        let ground = self.ground();
        let kept = ground.users.get(user);
        kept.map_or_else(Vec::new, |kept| kept.secrets.keys().cloned().collect())
    }

    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.fake.folders.lib.join(name)).unwrap()
    }
}

fn example() -> Deploy {
    let file =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/intent-2");
    match Approval::parse(&std::fs::read(file).unwrap()).unwrap().ask {
        Ask::App(_, Change::Deploy(deploy)) => *deploy,
        _ => panic!("the example is a deploy"),
    }
}

/// An app whose one container has these settings.
fn with_settings(settings: &[(&str, &str)]) -> Deploy {
    let mut deploy = example();
    let settings = settings.iter();
    deploy.containers[0].settings = settings
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    deploy
}

fn rules() -> Policy {
    let file =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/policy-2");
    let mut policy = Policy::parse(&std::fs::read(file).unwrap()).unwrap();
    policy.registries = vec!["docker.io".to_owned(), "ghcr.io".to_owned()];
    policy.mirrors.clear();
    policy
}

fn nginx() -> Source {
    Source {
        registry: "docker.io".to_owned(),
        path: "library/nginx".to_owned(),
    }
}

fn wanted<'a>(source: &'a Source, tag: Option<&'a str>) -> Wanted<'a> {
    Wanted {
        source,
        tag,
        digest: &CONTENT,
    }
}

/// C9 9.2 point 4. The stand-in sees every program that would start, and what goes through its pipe.
#[test]
fn settings_are_in_no_process_list() {
    let server = Server::with_two();
    let long = "x".repeat(16_000);
    let deploy = with_settings(&[
        ("DB_PASSWORD", "tulip-orbit"),
        ("EMPTY", ""),
        ("KEY", "-----BEGIN\nquartz\n-----END\n"),
        ("LONG", &long),
    ]);
    server.apps.hand_settings(soon(), ONE, 7, &deploy).unwrap();
    let ran = server.ran().join("\n");
    for value in ["tulip", "quartz", "BEGIN", "xxxx", "DB_PASSWORD"] {
        assert!(!ran.contains(value), "{value} stands in a list");
    }
    // Podman has them, byte for byte, under the names that the unit asks for.
    let policy = rules();
    let place = Place {
        app: "web",
        user: ONE,
        generation: 7,
        policy: &policy,
        ports: &[],
        trial: false,
    };
    let mut quiet = deploy.clone();
    quiet.containers[0].ports.clear();
    let unit = container::unit(&place, &quiet, &quiet.containers[0], &CONTENT).unwrap();
    {
        let ground = server.ground();
        let kept = &ground.users[ONE].secrets;
        assert_eq!(kept.len(), 3);
        for (name, setting, value) in container::secrets(7, &deploy.containers[0]) {
            assert_eq!(kept[&name], value.as_bytes());
            assert!(unit.contains(&format!("{name},type=env,target={setting}")));
        }
    }
    // Without a setting there is nothing to ask of Podman.
    server.ran();
    let none = with_settings(&[("EMPTY", "")]);
    server.apps.hand_settings(soon(), ONE, 8, &none).unwrap();
    assert!(server.ran().is_empty());
}

#[test]
fn an_interrupted_handover_begins_anew() {
    let server = Server::with_two();
    let old = with_settings(&[("A", "old"), ("B", "old")]);
    server.apps.hand_settings(soon(), ONE, 7, &old).unwrap();
    // Somebody else's, and one of the app itself.
    for name in ["mine", "web.7.x"] {
        let mut ground = server.ground();
        let kept = ground.users.get_mut(ONE).unwrap();
        kept.secrets.insert(name.to_owned(), Vec::new());
    }
    server.ground().secrets_left = Some(1);
    let new = with_settings(&[("A", "new"), ("B", "new")]);
    let hand = || server.apps.hand_settings(soon(), ONE, 8, &new);
    assert_eq!(hand().unwrap_err().outcome, Outcome::STOPPED);
    server.ground().secrets_left = None;
    hand().unwrap();
    let name = &new.containers[0].name;
    let of = |generation: u32| [0, 1].map(|at| format!("{name}.{generation}.{at}"));
    let mut both = [of(7), of(8)].concat();
    both.extend(["mine".to_owned(), "web.7.x".to_owned()]);
    both.sort();
    assert_eq!(server.secrets(ONE), both);
    assert_eq!(server.ground().users[ONE].secrets[&of(8)[0]], b"new");
    // What runs keeps its own. What is not ours stays.
    server.apps.drop_settings(soon(), ONE, &[8]).unwrap();
    let mut left = of(8).to_vec();
    left.extend(["mine".to_owned(), "web.7.x".to_owned()]);
    left.sort();
    assert_eq!(server.secrets(ONE), left);
}

/// C9 9.2 point 1: each app has a user, a network and settings of its own, also when all their names are the same.
#[test]
fn two_apps_do_not_see_each_other() {
    let server = Server::new();
    for (user, value) in [(ONE, "first"), (TWO, "second")] {
        server.user(user, Bound::default()).unwrap();
        server.apps.make_network(soon(), user, false).unwrap();
        let deploy = with_settings(&[("SHARED_NAME", value)]);
        server.apps.hand_settings(soon(), user, 1, &deploy).unwrap();
        server
            .apps
            .fetch(soon(), user, &rules(), wanted(&nginx(), None))
            .unwrap();
        // Nobody else can look into its home.
        let home = server.fake.folders.homes.join(user);
        let mode = std::fs::metadata(home).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // Every program ran for this user, and none for the other one.
        let other = if user == ONE { TWO } else { ONE };
        for line in server.ran().iter().skip_while(|l| !l.contains("network")) {
            assert!(line.contains(&format!("--machine={user}@.host")), "{line}");
            assert!(!line.contains(other), "{line}");
        }
    }
    let ground = server.ground();
    let values = [ONE, TWO].map(|user| ground.users[user].secrets.values().next().unwrap().clone());
    assert_eq!(values, [b"first".to_vec(), b"second".to_vec()]);
    // Their numbers inside a container are not the same numbers on the server.
    let subuid = std::fs::read_to_string(server.fake.folders.etc.join("subuid")).unwrap();
    assert_eq!(subuid, format!("{ONE}:100000:65536\n{TWO}:165536:65536\n"));
}

/// Its manager starts below root's limits and behind the filter: the stand-in refuses it otherwise.
#[test]
fn a_user_starts_with_its_limits() {
    let server = Server::new();
    let limits = || {
        let file = bounds::manager_file(Owner::current().uid);
        std::fs::read_to_string(server.fake.folders.system.join(file)).unwrap()
    };
    server.ground().no_nft = true;
    let refused = server.user(ONE, Bound::default()).unwrap_err();
    assert_eq!(refused.outcome, Outcome::NO_FILTER);
    assert!(server.ground().managers.is_empty());
    assert!(!server.ran().iter().any(|line| line.contains("linger")));
    server.ground().no_nft = false;

    server.user(ONE, Bound::default()).unwrap();
    assert!(!limits().contains("MemoryMax"));
    let ran = server.ran();
    assert!(
        !ran.iter().any(|line| line.contains("set-property")),
        "it did not run yet"
    );
    // The folder of the logs is made by the user: root writes nothing in a folder that another one owns.
    let logs = server.fake.folders.homes.join(ONE).join("logs");
    assert!(logs.is_dir());
    let made = ran.iter().find(|line| line.contains("mkdir")).unwrap();
    assert!(
        made.contains(&format!("--user --machine={ONE}@.host")),
        "{made}"
    );

    // Again, and nothing is made twice.
    server.user(ONE, Bound::default()).unwrap();
    let ran = server.ran();
    for word in ["useradd", "usermod", "daemon-reload"] {
        assert!(!ran.iter().any(|line| line.contains(word)), "{word}");
    }
    // A manager that runs gets a new limit at once, and its file has it for the next start.
    let bound = Bound {
        memory_mb: Some(576),
        cpu_millis: Some(1500),
    };
    let uid = server.user(ONE, bound).unwrap();
    assert!(limits().contains("MemoryMax=576M\nMemorySwapMax=0\nCPUQuota=150%\n"));
    let set = |words: &str| {
        let line = format!(
            "/usr/bin/systemctl set-property --runtime user@{uid}.service MemoryMax={words}"
        );
        assert!(server.ran().contains(&line), "{line}");
    };
    set("576M MemorySwapMax=0 CPUQuota=150%");
    // And one that is gone is gone in both.
    server.apps.limit(soon(), uid, Bound::default()).unwrap();
    assert!(!limits().contains("MemoryMax"));
    set("infinity MemorySwapMax=infinity CPUQuota=");
}

#[test]
fn a_network_is_made_once() {
    let server = Server::with_two();
    for _ in 0..2 {
        server.apps.make_network(soon(), ONE, false).unwrap();
        server.apps.make_network(soon(), ONE, true).unwrap();
    }
    let networks = || server.ground().users[ONE].networks.clone();
    assert_eq!(
        networks(),
        BTreeSet::from(["starwalk".to_owned(), "starwalk-check".to_owned()])
    );
    server.apps.drop_trial_network(soon(), ONE);
    assert_eq!(networks(), BTreeSet::from(["starwalk".to_owned()]));
}

/// C9 9.2 point 5.
#[test]
fn an_image_comes_from_where_the_rules_say() {
    let server = Server::with_two();
    let mut policy = rules();
    let fetch = |policy: &Policy, source: &Source, tag| {
        server.apps.fetch(soon(), ONE, policy, wanted(source, tag))
    };
    // A registry that is not in the rules is asked nothing.
    let other = Source {
        registry: "registry.example.com".to_owned(),
        path: "a/b".to_owned(),
    };
    let refused = fetch(&policy, &other, None).unwrap_err();
    assert_eq!(refused.outcome, Outcome::NOT_ALLOWED);
    assert!(server.ran().is_empty());

    // By its content, and a new version by its name.
    let hex = "ab".repeat(32);
    fetch(&policy, &nginx(), None).unwrap();
    let ran = server.ran();
    assert!(ran[0].ends_with(&format!(" docker.io/library/nginx@sha256:{hex}")));
    fetch(&policy, &nginx(), Some("1.29.4")).unwrap();
    let ran = server.ran();
    assert!(ran[0].ends_with(" docker.io/library/nginx:1.29.4"));

    // Root's files count, and not those of the user.
    let lib = server.fake.folders.lib.display().to_string();
    for word in [
        format!(" --setenv=CONTAINERS_CONF={lib}/containers.conf "),
        format!(" --setenv=CONTAINERS_REGISTRIES_CONF={lib}/registries.conf "),
        format!(" --signature-policy {lib}/containers-policy.json "),
    ] {
        assert!(ran[0].contains(&word), "{word}");
    }
    // Both networks of Podman stay away from the server's own 127.0.0.1.
    let conf = server.file("containers.conf");
    assert!(conf.contains("[engine]\nnetwork_cmd_options = [\"allow_host_loopback=false\"]\n"));
    assert!(conf.contains("[network]\npasta_options = [\"--no-map-gw\"]\n"));
    let allowed = server.file("containers-policy.json");
    assert!(allowed.starts_with("{\"default\":[{\"type\":\"reject\"}]"));
    assert!(allowed.contains("\"docker.io\"") && allowed.contains("\"ghcr.io\""));

    // What comes in has a folder that is deleted before and after, whatever happens.
    let folder = server.fake.folders.homes.join(ONE).join("fetch");
    let folder = folder.display();
    let gone = format!("/usr/bin/rm -rf --one-file-system {folder}");
    let before = format!(
        "--property=ExecStartPre={gone} --property=ExecStartPre=/usr/bin/mkdir -m 0700 {folder} "
    );
    assert!(ran[0].contains(&before));
    assert!(ran[0].contains(&format!(
        "--property=ExecStopPost={gone} --setenv=TMPDIR={folder} "
    )));

    // With a mirror it is asked there and nowhere else.
    assert_eq!(
        server.file("registries.conf"),
        "unqualified-search-registries = []\n"
    );
    policy.mirrors = vec![Mirror {
        registry: "docker.io".to_owned(),
        from: "mirror.example.com/hub".to_owned(),
    }];
    fetch(&policy, &nginx(), None).unwrap();
    assert_eq!(
        server.file("registries.conf"),
        "unqualified-search-registries = []\n\n\
         [[registry]]\nprefix = \"docker.io\"\nlocation = \"mirror.example.com/hub\"\n"
    );
}

#[test]
fn what_came_is_compared() {
    let server = Server::with_two();
    let fetch = || {
        let tag = Some("1.29.4");
        let came = server
            .apps
            .fetch(soon(), ONE, &rules(), wanted(&nginx(), tag));
        came.unwrap_err().outcome
    };
    server.ground().other_content = true;
    assert_eq!(fetch(), Outcome::DIGEST_MISMATCH);
    server.ground().other_content = false;
    for (said, outcome) in [
        ("write /x: no space left on device", Outcome::NO_SPACE),
        ("toomanyrequests: later", Outcome::REGISTRY_LIMIT),
        ("manifest unknown", Outcome::PULL_FAILED),
    ] {
        server.ground().trouble = Some(said);
        assert_eq!(fetch(), outcome);
    }
}
