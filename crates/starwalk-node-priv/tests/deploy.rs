//! A change to an app and the way back from it (C2 3.1 and 3.9) against a stand-in server: the files are real, in a
//! temporary folder. The stand-in reads the units as systemd and Podman would, and refuses to start what could not start
//! on a server: without its image, its settings, its network, its port, its filter or its limits.
//!
//! The way back is tried from every command of a change, one after the other. What only a real server can show is tried
//! there, and recorded in the step's transcript.
#![cfg(test)]
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use starwalk_node_priv::apps::{Apps, Folders};
use starwalk_node_priv::bounds;
use starwalk_node_priv::commands::{Commands, Failed};
use starwalk_node_priv::deploy::{Around, Before, Change, Ended, Held, Version, not_built};
use starwalk_node_priv::filter::Order;
use starwalk_node_priv::logs;
use starwalk_node_priv::runs::{Job, Runs as _};
use starwalk_node_priv::seen::Spot;
use starwalk_node_priv::unit;
use sw_docs::hcall::Direction;
use sw_docs::v2::approval::{self, Approval, Ask, Container, Deploy, Health, Need, Until};
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::Policy;
use sw_docs::v2::{Action, Published, Step};
use sw_files::Owner;
use sw_journal::lines::utc;

const APP: &str = "web";
const USER: &str = "swa-0123456789abcdef";
const OLD: [u8; 32] = [0xaa; 32];
const NEW: [u8; 32] = [0xbb; 32];
const SIDE: [u8; 32] = [0xcc; 32];
const OLD_UNIT: &str = "starwalk-web.service";
/// Where Podman keeps what it has, in the home of an app's user.
const STORAGE: &str = ".local";

/// How the content of an image behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// It is healthy when it is asked for the nth time.
    After(u32),
    /// It never is.
    Never,
    /// It does not start.
    Fails,
    /// It starts, and ends.
    Ends,
    /// It is healthy, and starts again after each question.
    Restarts,
    /// It starts again all the time.
    Flaps,
}

/// A container that runs.
#[derive(Clone, Debug)]
struct Runs {
    name: String,
    digest: String,
    ports: Vec<u16>,
    network: String,
    asked: u32,
    restarts: u32,
    ended: bool,
}

#[derive(Clone, Default)]
struct Ground {
    ran: Vec<String>,
    /// The commands that are still carried out. Then the power goes.
    left: Option<usize>,
    secrets: BTreeMap<String, Vec<u8>>,
    networks: BTreeSet<String>,
    /// References with a digest.
    images: BTreeSet<String>,
    /// What the registry gives under a name with a tag.
    tags: BTreeMap<String, [u8; 32]>,
    /// Containers that a power cut left behind, by their id: the name, and the content of the image.
    dead: BTreeMap<String, (String, String)>,
    /// The slice in which the user's manager runs.
    manager: Option<&'static str>,
    lingers: bool,
    /// The limits of that manager as systemd read them.
    limits: Option<String>,
    /// The units as the user's manager read them.
    loaded: BTreeMap<String, String>,
    enabled: BTreeSet<String>,
    runs: BTreeMap<String, Runs>,
    /// What each unit of the system was given while it runs.
    given: BTreeMap<String, BTreeMap<String, String>>,
    filter: String,
    /// How often a process that is still ending keeps the user from going.
    ending: u32,
    /// The user's manager does not stop its units.
    deaf: bool,
    no_nft: bool,
    /// The filter cannot take the port of a page.
    guards_no_page: bool,
    no_pull: bool,
    /// The containers write a line when they start. A disk that is slow for a moment makes such a start slow, and other
    /// tests measure that.
    prints: bool,
    /// The images have a check of their own.
    own_check: bool,
    /// How an image behaves in a first check, and on its own ports.
    how: BTreeMap<[u8; 32], (How, How)>,
    /// The most memory that the user's manager had while two versions stood beside each other.
    beside: BTreeSet<String>,
    /// How many units ran at the same time as a first check.
    at_check: BTreeSet<Vec<String>>,
}

#[derive(Clone)]
struct Fake {
    folders: Folders,
    ground: Arc<Mutex<Ground>>,
}

/// The power went.
struct Cut;

type Said = Result<Vec<u8>, Failed>;

fn failed(status: i32, said: &str) -> Said {
    Err(Failed {
        status: Some(status),
        said: said.to_owned(),
    })
}

fn done() -> Said {
    Ok(Vec::new())
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What stands after a word in a unit, up to the end of the option.
fn after<'a>(unit: &'a str, word: &str) -> Vec<&'a str> {
    let parts = unit.split(word).skip(1);
    parts
        .map(|rest| rest.split(['"', ' ', '\n']).next().unwrap())
        .collect()
}

/// The source and the tag of a reference that has no digest.
fn tagged(reference: &str) -> Option<(&str, &str)> {
    if reference.contains('@') {
        return None;
    }
    reference.rsplit_once(':')
}

impl Fake {
    fn uid() -> u32 {
        Owner::current().uid
    }

    fn unit(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.folders.units.join(name)).ok()
    }

    /// Root's limits for the user's manager, as they are on disk.
    fn limits(&self) -> Option<String> {
        let file = self.folders.system.join(bounds::manager_file(Fake::uid()));
        std::fs::read_to_string(file).ok()
    }

    /// The manager of the app's user starts, with the units that start with it.
    fn manager_starts(&self, ground: &mut Ground) {
        ground.manager = Some(match &ground.limits {
            Some(text) if text.contains("Slice=starwalk-apps.slice") => "starwalk-apps.slice",
            _ => "user.slice",
        });
        let moved = self.moved();
        if ground.manager == Some("user.slice") {
            let _ = std::fs::remove_dir_all(&moved);
        } else {
            std::fs::create_dir_all(&moved).unwrap();
        }
        ground.loaded.clear();
        ground.runs.clear();
        for name in ground.enabled.clone() {
            // systemd goes on without one that does not start.
            let _ = self.start(ground, &name);
        }
    }

    /// The kernel's group of the manager, when it is in the slice of all apps.
    fn moved(&self) -> PathBuf {
        let uid = Fake::uid();
        let below = format!("starwalk.slice/starwalk-apps.slice/user@{uid}.service");
        self.folders.groups.join(below)
    }

    fn start(&self, ground: &mut Ground, name: &str) -> Said {
        if ground.runs.get(name).is_some_and(|one| !one.ended) {
            return done();
        }
        if !ground.loaded.contains_key(name) {
            let Some(text) = self.unit(name) else {
                return failed(5, "not found");
            };
            ground.loaded.insert(name.to_owned(), text);
        }
        let unit = ground.loaded[name].clone();
        assert_eq!(Some(&unit), self.unit(name).as_ref(), "{name} is not read");
        let owner = after(&unit, "ConditionUser=")[0];
        if owner != USER {
            // systemd leaves out a unit whose condition does not hold, and calls that a success.
            return done();
        }
        let trial = name.ends_with(".check.service");
        let of_today = name != OLD_UNIT;
        if of_today {
            assert!(
                ground.filter.contains(&Fake::uid().to_string()),
                "{name} would start without the filter"
            );
            assert!(
                trial || ground.manager == Some("starwalk-apps.slice"),
                "{name} would start outside the slice"
            );
        }
        if let Some((port, _)) = unit::opens(&unit) {
            assert!(!trial);
            let opened = ground.filter.split("set opened").nth(1).unwrap();
            let guarded = opened
                .split('}')
                .next()
                .unwrap()
                .contains(&port.to_string());
            assert!(guarded, "{name} would open before its port is guarded");
        }
        let digest = after(&unit, "@sha256:")[0].to_owned();
        if !ground.images.iter().any(|image| image.ends_with(&digest)) {
            return failed(1, "no such image");
        }
        for secret in after(&unit, "\"--secret=") {
            let secret = secret.split(',').next().unwrap();
            if !ground.secrets.contains_key(secret) {
                return failed(1, "no such secret");
            }
        }
        let network = after(&unit, "\"--network=")
            .first()
            .copied()
            .unwrap_or("none");
        if let Some(owner) = network.strip_prefix("container:") {
            assert!(ground.runs.values().any(|one| one.name == owner), "{owner}");
        } else if of_today && !ground.networks.contains(network) {
            return failed(1, "no such network");
        }
        let ports = after(&unit, "publish").into_iter();
        let ports: Vec<u16> = ports
            .filter_map(|port| {
                let port = port.trim_start_matches('=');
                port.strip_prefix("127.0.0.1:")?
                    .split(':')
                    .next()?
                    .parse()
                    .ok()
            })
            .collect();
        for other in ground.runs.values().filter(|one| !one.ended) {
            assert!(!other.ports.iter().any(|port| ports.contains(port)));
        }
        let how = ground.how.iter().find(|(of, _)| hex(*of) == digest);
        let how = how.map_or(How::After(1), |(_, how)| if trial { how.0 } else { how.1 });
        if ground.prints {
            self.print(&unit, &format!("{} says hello", &digest[..2]));
        }
        if unit.contains("Type=oneshot") {
            return match how {
                How::Fails => failed(1, "it ended with 1"),
                _ => done(),
            };
        }
        if how == How::Fails {
            return failed(1, "it did not start");
        }
        let one = Runs {
            name: after(&unit, "\"--name=")
                .first()
                .copied()
                .unwrap_or("sw-web")
                .to_owned(),
            digest,
            ports,
            network: network.to_owned(),
            asked: 0,
            restarts: 0,
            ended: how == How::Ends,
        };
        ground.runs.insert(name.to_owned(), one);
        if trial {
            let all = ground.runs.keys().cloned().collect();
            ground.at_check.insert(all);
            let limits = self.limits().unwrap();
            let memory = limits.lines().find(|line| line.starts_with("MemoryMax="));
            let memory = memory.unwrap_or("none").to_owned();
            ground.beside.insert(memory);
        }
        done()
    }

    fn logs(&self) -> PathBuf {
        self.folders.homes.join(USER).join("logs")
    }

    /// A container prints a line into the file that its unit names, as Podman writes it.
    fn print(&self, unit: &str, text: &str) {
        let Some(file) = after(unit, &format!("path=/var/lib/starwalk-apps/{USER}/logs/")).pop()
        else {
            return;
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let now = utc((now.as_secs(), u16::try_from(now.subsec_millis()).unwrap()));
        let path = self.logs().join(file);
        let old = std::fs::read_to_string(&path).unwrap_or_default();
        std::fs::write(path, format!("{old}{now} stdout F {text}\n")).unwrap();
    }

    /// The app's user asks its manager.
    fn manager(&self, ground: &mut Ground, args: &[&str]) -> Said {
        if ground.manager.is_none() {
            return failed(1, "no such machine");
        }
        match args {
            ["show", "-p", "Version"] => done(),
            ["show", name, "-p", "ActiveState", "-p", "NRestarts"] => {
                let how = &ground.how;
                if let Some(one) = ground.runs.get_mut(*name)
                    && how
                        .iter()
                        .any(|(of, how)| hex(of) == one.digest && how.0 == How::Flaps)
                {
                    one.restarts += 1;
                }
                let (state, restarts) = match ground.runs.get(*name) {
                    Some(one) if one.ended => ("failed", one.restarts),
                    Some(one) => ("active", one.restarts),
                    None => ("inactive", 0),
                };
                // The order is not the one that was asked for.
                Ok(format!("NRestarts={restarts}\nActiveState={state}\n").into_bytes())
            }
            [
                "show",
                all @ ..,
                "--timestamp=unix",
                _,
                _,
                _,
                _,
                _,
                _,
                _,
                _,
                _,
                _,
            ] => {
                let block = |name: &&str| {
                    let (state, at) = match ground.runs.get(*name) {
                        Some(one) if one.ended => ("failed", "InactiveEnterTimestamp"),
                        Some(_) => ("active", "ActiveEnterTimestamp"),
                        None => ("inactive", "InactiveEnterTimestamp"),
                    };
                    format!("{at}=@1800000000\nNRestarts=0\nActiveState={state}\nId={name}\n")
                };
                // Not in the order that was asked for either.
                let blocks: Vec<String> = all.iter().rev().map(block).collect();
                Ok(blocks.join("\n").into_bytes())
            }
            ["daemon-reload"] => {
                ground.loaded.clear();
                done()
            }
            ["reset-failed", ..] => done(),
            ["start", name] => self.start(ground, name),
            ["stop", ..] if ground.deaf => failed(1, "timed out"),
            ["stop", names @ ..] => {
                for name in names {
                    let there = ground.runs.contains_key(*name);
                    if !there && self.unit(name).is_none() && !ground.loaded.contains_key(*name) {
                        return failed(5, "not loaded");
                    }
                    ground.runs.remove(*name);
                }
                done()
            }
            other => panic!("the manager of the user: {other:?}"),
        }
    }

    /// One question to a container.
    fn ask(ground: &mut Ground, name: &str) -> Said {
        let how = &ground.how;
        let Some(one) = ground.runs.values_mut().find(|one| one.name == name) else {
            return failed(125, "no such container");
        };
        let how = how.iter().find(|(of, _)| hex(*of) == one.digest);
        let how = how.map_or(How::After(1), |(_, how)| {
            if name.ends_with(".check") {
                how.0
            } else {
                how.1
            }
        });
        one.asked += 1;
        match how {
            How::After(times) if one.asked >= times => done(),
            How::Restarts => {
                one.restarts += 1;
                done()
            }
            _ => failed(1, "it is not healthy"),
        }
    }

    fn podman(&self, ground: &mut Ground, args: &[&str], input: &[u8]) -> Said {
        match args {
            ["network", "exists", name] if ground.networks.contains(*name) => done(),
            ["network", "exists", _] => failed(1, ""),
            ["network", "create", name] => {
                assert!(ground.networks.insert((*name).to_owned()), "made twice");
                done()
            }
            ["network", "rm", "--force", name] => {
                let mut runs = ground.runs.values();
                assert!(!runs.any(|one| one.network == *name), "{name} is in use");
                ground.networks.remove(*name);
                done()
            }
            ["secret", "ls", ..] => {
                let names = ground.secrets.keys().map(|name| format!("{name}\n"));
                Ok(names.collect::<String>().into_bytes())
            }
            ["secret", "rm", names @ ..] => {
                for name in names {
                    assert!(ground.secrets.remove(*name).is_some(), "no secret {name}");
                }
                done()
            }
            ["secret", "create", name, "-"] => {
                let twice = ground.secrets.insert((*name).to_owned(), input.to_vec());
                assert!(twice.is_none(), "Podman makes none twice: {name}");
                done()
            }
            ["pull", "--quiet", "--signature-policy", _, _] if ground.no_pull => {
                failed(125, "manifest unknown")
            }
            ["pull", "--quiet", "--signature-policy", _, reference] => {
                let Some((source, _)) = tagged(reference) else {
                    ground.images.insert((*reference).to_owned());
                    return done();
                };
                let Some(content) = ground.tags.get(*reference) else {
                    return failed(125, "manifest unknown");
                };
                let content = hex(content);
                ground.images.insert(format!("{source}@sha256:{content}"));
                done()
            }
            ["image", "exists", reference] if ground.images.contains(*reference) => done(),
            ["image", "exists", _] => failed(1, ""),
            // The id of an image is its content here.
            ["image", "ls", "--quiet", "--no-trunc"] => {
                let ids = ground
                    .images
                    .iter()
                    .map(|image| image.split_once('@').unwrap().1);
                Ok(ids
                    .map(|id| format!("{id}\n"))
                    .collect::<String>()
                    .into_bytes())
            }
            ["image", "inspect", _, _, which] => {
                let content = ground.tags.get(*which).map(|content| hex(content));
                let which = content.as_deref().unwrap_or(which);
                let mut all = ground.images.iter();
                match all.find(|image| image.ends_with(which)) {
                    Some(image) => {
                        Ok(format!("sha256:{} [{image}]\n", "0".repeat(64)).into_bytes())
                    }
                    None => failed(125, "no such image"),
                }
            }
            ["image", "rm", id] => {
                let digest = id.strip_prefix("sha256:").unwrap();
                let runs = ground.runs.values().any(|one| one.digest == digest);
                if runs || ground.dead.values().any(|(_, image)| image == digest) {
                    return failed(2, "image is in use");
                }
                ground.images.retain(|image| !image.ends_with(digest));
                done()
            }
            [
                "ps",
                "--all",
                "--no-trunc",
                "--format",
                "{{.ID}} {{.Names}}",
            ] => {
                let runs = ground.runs.values().zip(1_u32..);
                let runs = runs.map(|(one, n)| format!("{n:064x} {}\n", one.name));
                let dead = ground
                    .dead
                    .iter()
                    .map(|(id, (name, _))| format!("{id} {name}\n"));
                Ok(runs.chain(dead).collect::<String>().into_bytes())
            }
            ["rm", "--force", "--time=0", id] => match ground.dead.remove(*id) {
                Some(_) => done(),
                None => failed(1, "that one runs"),
            },
            ["container", "inspect", "--format", format, name] => {
                if !ground.runs.values().any(|one| one.name == *name) {
                    return failed(125, "no such container");
                }
                Ok(if format.contains("Healthcheck") {
                    let own = ground.own_check;
                    if own {
                        b"[CMD-SHELL true]\n".to_vec()
                    } else {
                        b"[NONE]\n".to_vec()
                    }
                } else {
                    b"10.89.0.2\n".to_vec()
                })
            }
            [
                "unshare",
                "--rootless-netns",
                program,
                "ask",
                "10.89.0.2",
                "80",
            ] => {
                assert!(program.ends_with("/starwalk-node-priv"));
                // The one that was looked at last is the one that is asked.
                let last = ground.ran.iter().rev().nth(1).unwrap();
                let name = last.rsplit(' ').next().unwrap().to_owned();
                Fake::ask(ground, &name)
            }
            ["exec", name, "test", "$WORD"] => Fake::ask(ground, name),
            ["healthcheck", "run", name] if ground.own_check => Fake::ask(ground, name),
            other => panic!("podman {other:?}"),
        }
    }

    fn systemctl(&self, ground: &mut Ground, args: &[&str]) -> Said {
        let service = format!("user@{}.service", Fake::uid());
        let slice = format!("user-{}.slice", Fake::uid());
        match args {
            ["daemon-reload"] => {
                ground.limits = self.limits();
                done()
            }
            ["is-active", "--quiet", name] => {
                assert_eq!(*name, service);
                if ground.manager.is_some() {
                    done()
                } else {
                    failed(3, "")
                }
            }
            ["set-property", rest @ ..] => {
                // Without `--runtime` systemd writes a file, and a limit that is lifted stands in it too.
                let lasts = rest[0] != "--runtime";
                let rest = rest.strip_prefix(&["--runtime"]).unwrap_or(rest);
                assert!(rest[0] == service || rest[0] == slice, "{rest:?}");
                let given = ground.given.entry(rest[0].to_owned()).or_default();
                for one in &rest[1..] {
                    let (key, value) = one.split_once('=').unwrap();
                    if !lasts && matches!(value, "" | "infinity") {
                        given.remove(key);
                    } else {
                        given.insert(key.to_owned(), value.to_owned());
                    }
                }
                done()
            }
            ["revert", names @ ..] => {
                for name in names {
                    assert!(*name == service || *name == slice, "{name}");
                    ground.given.remove(*name);
                }
                done()
            }
            ["stop", name] => {
                assert_eq!(*name, service);
                ground.manager = None;
                ground.runs.clear();
                ground.loaded.clear();
                done()
            }
            ["restart", name] => {
                assert_eq!(*name, service);
                self.manager_starts(ground);
                done()
            }
            ["--global", "enable", names @ ..] => {
                for name in names {
                    let unit = self.unit(name).expect("a unit that is not there");
                    assert!(unit.contains("WantedBy=default.target"), "{name}");
                    ground.enabled.insert((*name).to_owned());
                }
                done()
            }
            ["--global", "disable", names @ ..] => {
                for name in names {
                    ground.enabled.remove(*name);
                }
                done()
            }
            ["--user", machine, args @ ..] => {
                assert_eq!(*machine, format!("--machine={USER}@.host"));
                self.manager(ground, args)
            }
            other => panic!("systemctl {other:?}"),
        }
    }

    fn system(&self, ground: &mut Ground, args: &[&str], input: &[u8]) -> Said {
        match args {
            ["/usr/sbin/nft", "-f", "-"] => {
                if ground.no_nft {
                    return failed(1, "no such file");
                }
                ground.filter = String::from_utf8(input.to_vec()).unwrap();
                if ground.guards_no_page && ground.filter.contains("{ 20000 }") {
                    return failed(1, "no such file");
                }
                done()
            }
            ["/usr/sbin/nft", ..] => Ok(ground.filter.clone().into_bytes()),
            ["/usr/sbin/useradd", .., user] => {
                let Owner { uid, gid } = Owner::current();
                for (file, line) in [
                    ("passwd", format!("{user}:x:{uid}:{gid}::/x:/bin/false\n")),
                    ("subuid", format!("{user}:100000:65536\n")),
                    ("subgid", format!("{user}:100000:65536\n")),
                ] {
                    let path = self.folders.etc.join(file);
                    let old = std::fs::read_to_string(&path).unwrap_or_default();
                    std::fs::write(path, old + &line).unwrap();
                }
                done()
            }
            ["/usr/sbin/userdel", USER] => {
                assert!(ground.manager.is_none() && !ground.lingers);
                if ground.ending > 0 {
                    ground.ending -= 1;
                    return failed(8, "user is currently used by process 1");
                }
                for file in ["passwd", "subuid", "subgid"] {
                    let path = self.folders.etc.join(file);
                    let old = std::fs::read_to_string(&path).unwrap();
                    let others = old.lines().filter(|line| !line.starts_with(USER));
                    let others: String = others.map(|line| format!("{line}\n")).collect();
                    std::fs::write(path, others).unwrap();
                }
                done()
            }
            ["/usr/bin/rm", "-rf", "--one-file-system", "--", path] => {
                assert!(ground.manager.is_none(), "something may still write there");
                let path = Path::new(path);
                let home = self.folders.homes.join(USER);
                assert!(path.starts_with(&home), "{path:?}");
                // What Podman keeps is in one folder of the home.
                if home.join(STORAGE).starts_with(path) {
                    ground.images.clear();
                    ground.secrets.clear();
                    ground.networks.clear();
                    ground.dead.clear();
                }
                if path.is_dir() {
                    std::fs::remove_dir_all(path).unwrap();
                } else {
                    std::fs::remove_file(path).unwrap();
                }
                done()
            }
            other => panic!("systemd-run {other:?}"),
        }
    }
}

impl Commands for Fake {
    fn run_with(&self, program: &str, args: &[&str], input: &[u8], within: Duration) -> Said {
        assert!(!within.is_zero());
        let mut ground = self.ground.lock().unwrap();
        if let Some(left) = &mut ground.left {
            if *left == 0 {
                drop(ground);
                panic_any(Cut);
            }
            *left -= 1;
        }
        ground.ran.push(format!("{program} {}", args.join(" ")));
        let ground = &mut *ground;
        match (program, args) {
            ("/usr/bin/systemd-run", ["--user", machine, rest @ ..]) => {
                assert_eq!(*machine, format!("--machine={USER}@.host"));
                if ground.manager.is_none() {
                    return failed(1, "Failed to connect to bus");
                }
                let at = rest.iter().position(|word| *word == "--").unwrap();
                // The user's manager reads a `$` as the start of a variable, and two of them as one.
                let words: Vec<String> = rest[at + 1..]
                    .iter()
                    .map(|word| word.replace("$$", "\0"))
                    .collect();
                assert!(!words.iter().any(|word| word.contains('$')), "{words:?}");
                let words: Vec<String> = words.iter().map(|w| w.replace('\0', "$")).collect();
                let words: Vec<&str> = words.iter().map(String::as_str).collect();
                match words.as_slice() {
                    ["/usr/bin/podman", args @ ..] => self.podman(ground, args, input),
                    ["/usr/bin/mkdir", "-p", "-m", "0700", path] => {
                        assert_eq!(Path::new(path), self.logs());
                        std::fs::create_dir_all(path).unwrap();
                        done()
                    }
                    [program, "keep-log", home, container, which, from] => {
                        assert!(program.ends_with("/starwalk-node-priv"));
                        assert_eq!(Path::new(home).join("logs"), self.logs());
                        let from: u64 = from.parse().unwrap();
                        let from = (from / 1000, u16::try_from(from % 1000).unwrap());
                        let check = *which == "check";
                        logs::keep(Path::new(home), container, check, from, logs::READING).unwrap();
                        done()
                    }
                    other => panic!("as the user: {other:?}"),
                }
            }
            ("/usr/bin/systemd-run", args) => {
                let at = args.iter().position(|word| word.starts_with('/')).unwrap();
                self.system(ground, &args[at..], input)
            }
            ("/usr/bin/loginctl", ["enable-linger", USER]) => {
                ground.lingers = true;
                if ground.manager.is_none() {
                    self.manager_starts(ground);
                }
                done()
            }
            ("/usr/bin/loginctl", ["disable-linger", USER]) => {
                ground.lingers = false;
                done()
            }
            // Without that it is not known to anybody any more.
            ("/usr/bin/loginctl", ["terminate-user", USER]) => failed(1, "not known"),
            ("/usr/bin/systemctl", args) => self.systemctl(ground, args),
            other => panic!("{other:?}"),
        }
    }
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Server {
    base: PathBuf,
    fake: Fake,
    apps: Apps<Fake>,
    /// The steps that were written down.
    steps: Mutex<Vec<Step>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn quiet(_: &str) {}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

/// What there is of an app on a server.
#[derive(Clone, Debug, PartialEq, Eq)]
struct There {
    units: BTreeMap<String, String>,
    enabled: BTreeSet<String>,
    runs: BTreeMap<String, (String, Vec<u16>)>,
    secrets: BTreeSet<String>,
    networks: BTreeSet<String>,
    images: BTreeSet<String>,
    manager: Option<&'static str>,
    limits: Option<String>,
    slice: BTreeMap<String, String>,
}

impl Server {
    fn new() -> Server {
        let server = Server::empty();
        let folders = &server.fake.folders;
        for folder in [
            &folders.units,
            &folders.lib,
            &folders.homes,
            &folders.etc,
            &folders.system,
        ] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::write(folders.etc.join("passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        std::fs::write(folders.etc.join("group"), "root:x:0:\n").unwrap();
        server
    }

    /// The same server once more, so that each try begins with the same one.
    fn twin(&self) -> Server {
        let twin = Server::empty();
        copy(&self.base, &twin.base);
        *twin.ground() = self.ground().clone();
        twin
    }

    fn empty() -> Server {
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("swdep{}-{number}", std::process::id()));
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
            catatonit: vec![base.join("nowhere"), base.join("catatonit")],
        };
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("catatonit"), "").unwrap();
        let fake = Fake {
            folders,
            ground: Arc::default(),
        };
        Server {
            apps: Server::helper(&fake),
            base,
            fake,
            steps: Mutex::default(),
        }
    }

    /// The helper, as it is after a start.
    fn helper(fake: &Fake) -> Apps<Fake> {
        let folders = fake.folders.clone();
        let apps = Apps::new(fake.clone(), folders, Owner::current(), quiet);
        apps.steady_after(Duration::from_millis(20))
    }

    fn ground(&self) -> MutexGuard<'_, Ground> {
        self.fake.ground.lock().unwrap()
    }

    fn behaves(&self, digest: [u8; 32], check: How, own: How) {
        self.ground().how.insert(digest, (check, own));
    }

    /// Something was there before.
    fn with(before: &Before) -> Server {
        Server::new().before(before)
    }

    /// The same, and its containers write lines.
    fn that_prints(before: &Before) -> Server {
        let server = Server::new();
        server.ground().prints = true;
        server.before(before)
    }

    fn before(self, before: &Before) -> Server {
        let server = self;
        match before {
            Before::Nothing => {}
            Before::Version(version) => {
                let change = Change {
                    held: held(Before::Nothing),
                    check_ports: ports(&version.deploy, 29_000),
                    new: (**version).clone(),
                    by_name: BTreeMap::new(),
                    rests: false,
                };
                assert_eq!(server.deploy(&change), applied());
                server.tidy(&change);
            }
            Before::Of010 => server.lay_010(),
        }
        server.steps.lock().unwrap().clear();
        let mut ground = server.ground();
        ground.ran.clear();
        ground.at_check.clear();
        ground.beside.clear();
        drop(ground);
        server
    }

    /// An app as 0.1.0 left it.
    fn lay_010(&self) {
        let unit = format!(
            "[Unit]\nConditionUser={USER}\n[Service]\nExecStart=/usr/bin/podman run --name sw-web \
             --memory=256m --memory-swap=256m --cpus=0.500 --publish 127.0.0.1:20000:80 \
             docker.io/library/nginx@sha256:{}\n[Install]\nWantedBy=default.target\n",
            hex(&OLD)
        );
        std::fs::write(self.fake.folders.units.join(OLD_UNIT), unit).unwrap();
        let mut ground = self.ground();
        let done = self
            .fake
            .system(&mut ground, &["/usr/sbin/useradd", USER], b"");
        done.unwrap();
        ground.lingers = true;
        ground.enabled.insert(OLD_UNIT.to_owned());
        let image = format!("docker.io/library/nginx@sha256:{}", hex(&OLD));
        ground.images.insert(image);
        let slice = format!("user-{}.slice", Fake::uid());
        let args = [
            "set-property",
            &slice,
            "MemoryMax=320M",
            "MemorySwapMax=0",
            "TasksMax=320",
            "CPUQuota=50%",
        ];
        self.fake.systemctl(&mut ground, &args).unwrap();
        self.fake.manager_starts(&mut ground);
        assert!(ground.runs.contains_key(OLD_UNIT));
    }

    fn around<T>(&self, what: impl FnOnce(&Around<'_>) -> T) -> T {
        let step = |step: Step| self.steps.lock().unwrap().push(step);
        what(&Around {
            step: &step,
            order: &Order::default,
        })
    }

    fn deploy(&self, change: &Change) -> Ended {
        self.around(|around| self.apps.deploy_version(change, around))
    }

    /// As the writer does it: the step is written down before anything is touched.
    fn daily(&self, held: &Held, verb: Action) -> Ended {
        self.steps.lock().unwrap().push(Step::Start);
        self.around(|around| self.apps.daily(held, verb, around))
    }

    fn tidy(&self, change: &Change) {
        let Held {
            app, user, policy, ..
        } = &change.held;
        self.apps.tidy(app, user, policy, &change.new, &[]);
    }

    /// The last step that was written down is all that the helper knows after a crash.
    fn back(&self, held: &Held) -> bool {
        let last = self.steps.lock().unwrap().last().copied();
        let switched = last.is_some_and(|step| step != Step::Fetch);
        let helper = Server::helper(&self.fake);
        self.around(|around| helper.way_back(held, switched, around))
    }

    /// The server starts anew.
    fn power_cut(&self) {
        let mut ground = self.ground();
        ground.runs.clear();
        ground.loaded.clear();
        ground.manager = None;
        ground.limits = self.fake.limits();
        let _ = std::fs::remove_dir_all(self.fake.moved());
        if ground.lingers {
            self.fake.manager_starts(&mut ground);
        }
    }

    fn there(&self) -> There {
        let ground = self.ground();
        let mut units = BTreeMap::new();
        for entry in std::fs::read_dir(&self.fake.folders.units).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let text = self.fake.unit(&name).unwrap();
            units.insert(name, text);
        }
        let runs = ground.runs.iter().filter(|(_, one)| !one.ended);
        let slice = format!("user-{}.slice", Fake::uid());
        There {
            units,
            enabled: ground.enabled.clone(),
            runs: runs
                .map(|(name, one)| (name.clone(), (one.digest.clone(), one.ports.clone())))
                .collect(),
            secrets: ground.secrets.keys().cloned().collect(),
            networks: ground.networks.clone(),
            images: ground.images.clone(),
            manager: ground.manager,
            limits: self.fake.limits(),
            slice: ground.given.get(&slice).cloned().unwrap_or_default(),
        }
    }
}

fn applied() -> Ended {
    ended("applied", "ok", None)
}

fn ended(result: &'static str, code: &'static str, container: Option<&str>) -> Ended {
    Ended {
        outcome: starwalk_node_priv::actions::Outcome { result, code },
        container: container.map(str::to_owned),
    }
}

fn read(name: &str) -> Vec<u8> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples");
    std::fs::read(folder.join(name)).unwrap()
}

/// An app of one container, `web`, with a port, a setting and a limit.
fn one() -> Deploy {
    let mut deploy = match Approval::parse(&read("intent-2")).unwrap().ask {
        Ask::App(_, approval::Change::Deploy(deploy)) => *deploy,
        _ => panic!("the example is a deploy"),
    };
    let web = &mut deploy.containers[0];
    web.settings.insert("WORD".to_owned(), "tulip".to_owned());
    web.memory_mb = Some(200);
    web.health = Some(Health::Tcp(80));
    deploy
}

fn beside(name: &str, health: Health) -> Container {
    let mut container = one().containers.remove(0);
    container.name = name.to_owned();
    container.ports.clear();
    container.health = Some(health);
    container
}

/// An app of three: `db`, `init` that runs once when `db` is healthy, and `web` after both.
fn three() -> Deploy {
    let mut deploy = one();
    let need = |container: &str, until| Need {
        container: container.to_owned(),
        until,
    };
    let db = beside(
        "db",
        Health::Run(vec!["test".to_owned(), "$WORD".to_owned()]),
    );
    let mut init = beside("init", Health::Running);
    init.health = None;
    init.once = true;
    init.needs = vec![need("db", Until::Healthy)];
    deploy.containers[0].needs = vec![need("db", Until::Healthy), need("init", Until::Done)];
    deploy.containers.insert(0, init);
    deploy.containers.insert(0, db);
    deploy
}

fn ports(deploy: &Deploy, from: u16) -> Vec<Published> {
    let all = deploy.containers.iter();
    let all = all.flat_map(|one| one.ports.iter().map(move |port| (one, port)));
    all.zip(from..)
        .map(|((one, port), host)| Published {
            container: one.name.clone(),
            inner: *port,
            host,
        })
        .collect()
}

/// A version whose `web` starts this content, and all others `SIDE`.
fn version(generation: u32, deploy: Deploy, web: [u8; 32]) -> Version {
    let digest = |name: &str| if name == "web" { web } else { SIDE };
    let all = deploy.containers.iter();
    Version {
        generation,
        digests: all
            .map(|one| (one.name.clone(), digest(&one.name)))
            .collect(),
        ports: ports(&deploy, 20_000),
        deploy,
    }
}

fn held(before: Before) -> Held {
    let mut policy = Policy::parse(&read("policy-2")).unwrap();
    policy.registries = vec!["docker.io".to_owned()];
    policy.mirrors.clear();
    policy.memory_mb_per_app = None;
    policy.cpu_millis_per_app = None;
    Held {
        app: APP.to_owned(),
        user: USER.to_owned(),
        policy,
        before,
        stopped: false,
        undo: Vec::new(),
    }
}

fn change(before: Before, deploy: Deploy) -> Change {
    Change {
        held: held(before),
        check_ports: ports(&deploy, 29_000),
        new: version(7, deploy, NEW),
        by_name: BTreeMap::new(),
        rests: false,
    }
}

fn today(deploy: Deploy) -> Before {
    Before::Version(Box::new(version(3, deploy, OLD)))
}

/// Every kind of thing that can be there before.
fn befores() -> Vec<(&'static str, Before)> {
    vec![
        ("nothing", Before::Nothing),
        ("0.1.0", Before::Of010),
        ("one", today(one())),
        ("three", today(three())),
    ]
}

#[test]
fn a_new_version_takes_over_when_it_is_healthy() {
    for (name, before) in befores() {
        let server = Server::with(&before);
        let was = server.there();
        let change = change(before.clone(), three());
        assert_eq!(server.deploy(&change), applied(), "{name}");
        assert_eq!(*server.steps.lock().unwrap(), [Step::Start, Step::Check]);
        // What runs once runs in the first check, and then in its own place.
        for unit in ["init.check", "init"] {
            let start = format!(" start starwalk-web.{unit}.service");
            let ran = &server.ground().ran;
            assert!(ran.iter().any(|line| line.ends_with(&start)), "{unit}");
        }

        // Until the receipt is written, nothing is gone that the old version needs to come back.
        let now = server.there();
        assert!(now.images.is_superset(&was.images), "{name}");
        assert!(now.secrets.is_superset(&was.secrets), "{name}");
        server.tidy(&change);
        let now = server.there();
        let units = ["starwalk-web.db.service", "starwalk-web.web.service"];
        assert!(now.runs.keys().eq(units), "{name}: {:?}", now.runs);
        assert!(now.enabled.iter().eq(units), "{name}: {:?}", now.enabled);
        assert_eq!(now.runs[units[1]], (hex(&NEW), vec![20_000]));
        assert_eq!(now.units.len(), 3);
        assert!(!now.units.contains_key(OLD_UNIT));
        let secrets = ["db.7.0", "init.7.0", "web.7.0"];
        assert!(now.secrets.iter().eq(secrets), "{:?}", now.secrets);
        assert!(now.networks.iter().eq(["starwalk"]));
        assert_eq!(now.images.len(), 2);
        assert_eq!(now.manager, Some("starwalk-apps.slice"));
        assert!(now.limits.unwrap().contains("MemoryMax=792M\n"));
        // Only 0.1.0 bounded the slice of a user.
        assert!(now.slice.is_empty(), "{name}: {:?}", now.slice);
        // And it is what the server starts.
        let runs = now.runs;
        server.power_cut();
        assert_eq!(server.there().runs, runs);
    }
}

/// C2 3.1 step 2: what runs is not touched, and has the room that it had.
#[test]
fn the_old_version_serves_during_the_first_check() {
    for (before, old, memory) in [
        (Before::Of010, OLD_UNIT, "MemoryMax=640M"),
        (today(one()), "starwalk-web.web.service", "MemoryMax=528M"),
    ] {
        let server = Server::with(&before);
        assert_eq!(server.deploy(&change(before, one())), applied());
        let ground = server.ground();
        let both = vec!["starwalk-web.web.check.service".to_owned(), old.to_owned()];
        let mut both = both;
        both.sort();
        assert!(ground.at_check.iter().eq([&both]), "{:?}", ground.at_check);
        assert!(ground.beside.iter().eq([memory]), "{:?}", ground.beside);
    }
}

#[test]
fn a_version_that_fails_changes_nothing() {
    let troubles = [
        // In the first check, and after it on the app's own port.
        (How::Never, How::After(1), "health_failed"),
        (How::Ends, How::After(1), "health_failed"),
        (How::Fails, How::After(1), "start_failed"),
        (How::After(1), How::Never, "health_failed"),
        (How::After(1), How::Ends, "health_failed"),
        (How::After(1), How::Fails, "start_failed"),
        (How::After(1), How::Restarts, "health_failed"),
    ];
    for (name, before) in befores() {
        let ready = Server::with(&before);
        for (check, own, code) in troubles {
            let server = ready.twin();
            let was = server.there();
            server.behaves(NEW, check, own);
            let mut change = change(before.clone(), three());
            for one in &mut change.new.deploy.containers {
                one.health_wait = Some(1);
            }
            let first = matches!(before, Before::Nothing);
            let result = if first { "failed" } else { "rolled_back" };
            let what = format!("{name}, {check:?}, {own:?}");
            assert_eq!(
                server.deploy(&change),
                ended(result, code, Some("web")),
                "{what}"
            );
            if first {
                assert_nothing(&server, &what);
            } else {
                assert_eq!(server.there(), was, "{what}");
            }
            let steps = server.steps.lock().unwrap().clone();
            let switched = check == How::After(1);
            assert_eq!(steps.contains(&Step::Start), switched, "{what}");
            assert_eq!(steps.last() == Some(&Step::Back), switched, "{what}");
        }
    }
}

/// The files of the logs, each with the texts of its lines.
fn files(server: &Server) -> BTreeMap<String, Vec<String>> {
    let entries = std::fs::read_dir(server.fake.logs()).unwrap();
    let files = entries.map(|entry| {
        let entry = entry.unwrap();
        let text = std::fs::read_to_string(entry.path()).unwrap();
        let lines = text.lines().map(|line| line.splitn(4, ' ').last().unwrap());
        let name = entry.file_name().into_string().unwrap();
        (name, lines.map(str::to_owned).collect())
    });
    files.collect()
}

/// C2 3.9: the last lines of the container that failed are there until the next try, and only those of that try.
#[test]
fn the_lines_of_a_try_that_failed_are_kept() {
    for (name, before) in befores() {
        let ready = Server::that_prints(&before);
        for (check, own) in [
            (How::Never, How::After(1)),
            (How::Fails, How::After(1)),
            (How::After(1), How::Never),
            (How::After(1), How::Fails),
            (How::After(1), How::Restarts),
        ] {
            let what = format!("{name}, {check:?}, {own:?}");
            let server = ready.twin();
            server.behaves(NEW, check, own);
            let mut bad = change(before.clone(), one());
            bad.new.deploy.containers[0].health_wait = Some(1);
            assert_eq!(server.deploy(&bad).container.as_deref(), Some("web"));
            let there = files(&server);
            assert_eq!(there["web.failed"], ["bb says hello"], "{what}");
            // The file of the first check goes with it.
            assert!(!there.contains_key("web.check"), "{what}");
            if matches!(before, Before::Version(_)) {
                assert_eq!(there["web"][0], "aa says hello", "{what}");
            }

            // The next one takes them away, also when it does not come as far as starting something.
            server.ground().no_pull = true;
            server
                .ground()
                .images
                .retain(|image| image.ends_with(&hex(&OLD)));
            assert_ne!(server.deploy(&bad), applied());
            assert!(!files(&server).contains_key("web.failed"), "{what}");
        }
    }
}

/// A container that starts again or is replaced writes on in the same file. Nothing stays of one that is no more.
#[test]
fn log_outlives_a_restart_and_an_update() {
    let before = today(three());
    let server = Server::that_prints(&before);
    assert_eq!(
        server.daily(&held(before.clone()), Action::Restart),
        applied()
    );
    let all: Vec<String> = files(&server).into_keys().collect();
    let names = |deploy: Deploy| {
        let mut names: Vec<String> = deploy.containers.into_iter().map(|one| one.name).collect();
        names.sort();
        names
    };
    assert_eq!(all, names(three()));
    let gone = all.iter().find(|name| *name != "web").unwrap();
    std::fs::write(server.fake.logs().join(format!("{gone}.1")), "").unwrap();
    std::fs::write(server.fake.logs().join("web.1"), "").unwrap();
    let change = change(before, one());
    assert_eq!(server.deploy(&change), applied());
    // Until the receipt is written the old version can come back.
    assert!(files(&server).contains_key(gone));
    server.tidy(&change);
    let there = files(&server);
    assert_eq!(there.keys().collect::<Vec<_>>(), ["web", "web.1"]);
    assert_eq!(
        there["web"],
        ["aa says hello", "aa says hello", "bb says hello"]
    );
}

/// C9 9.2 point 7: when Podman puts a new file in the place of a full one, the full one is still there.
#[test]
fn the_file_before_the_one_in_use_is_kept() {
    let server = Server::with(&today(one()));
    let logs = server.fake.logs();
    let spot = Spot {
        app: APP.to_owned(),
        user: USER.to_owned(),
        form: 2,
        containers: vec!["web".to_owned(), "never".to_owned()],
    };
    let look = || server.apps.name_logs(&spot);
    let say = |name: &str, text: &str| {
        // As Podman does it: a new file, and then it gets the name.
        std::fs::write(logs.join("web.tmp"), format!("x stdout F {text}")).unwrap();
        std::fs::rename(logs.join("web.tmp"), logs.join(name)).unwrap();
    };
    let text = |name: &str| files(&server).get(name).map(|lines| lines.join(","));
    say("web", "one");
    look();
    look();
    assert_eq!(files(&server).len(), 2, "one file with two names");
    assert_eq!(text("web.1"), None);
    for (new, old) in [("two", "one"), ("three", "two"), ("four", "three")] {
        say("web", new);
        // Before the next look too: under its second name.
        assert_eq!(text("web.0").as_deref(), Some(old));
        look();
        look();
        assert_eq!(text("web").as_deref(), Some(new));
        assert_eq!(text("web.0").as_deref(), Some(new));
        assert_eq!(text("web.1").as_deref(), Some(old));
    }
    assert_eq!(files(&server).len(), 3);

    // What is no file gets no second name, and nothing is touched through a link.
    std::fs::remove_file(logs.join("web")).unwrap();
    std::os::unix::fs::symlink(server.base.join("etc/passwd"), logs.join("web")).unwrap();
    look();
    assert_eq!(text("web.0").as_deref(), Some("four"));
    std::fs::remove_file(logs.join("web")).unwrap();
    say("web", "five");
    let other = Spot {
        form: 1,
        ..spot.clone()
    };
    server.apps.name_logs(&other);
    let other = Spot {
        user: "../homes/".to_owned() + USER,
        ..spot.clone()
    };
    server.apps.name_logs(&other);
    assert_eq!(text("web.0").as_deref(), Some("four"));

    // The folder itself is a link to another one.
    let aside = server.base.join("aside");
    std::fs::rename(&logs, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &logs).unwrap();
    look();
    assert_eq!(text("web.0").as_deref(), Some("four"));
    std::fs::write(aside.join("web.failed"), "").unwrap();
    assert!(server.apps.failed_ones(USER).is_empty());
    std::fs::remove_file(&logs).unwrap();
    std::fs::rename(&aside, &logs).unwrap();
    look();
    assert_eq!(text("web.1").as_deref(), Some("four"));

    // Only names that a container can have.
    std::fs::write(logs.join("Not a name.failed"), "").unwrap();
    std::fs::create_dir(logs.join("db.failed")).unwrap();
    assert_eq!(server.apps.failed_ones(USER), ["web"]);
}

/// C9 9.2 point 7: after each look of the monitor there are two files, and each holds at most half of `log_mb`, because
/// Podman begins a new one there. Until that look a third one can be there.
#[test]
fn log_never_outgrows_its_limit() {
    const HALF: u64 = 512 * 1024;
    let server = Server::with(&today(one()));
    let unit = server.there().units.into_values().next().unwrap();
    assert!(unit.contains("max-size=5120k"), "{unit}");
    let logs = server.fake.logs();
    let spot = Spot {
        app: APP.to_owned(),
        user: USER.to_owned(),
        form: 2,
        containers: vec!["web".to_owned()],
    };
    let line = format!("{} stdout F {}\n", utc((1_800_000_000, 0)), "x".repeat(400));
    let size = |name: &str| std::fs::metadata(logs.join(name)).map_or(0, |file| file.len());
    let mut most = 0;
    // Three times as much as the limit, in portions as an app prints them between two looks.
    for _ in 0..60 {
        let more = line.repeat(120);
        if size("web") + more.len() as u64 > HALF {
            std::fs::write(logs.join("web.tmp"), more).unwrap();
            std::fs::rename(logs.join("web.tmp"), logs.join("web")).unwrap();
        } else {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(logs.join("web"))
                .or_else(|_| std::fs::File::create(logs.join("web")))
                .unwrap();
            std::io::Write::write_all(&mut file, more.as_bytes()).unwrap();
        }
        server.apps.name_logs(&spot);
        // The file in use and its second name are one file.
        let mut files = BTreeMap::new();
        for entry in std::fs::read_dir(&logs).unwrap() {
            let found = entry.unwrap().metadata().unwrap();
            files.insert(std::os::unix::fs::MetadataExt::ino(&found), found.len());
        }
        assert!(files.len() <= 2, "{files:?}");
        most = files.values().sum::<u64>().max(most);
    }
    assert!((HALF..=2 * HALF).contains(&most), "{most}");
}

/// C9 9.2 point 7: a new file takes the place of the full one, and the helper gives the full one another name, all while
/// the lines are read. They come in their order, and none is missing.
#[test]
fn log_has_no_gap_between_two_files() {
    let server = Server::with(&today(one()));
    let logs = server.fake.logs();
    let spot = Spot {
        app: APP.to_owned(),
        user: USER.to_owned(),
        form: 2,
        containers: vec!["web".to_owned()],
    };
    let full = |number: u64| {
        let text = format!("{} stdout F {number}\n", utc((1_800_000_000 + number, 0)));
        std::fs::write(logs.join("web.tmp"), text).unwrap();
        std::fs::rename(logs.join("web.tmp"), logs.join("web")).unwrap();
        server.apps.name_logs(&spot);
    };
    (0..3).for_each(full);
    let places = logs::Places {
        home: server.fake.folders.homes.join(USER),
        runtime: PathBuf::from("/nowhere"),
    };
    let question = Hcall {
        id: Some("3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned()),
        target: Target::App(APP.to_owned()),
        ..Hcall::default()
    };
    let question = question.to_bytes(Verb::Logs, Direction::Request).unwrap();
    let read = || {
        let said = logs::answer(&question, &places, 2, &["web"], logs::READING).unwrap();
        let said = String::from_utf8(said).unwrap();
        let body = said.split_once("\n\n").unwrap().1;
        let numbers = body.lines().map(|line| line.rsplit(' ').next().unwrap());
        let numbers = numbers.map(|number| number.parse().unwrap());
        numbers.collect::<Vec<u64>>()
    };
    let over = AtomicBool::new(false);
    let wrong = std::thread::scope(|scope| {
        scope.spawn(|| {
            for number in 3.. {
                if over.load(Ordering::SeqCst) {
                    return;
                }
                full(number);
                std::thread::sleep(Duration::from_micros(400));
            }
        });
        let all: Vec<Vec<u64>> = (0..1500).map(|_| read()).collect();
        // First of all the other thread ends, whatever was read.
        over.store(true, Ordering::SeqCst);
        let follow = |all: &Vec<u64>| all.windows(2).all(|two| two[0] + 1 == two[1]);
        all.into_iter()
            .filter(|all| all.len() < 2 || !follow(all))
            .count()
    });
    assert_eq!(wrong, 0);
}

/// Nothing of the app is left but its user, whose manager starts below root's limits.
fn assert_nothing(server: &Server, what: &str) {
    let now = server.there();
    assert!(now.units.is_empty(), "{what}: {:?}", now.units);
    assert!(now.enabled.is_empty(), "{what}: {:?}", now.enabled);
    assert!(now.runs.is_empty(), "{what}: {:?}", now.runs);
    assert!(now.secrets.is_empty(), "{what}: {:?}", now.secrets);
    assert!(now.networks.is_empty(), "{what}: {:?}", now.networks);
    assert!(now.images.is_empty(), "{what}: {:?}", now.images);
    if now.manager.is_some() {
        assert_eq!(now.manager, Some("starwalk-apps.slice"), "{what}");
        assert!(now.limits.is_some(), "{what}");
    }
}

#[test]
fn what_cannot_be_fetched_is_not_tried() {
    for (name, before) in befores() {
        let server = Server::with(&before);
        let was = server.there();
        server.ground().no_pull = true;
        let change = change(before.clone(), one());
        // The old version runs, so nothing is lost (C6 5).
        let result = if matches!(before, Before::Nothing) {
            "failed"
        } else {
            "rolled_back"
        };
        assert_eq!(server.deploy(&change), ended(result, "pull_failed", None));
        if matches!(before, Before::Nothing) {
            assert_nothing(&server, name);
        } else {
            assert_eq!(server.there(), was, "{name}");
        }
        assert!(server.steps.lock().unwrap().is_empty());
        assert!(server.ground().at_check.is_empty());
    }
    // The same content with another setting needs no registry.
    let before = today(one());
    let server = Server::with(&before);
    server.ground().no_pull = true;
    let mut change = change(before, one());
    change.new.digests = [("web".to_owned(), OLD)].into();
    assert_eq!(server.deploy(&change), applied());
}

#[test]
fn nothing_starts_without_the_filter() {
    let server = Server::with(&Before::Nothing);
    server.ground().no_nft = true;
    let change = change(Before::Nothing, one());
    assert_eq!(server.deploy(&change), ended("failed", "no_filter", None));
    let ground = server.ground();
    assert!(ground.runs.is_empty() && ground.manager.is_none());
}

/// A container with `init` starts with `catatonit`. On a server that has none nothing is touched: what runs runs on, also
/// at a restart, and what is stopped stays stopped. The container is named.
#[test]
fn without_a_first_program_nothing_is_touched() {
    let refused = |result| ended(result, "start_failed", Some("web"));
    let mut only_web = three();
    only_web.containers[2].init = true;
    for (name, before) in befores() {
        let server = Server::with(&before);
        let was = server.there();
        let there = server.base.join("catatonit");
        std::fs::remove_file(&there).unwrap();
        // A link to nothing is none.
        std::os::unix::fs::symlink(server.base.join("away"), &there).unwrap();
        let to = change(before.clone(), only_web.clone());
        let nothing = matches!(before, Before::Nothing);
        let result = if nothing { "failed" } else { "rolled_back" };
        assert_eq!(server.deploy(&to), refused(result), "{name}");
        assert!(server.steps.lock().unwrap().is_empty(), "{name}");
        if nothing {
            assert_nothing(&server, name);
        } else {
            assert_eq!(server.there(), was, "{name}");
        }
        // One that does not ask for it needs none.
        let without = change(before, three());
        assert_eq!(server.deploy(&without), applied(), "{name}");
    }

    let server = Server::with(&today(only_web.clone()));
    let mut now = held(today(only_web));
    std::fs::remove_file(server.base.join("catatonit")).unwrap();
    let was = server.there();
    server.ground().ran.clear();
    assert_eq!(server.daily(&now, Action::Restart), refused("failed"));
    assert_eq!(server.there(), was);
    let ran = server.ground().ran.join("\n");
    assert!(!ran.contains(" stop "), "{ran}");
    assert_eq!(server.daily(&now, Action::Stop), applied());
    now.stopped = true;
    assert_eq!(server.daily(&now, Action::Start), refused("rolled_back"));
    assert!(server.there().runs.is_empty());
    std::fs::write(server.base.join("catatonit"), "").unwrap();
    assert_eq!(server.daily(&now, Action::Start), applied());
}

/// One that runs once is not started by a click, so what it asks for does not count there (C2 3.3).
#[test]
fn one_that_runs_once_needs_no_first_program_at_a_restart() {
    let mut deploy = three();
    deploy.containers[1].init = true;
    assert!(deploy.containers[1].once);
    let before = today(deploy.clone());
    let server = Server::with(&before);
    std::fs::remove_file(server.base.join("catatonit")).unwrap();
    assert_eq!(
        server.daily(&held(before.clone()), Action::Restart),
        applied()
    );
    let to = change(before, deploy);
    let refused = ended("rolled_back", "start_failed", Some("init"));
    assert_eq!(server.deploy(&to), refused);
}

/// A page that opens in the home network: its port is in the filter before the app starts, which the stand-in checks at
/// each start, and it goes with the page (C9 9.4).
#[test]
fn the_port_of_a_page_is_guarded_before_it_opens() {
    let open = |mut deploy: Deploy| {
        deploy.open_home = true;
        deploy
    };
    let port = "  set opened {\n    type inet_service\n    elements = { 20000 }\n";
    let guarded = |server: &Server| server.ground().filter.contains(port);
    let mut all = befores();
    all.push(("open", today(open(three()))));
    for (name, before) in all {
        let server = Server::with(&before);
        // Without the port in the filter nothing new starts, and what was there comes back.
        let was = server.there().runs;
        server.ground().guards_no_page = true;
        let nothing = matches!(before, Before::Nothing);
        let result = if nothing { "failed" } else { "rolled_back" };
        let change_to = change(before.clone(), open(three()));
        let refused = ended(result, "no_filter", None);
        if name == "open" {
            // It was guarded when it started, and nothing takes that away.
            server.ground().guards_no_page = false;
        } else {
            assert_eq!(server.deploy(&change_to), refused, "{name}");
            assert_eq!(server.there().runs, was, "{name}");
            server.ground().guards_no_page = false;
        }
        assert_eq!(server.deploy(&change_to), applied(), "{name}");
        assert!(guarded(&server), "{name}");
        server.tidy(&change_to);

        // A stop and a start later it is so still, and after the next version without it no more.
        let mut now = held(Before::Version(Box::new(change_to.new.clone())));
        assert_eq!(server.daily(&now, Action::Stop), applied(), "{name}");
        now.stopped = true;
        assert_eq!(server.daily(&now, Action::Start), applied(), "{name}");
        assert!(guarded(&server), "{name}");
        let closed = change(now.before, three());
        assert_eq!(server.deploy(&closed), applied(), "{name}");
        server.apps.walls(0, &Order::default());
        assert!(!guarded(&server), "{name}");
    }
}

fn silence() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !info.payload().is::<Cut>() {
                before(info);
            }
        }));
    });
}

/// Runs it with so many commands and no more. Says whether it was cut off.
fn cut<T>(server: &Server, after: usize, what: impl FnOnce() -> T) -> bool {
    server.ground().left = Some(after);
    let ended = catch_unwind(AssertUnwindSafe(what));
    server.ground().left = None;
    match ended {
        Ok(_) => false,
        Err(why) if why.is::<Cut>() => true,
        Err(why) => std::panic::resume_unwind(why),
    }
}

/// C10 6.4: the helper, or the whole server, goes at every single command of a change. The old version comes back each
/// time, with everything that it had, and nothing of the new one is left.
#[test]
fn the_way_back_works_from_every_command() {
    silence();
    std::thread::scope(|scope| {
        for (name, before) in befores() {
            for power in [false, true] {
                let before = before.clone();
                scope.spawn(move || {
                    let ready = Server::with(&before);
                    let mut commands = 0;
                    loop {
                        let server = ready.twin();
                        let was = server.there();
                        let change = change(before.clone(), three());
                        if !cut(&server, commands, || server.deploy(&change)) {
                            break;
                        }
                        let what = format!("{name}, power {power}, after {commands}");
                        if power {
                            server.power_cut();
                        }
                        assert!(server.back(&change.held), "{what}");
                        if matches!(before, Before::Nothing) {
                            assert_nothing(&server, &what);
                        } else {
                            assert_eq!(server.there(), was, "{what}");
                        }
                        commands += 1;
                    }
                    assert!(commands > 40, "{commands}");
                });
            }
        }
    });
}

/// The way back can be cut off as well, at each of its commands. The next one ends it.
#[test]
fn a_way_back_that_was_cut_off_is_taken_again() {
    silence();
    std::thread::scope(|scope| {
        for (name, before) in befores() {
            for power in [false, true] {
                let before = before.clone();
                scope.spawn(move || cut_the_way_back(name, &before, power));
            }
        }
    });
}

fn cut_the_way_back(name: &str, before: &Before, power: bool) {
    let change = change(before.clone(), three());
    // The change is cut off when the last container of the new version starts in its own place.
    let ready = Server::with(before);
    let probe = ready.twin();
    probe.deploy(&change);
    let start = |line: &String| line.ends_with("start starwalk-web.web.service");
    let at = probe.ground().ran.iter().rposition(start).unwrap();
    let mut commands = 0;
    loop {
        let server = ready.twin();
        let was = server.there();
        assert!(cut(&server, at, || server.deploy(&change)));
        assert!(server.steps.lock().unwrap().contains(&Step::Start));
        let again = cut(&server, commands, || server.back(&change.held));
        if power {
            server.power_cut();
        }
        let what = format!("{name}, power {power}, after {commands}");
        assert!(server.back(&change.held), "{what}");
        if matches!(before, Before::Nothing) {
            assert_nothing(&server, &what);
        } else {
            assert_eq!(server.there(), was, "{what}");
        }
        if !again {
            break;
        }
        commands += 1;
    }
    assert!(commands > 10, "{commands}");
}

#[test]
fn an_app_that_was_stopped_stays_stopped() {
    let before = today(three());
    let server = Server::with(&before);
    let names = ["starwalk-web.db.service", "starwalk-web.web.service"];
    {
        let mut ground = server.ground();
        ground.runs.clear();
        for name in names {
            ground.enabled.remove(name);
        }
    }
    let was = server.there();
    for how in [How::Never, How::After(1)] {
        server.behaves(NEW, how, How::Never);
        let mut change = change(before.clone(), one());
        change.held.stopped = true;
        change.new.deploy.containers[0].health_wait = Some(1);
        let end = ended("rolled_back", "health_failed", Some("web"));
        assert_eq!(server.deploy(&change), end);
        assert_eq!(server.there(), was);
    }
    // A deploy that works starts it.
    server.behaves(NEW, How::After(1), How::After(1));
    let mut change = change(before, one());
    change.held.stopped = true;
    assert_eq!(server.deploy(&change), applied());
    assert!(server.there().runs.keys().eq([names[1]]));
}

/// The power can go when the user is there and its limits are not. No command stands between the two.
#[test]
fn a_user_without_limits_gets_them_before_its_manager() {
    silence();
    let server = Server::with(&Before::Nothing);
    let change = change(Before::Nothing, one());
    let probe = server.twin();
    probe.deploy(&change);
    let made = |line: &String| line.contains("useradd");
    let at = probe.ground().ran.iter().position(made).unwrap();
    assert!(cut(&server, at + 1, || server.deploy(&change)));
    let limits = bounds::manager_file(Fake::uid());
    std::fs::remove_file(server.fake.folders.system.join(limits)).unwrap();
    server.power_cut();
    assert!(server.there().manager.is_none());
    assert!(server.back(&change.held));
    assert_nothing(&server, "no limits yet");
    assert!(server.there().manager.is_some());
}

/// The limits can be on the disk while systemd has not read them: the helper ended twice between the two.
#[test]
fn limits_that_systemd_did_not_read_are_read() {
    silence();
    let server = Server::with(&Before::Nothing);
    let change = change(Before::Nothing, one());
    let reload = |line: &String| line.ends_with("systemctl daemon-reload");
    let probe = server.twin();
    probe.deploy(&change);
    let at = probe.ground().ran.iter().position(reload).unwrap();
    assert!(cut(&server, at, || server.deploy(&change)));
    let probe = server.twin();
    let before = probe.ground().ran.len();
    probe.back(&change.held);
    let at = probe.ground().ran[before..]
        .iter()
        .position(reload)
        .unwrap();
    assert!(cut(&server, at, || server.back(&change.held)));
    assert!(server.there().limits.is_some());
    assert!(server.ground().limits.is_none());
    assert!(server.back(&change.held));
    assert_nothing(&server, "cut twice");
    assert!(server.there().manager.is_some());
}

/// No container protects the image of an app that is stopped.
#[test]
fn a_stopped_app_of_010_keeps_its_image() {
    let server = Server::with(&Before::Of010);
    {
        let mut ground = server.ground();
        ground.runs.clear();
        ground.enabled.remove(OLD_UNIT);
    }
    let was = server.there();
    assert_eq!(was.images.len(), 1);
    for how in [How::Never, How::After(1)] {
        server.behaves(NEW, how, How::Never);
        let mut change = change(Before::Of010, one());
        change.held.stopped = true;
        change.new.deploy.containers[0].health_wait = Some(1);
        let end = ended("rolled_back", "health_failed", Some("web"));
        assert_eq!(server.deploy(&change), end);
        assert_eq!(server.there(), was);
    }
}

/// A container may have a name that sounds like a first check.
#[test]
fn a_container_with_the_name_check_is_no_first_check() {
    let mut old = one();
    for name in ["check", "canary"] {
        let more = beside(name, Health::Running);
        old.containers.push(more);
    }
    old.containers.sort_by(|a, b| a.name.cmp(&b.name));
    let before = today(old);
    let server = Server::with(&before);
    let was = server.there();
    assert_eq!(was.runs.len(), 3);
    server.behaves(NEW, How::Never, How::Never);
    let mut change = change(before, one());
    change.new.deploy.containers[0].health_wait = Some(1);
    server.deploy(&change);
    assert_eq!(server.there(), was);
    let ran = server.ground().ran.join("\n");
    for name in ["check", "canary"] {
        let stop = format!("stop starwalk-web.{name}.service");
        assert!(!ran.contains(&stop), "{stop}");
    }
}

/// One that stayed before and runs once now does not start with the server any more.
#[test]
fn one_that_runs_once_now_starts_with_the_server_no_more() {
    let mut old = three();
    let init = &mut old.containers[1];
    init.once = false;
    init.health = Some(Health::Running);
    old.containers[2].needs.clear();
    let before = today(old);
    let server = Server::with(&before);
    assert_eq!(server.there().enabled.len(), 3);
    assert_eq!(server.deploy(&change(before, three())), applied());
    let names = ["starwalk-web.db.service", "starwalk-web.web.service"];
    assert!(server.there().enabled.iter().eq(names));
}

/// C2 3.10 `image`: the image's own check, and without one it only has to run.
#[test]
fn the_check_of_an_image_is_asked_when_it_has_one() {
    for own_check in [false, true] {
        let server = Server::with(&Before::Nothing);
        server.ground().own_check = own_check;
        server.behaves(NEW, How::Never, How::Never);
        let mut change = change(Before::Nothing, one());
        let web = &mut change.new.deploy.containers[0];
        web.health = Some(Health::Image);
        web.health_wait = Some(1);
        let end = if own_check {
            ended("failed", "health_failed", Some("web"))
        } else {
            applied()
        };
        assert_eq!(server.deploy(&change), end);
    }
}

/// C2 3.10: one that ended is seen at once, and not only when its time is over. One that starts again and again has
/// not run for 10 seconds.
#[test]
fn one_that_ends_or_starts_again_is_not_healthy() {
    for (how, wait) in [(How::Ends, 300), (How::Flaps, 1)] {
        let server = Server::with(&Before::Nothing);
        server.behaves(NEW, how, how);
        let mut change = change(Before::Nothing, one());
        let web = &mut change.new.deploy.containers[0];
        web.health = Some(Health::Running);
        web.health_wait = Some(wait);
        let began = Instant::now();
        let end = ended("failed", "health_failed", Some("web"));
        assert_eq!(server.deploy(&change), end);
        assert!(began.elapsed() < Duration::from_secs(30), "{how:?}");
        let steps = server.steps.lock().unwrap();
        assert!(steps.is_empty(), "{how:?} got past the first check");
    }
}

/// Settings do not stand in a unit, but its commands and names do: only root and the app's user read it.
#[test]
fn others_cannot_read_a_unit() {
    let server = Server::with(&today(three()));
    for name in server.there().units.keys() {
        let path = server.fake.folders.units.join(name);
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640, "{name}");
    }
}

#[test]
fn the_unit_of_another_app_is_not_touched() {
    let server = Server::with(&Before::Nothing);
    let path = server.fake.folders.units.join("starwalk-web.web.service");
    let other = "[Unit]\nConditionUser=swa-fedcba9876543210\n";
    std::fs::write(&path, other).unwrap();
    let name = "starwalk-web.web.service".to_owned();
    server.ground().enabled.insert(name.clone());
    let end = server.deploy(&change(Before::Nothing, one()));
    assert_eq!(end, ended("failed", "internal", None));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), other);
    assert!(server.there().enabled.contains(&name));
    assert!(server.there().runs.is_empty());
}

/// A first check that nobody took away is not taken for that of the next version.
#[test]
fn what_an_earlier_try_left_goes_first() {
    silence();
    let before = today(one());
    let server = Server::with(&before);
    let was = server.there();
    let first = change(before, one());
    let check = "start starwalk-web.web.check.service";
    let probe = server.twin();
    probe.deploy(&first);
    let start = |line: &String| line.ends_with(check);
    let at = probe.ground().ran.iter().position(start).unwrap();
    assert!(cut(&server, at + 1, || server.deploy(&first)));
    assert_eq!(server.there().runs.len(), 2);

    server.behaves(SIDE, How::Never, How::Never);
    let mut next = first.clone();
    next.new.generation = 8;
    next.new.digests = [("web".to_owned(), SIDE)].into();
    next.new.deploy.containers[0].health_wait = Some(1);
    let end = ended("rolled_back", "health_failed", Some("web"));
    assert_eq!(server.deploy(&next), end);
    assert!(
        server.steps.lock().unwrap().is_empty(),
        "nothing was switched"
    );
    assert_eq!(server.there(), was);
}

/// The rules may have changed since the image was fetched.
#[test]
fn an_image_that_is_here_still_needs_its_registry() {
    let before = today(one());
    let server = Server::with(&before);
    let was = server.there();
    let mut change = change(before, one());
    change.new.digests = [("web".to_owned(), OLD)].into();
    change.held.policy.registries.clear();
    let end = ended("rolled_back", "policy_denied", None);
    assert_eq!(server.deploy(&change), end);
    assert_eq!(server.there(), was);
}

/// The longest time holds everything that can happen in it, one after the other.
#[test]
fn a_change_has_time_for_all_its_containers() {
    let mut deploy = three();
    for one in &mut deploy.containers {
        one.health_wait = Some(3600);
    }
    let long = change(today(deploy.clone()), deploy).limit();
    let short = change(Before::Nothing, one()).limit();
    let hours = |hours: u64| Duration::from_secs(hours * 3600);
    // One for the downloads, three for each check, and three for the old version.
    assert!(long > hours(10) && long < hours(11), "{long:?}");
    assert!(short > hours(1) && short < hours(2), "{short:?}");
}

/// The containers start in their order, and each waits for what it needs (C2 3.1).
#[test]
fn each_container_waits_for_what_it_needs() {
    let server = Server::with(&Before::Nothing);
    server.behaves(SIDE, How::After(3), How::After(2));
    let change = change(Before::Nothing, three());
    assert_eq!(server.deploy(&change), applied());
    let ground = server.ground();
    let say = |check: &str| {
        let lines = ground.ran.iter().filter_map(|line| {
            let start =
                |name: &str| line.ends_with(&format!(" start starwalk-web.{name}{check}.service"));
            let asks = line.ends_with(&format!(" exec db{check} test $$WORD"));
            match () {
                () if start("db") => Some("db"),
                () if start("init") => Some("init"),
                () if start("web") => Some("web"),
                () if asks => Some("?"),
                () => None,
            }
        });
        lines.collect::<Vec<_>>().join(" ")
    };
    assert_eq!(say(".check"), "db ? ? ? init web");
    // The last question is the second one of C2 3.1 step 4.
    assert_eq!(say(""), "db ? ? init web ?");
}

/// What a container needs and does not run any more is not left out in silence.
#[test]
fn one_that_fails_before_the_others_is_named() {
    let server = Server::with(&Before::Nothing);
    server.behaves(SIDE, How::Never, How::Never);
    let mut change = change(Before::Nothing, three());
    change.new.deploy.containers[0].health_wait = Some(1);
    let end = ended("failed", "health_failed", Some("db"));
    assert_eq!(server.deploy(&change), end);
    let ran = server.ground().ran.join("\n");
    assert!(!ran.contains("start starwalk-web.init"));
}

/// What comes with a later part is refused by name, before anything is done.
#[test]
fn what_is_not_built_is_said() {
    assert_eq!(not_built(&three()), None);
    let mut with = one();
    with.containers[0].image_id = Some(NEW);
    assert_eq!(not_built(&with), Some("a move from Docker"));
    let mut with = one();
    with.open_home = true;
    assert_eq!(not_built(&with), None);
    for (what, built) in [
        (approval::What::Memory(8), true),
        (approval::What::Data("d".to_owned()), false),
        (approval::What::File("f".to_owned()), false),
        (approval::What::Lent("l".to_owned()), false),
    ] {
        let mut with = one();
        with.containers[0].mounts.push(approval::Mount {
            path: "/x".to_owned(),
            what,
            write: true,
        });
        assert_eq!(not_built(&with).is_none(), built);
    }
}

/// One question for all containers, and each gets its own answer. A manager that says nothing does not hide an app: it
/// is there, and it does not run.
#[test]
fn every_container_is_seen() {
    let server = Server::with(&Before::Nothing);
    let change = change(Before::Nothing, three());
    let spot = Spot {
        app: change.held.app.clone(),
        user: change.held.user.clone(),
        form: 2,
        containers: ["db", "init", "web"].map(str::to_owned).to_vec(),
    };
    assert!(server.apps.look(&spot).is_empty());
    assert_eq!(server.deploy(&change), applied());
    server.tidy(&change);
    let states = || -> Vec<(String, &str)> {
        let seen = server.apps.look(&spot).into_iter();
        seen.map(|(name, now)| (name, now.state)).collect()
    };
    let [db, init, web] = ["db", "init", "web"].map(str::to_owned);
    let after = states();
    assert_eq!(after.len(), 3, "{after:?}");
    assert!(after.contains(&(db.clone(), "running")) && after.contains(&(web.clone(), "running")));
    assert!(!after.contains(&(init, "running")));
    let seen = server.apps.look(&spot);
    assert_eq!(seen["web"].since, 1_800_000_000);
    server
        .ground()
        .runs
        .get_mut("starwalk-web.db.service")
        .unwrap()
        .ended = true;
    assert!(states().contains(&(db, "failed")) && states().contains(&(web, "running")));
    // Another user's name finds none of them.
    let other = Spot {
        user: "swa-fedcba9876543210".to_owned(),
        ..spot.clone()
    };
    assert!(server.apps.look(&other).is_empty());
    // A unit under the same name that is another user's is not this app's.
    let unit = server.base.join("units/starwalk-web.db.service");
    let text = std::fs::read_to_string(&unit).unwrap();
    std::fs::write(&unit, text.replace(&spot.user, &other.user)).unwrap();
    assert!(!server.apps.look(&spot).contains_key("db"));
}

/// A power cut leaves containers behind that never end. One whose name the new version does not have would stay, and hold
/// its image, for ever.
#[test]
fn what_a_power_cut_left_behind_goes() {
    for (before, name) in [(Before::Of010, "sw-web"), (today(three()), "side")] {
        let server = Server::with(&before);
        let old = server.there().images;
        let (id, content) = ("ab".repeat(32), hex(&OLD));
        server.ground().dead.insert(id, (name.to_owned(), content));
        let change = change(before, one());
        assert_eq!(server.deploy(&change), applied());
        server.tidy(&change);
        assert!(server.ground().dead.is_empty(), "{name}");
        let now = server.there();
        assert!(now.images.is_disjoint(&old), "{name}: {:?}", now.images);
        // What runs was not touched.
        assert!(now.runs.keys().eq(["starwalk-web.web.service"]), "{name}");
    }
}

/// The source of `web` with a tag, as an update names it.
fn by_tag(tag: &str) -> String {
    format!("{}:{tag}", one().containers[0].image)
}

/// The update of `web` alone, within the approval that is in force.
fn update(before: &Before) -> Change {
    let Before::Version(old) = before else {
        panic!("only an app of today is updated");
    };
    let mut new = (**old).clone();
    new.digests.insert("web".to_owned(), NEW);
    Change {
        held: held(before.clone()),
        check_ports: ports(&new.deploy, 29_000),
        new,
        by_name: [("web".to_owned(), "1.29.5".to_owned())].into(),
        rests: false,
    }
}

/// And the way back to what it was before.
fn undo(update: &Change) -> Change {
    let Before::Version(old) = &update.held.before else {
        unreachable!();
    };
    let mut held = held(Before::Version(Box::new(update.new.clone())));
    held.undo = vec![SIDE, OLD];
    Change {
        held,
        new: (**old).clone(),
        check_ports: update.check_ports.clone(),
        by_name: BTreeMap::new(),
        rests: false,
    }
}

/// C2 3.8: within one approval only the contents change. What was there before stays for an undo, which needs no
/// registry.
#[test]
fn an_update_changes_the_content_alone() {
    let before = today(three());
    let server = Server::with(&before);
    server.ground().tags.insert(by_tag("1.29.5"), NEW);
    let was = server.there();
    let change = update(&before);
    assert_eq!(server.deploy(&change), applied());
    let user = (USER, &change.held.policy);
    server
        .apps
        .tidy(APP, user.0, user.1, &change.new, &[SIDE, OLD]);
    let now = server.there();
    assert_eq!(
        now.runs["starwalk-web.web.service"],
        (hex(&NEW), vec![20_000])
    );
    assert_eq!(now.secrets, was.secrets);
    assert_eq!((now.images.len(), was.images.len()), (3, 2));
    let ran = server.ground().ran.join("\n");
    assert!(!ran.contains("secret create"), "{ran}");
    let pulls: Vec<&str> = ran.lines().filter(|line| line.contains(" pull ")).collect();
    assert_eq!(pulls.len(), 1);
    assert!(pulls[0].ends_with(&by_tag("1.29.5")), "{pulls:?}");

    server.ground().no_pull = true;
    let undo = undo(&change);
    assert_eq!(server.deploy(&undo), applied());
    server.tidy(&undo);
    assert_eq!(server.there(), was);
}

/// The registry gives something else under the name than it said before (C2 3.8). Nothing starts, and what came is gone.
#[test]
fn another_content_under_the_name_is_not_started() {
    let before = today(three());
    let server = Server::with(&before);
    server.ground().tags.insert(by_tag("1.29.5"), [0xdd; 32]);
    let was = server.there();
    let end = ended("rolled_back", "digest_mismatch", None);
    assert_eq!(server.deploy(&update(&before)), end);
    assert_eq!(server.there(), was);
    assert!(server.steps.lock().unwrap().is_empty());
    // Also when the wanted content is here already: what counts is what the name gives now.
    let image = format!("{}@sha256:{}", one().containers[0].image, hex(&NEW));
    server.ground().images.insert(image);
    assert_eq!(server.deploy(&update(&before)), end);
    assert!(server.ground().at_check.is_empty());
}

/// An app that somebody stopped gets the new version, and does not run.
#[test]
fn an_update_does_not_start_a_stopped_app() {
    let before = today(three());
    let server = Server::with(&before);
    server.ground().tags.insert(by_tag("1.29.5"), NEW);
    assert_eq!(server.daily(&held(before.clone()), Action::Stop), applied());
    let mut change = update(&before);
    change.held.stopped = true;
    change.rests = true;
    // It is checked all the same.
    server.behaves(NEW, How::Never, How::After(1));
    let was = server.there();
    let mut fails = change.clone();
    for one in &mut fails.new.deploy.containers {
        one.health_wait = Some(1);
    }
    let end = ended("rolled_back", "health_failed", Some("web"));
    assert_eq!(server.deploy(&fails), end);
    assert_eq!(server.there(), was);

    server.behaves(NEW, How::After(1), How::After(1));
    assert_eq!(server.deploy(&change), applied());
    server.tidy(&change);
    let now = server.there();
    assert!(now.runs.is_empty() && now.enabled.is_empty(), "{now:?}");
    server.power_cut();
    assert!(server.there().runs.is_empty());
    let mut held = held(Before::Version(Box::new(change.new)));
    held.stopped = true;
    assert_eq!(server.daily(&held, Action::Start), applied());
    let runs = server.there().runs;
    assert_eq!(runs["starwalk-web.web.service"].0, hex(&NEW));
}

/// C2 3.3: what runs once belongs to a new version, and not to a start.
#[test]
fn start_stop_and_restart_of_several_containers() {
    let before = today(three());
    let server = Server::with(&before);
    let was = server.there();
    let mut held = held(before);
    assert_eq!(was.runs.len(), 2);
    assert_eq!(server.daily(&held, Action::Restart), applied());
    assert_eq!(server.there(), was);
    let at = |word: &str| {
        let lines = &server.ground().ran;
        let is_it =
            |line: &String| line.contains(word) && line.contains("starwalk-web.web.service");
        lines.iter().position(is_it).unwrap()
    };
    assert!(at(" stop ") < at(" start "));
    let ran = server.ground().ran.join("\n");
    for name in ["db", "web"] {
        assert!(ran.contains(&format!(" start starwalk-web.{name}.service")));
    }
    assert!(!ran.contains("start starwalk-web.init.service"), "{ran}");
    assert!(!ran.contains(" pull "), "{ran}");

    assert_eq!(server.daily(&held, Action::Stop), applied());
    let stopped = server.there();
    assert!(stopped.runs.is_empty() && stopped.enabled.is_empty());
    assert_eq!(stopped.images, was.images);
    server.power_cut();
    assert!(server.there().runs.is_empty());
    held.stopped = true;
    assert_eq!(server.daily(&held, Action::Start), applied());
    assert_eq!(server.there(), was);
}

/// One that does not start. An app that was stopped is stopped again. Of one that should run everything is started all
/// the same, and it starts with the server.
#[test]
fn a_start_that_fails() {
    let mut deploy = three();
    for one in &mut deploy.containers {
        one.health_wait = Some(1);
    }
    let before = today(deploy);
    let server = Server::with(&before);
    let was = server.there();
    let mut held = held(before);
    server.behaves(SIDE, How::After(1), How::Never);
    let end = ended("failed", "health_failed", Some("db"));
    assert_eq!(server.daily(&held, Action::Restart), end);
    let now = server.there();
    assert_eq!((now.runs, now.enabled), (was.runs, was.enabled));

    assert_eq!(server.daily(&held, Action::Stop), applied());
    let stopped = server.there();
    held.stopped = true;
    let end = ended("rolled_back", "health_failed", Some("db"));
    assert_eq!(server.daily(&held, Action::Start), end);
    assert_eq!(server.there(), stopped);
}

/// C10 6.4 for the actions of every day: from each command of each of them it comes back to what it was, and the image
/// that an undo may still need is there.
#[test]
fn every_daily_action_comes_back_from_every_command() {
    silence();
    std::thread::scope(|scope| {
        for verb in [
            Action::Update,
            Action::Undo,
            Action::Start,
            Action::Stop,
            Action::Restart,
        ] {
            for power in [false, true] {
                scope.spawn(move || cut_a_daily_action(verb, power));
            }
        }
    });
}

fn cut_a_daily_action(verb: Action, power: bool) {
    let before = today(three());
    let ready = Server::with(&before);
    ready.ground().tags.insert(by_tag("1.29.5"), NEW);
    let update = update(&before);
    assert_eq!(ready.deploy(&update), applied());
    ready
        .apps
        .tidy(APP, USER, &update.held.policy, &update.new, &[SIDE, OLD]);
    let mut change = undo(&update);
    if verb == Action::Update {
        // To a third version.
        change.new = update.new.clone();
        change.new.digests.insert("web".to_owned(), [0xdd; 32]);
        change.by_name = [("web".to_owned(), "1.29.6".to_owned())].into();
        ready.ground().tags.insert(by_tag("1.29.6"), [0xdd; 32]);
    }
    if verb == Action::Start {
        assert_eq!(ready.daily(&change.held, Action::Stop), applied());
        change.held.stopped = true;
    }
    ready.steps.lock().unwrap().clear();
    let was = ready.there();
    assert_eq!(was.images.len(), 3);
    let run = |server: &Server| match verb {
        Action::Update | Action::Undo => server.deploy(&change),
        _ => server.daily(&change.held, verb),
    };
    let mut commands = 0;
    loop {
        let server = ready.twin();
        if !cut(&server, commands, || run(&server)) {
            break;
        }
        if power {
            server.power_cut();
        }
        let what = format!("{}, power {power}, after {commands}", verb.as_str());
        assert!(server.back(&change.held), "{what}");
        assert_eq!(server.there(), was, "{what}");
        commands += 1;
    }
    assert!(commands >= 4, "{commands}");
}

/// Nobody can read what people approved for it, and `stop` has to work all the same.
#[test]
fn a_damaged_app_can_be_stopped() {
    let server = Server::with(&today(three()));
    let job = Job {
        app: APP.to_owned(),
        user: USER.to_owned(),
        verb: Action::Stop,
        stopped: false,
    };
    assert_eq!(server.apps.act(&job, &|_| ()), applied().outcome);
    let now = server.there();
    assert!(now.runs.is_empty() && now.enabled.is_empty());
    server.power_cut();
    assert!(server.there().runs.is_empty());
    // The two others need to know what the app is.
    let job = Job {
        verb: Action::Restart,
        ..job
    };
    assert_ne!(server.apps.act(&job, &|_| ()), applied().outcome);
    assert!(server.there().runs.is_empty());
}

/// The home of the app's user, with what is in it on a real server.
fn furnish(server: &Server, data: bool) -> PathBuf {
    let home = server.fake.folders.homes.join(USER);
    for folder in [STORAGE, "logs", "data", "copies"] {
        std::fs::create_dir_all(home.join(folder)).unwrap();
    }
    std::fs::write(home.join("logs/web"), "a line").unwrap();
    if data {
        std::fs::create_dir(home.join("data/db")).unwrap();
        std::fs::write(home.join("data/db/rows"), "1").unwrap();
    }
    home
}

fn accounts(server: &Server) -> String {
    let files = ["passwd", "subuid", "subgid"];
    let read = |file| std::fs::read_to_string(server.fake.folders.etc.join(file));
    files.map(|file| read(file).unwrap_or_default()).concat()
}

fn remove(server: &Server, delete: bool) -> (&'static str, &'static str) {
    // Another helper may have begun it.
    let ended = Server::helper(&server.fake).remove_app(APP, USER, delete);
    (ended.result, ended.code)
}

/// Nothing of the app is left, and nothing of it comes back with the server.
fn assert_gone(server: &Server, what: &str) {
    server.power_cut();
    assert_eq!(server.there(), Server::new().there(), "{what}");
    assert!(!accounts(server).contains(USER), "{what}");
    let homes = std::fs::read_dir(&server.fake.folders.homes).unwrap();
    assert_eq!(homes.count(), 0, "{what}");
    let ground = server.ground();
    assert!(ground.given.values().all(BTreeMap::is_empty), "{what}");
    let system = std::fs::read_dir(&server.fake.folders.system).unwrap();
    assert_eq!(system.count(), 0, "{what}");
}

/// C2 3.1 `remove`: with `delete` nothing stays, and with `keep` neither when there is no data.
#[test]
fn a_removed_app_leaves_nothing() {
    for (name, before) in befores() {
        for (delete, data) in [(true, true), (true, false), (false, false)] {
            let what = format!("{name} delete={delete} data={data}");
            let server = Server::with(&before);
            if !matches!(before, Before::Nothing) {
                furnish(&server, data);
                assert_eq!(server.apps.has_data(USER), data, "{what}");
            }
            assert_eq!(remove(&server, delete), ("applied", "ok"), "{what}");
            {
                let ground = server.ground();
                // systemd has read that the user's limits are gone.
                assert_eq!(ground.limits, None, "{what}");
                // Its programs were asked to stop before everything of the user was ended.
                let at = |word: &str| ground.ran.iter().position(|line| line.contains(word));
                if !matches!(before, Before::Nothing) {
                    let asked = at("@.host stop starwalk-web");
                    assert!(asked.is_some() && asked < at("disable-linger"), "{what}");
                }
            }
            assert_gone(&server, &what);
            // And again: there is nothing to take.
            assert_eq!(remove(&server, delete), ("applied", "ok"), "{what}");
        }
    }
}

/// With `keep` the data stays, and the user whom it belongs to. The next app of this name finds it, and `delete` ends it.
#[test]
fn a_removed_app_can_leave_its_data() {
    let server = Server::with(&today(three()));
    let home = furnish(&server, true);
    let file = home.join("data/db/rows");
    assert_eq!(remove(&server, false), ("applied", "ok"));
    server.power_cut();
    assert_eq!(server.there(), Server::new().there());
    assert!(file.exists() && server.apps.has_data(USER));
    assert_eq!(accounts(&server).matches(USER).count(), 3);
    assert!(!home.join("logs").exists() && !home.join(STORAGE).exists());

    let change = change(Before::Nothing, one());
    assert_eq!(server.deploy(&change), applied());
    assert!(file.exists());
    assert_eq!(remove(&server, false), ("applied", "ok"));
    assert!(file.exists());
    assert_eq!(remove(&server, true), ("applied", "ok"));
    assert_gone(&server, "deleted later");

    // A copy is data too. A link is none: an app could put one there.
    let server = Server::with(&today(one()));
    let home = furnish(&server, false);
    std::fs::create_dir(home.join("copies/1800000000")).unwrap();
    assert!(server.apps.has_data(USER));
    std::fs::remove_dir(home.join("copies/1800000000")).unwrap();
    std::fs::remove_dir(home.join("data")).unwrap();
    std::os::unix::fs::symlink(&server.fake.folders.etc, home.join("data")).unwrap();
    assert!(!server.apps.has_data(USER));
    assert_eq!(remove(&server, false), ("applied", "ok"));
    assert!(server.fake.folders.etc.join("passwd").exists());
}

/// The helper dies, or the power goes, after each command of a removal. The next one goes on from there.
#[test]
fn a_removal_that_was_cut_off_is_finished() {
    for (name, before) in befores() {
        for (delete, power) in [(true, true), (true, false), (false, true), (false, false)] {
            let first = Server::with(&before);
            if !matches!(before, Before::Nothing) {
                furnish(&first, true);
            }
            let mut after = 0;
            loop {
                let what = format!("{name} delete={delete} power={power} after {after}");
                let server = first.twin();
                let whole = !cut(&server, after, || remove(&server, delete));
                if whole {
                    break;
                }
                if power {
                    server.power_cut();
                }
                assert_eq!(remove(&server, delete), ("applied", "ok"), "{what}");
                let data = server.fake.folders.homes.join(USER).join("data/db/rows");
                if delete || matches!(before, Before::Nothing) {
                    assert_gone(&server, &what);
                } else {
                    server.power_cut();
                    assert_eq!(server.there(), Server::new().there(), "{what}");
                    assert!(data.exists(), "{what}");
                }
                after += 1;
            }
            assert!(after > 0 || matches!(before, Before::Nothing), "{name}");
        }
    }
}

/// What does not listen is ended, and a removal that cannot end says so. Another app's unit is left alone.
#[test]
fn a_removal_does_not_ask_twice() {
    let server = Server::with(&today(three()));
    furnish(&server, false);
    let theirs = "ConditionUser=swa-ffffffffffffffff\n";
    let other = server.fake.folders.units.join("starwalk-web.other.service");
    std::fs::write(&other, theirs).unwrap();
    server.ground().deaf = true;
    server.ground().ending = 4;
    assert_eq!(remove(&server, true), ("applied", "ok"));
    assert_eq!(std::fs::read_to_string(&other).unwrap(), theirs);
    std::fs::remove_file(other).unwrap();
    assert_gone(&server, "deaf");

    let server = Server::with(&today(three()));
    furnish(&server, false);
    server.ground().ending = 5;
    assert_eq!(remove(&server, true), ("failed", "internal"));
    // It does not run, now and after a start of the server.
    server.power_cut();
    assert!(server.there().runs.is_empty() && server.there().units.is_empty());
    assert_eq!(remove(&server, true), ("applied", "ok"));
    assert_gone(&server, "the second try");

    // A unit that cannot be deleted would start again one day.
    let server = Server::with(&today(one()));
    let units = &server.fake.folders.units;
    let mode = |mode| std::fs::set_permissions(units, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o555);
    assert_eq!(remove(&server, true), ("failed", "internal"));
    assert!(accounts(&server).contains(USER));
    mode(0o755);
    assert_eq!(remove(&server, true), ("applied", "ok"));

    // Only a user of an app is ever touched.
    let ended = server.apps.remove_app(APP, "root", true);
    assert_eq!(ended.result, "failed");
}

/// After a removal that was cut off people may want the app back. A deploy works from every point of it, and finds the
/// data that is still there.
#[test]
fn an_app_comes_back_after_a_removal_that_was_cut_off() {
    let before = today(three());
    let first = Server::with(&before);
    furnish(&first, true);
    let mut after = 0;
    loop {
        let server = first.twin();
        if !cut(&server, after, || remove(&server, false)) {
            break;
        }
        server.power_cut();
        let change = change(before.clone(), one());
        assert_eq!(server.deploy(&change), applied(), "after {after}");
        server.tidy(&change);
        let now = server.there();
        assert!(now.runs.keys().eq(["starwalk-web.web.service"]), "{now:?}");
        let data = server.fake.folders.homes.join(USER).join("data/db/rows");
        assert!(data.exists(), "after {after}");
        let runs = now.runs;
        server.power_cut();
        assert_eq!(server.there().runs, runs, "after {after}");
        after += 1;
    }
    assert!(after > 8);
}
