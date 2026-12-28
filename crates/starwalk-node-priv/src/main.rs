//! `starwalk-node-priv`: the node helper, and the command line that asks it.

use std::io::{self, BufRead, Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use starwalk_node_priv::client::{self, ROOT_SOCKET};
use starwalk_node_priv::logs;
use starwalk_node_priv::swn::{self, Server};
use starwalk_node_priv::{fresh, health, home};
use sw_docs::hcall::Direction;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::Policy;
use sw_text::{Scalar, Value};

const RUN_DIR: &str = "/run/starwalk-node";

const POLICY: &str = "/etc/starwalk-node/policy";

const USAGE: &str = "usage: starwalk-node-priv serve | check | install <folder> | \
enrol-begin <node> [--replace] | enrol-finish | key | install-bundle <policy> <signature>... | \
reload | version | health <port> <uid> <check> <seconds> | ask <address> <port> [<path>] | \
fresh <folder> | filter | open <port> <port inside> <card or -> <program> <word>... | \
read-log <form> <home> <container>... | keep-log <home> <container> <check|own> <from>";

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn out(bytes: &[u8]) -> Result<(), String> {
    io::stdout().write_all(bytes).map_err(|e| e.to_string())
}

fn root_socket() -> PathBuf {
    Path::new(RUN_DIR).join(ROOT_SOCKET)
}

fn ask(verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, String> {
    client::call(&root_socket(), verb, call, parts)
}

/// Writes every part after the call document.
fn print_rest(parts: &[Vec<u8>]) -> Result<(), String> {
    for part in parts.iter().skip(1) {
        out(part)?;
    }
    Ok(())
}

/// `swn`, root's command on a server (C10 4.6).
fn swn(args: &[String]) -> Result<(), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let server = Server {
        policy: Path::new(POLICY),
        socket: &root_socket(),
    };
    let mut confirm = |question: &str| -> io::Result<bool> {
        let mut answer = String::new();
        write!(io::stderr(), "{question}")?;
        io::stdin().lock().take(64).read_line(&mut answer)?;
        Ok(answer.trim() == "yes")
    };
    swn::run(&words, &server, &mut confirm, &mut io::stdout())
}

/// What `reload` prints: the rules in force and who may sign, or why the file cannot be used (C10 5 rule 5).
fn reloaded(parts: &[Vec<u8>]) -> Result<(), String> {
    let call = parts
        .first()
        .and_then(|first| Hcall::parse(first, Verb::Reload, Direction::Answer).ok())
        .ok_or("the helper's answer is not one")?;
    if let Some(why) = call.invalid {
        return Err(format!(
            "The rules in {POLICY} cannot be used.\n  {why}\nThe rules from before stay in force."
        ));
    }
    let policy = std::fs::read(POLICY)
        .map_err(|e| format!("{POLICY}: {e}"))
        .and_then(|bytes| {
            Policy::read(&bytes).map_err(|_| format!("{POLICY} changed just now: run it again"))
        })?;
    let people: Vec<&str> = policy.signers.iter().map(|s| s.person.as_str()).collect();
    let people = if people.is_empty() {
        "nobody".to_owned()
    } else {
        people.join(", ")
    };
    let taken = if parts.len() > 1 {
        "The new rules are in force"
    } else {
        "Nothing changed. These rules are in force already"
    };
    out(format!(
        "{taken}: version {}.\nWho may sign: {people}.\n",
        policy.policy_version
    )
    .as_bytes())
}

/// The health check of a deploy, which the helper runs as a program of its own (C9 9).
fn healthy(port: &str, uid: &str, check: &str, seconds: &str) -> Result<(), String> {
    let usage = |_| USAGE.to_owned();
    let port: u16 = port.parse().map_err(usage)?;
    let uid: u32 = uid.parse().map_err(usage)?;
    // A check is given at most the longest that an intent may ask for (C2 3).
    let seconds: u64 = seconds.parse().map_err(usage)?;
    let Ok(Value::Health(check)) = Scalar::Health.parse(check) else {
        return Err(USAGE.to_owned());
    };
    health::wait(
        port,
        uid,
        &check,
        Duration::from_secs(seconds.min(600)),
        || std::fs::read_to_string("/proc/net/tcp").unwrap_or_default(),
    )
}

/// One question to a container, which the app's user asks in the app's own network (C2 3.10).
fn ask_container(address: &str, port: &str, path: Option<&str>) -> Result<(), String> {
    let usage = || USAGE.to_owned();
    let address: Ipv4Addr = address.parse().map_err(|_| usage())?;
    let port: u16 = port.parse().map_err(|_| usage())?;
    // It becomes a line of a request. The type of the approval allows neither (C2 3.10).
    let bad = |c: char| c.is_control() || c.is_whitespace();
    if path.is_some_and(|path| !path.starts_with('/') || path.contains(bad)) {
        return Err(usage());
    }
    health::ask((address, port).into(), path)
}

/// Reads the log of an app, as the app's user: the helper starts this and gives the question (C6 7.1).
fn read_log(form: &str, home: &str, containers: &[&str]) -> Result<(), String> {
    let mut question = Vec::new();
    io::stdin()
        .take(8192)
        .read_to_end(&mut question)
        .map_err(|e| e.to_string())?;
    let uid = sw_files::Owner::current().uid;
    let places = logs::Places {
        home: PathBuf::from(home),
        runtime: PathBuf::from(format!("/run/user/{uid}")),
    };
    let form = form.parse().map_err(|_| USAGE.to_owned())?;
    out(&logs::answer(
        &question,
        &places,
        form,
        containers,
        logs::READING,
    )?)
}

/// Keeps the last lines of a container that did not get healthy, as the app's user (C2 3.9). `from` is in thousandths of
/// a second since 1970.
fn keep_log(home: &str, container: &str, which: &str, from: &str) -> Result<(), String> {
    let usage = || USAGE.to_owned();
    let from: u64 = from.parse().map_err(|_| usage())?;
    let from = (from / 1000, u16::try_from(from % 1000).unwrap_or(0));
    let check = match which {
        "check" => true,
        "own" => false,
        _ => return Err(usage()),
    };
    logs::keep(Path::new(home), container, check, from, logs::READING)
}

/// Starts Podman for an app whose page opens in the home network, with the address that the server has there now
/// (C9 9.4). Without one the app starts all the same, and opens on the server only.
fn open(port: &str, inner: &str, card: &str, podman: &[&str]) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let usage = |_| USAGE.to_owned();
    let port: u16 = port.parse().map_err(usage)?;
    let inner: u16 = inner.parse().map_err(usage)?;
    let (program, words) = podman.split_first().ok_or(USAGE)?;
    let card = (card != "-").then_some(card);
    let publish = home::publish(&home::Here { card }, port, inner)
        .inspect_err(|why| say(&format!("the page opens on this server only: {why}")));
    let words = home::words(words, publish.ok());
    // It comes back only when there is no such program.
    let error = std::process::Command::new(program).args(words).exec();
    Err(format!("{program}: {error}"))
}

fn run(args: &[String]) -> Result<(), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["serve"] => serve(),
        ["check"] => install::check(),
        ["health", port, uid, check, seconds] => healthy(port, uid, check, seconds),
        // As the app's user, in the network of its app.
        ["ask", address, port] => ask_container(address, port, None),
        ["ask", address, port, path] => ask_container(address, port, Some(path)),
        ["read-log", form, home, containers @ ..] => read_log(form, home, containers),
        ["keep-log", home, container, which, from] => keep_log(home, container, which, from),
        // As the app's user, from the unit of an app.
        ["fresh", runtime] => {
            let uid = sw_files::Owner::current().uid;
            if fresh::clear(Path::new(runtime), Path::new("/proc"), uid)
                .map_err(|e| format!("clearing what Podman kept: {e}"))?
            {
                say("everything of this app was killed: Podman begins anew");
            }
            Ok(())
        }
        ["open", port, inner, card, podman @ ..] => open(port, inner, card, podman),
        // By systemd, when the server starts.
        ["filter"] => filter(),
        ["install", folder] => install::install(Path::new(folder)),
        ["version"] => {
            out(format!("starwalk-node-priv {}\n", env!("CARGO_PKG_VERSION")).as_bytes())
        }
        ["enrol-begin", node] | ["enrol-begin", node, "--replace"] => {
            let call = Hcall {
                node: Some((*node).to_owned()),
                replace: (words.len() == 3).then_some(true),
                ..Hcall::default()
            };
            print_rest(&ask(Verb::EnrolBegin, &call, Vec::new())?)
        }
        ["enrol-finish"] => {
            // The list of parts is a request frame (C10 4.2) on standard input.
            let mut bytes = Vec::new();
            io::stdin()
                .take(1 << 20)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            let request = sw_frame::parse(&bytes, &sw_frame::v2::ROOT_DOOR)
                .map_err(|e| format!("standard input is not an enrol-finish request: {e}"))?;
            if request.ftype != Verb::EnrolFinish.type_byte() {
                return Err("standard input is not an enrol-finish request".to_owned());
            }
            client::finish(&root_socket(), &request)
        }
        ["key"] => print_rest(&ask(Verb::Key, &Hcall::default(), Vec::new())?),
        ["reload"] => reloaded(&ask(Verb::Reload, &Hcall::default(), Vec::new())?),
        ["install-bundle", policy, signatures @ ..] if (1..=3).contains(&signatures.len()) => {
            let read = |path: &str| std::fs::read(path).map_err(|e| format!("{path}: {e}"));
            let mut parts = vec![read(policy)?];
            for signature in signatures {
                parts.push(read(signature)?);
            }
            print_rest(&ask(Verb::InstallBundle, &Hcall::default(), parts)?)
        }
        _ => Err(USAGE.to_owned()),
    }
}

#[cfg(target_os = "linux")]
fn serve() -> Result<(), String> {
    linux::serve()
}

#[cfg(target_os = "linux")]
fn filter() -> Result<(), String> {
    linux::filter()
}

#[cfg(not(target_os = "linux"))]
fn filter() -> Result<(), String> {
    serve()
}

#[cfg(not(target_os = "linux"))]
fn serve() -> Result<(), String> {
    Err("the helper runs on Linux only".to_owned())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::Duration;

    use listenfd::ListenFd;
    use starwalk_node_priv::apps::{Apps, Folders};
    use starwalk_node_priv::commands::Programs;
    use starwalk_node_priv::filter;
    use starwalk_node_priv::layout::{Layout, Owner};
    use starwalk_node_priv::server::{self, Options};
    use starwalk_node_priv::system::Linux;
    use starwalk_node_priv::versions::Door;

    use super::say;

    /// Between two tries to load the filter when the server starts.
    const AGAIN: Duration = Duration::from_secs(2);

    /// The agent's user, from the local user list, where the installer makes it.
    fn agent() -> Result<Owner, String> {
        let users = std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
        users
            .lines()
            .find_map(|line| {
                let mut fields = line.split(':');
                if fields.next() != Some("swn-agent") {
                    return None;
                }
                let uid = fields.nth(1)?.parse().ok()?;
                let gid = fields.next()?.parse().ok()?;
                Some(Owner { uid, gid })
            })
            .ok_or_else(|| "there is no user swn-agent".to_owned())
    }

    /// The sockets that systemd handed over, told apart by their paths.
    fn sockets() -> Result<(UnixListener, UnixListener), String> {
        let mut given = ListenFd::from_env();
        let (mut agent, mut root) = (None, None);
        for index in 0..given.len() {
            let listener = given
                .take_unix_listener(index)
                .map_err(|e| e.to_string())?
                .ok_or("a socket is missing")?;
            let address = listener.local_addr().map_err(|e| e.to_string())?;
            let name = address
                .as_pathname()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            match name {
                "priv.sock" => agent = Some(listener),
                "root.sock" => root = Some(listener),
                _ => return Err(format!("an unknown socket: {name}")),
            }
        }
        match (agent, root) {
            (Some(agent), Some(root)) => Ok((agent, root)),
            _ => Err("systemd must hand over priv.sock and root.sock".to_owned()),
        }
    }

    fn version() -> (u16, u16, u16) {
        let mut parts = env!("CARGO_PKG_VERSION")
            .split('.')
            .map(|p| p.parse().unwrap_or(0));
        (
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        )
    }

    /// It ends when the rule is loaded, and tries again until then: the apps wait for it.
    pub(super) fn filter() -> Result<(), String> {
        let mut told = String::new();
        let units = Folders::system().units;
        loop {
            let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| e.to_string());
            let loaded = agent().and_then(|agent| {
                filter::at_start(&Layout::system(agent), &units, &passwd?, &Programs, say)
            });
            let Err(why) = loaded else {
                return Ok(());
            };
            if why != told {
                say(&format!("no app starts before this is mended: {why}"));
                told = why;
            }
            thread::sleep(AGAIN);
        }
    }

    pub(super) fn serve() -> Result<(), String> {
        let layout = Layout::system(agent()?);
        let (agent, root) = sockets()?;
        let folders = Folders::system();
        let units = folders.units.clone();
        let apps = Apps::new(Programs, folders, layout.root, say);
        let lookup = Door {
            path: layout.run_dir.join("lookup.sock"),
            log: say,
        };
        let options = Options {
            layout,
            units,
            system: Arc::new(Linux::new()),
            runs: Arc::new(apps),
            registry: Arc::new(lookup),
            version: version(),
            log: say,
            timing: server::Timing::default(),
        };
        // Registered before anything is served, so that a stop is never lost.
        let stop = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone())
            .map_err(|e| format!("cannot catch SIGTERM: {e}"))?;
        let handle = server::serve(options, agent, root).map_err(|e| e.to_string())?;
        say("serving");
        handle.serve_until(&stop);
        say("stopped");
        Ok(())
    }
}

/// `check` and `install` (C9 9), on Linux.
mod install {
    #[cfg(target_os = "linux")]
    pub(super) fn check() -> Result<(), String> {
        use starwalk_node_priv::install::{hint, look, missing, missing_for_apps};
        let host = look();
        let mut lacking = missing(&host);
        lacking.extend(missing_for_apps(&host));
        if let Some(hint) = hint(&host) {
            super::say(hint);
        }
        if lacking.is_empty() {
            super::out(b"this host can be a node\n")
        } else {
            Err(format!("it lacks:\n  {}", lacking.join("\n  ")))
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn install(folder: &std::path::Path) -> Result<(), String> {
        starwalk_node_priv::install::install(folder, super::say)
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn check() -> Result<(), String> {
        Err("a node runs on Linux".to_owned())
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn install(_folder: &std::path::Path) -> Result<(), String> {
        check()
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args();
    let name = args.next().unwrap_or_default();
    let args: Vec<String> = args.collect();
    let done = match Path::new(&name).file_name() {
        Some(name) if name == "swn" => swn(&args),
        _ => run(&args),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            say(&why);
            ExitCode::from(if why == USAGE || why == swn::USAGE {
                64
            } else {
                1
            })
        }
    }
}
