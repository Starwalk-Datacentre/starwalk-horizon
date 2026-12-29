//! `sw`.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use lexopt::prelude::*;
use sw_cli::Fail;
use sw_cli::app::{self, AddApp, RemoveApp};
use sw_cli::click::{self, Order};
use sw_cli::commands::{self, Cx, LoginArgs, system_now};
use sw_cli::folder::{self, Folder};
use sw_cli::journal::LogsArgs;
use sw_cli::node::{self, AddArgs};
use sw_cli::tty::{Terminal, Tty as _};
use sw_cli::update::{self, UpdateArgs};
use sw_cli::{ask, bundle, journal, window};
use sw_docs::v2::Action;

const USAGE: &str = "usage: sw <command>
  login [--horizon HOST[:PORT]] [--package FILE] [--key FILE]   sign in with your security key
  logout                                                        forget the unlocked key
  proposals                                                     what waits for signatures
  approve <reference> [--key FILE]                              sign a proposal with your key
  app add NODE IMAGE [--name NAME] [--port PORT] [--memory MB]  add an app
          [--environment NAME] [--page PORT] [--only-server] [--key FILE]
  app remove NODE/APP [--delete-data] [--key FILE]              remove an app
  node add USER@HOST --name NAME [--release FOLDER]             add a server over your own ssh
           [--host-key-fp FP] [--replace] [--key FILE] [--owner-key FILE]
  node update USER@HOST --name NAME [--release FOLDER]          put newer software on a server
           [--host-key-fp FP]
  node pin NAME                                                 pin a server that another Admin added
  node revoke NAME                                              cut a server off
  receipts NAME [--all]                                         check what a server decided
  logs NAME APP [--container NAME] [--lines N] [--since AGE]    the newest lines of an app's log
           [--before AGE] [--find TEXT] [--failed]
  start NODE/APP [--ssh USER@HOST]                              start an app
  stop NODE/APP [--ssh USER@HOST]                               stop an app, until you start it
  restart NODE/APP [--ssh USER@HOST]                            stop an app and start it again
  lock NODE [--ssh USER@HOST]                                   a server takes no click any more
  unlock NODE --ssh USER@HOST                                   and takes them again
  bundle submit POLICY SIGNATURE...                             send an owner's policy to its servers
  open LINK                                                     open a link of Horizon in StarWalk's window
  version";

fn usage() -> Fail {
    Fail::Usage(USAGE.to_owned())
}

fn parse(args: Vec<std::ffi::OsString>) -> Result<Command, Fail> {
    let mut parser = lexopt::Parser::from_args(args);
    let word = match parser.next().map_err(|e| Fail::Usage(e.to_string()))? {
        Some(Value(word)) => word.string().map_err(|e| Fail::Usage(e.to_string()))?,
        Some(Long("version")) => "version".to_owned(),
        _ => return Err(usage()),
    };
    let wrong = |e: lexopt::Error| Fail::Usage(format!("{e}\n{USAGE}"));
    // `app`, `node` and `bundle` have commands of their own.
    let word = if matches!(word.as_str(), "app" | "node" | "bundle") {
        match parser.next().map_err(wrong)? {
            Some(Value(sub)) => format!("{word} {}", sub.string().map_err(wrong)?),
            _ => return Err(usage()),
        }
    } else {
        word
    };
    let mut add = AddArgs::default();
    let mut login = LoginArgs::default();
    let mut reference: Option<String> = None;
    let mut app: Option<String> = None;
    let mut new = AddApp::default();
    let mut delete_data = false;
    let mut logs = LogsArgs::default();
    let mut over: Option<String> = None;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut all = false;
    while let Some(arg) = parser.next().map_err(wrong)? {
        match (word.as_str(), arg) {
            ("login", Long("horizon")) => {
                login.horizon = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            ("login", Long("package")) => {
                login.package = Some(PathBuf::from(parser.value().map_err(wrong)?))
            }
            ("login" | "approve" | "app add" | "app remove", Long("key")) => {
                login.key = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            (
                "approve" | "app add" | "app remove" | "node pin" | "node revoke" | "receipts"
                | "logs" | "open",
                Value(given),
            ) if reference.is_none() => reference = Some(given.string().map_err(wrong)?),
            ("start" | "stop" | "restart" | "lock" | "unlock", Value(given))
                if reference.is_none() =>
            {
                reference = Some(given.string().map_err(wrong)?)
            }
            ("start" | "stop" | "restart" | "lock" | "unlock", Long("ssh")) => {
                over = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            ("app add", Value(given)) if new.image.is_empty() => {
                new.image = given.string().map_err(wrong)?
            }
            // Somebody left the quotes out around a line of Docker.
            ("app add", Value(_)) => {
                return Err(Fail::Usage(format!(
                    "sw app add takes a server and the name of one image, such as: sw app add app-1 nginx\n{USAGE}"
                )));
            }
            ("app add", Long(which @ ("name" | "port" | "memory" | "environment" | "page"))) => {
                let which = which.to_owned();
                let text = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?);
                match which.as_str() {
                    "name" => new.name = text,
                    "port" => new.port = text,
                    "memory" => new.memory = text,
                    "environment" => new.environment = text,
                    _ => new.page = text,
                }
            }
            ("app add", Long("only-server")) => new.only_server = true,
            ("app remove", Long("delete-data")) => delete_data = true,
            ("receipts", Long("all")) => all = true,
            ("logs", Value(given)) if app.is_none() => app = Some(given.string().map_err(wrong)?),
            ("logs", Long("container")) => {
                logs.container = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            ("logs", Long("lines")) => {
                let text = parser.value().map_err(wrong)?.string().map_err(wrong)?;
                let given = text
                    .parse()
                    .ok()
                    .filter(|n| (1..=sw_api::MOST_LINES).contains(n));
                logs.lines = Some(given.ok_or_else(|| {
                    Fail::Usage(format!("--lines is 1 to 1000, not {text}.\n{USAGE}"))
                })?);
            }
            ("logs", Long(which @ ("since" | "before"))) => {
                let which = which.to_owned();
                let text = parser.value().map_err(wrong)?.string().map_err(wrong)?;
                let age = journal::age(&text).ok_or_else(|| {
                    Fail::Usage(format!(
                        "--{which} is an age such as 15m, 2h or 30d, not {text}.\n{USAGE}"
                    ))
                })?;
                if which == "since" {
                    logs.since = Some(age);
                } else {
                    logs.before = Some(age);
                }
            }
            ("logs", Long("find")) => {
                logs.find = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            ("logs", Long("failed")) => logs.failed = true,
            ("bundle submit", Value(given)) => files.push(PathBuf::from(given)),
            ("node add" | "node update", Value(given)) if add.destination.is_empty() => {
                add.destination = given.string().map_err(wrong)?
            }
            ("node add" | "node update", Long("name")) if add.node.is_empty() => {
                add.node = parser.value().map_err(wrong)?.string().map_err(wrong)?
            }
            ("node add" | "node update", Long("release")) => {
                add.release = Some(PathBuf::from(parser.value().map_err(wrong)?))
            }
            ("node add" | "node update", Long("host-key-fp")) => {
                add.fingerprint = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            ("node add", Long("replace")) => add.replace = true,
            ("node add", Long("key")) => {
                add.key = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            ("node add", Long("owner-key")) => {
                add.owner_key = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            _ => return Err(usage()),
        }
    }
    Ok(match (word.as_str(), reference) {
        ("login", None) => Command::Login(login),
        ("logout", None) => Command::Logout,
        ("proposals", None) => Command::Proposals,
        ("approve", Some(reference)) => Command::Approve(reference, login.key),
        ("app add", Some(node)) if !new.image.is_empty() => Command::AppAdd(Box::new(AddApp {
            node,
            key: login.key,
            ..new
        })),
        ("app remove", Some(what)) => Command::AppRemove(RemoveApp {
            delete_data,
            ..RemoveApp::new(&what, login.key)?
        }),
        ("node add", None) if !add.destination.is_empty() && !add.node.is_empty() => {
            Command::NodeAdd(Box::new(add))
        }
        ("node update", None) if !add.destination.is_empty() && !add.node.is_empty() => {
            Command::NodeUpdate(UpdateArgs {
                destination: add.destination,
                node: add.node,
                release: add.release,
                fingerprint: add.fingerprint,
                require_signature: false,
            })
        }
        ("node pin", Some(node)) => Command::NodePin(node),
        ("node revoke", Some(node)) => Command::NodeRevoke(node),
        ("receipts", Some(node)) => Command::Receipts { node, all },
        ("logs", Some(node)) => match app {
            Some(app) => Command::Logs {
                node,
                app,
                args: logs,
            },
            None => return Err(usage()),
        },
        ("start", Some(what)) => Command::Click(Order::new(Action::Start, &what)?, over),
        ("stop", Some(what)) => Command::Click(Order::new(Action::Stop, &what)?, over),
        ("restart", Some(what)) => Command::Click(Order::new(Action::Restart, &what)?, over),
        ("lock", Some(what)) => Command::Click(Order::new(Action::Lock, &what)?, over),
        ("unlock", Some(what)) => Command::Click(Order::new(Action::Unlock, &what)?, over),
        ("bundle submit", None) if files.len() >= 2 => Command::Bundle(files),
        ("open", Some(link)) => Command::Open(link),
        ("window", None) => Command::Window,
        ("version", None) => Command::Version,
        _ => return Err(usage()),
    })
}

enum Command {
    Login(LoginArgs),
    Logout,
    Proposals,
    Approve(String, Option<String>),
    AppAdd(Box<AddApp>),
    AppRemove(RemoveApp),
    NodeAdd(Box<AddArgs>),
    NodeUpdate(UpdateArgs),
    NodePin(String),
    NodeRevoke(String),
    Receipts {
        node: String,
        all: bool,
    },
    Logs {
        node: String,
        app: String,
        args: LogsArgs,
    },
    /// Through Horizon, or over SSH to this destination.
    Click(Order, Option<String>),
    /// The policy, then its signatures.
    Bundle(Vec<PathBuf>),
    /// A link, in StarWalk's window.
    Open(String),
    /// What the window starts, and nobody by hand.
    Window,
    Version,
}

/// `SW_REQUIRE_SIGNATURE=1` (C9 4).
fn require_signature() -> bool {
    std::env::var_os("SW_REQUIRE_SIGNATURE").is_some_and(|value| value == "1")
}

fn run() -> Result<(), Fail> {
    let command = parse(std::env::args_os().skip(1).collect())?;
    if matches!(command, Command::Version) {
        let _ = writeln!(std::io::stdout(), "sw {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if let Command::Open(link) = &command {
        return window::open(link);
    }
    if matches!(command, Command::Window) {
        let closed = |why| Fail::Failed(format!("Cannot talk to the window: {why}"));
        let (from, to) = window::pipe().map_err(closed)?;
        let setup = window::Setup {
            folder: Folder::open(folder::locate()?)?,
            now: system_now,
            keygen: None,
            helper: std::env::current_exe().map_err(closed)?,
        };
        return window::run(&setup, from, to);
    }
    let mut terminal = Terminal;
    let mut cx = Cx {
        folder: Folder::open(folder::locate()?)?,
        tty: &mut terminal,
        now: system_now,
        keygen: None,
    };
    match command {
        Command::Login(args) => {
            commands::login(&mut cx, &args)?;
            #[cfg(target_os = "macos")]
            window::told();
            Ok(())
        }
        Command::Logout => commands::logout(&mut cx),
        Command::Proposals => commands::proposals(&mut cx),
        Command::Approve(reference, key) => commands::approve(&mut cx, &reference, key),
        Command::AppAdd(args) => app::add(&mut cx, &args),
        Command::AppRemove(args) => app::remove(&mut cx, &args),
        Command::NodeAdd(mut args) => {
            args.require_signature = require_signature();
            node::add(&mut cx, &args)
        }
        Command::NodeUpdate(mut args) => {
            args.require_signature = require_signature();
            update::update(&mut cx, &args)
        }
        Command::NodePin(name) => node::pin(&mut cx, &name),
        Command::NodeRevoke(name) => node::revoke(&mut cx, &name),
        Command::Receipts { node, all } => {
            journal::receipts(&mut cx, &node, all, journal::NEXT_REPORT)
        }
        Command::Logs { node, app, args } => journal::logs(&mut cx, &node, &app, &args),
        Command::Click(order, None) => click::click(&mut cx, &order),
        Command::Click(order, Some(to)) => click::over_ssh(&mut cx, &order, &to),
        Command::Bundle(files) => {
            let (policy, signatures) = files.split_first().ok_or_else(usage)?;
            bundle::submit(&mut cx, policy, signatures)
        }
        // Answered above: none of these needs a terminal.
        Command::Open(_) | Command::Window | Command::Version => Ok(()),
    }
}

fn main() -> ExitCode {
    // Started by `ssh-keygen`, to ask for a PIN in the window (C8 5.2).
    if let Some(socket) = std::env::var_os(ask::SOCKET) {
        let question = std::env::args_os().nth(1).unwrap_or_default();
        return match ask::helper(&PathBuf::from(socket), &question.to_string_lossy()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            Terminal.say(&why.to_string());
            ExitCode::from(why.code())
        }
    }
}
