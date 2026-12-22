//! `sw`.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use lexopt::prelude::*;
use sw_cli::Fail;
use sw_cli::commands::{self, Cx, LoginArgs, system_now};
use sw_cli::folder::{self, Folder};
use sw_cli::node::{self, AddArgs};
use sw_cli::tty::{Terminal, Tty as _};

const USAGE: &str = "usage: sw <command>
  login [--horizon HOST[:PORT]] [--package FILE] [--key FILE]   sign in with your security key
  logout                                                        forget the unlocked key
  proposals                                                     what waits for signatures
  approve <reference> [--key FILE]                              sign a proposal with your key
  node add USER@HOST --name NAME [--release FOLDER]             add a server over your own ssh
           [--host-key-fp FP] [--replace] [--key FILE] [--owner-key FILE]
  node pin NAME                                                 pin a server that another Admin added
  node revoke NAME                                              cut a server off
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
    // `node` has commands of its own.
    let word = if word == "node" {
        match parser.next().map_err(wrong)? {
            Some(Value(sub)) => format!("node {}", sub.string().map_err(wrong)?),
            _ => return Err(usage()),
        }
    } else {
        word
    };
    let mut add = AddArgs::default();
    let mut login = LoginArgs::default();
    let mut reference: Option<String> = None;
    while let Some(arg) = parser.next().map_err(wrong)? {
        match (word.as_str(), arg) {
            ("login", Long("horizon")) => {
                login.horizon = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            ("login", Long("package")) => {
                login.package = Some(PathBuf::from(parser.value().map_err(wrong)?))
            }
            ("login" | "approve", Long("key")) => {
                login.key = Some(parser.value().map_err(wrong)?.string().map_err(wrong)?)
            }
            ("approve" | "node pin" | "node revoke", Value(given)) if reference.is_none() => {
                reference = Some(given.string().map_err(wrong)?)
            }
            ("node add", Value(given)) if add.destination.is_empty() => {
                add.destination = given.string().map_err(wrong)?
            }
            ("node add", Long("name")) if add.node.is_empty() => {
                add.node = parser.value().map_err(wrong)?.string().map_err(wrong)?
            }
            ("node add", Long("release")) => {
                add.release = Some(PathBuf::from(parser.value().map_err(wrong)?))
            }
            ("node add", Long("host-key-fp")) => {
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
        ("node add", None) if !add.destination.is_empty() && !add.node.is_empty() => {
            Command::NodeAdd(Box::new(add))
        }
        ("node pin", Some(node)) => Command::NodePin(node),
        ("node revoke", Some(node)) => Command::NodeRevoke(node),
        ("version", None) => Command::Version,
        _ => return Err(usage()),
    })
}

enum Command {
    Login(LoginArgs),
    Logout,
    Proposals,
    Approve(String, Option<String>),
    NodeAdd(Box<AddArgs>),
    NodePin(String),
    NodeRevoke(String),
    Version,
}

fn run() -> Result<(), Fail> {
    let command = parse(std::env::args_os().skip(1).collect())?;
    if matches!(command, Command::Version) {
        let _ = writeln!(std::io::stdout(), "sw {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let mut terminal = Terminal;
    let mut cx = Cx {
        folder: Folder::open(folder::locate()?)?,
        tty: &mut terminal,
        now: system_now,
        keygen: None,
    };
    match command {
        Command::Login(args) => commands::login(&mut cx, &args).map(|_| ()),
        Command::Logout => commands::logout(&mut cx),
        Command::Proposals => commands::proposals(&mut cx),
        Command::Approve(reference, key) => commands::approve(&mut cx, &reference, key),
        Command::NodeAdd(args) => node::add(&mut cx, &args),
        Command::NodePin(name) => node::pin(&mut cx, &name),
        Command::NodeRevoke(name) => node::revoke(&mut cx, &name),
        Command::Version => Ok(()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            Terminal.say(&why.to_string());
            ExitCode::from(why.code())
        }
    }
}
