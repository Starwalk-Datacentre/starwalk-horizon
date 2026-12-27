//! `swn`, root's command on a server (contract C10 4.6): it asks the helper on the root socket, and says in words what
//! happened. It works without Horizon and on a locked server. It writes no file itself.

use std::io::{self, Write};
use std::path::Path;

use sw_docs::policy::Star;
use sw_docs::v2::Action;
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Environment, Policy, Rights, Set};
use sw_docs::v2::receipt::Receipt;
use sw_policy::files::Form;
use sw_policy::v2::rules::{Allowed, Change, No, Switch};

use crate::client;

/// What `swn` takes.
pub const USAGE: &str = "usage: sudo swn apps
       sudo swn start | stop | restart <app>
       sudo swn lock | unlock
       sudo swn export <app>
       swn rules show
       sudo swn rules set <environment> normal | careful | strict
       sudo swn rules allow | deny <environment> <word>
       sudo swn rules lend <environment> <folder>
       sudo swn rules registry <name>
       sudo swn rules log <MB>
       sudo swn rules docker <environment> | none
       sudo swn rules server-docker | server-network  on | off

<word> is a click: backup, restart, start, stop, undo, update
or an access: all-rights, containers, device, docker, home, open, server-docker, server-network, vpn";

/// Where the helper and its rules are.
#[derive(Clone, Copy, Debug)]
pub struct Server<'a> {
    /// The policy file.
    pub policy: &'a Path,
    /// The root socket.
    pub socket: &'a Path,
}

/// Asks root a question. Only a plain yes is one.
pub type Confirm<'a> = &'a mut dyn FnMut(&str) -> io::Result<bool>;

/// Carries out one command and writes what happened to `out`.
///
/// # Errors
/// [`USAGE`] for words that it does not know, or what went wrong, in words.
pub fn run(
    words: &[&str],
    server: &Server<'_>,
    confirm: Confirm<'_>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let text = match words {
        ["apps"] => list(server, Verb::Apps, None)?,
        ["export", app] => list(server, Verb::Export, Some(app))?,
        ["start", app] => act(server, Action::Start, app)?,
        ["stop", app] => act(server, Action::Stop, app)?,
        ["restart", app] => act(server, Action::Restart, app)?,
        ["lock"] => lock(server, Action::Lock)?,
        ["unlock"] => lock(server, Action::Unlock)?,
        ["rules", "show"] => show(&read(server)?),
        ["rules", change @ ..] => rules(server, &change.join(" "), confirm)?,
        _ => return Err(USAGE.to_owned()),
    };
    out.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

/// Why the helper did not answer, for the codes and failures that every command has.
fn trouble(why: &str) -> String {
    match why {
        "busy" => "The helper is busy. Try again in a moment.".to_owned(),
        "not_enrolled" => "This server is not enrolled yet.".to_owned(),
        "internal" => {
            "That did not work. To see why: sudo journalctl -u starwalk-node-priv".to_owned()
        }
        client::NOT_ROOT => why.to_owned(),
        _ => format!("That did not work: {why}"),
    }
}

fn ask(server: &Server<'_>, verb: Verb, call: &Hcall) -> Result<Vec<Vec<u8>>, String> {
    client::call(server.socket, verb, call, Vec::new())
}

fn list(server: &Server<'_>, verb: Verb, app: Option<&str>) -> Result<String, String> {
    let call = Hcall {
        target: app.map_or(Target::Server, |app| Target::App(app.to_owned())),
        ..Hcall::default()
    };
    let parts = ask(server, verb, &call).map_err(|why| no_app(&why, app))?;
    let text = parts.into_iter().nth(1).unwrap_or_default();
    String::from_utf8(text).map_err(|_| "The helper's answer is not text.".to_owned())
}

fn no_app(why: &str, app: Option<&str>) -> String {
    let app = app.unwrap_or_default();
    match why {
        "unknown_app" => {
            format!(
                "There is no app {app} on this server, or it never ran. To see them: sudo swn apps"
            )
        }
        // The name does not have the form of one, so the call was never sent.
        "bad_format" => format!("{app} is not the name of an app. To see them: sudo swn apps"),
        _ => trouble(why),
    }
}

/// Starts, stops or restarts an app, and waits until that has ended.
fn act(server: &Server<'_>, verb: Action, app: &str) -> Result<String, String> {
    let call = Hcall {
        verb: Some(verb),
        target: Target::App(app.to_owned()),
        ..Hcall::default()
    };
    let parts = ask(server, Verb::Act, &call).map_err(|why| match (why.as_str(), verb) {
        ("nothing_to_do", Action::Start) => format!("{app} runs already."),
        ("nothing_to_do", Action::Stop) => format!("{app} is stopped already."),
        ("nothing_to_do", _) => format!("{app} is stopped. To start it: sudo swn start {app}"),
        ("busy", _) => {
            format!("Something else is being done with {app}. Try again when it is over.")
        }
        ("policy_denied", _) => {
            format!("The file of {app} on this server is damaged. It can only be stopped.")
        }
        _ => no_app(&why, Some(app)),
    })?;
    let receipt = parts.get(1).and_then(|bytes| Receipt::parse(bytes).ok());
    let receipt = receipt.ok_or("The helper's answer is not a receipt.")?;
    if receipt.result != "applied" {
        return Err(format!(
            "{app}: {} did not work ({}). To see why: sudo journalctl -u starwalk-node-priv",
            verb.as_str(),
            receipt.code
        ));
    }
    Ok(match verb {
        Action::Stop => {
            format!("{app} is stopped. It stays stopped when the server starts again.\n")
        }
        Action::Start => format!("{app} runs.\n"),
        _ => format!("{app} was restarted and runs.\n"),
    })
}

fn lock(server: &Server<'_>, verb: Action) -> Result<String, String> {
    let call = Hcall {
        verb: Some(verb),
        target: Target::Server,
        ..Hcall::default()
    };
    let locks = verb == Action::Lock;
    ask(server, Verb::Act, &call).map_err(|why| match (why.as_str(), locks) {
        ("nothing_to_do", true) => "This server is locked already.".to_owned(),
        ("nothing_to_do", false) => "This server is not locked.".to_owned(),
        _ => trouble(&why),
    })?;
    Ok(if locks {
        "This server is locked. It takes no click from Horizon, and its apps keep running. To end it: sudo swn unlock\n"
    } else {
        "This server is not locked any more. It takes clicks from Horizon again.\n"
    }
    .to_owned())
}

/// The rules in the file. A file that cannot be used is not shown as if it held.
fn read(server: &Server<'_>) -> Result<Policy, String> {
    let bytes = sw_files::read(server.policy, Policy::MAX_BYTES)
        .map_err(|e| format!("{}: {e}", server.policy.display()))?
        .ok_or("This server has no rules yet: it is not enrolled.")?;
    Policy::read(&bytes).map_err(|_| {
        format!(
            "The rules in {} cannot be used, and nothing was changed. To see which line is wrong: sudo /usr/lib/starwalk-node/starwalk-node-priv reload",
            server.policy.display()
        )
    })
}

/// A folder that is lent counts with every link followed (C3 6.1), so the rules name the real one.
fn real_folder(folder: &str) -> Result<(), String> {
    let real = std::fs::canonicalize(folder).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => format!("There is no folder {folder} on this server."),
        _ => format!("{folder}: {e}"),
    })?;
    if !real.is_dir() {
        return Err(format!("{folder} is not a folder."));
    }
    if real != Path::new(folder) {
        return Err(format!(
            "{folder} leads to {}. Lend that one.",
            real.display()
        ));
    }
    Ok(())
}

fn rules(server: &Server<'_>, rule: &str, confirm: Confirm<'_>) -> Result<String, String> {
    let change = Change::parse(rule).ok_or(USAGE)?;
    let before = read(server)?;
    // The same steps as the helper's, first here, where the reason can be said in words. The helper takes them again.
    let after = change
        .apply(&before)
        .map_err(|no| refused(no, &change, &before))?;
    if let Change::Lend(_, folder) = &change {
        real_folder(folder)?;
    }
    if let Some(question) = question(&change)
        && !confirm(question).map_err(|e| e.to_string())?
    {
        return Err("Nothing was changed.".to_owned());
    }
    let call = Hcall {
        rule: Some(rule.to_owned()),
        ..Hcall::default()
    };
    ask(server, Verb::Rules, &call).map_err(|why| match why.as_str() {
        "bad_format" | "nothing_to_do" | "not_enough_signers" => {
            "The rules changed just now. Look at them, and run it again if it is still needed: swn rules show".to_owned()
        }
        _ => trouble(&why),
    })?;
    Ok(format!(
        "{}\nRules version {}.\n",
        done(&change, &before),
        after.policy_version
    ))
}

fn refused(no: No, change: &Change, policy: &Policy) -> String {
    match (no, change) {
        (No::Nothing, _) => "It is so already. Nothing was changed.".to_owned(),
        (No::NoEnvironment, _) => {
            let names: Vec<&str> = policy.environments.iter().map(|e| e.name.as_str()).collect();
            format!("This server has no such environment. It has: {}", or_none(&names))
        }
        (No::TooFewPeople, _) => "Strict wants two people who may sign a deploy, and this server has fewer. Else nobody could deploy. Add a person to the rules first.".to_owned(),
        (No::Breaks(_), Change::Allow(environment, Allowed::Access(access)))
            if [Switch::ServerDocker, Switch::ServerNetwork].iter().any(|s| s.access() == *access) =>
        {
            let word = access.as_str();
            format!("This gives away the server, so it needs root's switch first: sudo swn rules {word} on\nThen: sudo swn rules allow {environment} {word}")
        }
        (No::Breaks(_), Change::Lend(_, folder)) => {
            format!("{folder} is never lent: whoever may write there could take over this server.")
        }
        (No::Breaks(rule), _) => format!("The rules cannot take that: {rule}."),
    }
}

/// Root's two switches give the server away, so each asks (C10 4.6). Going off asks nothing.
fn question(change: &Change) -> Option<&'static str> {
    match change {
        Change::Switch(Switch::ServerDocker, true) => Some(
            "An app that may use this server's own Docker can do everything on this server: read and change every file, and every other app.\nWhoever may sign for such an app could then do that too. Turn the switch on? Type yes: ",
        ),
        Change::Switch(Switch::ServerNetwork, true) => Some(
            "An app on this server's own network reaches everything that listens only on this server, StarWalk's other apps too, and can take any port.\nTurn the switch on? Type yes: ",
        ),
        _ => None,
    }
}

fn done(change: &Change, before: &Policy) -> String {
    match change {
        Change::Set(environment, set) => format!("{environment} has the set {} now.", name(*set)),
        Change::Allow(environment, allowed) => match allowed {
            Allowed::Click(click) => format!(
                "In {environment}, a click may do this now: {}.",
                click.as_str()
            ),
            Allowed::Access(access) => {
                format!(
                    "In {environment}, a person may allow this now: {}.",
                    access.as_str()
                )
            }
        },
        Change::Deny(environment, allowed) => match allowed {
            Allowed::Click(click) => {
                format!(
                    "In {environment}, {} takes a security key now.",
                    click.as_str()
                )
            }
            Allowed::Access(access) => format!(
                "In {environment}, nobody may allow {} any more. Apps that have it keep it until their next change.",
                access.as_str()
            ),
        },
        Change::Lend(environment, folder) => {
            format!("In {environment}, {folder} and all inside may be lent to apps now.")
        }
        Change::Registry(registry) => format!("Images may come from {registry} now."),
        Change::Log(megabytes) => format!(
            "This server keeps {megabytes} MB of the log of each container now, from its next start."
        ),
        Change::Docker(None) => "Horizon does not show what runs in Docker any more.".to_owned(),
        Change::Docker(Some(environment)) => format!(
            "What runs in Docker is shown in Horizon, with the rules of {environment}. This version does not show it yet."
        ),
        Change::Switch(switch, true) => {
            let word = switch.access().as_str();
            format!(
                "The switch is on. No environment has it yet. To allow it in one: sudo swn rules allow <environment> {word}"
            )
        }
        Change::Switch(switch, false) => {
            let access = switch.access();
            let had = before
                .environments
                .iter()
                .any(|e| e.accesses.contains(&access));
            format!(
                "The switch is off.{}",
                if had {
                    " No environment allows it any more."
                } else {
                    ""
                }
            )
        }
    }
}

const fn name(set: Set) -> &'static str {
    match set {
        Set::Normal => "Normal",
        Set::Careful => "Careful",
        Set::Strict => "Strict",
    }
}

fn or_none(words: &[&str]) -> String {
    if words.is_empty() {
        "none".to_owned()
    } else {
        words.join(", ")
    }
}

fn star(star: &Star, all: &str) -> String {
    match star {
        Star::All => all.to_owned(),
        Star::Only(names) => names.join(", "),
    }
}

const fn on(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// `swn rules show`: the rules in words.
fn show(policy: &Policy) -> String {
    let mut lines = vec![format!(
        "Rules version {}, for {}",
        policy.policy_version,
        star(&policy.applies_to, "every server")
    )];
    for environment in &policy.environments {
        lines.push(String::new());
        lines.extend(environment_lines(environment));
    }
    lines.extend([String::new(), "People who may sign".to_owned()]);
    if policy.signers.is_empty() {
        lines.push("  nobody".to_owned());
    }
    for signer in &policy.signers {
        lines.push(format!(
            "  {:<20}  {} for {}, {} {}",
            signer.person,
            star(&signer.actions, "everything"),
            star(&signer.apps, "every app"),
            signer.keys.len(),
            if signer.keys.len() == 1 {
                "key"
            } else {
                "keys"
            }
        ));
    }
    let limit = |number: Option<u32>, unit: &str| {
        number.map_or_else(|| "no limit".to_owned(), |n| format!("{n}{unit}"))
    };
    let registries: Vec<&str> = policy.registries.iter().map(String::as_str).collect();
    let docker = policy.docker.as_ref();
    lines.extend([String::new(), "This server".to_owned()]);
    for (what, how) in [
        ("Images from", or_none(&registries)),
        ("Memory of one app", limit(policy.memory_mb_per_app, " MB")),
        (
            "CPU of one app",
            limit(policy.cpu_millis_per_app, " thousandths of a CPU"),
        ),
        (
            "Apps",
            format!("{} at most", policy.apps_max.unwrap_or(500)),
        ),
        (
            "Log of a container",
            format!("{} MB", policy.log_mb.unwrap_or(10)),
        ),
        (
            "Docker in Horizon",
            docker.map_or_else(
                || "not shown".to_owned(),
                |e| format!("shown, with the rules of {e}"),
            ),
        ),
        ("Server's Docker", on(policy.power_server_docker).to_owned()),
        (
            "Server's network",
            on(policy.power_server_network).to_owned(),
        ),
        ("Software keys", on(policy.power_software_keys).to_owned()),
    ] {
        lines.push(line(what, &how));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn line(what: &str, how: &str) -> String {
    format!("  {what:<20}  {how}")
}

fn environment_lines(environment: &Environment) -> Vec<String> {
    let clicks: Vec<&str> = environment.clicks.iter().map(|c| c.as_str()).collect();
    let accesses: Vec<&str> = environment.accesses.iter().map(|a| a.as_str()).collect();
    let folders: Vec<&str> = environment.lend.iter().map(String::as_str).collect();
    let people = match environment.signers {
        1 => "1 person signs".to_owned(),
        n => format!("{n} people sign"),
    };
    let mut lines = vec![
        match environment.set() {
            Some(set) => format!("{}: {}", environment.name, name(set)),
            None => format!("{}: rules of its own", environment.name),
        },
        line(
            "A new app or change",
            &format!(
                "{people}{}",
                if environment.verify_required {
                    ", with a PIN or a fingerprint"
                } else {
                    ""
                }
            ),
        ),
        line("With a click", &or_none(&clicks)),
        line("Access", &or_none(&accesses)),
        line(
            "Rights",
            match environment.rights {
                Rights::Usual => "the usual ones",
                Rights::None => "none",
            },
        ),
        line("Folders to lend", &or_none(&folders)),
    ];
    if environment.wait_days_min > 0 {
        let days = environment.wait_days_min;
        lines.push(line("New versions", &format!("wait {days} days at least")));
    }
    if environment.memory_named {
        lines.push(line("Memory", "each app names what it needs"));
    }
    lines
}
