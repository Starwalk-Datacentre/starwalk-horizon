//! `swh software-keys` (C9 10.4): letting a person approve with a software key, for a trial, and ending that again.
//! It changes Horizon's own switch and, where Horizon runs on the same machine as its apps, the rules of that
//! machine's node. Rules that the node's helper does not take are put back.

use std::io;
use std::time::Duration;

use sw_docs::Config;
use sw_docs::config::Mode;
use sw_docs::hcall::Direction;
use sw_docs::policy::{Signer, Star};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::Policy;
use sw_sig::fingerprint;
use sw_store::{People, State};
use sw_text::{KeyKind, PublicKey, Type, Value};

use crate::enrol::{Helper, ask};
use crate::finish::config;
use crate::golive::wait_for;
use crate::host::{Host, systemctl};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, confirm, files};

const WEB: &str = "starwalk-horizon-web.service";
const UP_WITHIN: Duration = Duration::from_secs(30);
/// The largest policy the node reads (C3 3).
const POLICY_MOST: u64 = 131_072;

fn failed(what: &str) -> impl Fn(io::Error) -> Fail {
    let what = what.to_owned();
    move |e| Fail::Failed(format!("{what}: {e}"))
}

fn store(why: sw_store::Error) -> Fail {
    Fail::Failed(format!("the people: {why}"))
}

/// The key of a line as `ssh-keygen` writes it into a `.pub` file, its comment dropped.
fn key_of(line: &str) -> Result<PublicKey, Fail> {
    let mut words = line.split_whitespace();
    let key = match (words.next(), words.next()) {
        (Some(kind), Some(blob)) => PublicKey::parse(&format!("{kind} {blob}")).ok(),
        _ => None,
    }
    .ok_or_else(|| {
        Fail::Failed(
            "that is not an ssh-ed25519 public key. Give the whole line of the .pub file, in quotes"
                .to_owned(),
        )
    })?;
    if key.kind() == KeyKind::Hardware {
        return Err(Fail::Failed(
            "that is a security key, and it needs no switch. Its owner adds it on the Keys page"
                .to_owned(),
        ));
    }
    Ok(key)
}

/// The rules of this machine's node, in `single` mode: their bytes and what they say. `None` where there are none.
fn rules(paths: &Paths) -> Result<Option<(Vec<u8>, Policy)>, Fail> {
    let Some(bytes) = sw_files::read(&paths.policy, POLICY_MOST).map_err(failed("the rules"))?
    else {
        return Ok(None);
    };
    let policy = Policy::read(&bytes).map_err(|_| {
        Fail::Failed(format!(
            "{} cannot be used as it is. To see why: sudo /usr/lib/starwalk-node/starwalk-node-priv reload",
            paths.policy.display()
        ))
    })?;
    Ok(Some((bytes, policy)))
}

/// The rules with this key in them.
fn with_key(old: &Policy, person: &str, key: &PublicKey) -> Policy {
    let mut new = old.clone();
    new.power_software_keys = true;
    if !new.signers.iter().any(|s| s.keys.contains(key)) {
        if let Some(signer) = new.signers.iter_mut().find(|s| s.person == person) {
            signer.keys.push(key.clone());
        } else {
            new.signers.push(Signer {
                person: person.to_owned(),
                keys: vec![key.clone()],
                apps: Star::All,
                actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
            });
            new.signers.sort_by(|a, b| a.person.cmp(&b.person));
        }
    }
    new
}

/// The rules with no software key in them.
fn without_keys(old: &Policy) -> Policy {
    let mut new = old.clone();
    new.power_software_keys = false;
    for signer in &mut new.signers {
        signer.keys.retain(|key| key.kind() == KeyKind::Hardware);
    }
    new.signers.retain(|signer| !signer.keys.is_empty());
    new
}

/// Gives changed rules the next version. Rules that say what the old ones say keep theirs.
fn numbered(old: &Policy, mut new: Policy) -> Result<Policy, Fail> {
    if new != *old {
        new.policy_version = old
            .policy_version
            .checked_add(1)
            .ok_or_else(|| Fail::Failed("policy_version cannot go higher".to_owned()))?;
    }
    if let Some(why) = new.broken_rule() {
        return Err(Fail::Failed(format!("the rules cannot take that: {why}")));
    }
    Ok(new)
}

/// Has the node's helper look at the rules: why it does not take them, if it does not.
fn reload(paths: &Paths) -> Result<Option<String>, Fail> {
    match ask(paths, Verb::Reload, &Hcall::default(), Vec::new())? {
        Helper::Ok(parts) => parts
            .first()
            .and_then(|first| Hcall::parse(first, Verb::Reload, Direction::Answer).ok())
            .map(|call| call.invalid)
            .ok_or_else(|| Fail::Failed("the node's helper answered with no call".to_owned())),
        Helper::Refused(code) => Ok(Some(format!("the node refused: {code}"))),
    }
}

/// Writes the rules and has them taken, or puts the old ones back.
fn take(paths: &Paths, old: &[u8], new: &Policy) -> Result<(), Fail> {
    // Rules that say what the old ones say stay as they are, also in the older version of the format.
    let bytes = match Policy::read(old) {
        Ok(same) if same == *new => old.to_vec(),
        _ => new
            .to_bytes()
            .map_err(|r| Fail::Failed(format!("the rules are refused: {}", r.code())))?,
    };
    if bytes != old {
        files::write(&paths.policy, &bytes, 0o644).map_err(failed("the rules"))?;
    }
    let why = match reload(paths) {
        Ok(None) => return Ok(()),
        Ok(Some(why)) => why,
        Err(why) => why.to_string(),
    };
    files::write(&paths.policy, old, 0o644).map_err(failed("putting the old rules back"))?;
    // The old rules were in force all along, so a helper that does not answer changes nothing here.
    let _ = reload(paths);
    Err(Fail::Failed(format!(
        "the new rules of this machine were not taken, and the old ones are back: {why}"
    )))
}

/// Sets Horizon's own switch and starts the web process again, which reads it as it starts.
fn switch(paths: &Paths, host: &dyn Host, mut config: Config, on: bool) -> Result<(), Fail> {
    if config.software_keys != on {
        config.software_keys = on;
        let bytes = config
            .to_bytes()
            .map_err(|r| Fail::Failed(format!("the config is refused: {}", r.code())))?;
        files::write(&paths.layout.config, &bytes, 0o644).map_err(failed("horizon.conf"))?;
    }
    // Also when it is set already: a run before this one may have stopped here.
    systemctl(host, &["restart", WEB]).map_err(Fail::Failed)?;
    wait_for(host, &[WEB], UP_WITHIN)
}

/// Ends the sessions of `sw`, after the switch: from then on none begins with a software key.
fn signed_out(paths: &Paths) -> Result<(), Fail> {
    let database = paths.layout.app_db();
    if database.exists() {
        People::open(&database)
            .and_then(|mut people| people.end_api_sessions())
            .map_err(store)?;
    }
    Ok(())
}

/// Says which steps are done when a later one did not work.
fn after(done: &'static str) -> impl Fn(Fail) -> Fail {
    move |why| Fail::Failed(format!("{why}\n{done} Run the command again to go on."))
}

/// `swh software-keys on --person NAME --key LINE`.
///
/// # Errors
/// Not root, a person or a key that is refused, no `yes`, or a step that did not work.
pub fn on(
    paths: &Paths,
    host: &dyn Host,
    name: &str,
    line: &str,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    Type::NAME
        .check(name)
        .map_err(|_| Fail::Failed("a name is lowercase letters, digits and hyphens".to_owned()))?;
    let key = key_of(line)?;
    let config = config(paths)?;
    let database = paths.layout.app_db();
    if !database.exists() {
        return Err(Fail::Failed("Horizon has no people yet".to_owned()));
    }
    let mut people = People::open(&database).map_err(store)?;
    let person = people
        .person(name)
        .map_err(store)?
        .ok_or_else(|| Fail::Failed(format!("there is no person called {name}")))?;
    if person.state == State::Revoked {
        return Err(Fail::Failed(format!("{name} was revoked")));
    }
    let text = key.to_string();
    let holder = people
        .keys()
        .map_err(store)?
        .into_iter()
        .find(|(_, held, _)| *held == text)
        .map(|(holder, _, _)| holder);
    if let Some(holder) = holder.as_ref().filter(|holder| *holder != name) {
        return Err(Fail::Failed(format!("that key is {holder}'s already")));
    }
    // Everything that can be refused is refused before anything changes.
    let node = if config.mode == Mode::Single {
        let (old, policy) = rules(paths)?.ok_or_else(|| {
            Fail::Failed(
                "this machine is not enrolled as a server yet: sudo swh enrol-local".to_owned(),
            )
        })?;
        if policy
            .signers
            .iter()
            .any(|s| s.person != name && s.keys.contains(&key))
        {
            return Err(Fail::Failed(
                "that key is another person's in this machine's rules".to_owned(),
            ));
        }
        Some((old, numbered(&policy, with_key(&policy, name, &key))?))
    } else {
        None
    };

    let print = fingerprint(key.blob())
        .map_err(|r| Fail::Failed(format!("the key is refused: {}", r.code())))?;
    out.line(&format!("Person  {name}"));
    out.line(&format!("Key     {}", Value::Keyfp(print)));
    out.line("");
    out.line(
        "This is a software key: a file. Anything that can read that file can approve changes",
    );
    out.line("as this person, with no touch. Use it to try Horizon out, not for apps that matter.");
    confirm(host, "Let this key approve? Type yes: ")?;

    switch(paths, host, config, true)?;
    out.line("Horizon takes software keys.");
    if holder.is_none() {
        people
            .add_key(name, &text, crate::data::now())
            .map_err(store)
            .map_err(after(
                "Horizon takes software keys, and this one is not registered.",
            ))?;
    }
    out.line(&format!("The key is registered for {name}."));
    if let Some((old, new)) = node {
        take(paths, &old, &new).map_err(after(
            "Horizon takes software keys and this one is registered, but this machine does not take it.",
        ))?;
        out.line(&format!(
            "This machine took the new rules, version {}: {name} may approve with this key.",
            new.policy_version
        ));
    } else {
        out.line("");
        out.line("Each server has its own rules, and none was changed. On a server, as root, in");
        out.line(&format!("{}:", paths.policy.display()));
        out.line("  1. Set power_software_keys = yes, and policy_version one higher.");
        out.line(&format!(
            "  2. Under [signer {name}], add this as the next key:"
        ));
        out.line(&format!("     {text}"));
        out.line("  3. Run: sudo /usr/lib/starwalk-node/starwalk-node-priv reload");
    }
    out.line("To end the trial: sudo swh software-keys off");
    Ok(())
}

/// `swh software-keys off`.
///
/// # Errors
/// Not root, or a step that did not work. The other step is done all the same.
pub fn off(paths: &Paths, host: &dyn Host, out: &mut Report<'_>) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    let config = config(paths)?;
    let single = config.mode == Mode::Single;
    // The server first: it is what lets a key change anything.
    let node = if single {
        rules(paths).and_then(|found| {
            let Some((old, policy)) = found else {
                return Ok("This machine has no rules to change.".to_owned());
            };
            let new = numbered(&policy, without_keys(&policy))?;
            take(paths, &old, &new)?;
            Ok(if new.signers.is_empty() {
                format!(
                    "This machine takes no software key, rules version {}. Nobody may sign for it now: add a security key to its rules.",
                    new.policy_version
                )
            } else {
                format!(
                    "This machine takes no software key, rules version {}.",
                    new.policy_version
                )
            })
        })
    } else {
        Ok("Each server has its own rules, and none was changed. On each one, as root, set power_software_keys = no and take the software keys out.".to_owned())
    };
    let horizon = switch(paths, host, config, false).and_then(|()| signed_out(paths));
    if horizon.is_ok() {
        out.line(
            "Horizon takes no software key. Keys that people registered stay, and sign nobody in.",
        );
        out.line("Everybody who uses sw signs in again. The pages stay signed in.");
    }
    match (node, horizon) {
        (Ok(said), horizon) => {
            out.line(&said);
            horizon?;
            out.line("Apps keep running.");
            Ok(())
        }
        (Err(why), horizon) => Err(Fail::Failed(match horizon {
            Ok(()) => {
                format!("{why}\nThis machine may still take software keys. Run the command again.")
            }
            Err(other) => format!("{why}\n{other}"),
        })),
    }
}
