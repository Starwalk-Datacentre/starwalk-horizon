//! What only root on the Horizon host can do (C7 11, C9 10): a new package for a person who lost theirs, or a
//! new activation code for a password that is lost too, and cutting off a node when the web pages are not there.

use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use sw_docs::{Icall, Op, RecordState};
use sw_horizon::{issuer, registry};
use sw_store::{Change, People, PersonEvent, State};
use sw_text::Type;
use zeroize::Zeroizing;

use crate::host::Host;
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, enrol};

/// How long an activation code is good (C7 6).
const CODE_LIFE: u64 = 24 * 60 * 60;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn failed(what: &str) -> impl Fn(io::Error) -> Fail {
    let what = what.to_owned();
    move |e| Fail::Failed(format!("{what}: {e}"))
}

fn store(why: sw_store::Error) -> Fail {
    Fail::Failed(format!("the people: {why}"))
}

/// Puts the certificates of these serials on the denylist. Their records are gone already, so the web process
/// refuses them whether or not this works.
fn deny(paths: &Paths, name: &str, serials: &[String], out: &mut Report<'_>) {
    for serial in serials {
        let call = Icall {
            kind: Some("person".to_owned()),
            who: Some(name.to_owned()),
            serial: Some(serial.clone()),
            reason: Some("recovered".to_owned()),
            ..Icall::default()
        };
        if let Err(why) = issuer::call(&paths.layout.issuer_root_socket(), Op::Revoke, &call) {
            out.line(&format!(
                "Warning: the old certificate is not on the denylist yet: {why}"
            ));
        }
    }
}

/// `swh recover <person> [--reset-password]`: the package goes to a file in `folder` that only root reads.
///
/// # Errors
/// Not root, no such person, or a step that did not work.
pub fn recover(
    paths: &Paths,
    host: &dyn Host,
    name: &str,
    reset_password: bool,
    folder: &Path,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    Type::NAME
        .check(name)
        .map_err(|_| Fail::Failed("a name is lowercase letters, digits and hyphens".to_owned()))?;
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
        return Err(Fail::Failed(format!(
            "{name} was revoked and cannot come back: add them again under a new name"
        )));
    }
    let path = folder.join(format!("starwalk-access-{name}.p12"));
    if path.exists() {
        return Err(Fail::Failed(format!(
            "{} is there already: move it away first",
            path.display()
        )));
    }
    let call = Icall {
        name: Some(name.to_owned()),
        ..Icall::default()
    };
    let mut answer = issuer::call(&paths.layout.issuer_root_socket(), Op::IssuePerson, &call)
        .map_err(|e| Fail::Failed(e.to_string()))?;
    let package = Zeroizing::new(
        answer
            .rest
            .first_mut()
            .map(std::mem::take)
            .unwrap_or_default(),
    );
    let (Some(serial), Some(digest), Some(passphrase)) = (
        answer.call.serial.clone(),
        answer.call.digest,
        answer
            .call
            .passphrase
            .as_ref()
            .and_then(|p| p.expose_str())
            .map(|p| Zeroizing::new(p.to_owned())),
    ) else {
        return Err(Fail::Failed("the issuer sent no package".to_owned()));
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(failed(&path.display().to_string()))?;
    file.write_all(&package)
        .map_err(failed(&path.display().to_string()))?;
    let old: Vec<String> = people
        .serials(name)
        .map_err(store)?
        .into_iter()
        .map(|(serial, _)| serial)
        .collect();
    people
        .record(&serial, &digest, name, None, now())
        .map_err(store)?;
    for serial in &old {
        people.forget(serial).map_err(store)?;
    }
    let code = if reset_password {
        let code =
            sw_password::new_code().map_err(|_| Fail::Failed("no random bytes".to_owned()))?;
        people
            .open_code(
                name,
                &sw_password::code_digest(&code),
                now().saturating_add(CODE_LIFE),
                now(),
            )
            .map_err(store)?;
        Some(code)
    } else {
        None
    };
    // It stands in the activity too. The person has their access back whether or not that works.
    let mut note = |what| {
        let noted = people.note(&PersonEvent {
            at: now(),
            by: None,
            person: name.to_owned(),
            what,
            detail: String::new(),
        });
        if let Err(why) = noted {
            out.line(&format!("The activity does not show this: {why}"));
        }
    };
    note(Change::Replaced);
    if code.is_some() {
        note(Change::Reset);
    }
    deny(paths, name, &old, out);
    out.line(&format!("A new access package for {name}:"));
    out.line(&format!("  file        {}", path.display()));
    out.line(&format!(
        "  passphrase  {}   (shown once)",
        passphrase.as_str()
    ));
    if let Some(code) = &code {
        out.line(&format!(
            "  code        {}   (works once, for 24 hours)",
            code.as_str()
        ));
        out.line("Import the file, open Horizon, enter the code and choose a new password.");
    } else {
        out.line("Import the file and sign in with the password you have.");
    }
    out.line("The old certificate no longer works. Delete the file once it is imported.");
    Ok(())
}

/// `swh node revoke <name>`: the node's certificates go on the denylist and its record says it is cut off.
///
/// # Errors
/// Not root, no such node, or the issuer refused.
pub fn node_revoke(
    paths: &Paths,
    host: &dyn Host,
    name: &str,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    if !registry::is_name(name) {
        return Err(Fail::Failed(
            "a name is lowercase letters, digits and hyphens".to_owned(),
        ));
    }
    let record = match registry::look(&paths.layout, name) {
        registry::Lookup::Active(record) | registry::Lookup::Revoked(record) => Some(*record),
        registry::Lookup::Missing => None,
        registry::Lookup::Damaged(why) => {
            return Err(Fail::Failed(format!("the node's record: {why}")));
        }
    };
    let call = Icall {
        kind: Some("node".to_owned()),
        who: Some(name.to_owned()),
        reason: Some("revoked".to_owned()),
        ..Icall::default()
    };
    issuer::call(&paths.layout.issuer_root_socket(), Op::Revoke, &call)
        .map_err(|e| Fail::Failed(e.to_string()))?;
    if let Some(mut record) = record {
        record.state = RecordState::Revoked;
        record.changed = now();
        registry::write(&paths.layout, &record).map_err(failed("the node's record"))?;
        enrol::give_to_web(paths, host, name)?;
    }
    out.line(&format!(
        "{name} is cut off. Its session ends within a minute."
    ));
    Ok(())
}
