//! Signing in with a key (C8 4): a challenge that the person's key signs, and a token for an hour.

use sw_api::Fail;
use sw_docs::{Challenge, SessionDoc};
use sw_sig::{Namespace, Require, new_id, verify};
use sw_store::How;
use sw_text::{KeyKind, PublicKey};

use super::{Answer, from_refusal, internal, text};
use crate::door::Client;
use crate::session::sha256;
use crate::state::{App, lock};

/// A challenge is good for this long (C8 4).
const LIFE: u64 = 60;
/// A token is good for this long (C8 4).
pub(crate) const SESSION_LIFE: u64 = 3600;
/// The most challenges held at once, and for one person. Past them the oldest goes: a challenge that nobody
/// answers must not fill the memory.
const MOST: usize = 1024;
const PER_PERSON: usize = 8;

/// A challenge that was handed out and not yet answered.
#[derive(Debug)]
pub(crate) struct Issued {
    nonce: String,
    person: String,
    certificate: [u8; 32],
    time: u64,
    bytes: Vec<u8>,
}

/// The keys that a person registered, as keys. A line that no longer reads is passed over.
pub(super) fn registered(app: &App, person: &str) -> Result<Vec<PublicKey>, Fail> {
    let lines = app.people().person_keys(person);
    let lines = lines.map_err(|why| internal(app, &why))?;
    Ok(lines
        .iter()
        .filter_map(|line| PublicKey::parse(line).ok())
        .collect())
}

/// The keys that signing in takes: a security key always, and a software key only where Horizon's switch is on.
fn trusted(app: &App, person: &str) -> Result<Vec<PublicKey>, Fail> {
    Ok(registered(app, person)?
        .into_iter()
        .filter(|key| key.kind() == KeyKind::Hardware || app.config.software_keys)
        .collect())
}

/// `POST /api/v1/login`: the challenge of this connection's person and certificate.
pub(super) fn challenge(app: &App, client: &Client) -> Answer {
    if trusted(app, &client.person)?.is_empty() {
        return Err(Fail::Forbidden);
    }
    let now = app.now();
    let nonce = new_id().map_err(from_refusal)?;
    let bytes = Challenge {
        person: client.person.clone(),
        nonce: nonce.clone(),
        time: now,
        cert: client.digest,
    }
    .to_bytes()
    .map_err(from_refusal)?;
    let mut issued = lock(&app.challenges);
    issued.retain(|held| now.saturating_sub(held.time) < LIFE);
    let mine = issued
        .iter()
        .filter(|held| held.person == client.person)
        .count();
    if mine >= PER_PERSON
        && let Some(oldest) = issued.iter().position(|held| held.person == client.person)
    {
        issued.remove(oldest);
    }
    if issued.len() >= MOST {
        issued.remove(0);
    }
    issued.push(Issued {
        nonce,
        person: client.person.clone(),
        certificate: client.digest,
        time: now,
        bytes: bytes.clone(),
    });
    Ok(text(bytes))
}

/// `POST /api/v1/login/answer`: the challenge and the signature of a key of this person.
pub(super) fn answer(app: &App, client: &Client, body: &[u8]) -> Answer {
    let now = app.now();
    let parts = sw_api::parts::parse(body)?;
    let [signed, signature] = parts.as_slice() else {
        return Err(Fail::BadFormat);
    };
    let given = Challenge::parse(signed).map_err(from_refusal)?;
    // A challenge is answered once, right or wrong, and then it is gone.
    let taken = {
        let mut issued = lock(&app.challenges);
        let at = issued.iter().position(|held| held.nonce == given.nonce);
        at.map(|at| issued.remove(at))
    };
    let held = taken.ok_or(Fail::Unauthorized)?;
    let fresh = now.saturating_sub(held.time) < LIFE;
    if !fresh
        || held.bytes != *signed
        || held.person != client.person
        || held.certificate != client.digest
    {
        return Err(Fail::Unauthorized);
    }
    let keys = trusted(app, &client.person)?;
    let blobs: Vec<&[u8]> = keys.iter().map(PublicKey::blob).collect();
    let verified = verify(signature, signed, Namespace::Request, &blobs, Require::Any);
    // A security key must have been touched (C8 4).
    let touched = verified
        .as_ref()
        .is_ok_and(|v| v.kind != KeyKind::Hardware || v.user_present());
    if !touched {
        // The audit log lists it. The challenge was this person's own, so a stranger cannot fill the log.
        let noted = app
            .people()
            .refused_key(&client.person, &client.serial, now);
        noted.map_err(|why| internal(app, &why))?;
        (app.log)(&format!("{} was refused a sign in with sw", client.person));
        return Err(verified.err().map_or(Fail::Unauthorized, from_refusal));
    }
    let token = new_id().map_err(from_refusal)?;
    let expires = now.saturating_add(SESSION_LIFE);
    let opened = app.people().open_api_session(
        &sha256(token.as_bytes()),
        &client.person,
        &client.digest,
        now,
        expires,
    );
    opened.map_err(|why| internal(app, &why))?;
    let noted = app
        .people()
        .signed_in(&client.person, &client.serial, How::Key, now);
    noted.map_err(|why| internal(app, &why))?;
    (app.log)(&format!("{} signed in with sw", client.person));
    let session = SessionDoc {
        person: client.person.clone(),
        token,
        expires,
        about: None,
    };
    Ok(text(session.to_bytes().map_err(from_refusal)?))
}
