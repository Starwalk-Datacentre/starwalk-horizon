//! `app.db`: the people, the certificates that the issuer made for them, their passwords and activation codes,
//! their sessions and signing keys (contract C7 6, 7 and 9). A certificate is accepted only if its serial and
//! the SHA-256 of the whole of it are recorded for a person who is not revoked. Only the web process opens it,
//! and root for recovery.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};

use crate::{Error, harden, open_to_write, resolved, signed, unsigned};

/// The version of `app.db` that this program writes. It takes one from version 2 on up to it.
pub const PEOPLE_VERSION: i64 = 11;
const VERSION: i64 = PEOPLE_VERSION;
/// What version 4 adds to version 3: the sign ins, and the owner bundles that were sent (C8 5).
macro_rules! version_4 {
    () => {
        "
CREATE TABLE sign_in (
    at INTEGER NOT NULL,
    person TEXT NOT NULL,
    serial TEXT NOT NULL,
    how TEXT NOT NULL CHECK (how IN ('password', 'key')),
    ok INTEGER NOT NULL
) STRICT;
CREATE INDEX sign_in_at ON sign_in (at);
CREATE TABLE bundle (
    id TEXT PRIMARY KEY NOT NULL,
    digest BLOB NOT NULL UNIQUE,
    version INTEGER NOT NULL,
    applies_to TEXT NOT NULL,
    policy BLOB NOT NULL,
    signatures BLOB NOT NULL,
    submitter TEXT NOT NULL,
    created INTEGER NOT NULL
) STRICT;
CREATE TABLE bundle_node (
    bundle TEXT NOT NULL REFERENCES bundle (id),
    node TEXT NOT NULL,
    PRIMARY KEY (bundle, node)
) STRICT;
"
    };
}
const TO_VERSION_4: &str = version_4!();
/// What version 5 adds to version 4: how long a session lasts, when an Admin chose shorter times (C7 7.2). The database
/// itself holds no longer ones.
macro_rules! version_5 {
    () => {
        "
CREATE TABLE session_rule (
    one INTEGER PRIMARY KEY NOT NULL CHECK (one = 1),
    idle_minutes INTEGER NOT NULL CHECK (idle_minutes BETWEEN 5 AND 30),
    life_hours INTEGER NOT NULL CHECK (life_hours BETWEEN 1 AND 12)
) STRICT;
"
    };
}
const TO_VERSION_5: &str = version_5!();
/// What version 6 adds to version 5: what a person calls their signing keys, and what was changed about the people and
/// by whom.
macro_rules! version_6 {
    () => {
        "
CREATE TABLE key_name (
    key TEXT PRIMARY KEY NOT NULL REFERENCES signing_key (key) ON DELETE CASCADE,
    name TEXT NOT NULL
) STRICT;
CREATE TABLE person_event (
    at INTEGER NOT NULL,
    by TEXT,
    person TEXT NOT NULL,
    what TEXT NOT NULL,
    detail TEXT NOT NULL
) STRICT;
CREATE INDEX person_event_at ON person_event (at);
"
    };
}
const TO_VERSION_6: &str = version_6!();
/// What version 7 adds to version 6: the icons that people chose, of a server and, with a name in `app`, of an app on
/// it. An icon is a picture on the pages of Horizon and nothing else.
macro_rules! version_7 {
    () => {
        "
CREATE TABLE icon (
    node TEXT NOT NULL,
    app TEXT NOT NULL,
    library TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY (node, app)
) STRICT;
"
    };
}
const TO_VERSION_7: &str = version_7!();
/// What version 8 adds to version 7: what the session of a link is about, and whether it has sent what it sends once
/// (C8 4.1). A session that signing in gave has neither.
macro_rules! version_8 {
    () => {
        "
ALTER TABLE api_session ADD COLUMN about TEXT;
ALTER TABLE api_session ADD COLUMN used INTEGER NOT NULL DEFAULT 0;
"
    };
}
const TO_VERSION_8: &str = version_8!();
/// What version 9 adds to version 8: approvals of version 2, as `sw` sends them (C8 5). They can be about a container in
/// Docker, bring files, and come in a list. An app or an environment that is not there is an empty text. What waited
/// before is of version 1, which no server takes any more (C1 8), so it ends here.
macro_rules! version_9 {
    () => {
        "
ALTER TABLE proposal ADD COLUMN docker BLOB;
ALTER TABLE proposal ADD COLUMN list BLOB;
CREATE INDEX proposal_list_of ON proposal (list);
ALTER TABLE proposal_signature ADD COLUMN over_list INTEGER NOT NULL DEFAULT 0;
CREATE TABLE proposal_files (
    proposal TEXT PRIMARY KEY NOT NULL REFERENCES proposal (id),
    files BLOB NOT NULL
) STRICT;
CREATE TABLE proposal_list (
    digest BLOB PRIMARY KEY NOT NULL,
    list BLOB NOT NULL
) STRICT;
CREATE TABLE draft (
    node TEXT NOT NULL,
    app TEXT NOT NULL,
    draft TEXT NOT NULL,
    person TEXT NOT NULL,
    changed INTEGER NOT NULL,
    PRIMARY KEY (node, app)
) STRICT;
UPDATE proposal SET expires = created WHERE expires > created;
"
    };
}
const TO_VERSION_9: &str = version_9!();
/// What version 10 adds to version 9: when a server's report last named an approval, because one that is in force or
/// beside a copy is kept (C8 5).
macro_rules! version_10 {
    () => {
        "
ALTER TABLE proposal ADD COLUMN named INTEGER;
CREATE INDEX proposal_digest ON proposal (digest);
"
    };
}
const TO_VERSION_10: &str = version_10!();
/// What version 11 adds to version 10: what a person chose for an app on a page, until an approval carries it out
/// (C8 5). It is about the person, the server and the app, and only that person ever gets it.
macro_rules! version_11 {
    () => {
        "
CREATE TABLE changes (
    person TEXT NOT NULL,
    node TEXT NOT NULL,
    app TEXT NOT NULL,
    list BLOB NOT NULL,
    digest BLOB NOT NULL,
    changed INTEGER NOT NULL,
    PRIMARY KEY (person, node, app)
) STRICT;
"
    };
}
const TO_VERSION_11: &str = version_11!();
const SCHEMA: &str = concat!(
    "
CREATE TABLE person (
    name TEXT PRIMARY KEY NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer', 'auditor')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'revoked')),
    changed INTEGER NOT NULL,
    hash TEXT,
    code BLOB,
    code_until INTEGER NOT NULL DEFAULT 0,
    code_tries INTEGER NOT NULL DEFAULT 0,
    last_sign_in INTEGER,
    first INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE certificate (
    serial TEXT PRIMARY KEY NOT NULL,
    digest BLOB NOT NULL UNIQUE,
    person TEXT NOT NULL REFERENCES person (name),
    issued INTEGER NOT NULL,
    replaces TEXT
) STRICT;
CREATE TABLE session (
    token BLOB PRIMARY KEY NOT NULL,
    person TEXT NOT NULL REFERENCES person (name),
    serial TEXT NOT NULL,
    digest BLOB NOT NULL,
    csrf BLOB NOT NULL,
    created INTEGER NOT NULL,
    used INTEGER NOT NULL
) STRICT;
CREATE TABLE signing_key (
    key TEXT PRIMARY KEY NOT NULL,
    person TEXT NOT NULL REFERENCES person (name),
    added INTEGER NOT NULL
) STRICT;
CREATE TABLE failure (person TEXT NOT NULL, at INTEGER NOT NULL) STRICT;
CREATE TABLE api_session (
    token BLOB PRIMARY KEY NOT NULL,
    person TEXT NOT NULL REFERENCES person (name),
    digest BLOB NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL
) STRICT;
CREATE TABLE proposal (
    id TEXT PRIMARY KEY NOT NULL,
    node TEXT NOT NULL,
    app TEXT NOT NULL,
    environment TEXT NOT NULL,
    action TEXT NOT NULL,
    proposer TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    intent BLOB NOT NULL,
    digest BLOB NOT NULL,
    generation INTEGER NOT NULL,
    sent INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX proposal_app ON proposal (node, app);
CREATE TABLE proposal_signature (
    proposal TEXT NOT NULL REFERENCES proposal (id),
    key TEXT NOT NULL,
    person TEXT NOT NULL,
    signature BLOB NOT NULL,
    added INTEGER NOT NULL,
    PRIMARY KEY (proposal, key)
) STRICT;
",
    version_4!(),
    version_5!(),
    version_6!(),
    version_7!(),
    version_8!(),
    version_9!(),
    version_10!(),
    version_11!()
);

/// What version 3 adds to version 2: the tokens of `sw` and the proposals with their signatures (C8).
const TO_VERSION_3: &str = "
CREATE TABLE api_session (
    token BLOB PRIMARY KEY NOT NULL,
    person TEXT NOT NULL REFERENCES person (name),
    digest BLOB NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL
) STRICT;
CREATE TABLE proposal (
    id TEXT PRIMARY KEY NOT NULL,
    node TEXT NOT NULL,
    app TEXT NOT NULL,
    environment TEXT NOT NULL,
    action TEXT NOT NULL,
    proposer TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    intent BLOB NOT NULL,
    digest BLOB NOT NULL,
    generation INTEGER NOT NULL,
    sent INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX proposal_app ON proposal (node, app);
CREATE TABLE proposal_signature (
    proposal TEXT NOT NULL REFERENCES proposal (id),
    key TEXT NOT NULL,
    person TEXT NOT NULL,
    signature BLOB NOT NULL,
    added INTEGER NOT NULL,
    PRIMARY KEY (proposal, key)
) STRICT;
";

/// The icon that somebody chose for an app, or for a server when `app` is empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChosenIcon {
    pub node: String,
    pub app: String,
    pub library: String,
    pub name: String,
}

/// How long a session of the pages lasts (C7 7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRule {
    /// Without use, 5 to 30.
    pub idle_minutes: u64,
    /// In all, 1 to 12.
    pub life_hours: u64,
}

impl SessionRule {
    /// What holds until an Admin chooses shorter times. Longer ones do not exist.
    pub const LONGEST: SessionRule = SessionRule {
        idle_minutes: 30,
        life_hours: 12,
    };

    /// The last moment, in seconds since 1970, at which a session that ends now can have been used, and opened.
    #[must_use]
    pub fn ended_at(&self, now: u64) -> (u64, u64) {
        (
            now.saturating_sub(self.idle_minutes.saturating_mul(60)),
            now.saturating_sub(self.life_hours.saturating_mul(3600)),
        )
    }
}

/// What a person may do (C7 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Admin,
    Operator,
    Viewer,
    Auditor,
}

impl Role {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
            Role::Auditor => "auditor",
        }
    }

    #[must_use]
    pub fn of(word: &str) -> Option<Role> {
        [Role::Admin, Role::Operator, Role::Viewer, Role::Auditor]
            .into_iter()
            .find(|r| r.as_str() == word)
    }
}

/// Where a person stands (C7 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Active,
    Revoked,
}

impl State {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Active => "active",
            State::Revoked => "revoked",
        }
    }

    fn of(word: &str) -> Option<State> {
        [State::Pending, State::Active, State::Revoked]
            .into_iter()
            .find(|s| s.as_str() == word)
    }
}

/// A recorded certificate, with the person it was made for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The SHA-256 of the whole certificate.
    pub digest: [u8; 32],
    pub person: String,
    pub role: Role,
    pub state: State,
    /// When it was made.
    pub issued: u64,
    /// The serial that it replaces, to be cut off at the first sign in with this one (C7 9).
    pub replaces: Option<String>,
}

/// A person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub name: String,
    pub role: Role,
    pub state: State,
    /// The argon2id PHC string, once a password is set.
    pub hash: Option<String>,
    /// The SHA-256 of the activation code, while one is open.
    pub code: Option<[u8; 32]>,
    pub code_until: u64,
    pub code_tries: u32,
    pub last_sign_in: Option<u64>,
    /// Whether setup made this person.
    pub first: bool,
    /// When their role or state last changed.
    pub changed: u64,
}

/// The first person, as setup hands them over (C9 8).
#[derive(Clone, Copy, Debug)]
pub struct First<'a> {
    pub name: &'a str,
    pub role: Role,
    pub hash: &'a str,
    pub serial: &'a str,
    /// The SHA-256 of their certificate.
    pub digest: &'a [u8; 32],
    /// Their signing key, if one was pasted.
    pub key: Option<&'a str>,
}

/// An open session (C7 7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub person: String,
    /// The certificate that opened it: every request must come in on the same one.
    pub serial: String,
    pub digest: [u8; 32],
    /// The token every form of this session carries.
    pub csrf: [u8; 32],
    pub created: u64,
    pub used: u64,
}

/// A token that `sw` signed in for (C8 4): kept as the SHA-256 of the token, and good only on the certificate it
/// was opened on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiSession {
    pub person: String,
    /// The SHA-256 of the certificate that opened it.
    pub digest: [u8; 32],
    pub created: u64,
    pub expires: u64,
    /// The request that the session of a link is about (C8 4.1). `None` for one that signing in gave.
    pub about: Option<String>,
}

/// A proposal to store: the approval as `sw` wrote it, and what the lists show.
#[derive(Clone, Copy, Debug)]
pub struct NewProposal<'a> {
    /// The approval's id.
    pub id: &'a str,
    pub node: &'a str,
    /// The app, or `None` for a container in Docker and for the server itself.
    pub app: Option<&'a str>,
    /// The container in Docker.
    pub docker: Option<&'a [u8; 32]>,
    /// `None` for the server itself.
    pub environment: Option<&'a str>,
    pub action: &'a str,
    pub proposer: &'a str,
    pub created: u64,
    pub expires: u64,
    /// The canonical bytes of the approval, which are what people sign.
    pub intent: &'a [u8],
    /// The SHA-256 of those bytes.
    pub digest: &'a [u8; 32],
    /// The app's generation, 0 for what has none.
    pub generation: u32,
    /// What is in its files, one after the other. `None` when it has none.
    pub files: Option<&'a [u8]>,
}

/// The most lists of changes that one person has (C8 5).
const MOST_CHANGES: i64 = 100;

/// What comes with new proposals.
#[derive(Clone, Copy, Debug, Default)]
pub struct Beside<'a> {
    /// The list that names all of them: its SHA-256 and its bytes.
    pub list: Option<(&'a [u8; 32], &'a [u8])>,
    /// A signature over the list when there is one, else over the one proposal.
    pub signature: Option<&'a StoredSignature>,
    /// The draft of the app of the one proposal.
    pub draft: Option<&'a str>,
    /// The proposer's list of changes that the one proposal carries out, by its SHA-256.
    pub changes: Option<&'a [u8; 32]>,
}

/// A draft to keep.
#[derive(Clone, Copy, Debug)]
pub struct NewDraft<'a> {
    pub node: &'a str,
    pub app: &'a str,
    /// The person's compose file. Nothing here reads it.
    pub draft: &'a str,
    /// Who changed it.
    pub person: &'a str,
}

/// What a person chose for an app on a page, to keep.
#[derive(Clone, Copy, Debug)]
pub struct NewChanges<'a> {
    pub person: &'a str,
    pub node: &'a str,
    pub app: &'a str,
    /// The bytes of `starwalk-changes`.
    pub list: &'a [u8],
    /// Their SHA-256.
    pub digest: &'a [u8; 32],
}

/// A stored proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub id: String,
    pub node: String,
    pub app: Option<String>,
    pub docker: Option<[u8; 32]>,
    pub environment: Option<String>,
    pub action: String,
    pub proposer: String,
    pub created: u64,
    pub expires: u64,
    pub intent: Vec<u8>,
    pub digest: [u8; 32],
    pub generation: u32,
    /// The SHA-256 of the list that it came with.
    pub list: Option<[u8; 32]>,
    /// How many signatures were in the work file queued last, 0 if none was.
    pub sent: u32,
}

/// How a person signed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// In the browser, with their password.
    Password,
    /// With `sw`, with their signing key.
    Key,
}

impl How {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            How::Password => "password",
            How::Key => "key",
        }
    }
}

/// One sign in that was tried, as the audit log lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignIn {
    pub at: u64,
    pub person: String,
    /// The serial of the certificate that it came in on.
    pub serial: String,
    pub how: How,
    /// Whether it got in.
    pub ok: bool,
}

/// An owner bundle that was sent to nodes: a policy and its signatures (C4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    /// Horizon's own name for it, which the work files carry.
    pub id: String,
    /// The SHA-256 of the policy.
    pub digest: [u8; 32],
    pub version: u32,
    /// The nodes it names, or `*`, as the policy says.
    pub applies_to: String,
    pub policy: Vec<u8>,
    /// The signature files, as a list of parts (C8 3).
    pub signatures: Vec<u8>,
    pub submitter: String,
    pub created: u64,
}

/// Sign ins are kept as long as a node keeps its journal, and never more than this many of those that got in
/// and as many of those that did not, so that refused tries never push out the others.
const KEEP_SIGN_INS: u64 = 90 * 86_400;
const MOST_SIGN_INS: u32 = 10_000;

fn note_sign_in(
    connection: &Connection,
    person: &str,
    serial: &str,
    how: How,
    ok: bool,
    now: u64,
) -> Result<(), Error> {
    connection.execute(
        "INSERT INTO sign_in (at, person, serial, how, ok) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![signed(now)?, person, serial, how.as_str(), ok],
    )?;
    connection.execute(
        "DELETE FROM sign_in WHERE at < ?1",
        [signed(now.saturating_sub(KEEP_SIGN_INS))?],
    )?;
    connection.execute(
        "DELETE FROM sign_in WHERE rowid IN (SELECT rowid FROM sign_in WHERE ok = ?1
         ORDER BY at DESC, rowid DESC LIMIT -1 OFFSET ?2)",
        params![ok, MOST_SIGN_INS],
    )?;
    Ok(())
}

/// What was changed about a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Added, with a package and a code. The detail is the role.
    Invited,
    /// They chose a password with their code.
    Activated,
    /// A new package, because the certificate was ending.
    Renewed,
    /// A new package, because the one before was lost. That one ended.
    Replaced,
    /// Their password was taken away, and they got a new code.
    Reset,
    Revoked,
    /// The detail is the name of the key.
    KeyAdded,
    KeyRemoved,
    /// An Admin chose how long a session lasts. It is about nobody, so the person is who did it. The detail is the length.
    Sessions,
}

impl Change {
    const ALL: [Change; 9] = [
        Change::Invited,
        Change::Activated,
        Change::Renewed,
        Change::Replaced,
        Change::Reset,
        Change::Revoked,
        Change::KeyAdded,
        Change::KeyRemoved,
        Change::Sessions,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Change::Invited => "invited",
            Change::Activated => "activated",
            Change::Renewed => "renewed",
            Change::Replaced => "replaced",
            Change::Reset => "reset",
            Change::Revoked => "revoked",
            Change::KeyAdded => "key-added",
            Change::KeyRemoved => "key-removed",
            Change::Sessions => "sessions",
        }
    }
}

/// Something that was changed about a person, and by whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonEvent {
    pub at: u64,
    /// Nobody when root did it, on the machine of Horizon.
    pub by: Option<String>,
    pub person: String,
    pub what: Change,
    pub detail: String,
}

/// A signing key of a person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldKey {
    /// As OpenSSH writes it.
    pub key: String,
    /// What the person calls it, or nothing.
    pub name: String,
    pub added: u64,
}

/// A signature on a proposal, and who gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSignature {
    /// The registered key that signed it, as OpenSSH writes it.
    pub key: String,
    pub person: String,
    /// The signature file, as it came.
    pub signature: Vec<u8>,
    pub added: u64,
    /// Whether it is over the list that the proposal came with, and not over the proposal.
    pub over_list: bool,
}

fn digest(bytes: Vec<u8>) -> Result<[u8; 32], Error> {
    bytes.try_into().map_err(|_| Error::Value)
}

fn optional_unsigned(n: Option<i64>) -> Result<Option<u64>, Error> {
    n.map(unsigned).transpose()
}

type PersonRow = (
    String,
    String,
    String,
    Option<String>,
    Option<Vec<u8>>,
    i64,
    i64,
    Option<i64>,
    bool,
    i64,
);

fn person_row(r: &Row<'_>) -> rusqlite::Result<PersonRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
    ))
}

fn person_of(row: PersonRow) -> Result<Person, Error> {
    let (name, role, state, hash, code, until, tries, last, first, changed) = row;
    Ok(Person {
        name,
        role: Role::of(&role).ok_or(Error::Value)?,
        state: State::of(&state).ok_or(Error::Value)?,
        hash,
        code: code.map(digest).transpose()?,
        code_until: unsigned(until)?,
        code_tries: u32::try_from(tries).map_err(|_| Error::Value)?,
        last_sign_in: optional_unsigned(last)?,
        first,
        changed: unsigned(changed)?,
    })
}

const PROPOSAL: &str = "SELECT id, node, app, environment, action, proposer, created, expires, intent, digest, generation, sent, docker, list FROM proposal";

/// A proposal as a row has it, with the numbers and digests that are still to be looked at.
struct ProposalRow {
    held: Proposal,
    created: i64,
    expires: i64,
    digest: Vec<u8>,
    docker: Option<Vec<u8>>,
    list: Option<Vec<u8>>,
}

fn proposal_row(r: &Row<'_>) -> rusqlite::Result<ProposalRow> {
    let there = |text: String| Some(text).filter(|text| !text.is_empty());
    Ok(ProposalRow {
        held: Proposal {
            id: r.get(0)?,
            node: r.get(1)?,
            app: there(r.get(2)?),
            docker: None,
            environment: there(r.get(3)?),
            action: r.get(4)?,
            proposer: r.get(5)?,
            created: 0,
            expires: 0,
            intent: r.get(8)?,
            digest: [0; 32],
            generation: r.get(10)?,
            list: None,
            sent: r.get(11)?,
        },
        created: r.get(6)?,
        expires: r.get(7)?,
        digest: r.get(9)?,
        docker: r.get(12)?,
        list: r.get(13)?,
    })
}

fn proposal_of(row: ProposalRow) -> Result<Proposal, Error> {
    Ok(Proposal {
        created: unsigned(row.created)?,
        expires: unsigned(row.expires)?,
        digest: digest(row.digest)?,
        docker: row.docker.map(digest).transpose()?,
        list: row.list.map(digest).transpose()?,
        ..row.held
    })
}

const PERSON: &str = "SELECT name, role, state, hash, code, code_until, code_tries, last_sign_in, first, changed FROM person";

fn insert_draft(connection: &Connection, new: &NewDraft<'_>, now: u64) -> Result<(), Error> {
    connection.execute(
        "INSERT OR REPLACE INTO draft (node, app, draft, person, changed) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![new.node, new.app, new.draft, new.person, signed(now)?],
    )?;
    Ok(())
}

fn insert_signature(
    connection: &Connection,
    proposal: &str,
    signature: &StoredSignature,
) -> Result<(), Error> {
    connection.execute(
        "INSERT INTO proposal_signature (proposal, key, person, signature, added, over_list) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            proposal,
            signature.key,
            signature.person,
            signature.signature,
            signed(signature.added)?,
            signature.over_list
        ],
    )?;
    Ok(())
}

/// `app.db`.
#[derive(Debug)]
pub struct People {
    connection: Connection,
}

/// Opens an `app.db` of a version that this program knows, to change it without bringing it to this version.
/// Gives its version too.
fn as_it_is(path: &Path) -> Result<(Connection, i64), Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(resolved(path)?, flags)?;
    harden(&connection)?;
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok((connection, version))
}

/// The people of an `app.db` who are revoked, without changing it. A newer version is read too: a rollback asks
/// it of the database of the release that it leaves.
///
/// # Errors
/// [`Error`], also for a database older than any that this program knows.
pub fn revoked_people(path: &Path) -> Result<Vec<String>, Error> {
    let (connection, version) = as_it_is(path)?;
    if version < 2 {
        return Err(Error::Version(version));
    }
    let mut statement = connection.prepare("SELECT name FROM person WHERE state = 'revoked'")?;
    let names = statement.query_map([], |row| row.get::<_, String>(0))?;
    Ok(names.collect::<Result<_, _>>()?)
}

/// What a restore or a rollback changes in the `app.db` that it has put back (C9 10.3): every sign in session
/// ends, the people of `revoked` are revoked, and proposals that hold a signature close, so that nothing approved
/// before is sent again. The database keeps its version, so that an older release can read it.
///
/// # Errors
/// [`Error`], also for a database of a version that this program does not know.
pub fn settle_restored(path: &Path, revoked: &[String], now: u64) -> Result<(), Error> {
    let (mut connection, version) = as_it_is(path)?;
    if !(2..=VERSION).contains(&version) {
        return Err(Error::Version(version));
    }
    let transaction = connection.transaction()?;
    transaction.execute_batch("DELETE FROM session;")?;
    let has = |table: &str| -> Result<bool, Error> {
        Ok(transaction
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    };
    if has("api_session")? {
        transaction.execute_batch("DELETE FROM api_session;")?;
    }
    if has("proposal_signature")? {
        transaction.execute(
            "UPDATE proposal SET expires = ?1 WHERE expires > ?1
             AND id IN (SELECT proposal FROM proposal_signature)",
            [signed(now)?],
        )?;
    }
    for name in revoked {
        transaction.execute(
            "UPDATE person SET state = 'revoked', changed = ?2, code = NULL, hash = NULL
             WHERE name = ?1 AND state != 'revoked'",
            params![name, signed(now)?],
        )?;
    }
    transaction.commit()?;
    Ok(())
}

impl People {
    /// Opens it, making it if there is none, mode 0600: it is the web process's alone.
    ///
    /// # Errors
    /// [`Error`].
    pub fn open(path: &Path) -> Result<People, Error> {
        Ok(People {
            connection: open_to_write(
                path,
                0o600,
                VERSION,
                SCHEMA,
                &[
                    (2, TO_VERSION_3),
                    (3, TO_VERSION_4),
                    (4, TO_VERSION_5),
                    (5, TO_VERSION_6),
                    (6, TO_VERSION_7),
                    (7, TO_VERSION_8),
                    (8, TO_VERSION_9),
                    (9, TO_VERSION_10),
                    (10, TO_VERSION_11),
                ],
            )?,
        })
    }

    /// Takes in the first person from setup, in place of anyone held before: setup makes new certificate
    /// authorities when it goes back, so no earlier certificate is good (C9 8). Says whether it changed
    /// anything, which it does not when this certificate is recorded for them already.
    ///
    /// # Errors
    /// [`Error`].
    pub fn import_first(&mut self, first: &First<'_>, now: u64) -> Result<bool, Error> {
        if let Some(held) = self.certificate(first.serial)?
            && held.person == first.name
            && held.digest == *first.digest
        {
            return Ok(false);
        }
        let transaction = self.connection.transaction()?;
        transaction.execute_batch(
            "DELETE FROM session; DELETE FROM certificate; DELETE FROM signing_key; DELETE FROM failure;
             DELETE FROM changes; DELETE FROM person;",
        )?;
        transaction.execute(
            "INSERT INTO person (name, role, state, changed, hash, first) VALUES (?1, ?2, 'active', ?3, ?4, 1)",
            params![first.name, first.role.as_str(), signed(now)?, first.hash],
        )?;
        transaction.execute(
            "INSERT INTO certificate (serial, digest, person, issued) VALUES (?1, ?2, ?3, ?4)",
            params![
                first.serial,
                first.digest.as_slice(),
                first.name,
                signed(now)?
            ],
        )?;
        if let Some(key) = first.key {
            transaction.execute(
                "INSERT INTO signing_key (key, person, added) VALUES (?1, ?2, ?3)",
                params![key, first.name, signed(now)?],
            )?;
        }
        transaction.commit()?;
        Ok(true)
    }

    /// Adds a person.
    ///
    /// # Errors
    /// [`Error`], also when the name is taken.
    pub fn add(&mut self, name: &str, role: Role, state: State, now: u64) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO person (name, role, state, changed) VALUES (?1, ?2, ?3, ?4)",
            params![name, role.as_str(), state.as_str(), signed(now)?],
        )?;
        Ok(())
    }

    /// The person of a name.
    ///
    /// # Errors
    /// [`Error`].
    pub fn person(&self, name: &str) -> Result<Option<Person>, Error> {
        self.connection
            .query_row(&format!("{PERSON} WHERE name = ?1"), [name], person_row)
            .optional()?
            .map(person_of)
            .transpose()
    }

    /// Everyone, by name.
    ///
    /// # Errors
    /// [`Error`].
    pub fn list(&self) -> Result<Vec<Person>, Error> {
        let mut statement = self
            .connection
            .prepare(&format!("{PERSON} ORDER BY name"))?;
        let rows = statement.query_map([], person_row)?;
        rows.map(|r| person_of(r?)).collect()
    }

    /// Changes where a person stands. A revoked person stays revoked, and revoking ends their sessions and
    /// closes their code (C7 6).
    ///
    /// # Errors
    /// [`Error`].
    pub fn set_state(&mut self, name: &str, state: State, now: u64) -> Result<bool, Error> {
        let transaction = self.connection.transaction()?;
        let changed = transaction.execute(
            "UPDATE person SET state = ?2, changed = ?3 WHERE name = ?1 AND state != 'revoked'",
            params![name, state.as_str(), signed(now)?],
        )?;
        if changed > 0 && state == State::Revoked {
            transaction.execute("DELETE FROM session WHERE person = ?1", [name])?;
            transaction.execute(
                "UPDATE person SET code = NULL, hash = NULL WHERE name = ?1",
                [name],
            )?;
        }
        transaction.commit()?;
        Ok(changed > 0)
    }

    /// Sets the password of a person who is not revoked, makes them active and closes their code.
    ///
    /// # Errors
    /// [`Error`].
    pub fn set_password(&mut self, name: &str, hash: &str, now: u64) -> Result<bool, Error> {
        let changed = self.connection.execute(
            "UPDATE person SET hash = ?2, state = 'active', code = NULL, code_tries = 0, changed = ?3
             WHERE name = ?1 AND state != 'revoked'",
            params![name, hash, signed(now)?],
        )?;
        Ok(changed > 0)
    }

    /// Opens an activation code for a person who is not revoked, and makes them pending: a new person, or a
    /// password reset. Their sessions end and the old password is gone (C7 6).
    ///
    /// # Errors
    /// [`Error`].
    pub fn open_code(
        &mut self,
        name: &str,
        code: &[u8; 32],
        until: u64,
        now: u64,
    ) -> Result<bool, Error> {
        let transaction = self.connection.transaction()?;
        let changed = transaction.execute(
            "UPDATE person SET state = 'pending', hash = NULL, code = ?2, code_until = ?3, code_tries = 0,
             changed = ?4 WHERE name = ?1 AND state != 'revoked'",
            params![name, code.as_slice(), signed(until)?, signed(now)?],
        )?;
        transaction.execute("DELETE FROM session WHERE person = ?1", [name])?;
        transaction.commit()?;
        Ok(changed > 0)
    }

    /// Counts a wrong try of the code, and voids it after `most` of them.
    ///
    /// # Errors
    /// [`Error`].
    pub fn wrong_code(&mut self, name: &str, most: u32) -> Result<(), Error> {
        self.connection.execute(
            "UPDATE person SET code_tries = code_tries + 1,
             code = CASE WHEN code_tries + 1 >= ?2 THEN NULL ELSE code END WHERE name = ?1",
            params![name, most],
        )?;
        Ok(())
    }

    /// Records a sign in that worked, and forgets the failures before it.
    ///
    /// # Errors
    /// [`Error`].
    pub fn signed_in(&mut self, name: &str, serial: &str, how: How, now: u64) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
        note_sign_in(&transaction, name, serial, how, true, now)?;
        transaction.execute(
            "UPDATE person SET last_sign_in = ?2 WHERE name = ?1",
            params![name, signed(now)?],
        )?;
        transaction.execute("DELETE FROM failure WHERE person = ?1", [name])?;
        transaction.commit()?;
        Ok(())
    }

    /// Records a wrong password.
    ///
    /// # Errors
    /// [`Error`].
    pub fn failed(&mut self, name: &str, serial: &str, now: u64) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT INTO failure (person, at) VALUES (?1, ?2)",
            params![name, signed(now)?],
        )?;
        note_sign_in(&transaction, name, serial, How::Password, false, now)?;
        transaction.commit()?;
        Ok(())
    }

    /// Records a sign in with `sw` that was refused. It counts toward no lock: that is the password's.
    ///
    /// # Errors
    /// [`Error`].
    pub fn refused_key(&mut self, name: &str, serial: &str, now: u64) -> Result<(), Error> {
        note_sign_in(&self.connection, name, serial, How::Key, false, now)
    }

    /// The newest sign ins, newest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn sign_ins(&self, most: u32) -> Result<Vec<SignIn>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT at, person, serial, how, ok FROM sign_in ORDER BY at DESC, rowid DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([most], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, bool>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (at, person, serial, how, ok) = row?;
            let how = match how.as_str() {
                "password" => How::Password,
                "key" => How::Key,
                _ => return Err(Error::Value),
            };
            Ok(SignIn {
                at: unsigned(at)?,
                person,
                serial,
                how,
                ok,
            })
        })
        .collect()
    }

    /// Records what was changed about a person. It is kept as long as the sign ins, and as many of them.
    ///
    /// # Errors
    /// [`Error`].
    pub fn note(&mut self, event: &PersonEvent) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT INTO person_event (at, by, person, what, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                signed(event.at)?,
                event.by,
                event.person,
                event.what.as_str(),
                event.detail
            ],
        )?;
        transaction.execute(
            "DELETE FROM person_event WHERE at < ?1",
            [signed(event.at.saturating_sub(KEEP_SIGN_INS))?],
        )?;
        transaction.execute(
            "DELETE FROM person_event WHERE rowid IN (SELECT rowid FROM person_event
             ORDER BY at DESC, rowid DESC LIMIT -1 OFFSET ?1)",
            [MOST_SIGN_INS],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// The newest changes about people, newest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn person_events(&self, most: u32) -> Result<Vec<PersonEvent>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT at, by, person, what, detail FROM person_event ORDER BY at DESC, rowid DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([most], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (at, by, person, what, detail) = row?;
            let what = Change::ALL.into_iter().find(|w| w.as_str() == what);
            Ok(PersonEvent {
                at: unsigned(at)?,
                by,
                person,
                what: what.ok_or(Error::Value)?,
                detail,
            })
        })
        .collect()
    }

    /// Keeps a bundle and the nodes it goes to. One whose policy is held already keeps its name, and the nodes
    /// are added to it. Gives the name.
    ///
    /// # Errors
    /// [`Error`].
    pub fn add_bundle(&mut self, bundle: &Bundle, nodes: &[String]) -> Result<String, Error> {
        let transaction = self.connection.transaction()?;
        let held: Option<String> = transaction
            .query_row(
                "SELECT id FROM bundle WHERE digest = ?1",
                [bundle.digest.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let id = match held {
            Some(id) => {
                transaction.execute(
                    "UPDATE bundle SET signatures = ?2 WHERE id = ?1",
                    params![id, bundle.signatures],
                )?;
                id
            }
            None => {
                transaction.execute(
                    "INSERT INTO bundle (id, digest, version, applies_to, policy, signatures, submitter, created)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        bundle.id,
                        bundle.digest.as_slice(),
                        bundle.version,
                        bundle.applies_to,
                        bundle.policy,
                        bundle.signatures,
                        bundle.submitter,
                        signed(bundle.created)?
                    ],
                )?;
                bundle.id.clone()
            }
        };
        for node in nodes {
            transaction.execute(
                "INSERT OR IGNORE INTO bundle_node (bundle, node) VALUES (?1, ?2)",
                params![id, node],
            )?;
        }
        transaction.commit()?;
        Ok(id)
    }

    /// The newest bundles, newest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn bundles(&self, most: u32) -> Result<Vec<Bundle>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT id, digest, version, applies_to, policy, signatures, submitter, created FROM bundle
             ORDER BY created DESC, version DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([most], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        rows.map(|row| {
            let (id, held, version, applies_to, policy, signatures, submitter, created) = row?;
            Ok(Bundle {
                id,
                digest: digest(held)?,
                version: u32::try_from(version).map_err(|_| Error::Value)?,
                applies_to,
                policy,
                signatures,
                submitter,
                created: unsigned(created)?,
            })
        })
        .collect()
    }

    /// The nodes a bundle went to, by name.
    ///
    /// # Errors
    /// [`Error`].
    pub fn bundle_nodes(&self, id: &str) -> Result<Vec<String>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT node FROM bundle_node WHERE bundle = ?1 ORDER BY node")?;
        let rows = statement.query_map([id], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(row?)).collect()
    }

    /// The times of the wrong passwords of a person since `since`, oldest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn failures(&self, name: &str, since: u64) -> Result<Vec<u64>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT at FROM failure WHERE person = ?1 AND at >= ?2 ORDER BY at")?;
        let rows = statement.query_map(params![name, signed(since)?], |r| r.get::<_, i64>(0))?;
        rows.map(|r| unsigned(r?)).collect()
    }

    /// Records a certificate that the issuer made for a person, and the serial it replaces at its first use.
    ///
    /// # Errors
    /// [`Error`], also for a serial recorded before or a person who is not there.
    pub fn record(
        &mut self,
        serial: &str,
        digest: &[u8; 32],
        person: &str,
        replaces: Option<&str>,
        now: u64,
    ) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO certificate (serial, digest, person, issued, replaces) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![serial, digest.as_slice(), person, signed(now)?, replaces],
        )?;
        Ok(())
    }

    /// The record of a serial, with its person as they stand now.
    ///
    /// # Errors
    /// [`Error`].
    pub fn certificate(&self, serial: &str) -> Result<Option<Certificate>, Error> {
        type Found = (Vec<u8>, String, String, String, i64, Option<String>);
        let row: Option<Found> = self
            .connection
            .query_row(
                "SELECT c.digest, p.name, p.role, p.state, c.issued, c.replaces FROM certificate c
                 JOIN person p ON p.name = c.person WHERE c.serial = ?1",
                [serial],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(d, person, role, state, issued, replaces)| {
            Ok(Certificate {
                digest: digest(d)?,
                person,
                role: Role::of(&role).ok_or(Error::Value)?,
                state: State::of(&state).ok_or(Error::Value)?,
                issued: unsigned(issued)?,
                replaces,
            })
        })
        .transpose()
    }

    /// The serials recorded for a person and when each was made, newest last.
    ///
    /// # Errors
    /// [`Error`].
    pub fn serials(&self, person: &str) -> Result<Vec<(String, u64)>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT serial, issued FROM certificate WHERE person = ?1 ORDER BY issued, rowid",
        )?;
        let rows = statement.query_map([person], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        rows.map(|r| {
            let (serial, issued) = r?;
            Ok((serial, unsigned(issued)?))
        })
        .collect()
    }

    /// The certificate of a serial has been used to sign in: what it replaced is replaced now.
    ///
    /// # Errors
    /// [`Error`].
    pub fn replaced(&mut self, serial: &str) -> Result<(), Error> {
        self.connection.execute(
            "UPDATE certificate SET replaces = NULL WHERE serial = ?1",
            [serial],
        )?;
        Ok(())
    }

    /// Removes the record of a serial, so that its certificate is not let in: it was made and not handed out,
    /// or it was cut off.
    ///
    /// # Errors
    /// [`Error`].
    pub fn forget(&mut self, serial: &str) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
        transaction.execute("DELETE FROM session WHERE serial = ?1", [serial])?;
        transaction.execute("DELETE FROM certificate WHERE serial = ?1", [serial])?;
        transaction.commit()?;
        Ok(())
    }

    /// Opens a session. `token` is the SHA-256 of the cookie's value.
    ///
    /// # Errors
    /// [`Error`].
    pub fn open_session(&mut self, token: &[u8; 32], session: &Session) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO session (token, person, serial, digest, csrf, created, used)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                token.as_slice(),
                session.person,
                session.serial,
                session.digest.as_slice(),
                session.csrf.as_slice(),
                signed(session.created)?,
                signed(session.used)?
            ],
        )?;
        Ok(())
    }

    /// The session of a token.
    ///
    /// # Errors
    /// [`Error`].
    pub fn session(&self, token: &[u8; 32]) -> Result<Option<Session>, Error> {
        type Found = (String, String, Vec<u8>, Vec<u8>, i64, i64);
        let row: Option<Found> = self
            .connection
            .query_row(
                "SELECT person, serial, digest, csrf, created, used FROM session WHERE token = ?1",
                [token.as_slice()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(person, serial, d, csrf, created, used)| {
            Ok(Session {
                person,
                serial,
                digest: digest(d)?,
                csrf: digest(csrf)?,
                created: unsigned(created)?,
                used: unsigned(used)?,
            })
        })
        .transpose()
    }

    /// Notes that a session was used now.
    ///
    /// # Errors
    /// [`Error`].
    pub fn used(&mut self, token: &[u8; 32], now: u64) -> Result<(), Error> {
        self.connection.execute(
            "UPDATE session SET used = ?2 WHERE token = ?1",
            params![token.as_slice(), signed(now)?],
        )?;
        Ok(())
    }

    /// Ends one session.
    ///
    /// # Errors
    /// [`Error`].
    pub fn end_session(&mut self, token: &[u8; 32]) -> Result<(), Error> {
        self.connection
            .execute("DELETE FROM session WHERE token = ?1", [token.as_slice()])?;
        Ok(())
    }

    /// Ends every session of a person.
    ///
    /// # Errors
    /// [`Error`].
    pub fn end_sessions(&mut self, person: &str) -> Result<(), Error> {
        self.connection
            .execute("DELETE FROM session WHERE person = ?1", [person])?;
        self.connection
            .execute("DELETE FROM api_session WHERE person = ?1", [person])?;
        Ok(())
    }

    /// How long a session lasts now.
    ///
    /// # Errors
    /// [`Error`].
    pub fn session_rule(&self) -> Result<SessionRule, Error> {
        let found = self
            .connection
            .query_row(
                "SELECT idle_minutes, life_hours FROM session_rule",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((idle, life)) = found else {
            return Ok(SessionRule::LONGEST);
        };
        Ok(SessionRule {
            idle_minutes: unsigned(idle)?,
            life_hours: unsigned(life)?,
        })
    }

    /// Sets how long every session lasts, also the open ones.
    ///
    /// # Errors
    /// [`Error::Value`] for times outside 5 to 30 minutes and 1 to 12 hours, and any other [`Error`].
    pub fn set_session_rule(&mut self, rule: SessionRule) -> Result<(), Error> {
        if !(5..=30).contains(&rule.idle_minutes) || !(1..=12).contains(&rule.life_hours) {
            return Err(Error::Value);
        }
        self.connection.execute(
            "INSERT INTO session_rule (one, idle_minutes, life_hours) VALUES (1, ?1, ?2)
             ON CONFLICT (one) DO UPDATE SET idle_minutes = ?1, life_hours = ?2",
            params![signed(rule.idle_minutes)?, signed(rule.life_hours)?],
        )?;
        Ok(())
    }

    /// Removes the sessions that are over, and failures from before `failed`.
    ///
    /// # Errors
    /// [`Error`].
    pub fn purge(&mut self, now: u64, failed: u64) -> Result<(), Error> {
        let (used, made) = self.session_rule()?.ended_at(now);
        self.connection.execute(
            "DELETE FROM session WHERE used <= ?1 OR created <= ?2",
            params![signed(used)?, signed(made)?],
        )?;
        self.connection
            .execute("DELETE FROM failure WHERE at < ?1", [signed(failed)?])?;
        Ok(())
    }

    /// The icons that people chose.
    ///
    /// # Errors
    /// [`Error`].
    pub fn icons(&self) -> Result<Vec<ChosenIcon>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT node, app, library, name FROM icon ORDER BY node, app")?;
        let rows = statement.query_map([], |r| {
            Ok(ChosenIcon {
                node: r.get(0)?,
                app: r.get(1)?,
                library: r.get(2)?,
                name: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Keeps the icon of an app, or of a server without `app`: its library and its name there. Without them the
    /// choice is forgotten.
    ///
    /// # Errors
    /// [`Error`].
    pub fn set_icon(
        &mut self,
        node: &str,
        app: Option<&str>,
        icon: Option<(&str, &str)>,
    ) -> Result<(), Error> {
        let app = app.unwrap_or("");
        match icon {
            Some((library, name)) => self.connection.execute(
                "INSERT INTO icon (node, app, library, name) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (node, app) DO UPDATE SET library = ?3, name = ?4",
                params![node, app, library, name],
            )?,
            None => self.connection.execute(
                "DELETE FROM icon WHERE node = ?1 AND app = ?2",
                params![node, app],
            )?,
        };
        Ok(())
    }

    /// Forgets the icons of a server that was disconnected, and of its apps.
    ///
    /// # Errors
    /// [`Error`].
    pub fn forget_icons(&mut self, node: &str) -> Result<(), Error> {
        self.connection
            .execute("DELETE FROM icon WHERE node = ?1", [node])?;
        Ok(())
    }

    /// Registers a signing key for a person (C8 4).
    ///
    /// # Errors
    /// [`Error`], also for a key registered before.
    pub fn add_key(&mut self, person: &str, key: &str, now: u64) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO signing_key (key, person, added) VALUES (?1, ?2, ?3)",
            params![key, person, signed(now)?],
        )?;
        Ok(())
    }

    /// What a person calls a key of theirs.
    ///
    /// # Errors
    /// [`Error`], also for a key that nobody holds.
    pub fn name_key(&mut self, key: &str, name: &str) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO key_name (key, name) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET name = ?2",
            params![key, name],
        )?;
        Ok(())
    }

    /// The keys of a person with their names, the oldest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn held_keys(&self, person: &str) -> Result<Vec<HeldKey>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT k.key, COALESCE(n.name, ''), k.added FROM signing_key k
             LEFT JOIN key_name n ON n.key = k.key WHERE k.person = ?1 ORDER BY k.added, k.rowid",
        )?;
        let rows = statement.query_map([person], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (key, name, added) = row?;
            Ok(HeldKey {
                key,
                name,
                added: unsigned(added)?,
            })
        })
        .collect()
    }

    /// Removes a key of a person.
    ///
    /// # Errors
    /// [`Error`].
    pub fn remove_key(&mut self, person: &str, key: &str) -> Result<bool, Error> {
        let changed = self.connection.execute(
            "DELETE FROM signing_key WHERE person = ?1 AND key = ?2",
            params![person, key],
        )?;
        Ok(changed > 0)
    }

    /// Ends every session of `sw`, whoever has it: `swh software-keys off` cannot tell which began with a software
    /// key. Says how many there were.
    ///
    /// # Errors
    /// [`Error`].
    pub fn end_api_sessions(&mut self) -> Result<usize, Error> {
        Ok(self.connection.execute("DELETE FROM api_session", [])?)
    }

    /// Opens the session of a token that `sw` signed in for. `token` is the SHA-256 of the token.
    ///
    /// # Errors
    /// [`Error`].
    pub fn open_api_session(
        &mut self,
        token: &[u8; 32],
        person: &str,
        certificate: &[u8; 32],
        created: u64,
        expires: u64,
    ) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO api_session (token, person, digest, created, expires) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                token.as_slice(),
                person,
                certificate.as_slice(),
                signed(created)?,
                signed(expires)?
            ],
        )?;
        Ok(())
    }

    /// Opens the session of a link (C8 4.1). `about` is the request that it is for.
    ///
    /// # Errors
    /// [`Error`].
    pub fn open_link_session(
        &mut self,
        token: &[u8; 32],
        person: &str,
        certificate: &[u8; 32],
        about: &str,
        created: u64,
        expires: u64,
    ) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO api_session (token, person, digest, created, expires, about)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                token.as_slice(),
                person,
                certificate.as_slice(),
                signed(created)?,
                signed(expires)?,
                about
            ],
        )?;
        Ok(())
    }

    /// Takes the one thing that the session of a link sends. Says whether it was still there to take.
    ///
    /// # Errors
    /// [`Error`].
    pub fn use_link_session(&mut self, token: &[u8; 32]) -> Result<bool, Error> {
        let changed = self.connection.execute(
            "UPDATE api_session SET used = 1 WHERE token = ?1 AND about IS NOT NULL AND used = 0",
            [token.as_slice()],
        )?;
        Ok(changed == 1)
    }

    /// Gives it back, because nothing was sent.
    ///
    /// # Errors
    /// [`Error`].
    pub fn unuse_link_session(&mut self, token: &[u8; 32]) -> Result<(), Error> {
        self.connection.execute(
            "UPDATE api_session SET used = 0 WHERE token = ?1",
            [token.as_slice()],
        )?;
        Ok(())
    }

    /// The session of a token of `sw`.
    ///
    /// # Errors
    /// [`Error`].
    pub fn api_session(&self, token: &[u8; 32]) -> Result<Option<ApiSession>, Error> {
        type Found = (String, Vec<u8>, i64, i64, Option<String>);
        let row: Option<Found> = self
            .connection
            .query_row(
                "SELECT person, digest, created, expires, about FROM api_session WHERE token = ?1",
                [token.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        row.map(|(person, d, created, expires, about)| {
            Ok(ApiSession {
                person,
                digest: digest(d)?,
                created: unsigned(created)?,
                expires: unsigned(expires)?,
                about,
            })
        })
        .transpose()
    }

    /// Removes the tokens that have ended.
    ///
    /// # Errors
    /// [`Error`].
    pub fn purge_api(&mut self, now: u64) -> Result<(), Error> {
        self.connection
            .execute("DELETE FROM api_session WHERE expires < ?1", [signed(now)?])?;
        Ok(())
    }

    /// The servers that a proposal here is for.
    ///
    /// # Errors
    /// [`Error`].
    pub fn proposal_nodes(&self) -> Result<Vec<String>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT DISTINCT node FROM proposal ORDER BY node")?;
        let rows = statement.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|row| row.map_err(Error::from)).collect()
    }

    /// Notes which approvals a server needs, and removes the proposals for it that nobody needs any more (C8 5): they
    /// ended 30 days ago or more, and so long no report has named them. `known` is when the server said it. What ended
    /// less than a day before that stays, because the server may have taken it since.
    ///
    /// # Errors
    /// [`Error`].
    pub fn keep_approvals(
        &mut self,
        node: &str,
        needed: &BTreeSet<[u8; 32]>,
        known: u64,
        now: u64,
    ) -> Result<(), Error> {
        const DAY: u64 = 86_400;
        let month_ago = now.saturating_sub(30 * DAY);
        let ended = signed(month_ago.min(known.saturating_sub(DAY)))?;
        let named = signed(month_ago)?;
        let transaction = self.connection.transaction()?;
        {
            let mut note = transaction
                .prepare("UPDATE proposal SET named = ?3 WHERE node = ?1 AND digest = ?2")?;
            for digest in needed {
                note.execute(params![node, digest.as_slice(), signed(now)?])?;
            }
        }
        let gone = "node = ?1 AND expires < ?2 AND (named IS NULL OR named < ?3)";
        for table in ["proposal_signature", "proposal_files"] {
            transaction.execute(
                &format!(
                    "DELETE FROM {table} WHERE proposal IN (SELECT id FROM proposal WHERE {gone})"
                ),
                params![node, ended, named],
            )?;
        }
        transaction.execute(
            &format!("DELETE FROM proposal WHERE {gone}"),
            params![node, ended, named],
        )?;
        transaction.execute_batch(
            "DELETE FROM proposal_list WHERE digest NOT IN (SELECT list FROM proposal WHERE list IS NOT NULL);",
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// The bytes of an approval, by their SHA-256.
    ///
    /// # Errors
    /// [`Error`].
    pub fn approval(&self, digest: &[u8; 32]) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .connection
            .query_row(
                "SELECT intent FROM proposal WHERE digest = ?1 LIMIT 1",
                [digest.as_slice()],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The keys of one person, in the order they were added, as OpenSSH writes them.
    ///
    /// # Errors
    /// [`Error`].
    pub fn person_keys(&self, person: &str) -> Result<Vec<String>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT key FROM signing_key WHERE person = ?1 ORDER BY added, rowid")?;
        let rows = statement.query_map([person], |r| r.get::<_, String>(0))?;
        rows.map(|row| row.map_err(Error::from)).collect()
    }

    /// Makes a person's keys exactly these (C8 4, `PUT /api/v1/keys`): the ones not listed are removed and the
    /// new ones are added, all or nothing. A key that another person holds is a conflict.
    ///
    /// # Errors
    /// [`Error`], which is a conflict for a key that is held by another person.
    pub fn set_keys(&mut self, person: &str, keys: &[&str], now: u64) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
        let mut held: Vec<String> = Vec::new();
        {
            let mut statement =
                transaction.prepare("SELECT key FROM signing_key WHERE person = ?1")?;
            let rows = statement.query_map([person], |r| r.get::<_, String>(0))?;
            for row in rows {
                held.push(row?);
            }
        }
        for key in &held {
            if !keys.contains(&key.as_str()) {
                transaction.execute(
                    "DELETE FROM signing_key WHERE person = ?1 AND key = ?2",
                    params![person, key],
                )?;
            }
        }
        for key in keys {
            if !held.iter().any(|h| h == key) {
                transaction.execute(
                    "INSERT INTO signing_key (key, person, added) VALUES (?1, ?2, ?3)",
                    params![key, person, signed(now)?],
                )?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Stores new proposals with what came with them, all or nothing.
    ///
    /// # Errors
    /// [`Error`], which is a conflict for an id that is there already.
    pub fn add_proposals(
        &mut self,
        new: &[NewProposal<'_>],
        beside: &Beside<'_>,
        now: u64,
    ) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
        if let Some((digest, list)) = beside.list {
            transaction.execute(
                "INSERT INTO proposal_list (digest, list) VALUES (?1, ?2)",
                params![digest.as_slice(), list],
            )?;
        }
        for one in new {
            transaction.execute(
                "INSERT INTO proposal (id, node, app, environment, action, proposer, created, expires, intent, digest, generation, docker, list)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    one.id,
                    one.node,
                    one.app.unwrap_or_default(),
                    one.environment.unwrap_or_default(),
                    one.action,
                    one.proposer,
                    signed(one.created)?,
                    signed(one.expires)?,
                    one.intent,
                    one.digest.as_slice(),
                    one.generation,
                    one.docker.map(|id| id.as_slice()),
                    beside.list.map(|(digest, _)| digest.as_slice())
                ],
            )?;
            if let Some(files) = one.files {
                transaction.execute(
                    "INSERT INTO proposal_files (proposal, files) VALUES (?1, ?2)",
                    params![one.id, files],
                )?;
            }
            if let Some(signature) = beside.signature {
                insert_signature(&transaction, one.id, signature)?;
            }
            if let (Some(app), Some(draft)) = (one.app, beside.draft) {
                let draft = NewDraft {
                    node: one.node,
                    app,
                    draft,
                    person: one.proposer,
                };
                insert_draft(&transaction, &draft, now)?;
            }
            // A list that the person changed since is another one, and stays.
            if let (Some(app), Some(digest)) = (one.app, beside.changes) {
                transaction.execute(
                    "DELETE FROM changes WHERE person = ?1 AND node = ?2 AND app = ?3 AND digest = ?4",
                    params![one.proposer, one.node, app, digest.as_slice()],
                )?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// The draft of an app, as it was sent last.
    ///
    /// # Errors
    /// [`Error`].
    pub fn draft(&self, node: &str, app: &str) -> Result<Option<String>, Error> {
        Ok(self
            .connection
            .query_row(
                "SELECT draft FROM draft WHERE node = ?1 AND app = ?2",
                [node, app],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Keeps a draft in place of the one that the app has.
    ///
    /// # Errors
    /// [`Error`].
    pub fn put_draft(&mut self, new: &NewDraft<'_>, now: u64) -> Result<(), Error> {
        insert_draft(&self.connection, new, now)
    }

    /// What this person chose for this app, as the bytes of `starwalk-changes`.
    ///
    /// # Errors
    /// [`Error`].
    pub fn changes(&self, person: &str, node: &str, app: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .connection
            .query_row(
                "SELECT list FROM changes WHERE person = ?1 AND node = ?2 AND app = ?3",
                [person, node, app],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Keeps what a person chose for an app, in place of what they chose before. Says no, and keeps nothing, when they
    /// have a hundred of other apps.
    ///
    /// # Errors
    /// [`Error`].
    pub fn put_changes(&mut self, new: &NewChanges<'_>, now: u64) -> Result<bool, Error> {
        let transaction = self.connection.transaction()?;
        let others: i64 = transaction.query_row(
            "SELECT count(*) FROM changes WHERE person = ?1 AND NOT (node = ?2 AND app = ?3)",
            [new.person, new.node, new.app],
            |r| r.get(0),
        )?;
        if others >= MOST_CHANGES {
            return Ok(false);
        }
        transaction.execute(
            "INSERT OR REPLACE INTO changes (person, node, app, list, digest, changed) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                new.person,
                new.node,
                new.app,
                new.list,
                new.digest.as_slice(),
                signed(now)?
            ],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// Forgets what a person chose for an app.
    ///
    /// # Errors
    /// [`Error`].
    pub fn drop_changes(&mut self, person: &str, node: &str, app: &str) -> Result<(), Error> {
        self.connection.execute(
            "DELETE FROM changes WHERE person = ?1 AND node = ?2 AND app = ?3",
            [person, node, app],
        )?;
        Ok(())
    }

    /// Removes the lists of changes that nobody touched for 30 days (C8 5).
    ///
    /// # Errors
    /// [`Error`].
    pub fn purge_changes(&mut self, now: u64) -> Result<(), Error> {
        self.connection.execute(
            "DELETE FROM changes WHERE changed <= ?1",
            [signed(now.saturating_sub(30 * 86_400))?],
        )?;
        Ok(())
    }

    /// What is in the files of a proposal, one after the other. `None` when it has none.
    ///
    /// # Errors
    /// [`Error`].
    pub fn proposal_files(&self, proposal: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .connection
            .query_row(
                "SELECT files FROM proposal_files WHERE proposal = ?1",
                [proposal],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The bytes of a list, by their SHA-256.
    ///
    /// # Errors
    /// [`Error`].
    pub fn proposal_list(&self, digest: &[u8; 32]) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .connection
            .query_row(
                "SELECT list FROM proposal_list WHERE digest = ?1",
                [digest.as_slice()],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The proposals that came in one list, oldest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn proposals_of_list(&self, digest: &[u8; 32]) -> Result<Vec<Proposal>, Error> {
        let mut statement = self
            .connection
            .prepare(&format!("{PROPOSAL} WHERE list = ?1 ORDER BY created, id"))?;
        let rows = statement.query_map([digest.as_slice()], proposal_row)?;
        rows.map(|row| proposal_of(row?)).collect()
    }

    /// How many bytes the approvals and files take that this person sent and that are still kept, and the drafts that
    /// they changed last.
    ///
    /// # Errors
    /// [`Error`].
    pub fn bytes_of(&self, person: &str) -> Result<u64, Error> {
        let n: i64 = self.connection.query_row(
            "SELECT coalesce(sum(length(intent) + coalesce((SELECT length(files) FROM proposal_files WHERE proposal = id), 0)), 0)
             + (SELECT coalesce(sum(length(CAST(draft AS BLOB))), 0) FROM draft WHERE person = ?1)
             FROM proposal WHERE proposer = ?1",
            [person],
            |r| r.get(0),
        )?;
        unsigned(n)
    }

    /// A proposal by its id.
    ///
    /// # Errors
    /// [`Error`].
    pub fn proposal(&self, id: &str) -> Result<Option<Proposal>, Error> {
        let row = self
            .connection
            .query_row(&format!("{PROPOSAL} WHERE id = ?1"), [id], proposal_row)
            .optional()?;
        row.map(proposal_of).transpose()
    }

    /// Every proposal that ends after `since`, oldest first. With more than `most`, the newest `most` of them.
    ///
    /// # Errors
    /// [`Error`].
    pub fn proposals(&self, since: u64, most: u32) -> Result<Vec<Proposal>, Error> {
        let mut statement = self.connection.prepare(&format!(
            "{PROPOSAL} WHERE expires > ?1 ORDER BY created DESC, id DESC LIMIT ?2"
        ))?;
        let rows = statement.query_map(params![signed(since)?, most], proposal_row)?;
        let mut found: Vec<Proposal> = rows
            .map(|row| proposal_of(row?))
            .collect::<Result<_, _>>()?;
        found.reverse();
        Ok(found)
    }

    /// The proposals whose id starts with these characters: at most two are asked for, since one is the only
    /// answer that names a proposal.
    ///
    /// # Errors
    /// [`Error`].
    pub fn proposals_starting(&self, prefix: &str) -> Result<Vec<Proposal>, Error> {
        let mut statement = self.connection.prepare(&format!(
            "{PROPOSAL} WHERE substr(id, 1, length(?1)) = ?1 ORDER BY created LIMIT 2"
        ))?;
        let rows = statement.query_map([prefix], proposal_row)?;
        rows.map(|row| proposal_of(row?)).collect()
    }

    /// The signatures held for a proposal, in the order they came.
    ///
    /// # Errors
    /// [`Error`].
    pub fn signatures(&self, proposal: &str) -> Result<Vec<StoredSignature>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT key, person, signature, added, over_list FROM proposal_signature WHERE proposal = ?1 ORDER BY added, rowid",
        )?;
        let rows = statement.query_map([proposal], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, bool>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (key, person, signature, added, over_list) = row?;
            Ok(StoredSignature {
                key,
                person,
                signature,
                added: unsigned(added)?,
                over_list,
            })
        })
        .collect()
    }

    /// Adds a signature to a proposal, and gives how many it holds now.
    ///
    /// # Errors
    /// [`Error`], which is a conflict for a second signature of one key.
    pub fn add_signature(
        &mut self,
        proposal: &str,
        signature: &StoredSignature,
    ) -> Result<u32, Error> {
        let transaction = self.connection.transaction()?;
        insert_signature(&transaction, proposal, signature)?;
        let count: i64 = transaction.query_row(
            "SELECT count(*) FROM proposal_signature WHERE proposal = ?1",
            [proposal],
            |r| r.get(0),
        )?;
        transaction.commit()?;
        u32::try_from(count).map_err(|_| Error::Value)
    }

    /// Notes how many signatures the work file queued last held.
    ///
    /// # Errors
    /// [`Error`].
    pub fn set_sent(&mut self, proposal: &str, signatures: u32) -> Result<(), Error> {
        self.connection.execute(
            "UPDATE proposal SET sent = ?2 WHERE id = ?1",
            params![proposal, signatures],
        )?;
        Ok(())
    }

    /// How many proposals have not ended yet.
    ///
    /// # Errors
    /// [`Error`].
    pub fn open_proposals(&self, now: u64) -> Result<u64, Error> {
        let n: i64 = self.connection.query_row(
            "SELECT count(*) FROM proposal WHERE expires > ?1",
            [signed(now)?],
            |r| r.get(0),
        )?;
        unsigned(n)
    }

    /// Every registered key, with its person and when it was added.
    ///
    /// # Errors
    /// [`Error`].
    pub fn keys(&self) -> Result<Vec<(String, String, u64)>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT person, key, added FROM signing_key ORDER BY person, added")?;
        let rows = statement.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        rows.map(|r| {
            let (person, key, added) = r?;
            Ok((person, key, unsigned(added)?))
        })
        .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        Beside, Bundle, Change, First, How, NewChanges, NewDraft, NewProposal, People, PersonEvent,
        Role, Session, SessionRule, State, StoredSignature,
    };

    fn open(name: &str) -> (std::path::PathBuf, People) {
        let dir = std::env::temp_dir().join(format!("swh-people-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let people = People::open(&dir.join("app.db")).unwrap();
        (dir, people)
    }

    /// Horizon looks at `app-1`, which needs nothing.
    fn forget(people: &mut People, now: u64) {
        people
            .keep_approvals("app-1", &BTreeSet::new(), now, now)
            .unwrap();
    }

    #[test]
    fn a_certificate_belongs_to_a_person_and_a_revoked_one_stays_revoked() {
        let (dir, mut people) = open("certificates");
        people
            .add("admin-ops", Role::Admin, State::Active, 100)
            .unwrap();
        assert!(
            people
                .add("admin-ops", Role::Viewer, State::Active, 100)
                .is_err()
        );
        people
            .record("aa", &[1; 32], "admin-ops", None, 100)
            .unwrap();
        people
            .record("bb", &[2; 32], "admin-ops", Some("aa"), 200)
            .unwrap();
        assert!(
            people
                .record("aa", &[3; 32], "admin-ops", None, 100)
                .is_err()
        );
        assert!(people.record("cc", &[3; 32], "nobody", None, 100).is_err());
        let found = people.certificate("bb").unwrap().unwrap();
        assert_eq!(found.replaces.as_deref(), Some("aa"));
        people.replaced("bb").unwrap();
        assert_eq!(people.certificate("bb").unwrap().unwrap().replaces, None);
        assert_eq!(
            people.serials("admin-ops").unwrap(),
            [("aa".to_owned(), 100), ("bb".to_owned(), 200)]
        );
        people.forget("aa").unwrap();
        assert_eq!(people.certificate("aa").unwrap(), None);
        assert!(people.set_state("admin-ops", State::Revoked, 200).unwrap());
        assert!(!people.set_state("admin-ops", State::Active, 300).unwrap());
        assert!(!people.set_password("admin-ops", "x", 300).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_version_2_database_takes_the_step_and_other_versions_are_refused() {
        let dir = std::env::temp_dir().join(format!("swh-people-{}-upgrade", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.db");
        {
            let old = rusqlite::Connection::open(&path).unwrap();
            old.execute_batch(
                "CREATE TABLE person (
                    name TEXT PRIMARY KEY NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer', 'auditor')),
                    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'revoked')),
                    changed INTEGER NOT NULL, hash TEXT, code BLOB,
                    code_until INTEGER NOT NULL DEFAULT 0, code_tries INTEGER NOT NULL DEFAULT 0,
                    last_sign_in INTEGER, first INTEGER NOT NULL DEFAULT 0
                ) STRICT;
                CREATE TABLE signing_key (key TEXT PRIMARY KEY NOT NULL, person TEXT NOT NULL REFERENCES person (name), added INTEGER NOT NULL) STRICT;
                INSERT INTO person (name, role, state, changed) VALUES ('admin-ops', 'admin', 'active', 1);
                PRAGMA user_version = 2;",
            )
            .unwrap();
        }
        let mut people = People::open(&path).unwrap();
        // The people of version 2 are still there, and the tables of version 3 work.
        assert!(people.person("admin-ops").unwrap().is_some());
        people
            .open_api_session(&[5; 32], "admin-ops", &[6; 32], 10, 3610)
            .unwrap();
        let held = people.api_session(&[5; 32]).unwrap().unwrap();
        assert_eq!((held.expires, held.about), (3610, None));
        // Version 8: the session of a link sends one thing, and one that signing in gave is never taken for one.
        people
            .open_link_session(&[7; 32], "admin-ops", &[6; 32], "deploy app-1", 10, 910)
            .unwrap();
        let link = people.api_session(&[7; 32]).unwrap().unwrap();
        assert_eq!(link.about.as_deref(), Some("deploy app-1"));
        assert!(people.use_link_session(&[7; 32]).unwrap());
        assert!(!people.use_link_session(&[7; 32]).unwrap());
        people.unuse_link_session(&[7; 32]).unwrap();
        assert!(people.use_link_session(&[7; 32]).unwrap());
        assert!(!people.use_link_session(&[5; 32]).unwrap());
        drop(people);
        for version in [1, super::PEOPLE_VERSION + 1] {
            let other = rusqlite::Connection::open(&path).unwrap();
            other
                .execute_batch(&format!("PRAGMA user_version = {version};"))
                .unwrap();
            drop(other);
            assert!(matches!(People::open(&path), Err(crate::Error::Version(v)) if v == version));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn proposals_hold_signatures_once_per_key_and_tokens_end_with_the_person() {
        let (dir, mut people) = open("proposals");
        people
            .add("admin-ops", Role::Admin, State::Active, 100)
            .unwrap();
        people
            .add("admin-dev", Role::Operator, State::Active, 100)
            .unwrap();
        let new = |id: &'static str, created: u64, expires: u64| NewProposal {
            id,
            node: "app-1",
            app: Some("shop"),
            docker: None,
            environment: Some("production"),
            action: "deploy",
            proposer: "admin-dev",
            created,
            expires,
            intent: b"intent bytes",
            digest: &[3; 32],
            generation: 4,
            files: None,
        };
        let add = |people: &mut People, one: &NewProposal<'_>| {
            people.add_proposals(std::slice::from_ref(one), &Beside::default(), 100)
        };
        add(&mut people, &new("7k2f9qxm4a8b6c3d5e1g0h2j4n", 200, 3800)).unwrap();
        assert!(
            add(&mut people, &new("7k2f9qxm4a8b6c3d5e1g0h2j4n", 201, 3801))
                .unwrap_err()
                .is_conflict()
        );
        add(&mut people, &new("0aaaaaaaaaaaaaaaaaaaaaaaaa", 100, 500)).unwrap();
        // Oldest first, and only those that end after `since`.
        let ids: Vec<String> = people
            .proposals(0, 10)
            .unwrap()
            .into_iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(
            ids,
            ["0aaaaaaaaaaaaaaaaaaaaaaaaa", "7k2f9qxm4a8b6c3d5e1g0h2j4n"]
        );
        assert_eq!(people.proposals(600, 10).unwrap().len(), 1);
        // The newest are kept when there are more than asked for, and they still come oldest first.
        let two: Vec<String> = people
            .proposals(0, 1)
            .unwrap()
            .into_iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(two, ["7k2f9qxm4a8b6c3d5e1g0h2j4n"]);
        assert_eq!(people.proposals_starting("7k2f9qxm").unwrap().len(), 1);
        assert!(people.proposals_starting("7k2f9qxz").unwrap().is_empty());
        assert_eq!(people.open_proposals(600).unwrap(), 1);
        // A signature once for each key.
        let signature = |key: &str, at| StoredSignature {
            key: key.to_owned(),
            person: "admin-ops".to_owned(),
            signature: b"sig".to_vec(),
            added: at,
            over_list: false,
        };
        assert_eq!(
            people
                .add_signature("7k2f9qxm4a8b6c3d5e1g0h2j4n", &signature("key-a", 300))
                .unwrap(),
            1
        );
        assert!(
            people
                .add_signature("7k2f9qxm4a8b6c3d5e1g0h2j4n", &signature("key-a", 301))
                .unwrap_err()
                .is_conflict()
        );
        assert_eq!(
            people
                .add_signature("7k2f9qxm4a8b6c3d5e1g0h2j4n", &signature("key-b", 302))
                .unwrap(),
            2
        );
        assert_eq!(
            people
                .signatures("7k2f9qxm4a8b6c3d5e1g0h2j4n")
                .unwrap()
                .len(),
            2
        );
        people.set_sent("7k2f9qxm4a8b6c3d5e1g0h2j4n", 2).unwrap();
        assert_eq!(
            people
                .proposal("7k2f9qxm4a8b6c3d5e1g0h2j4n")
                .unwrap()
                .unwrap()
                .sent,
            2
        );
        // Keys are replaced as a set, and one that another person holds is refused whole.
        people
            .set_keys("admin-ops", &["key-1", "key-2"], 400)
            .unwrap();
        assert!(
            people
                .set_keys("admin-dev", &["key-2", "key-3"], 401)
                .unwrap_err()
                .is_conflict()
        );
        assert!(people.person_keys("admin-dev").unwrap().is_empty());
        people
            .set_keys("admin-ops", &["key-2", "key-9"], 402)
            .unwrap();
        assert_eq!(people.person_keys("admin-ops").unwrap(), ["key-2", "key-9"]);
        // Tokens end with the person's sessions, and when they run out.
        people
            .open_api_session(&[1; 32], "admin-ops", &[2; 32], 100, 3700)
            .unwrap();
        people.end_sessions("admin-ops").unwrap();
        assert_eq!(people.api_session(&[1; 32]).unwrap(), None);
        people
            .open_api_session(&[1; 32], "admin-ops", &[2; 32], 100, 3700)
            .unwrap();
        people.purge_api(3701).unwrap();
        assert_eq!(people.api_session(&[1; 32]).unwrap(), None);
        // A proposal that ended 30 days ago goes, with its signatures.
        forget(&mut people, 3800 + 30 * 86_400 + 1);
        assert!(
            people
                .proposal("7k2f9qxm4a8b6c3d5e1g0h2j4n")
                .unwrap()
                .is_none()
        );
        assert!(
            people
                .signatures("7k2f9qxm4a8b6c3d5e1g0h2j4n")
                .unwrap()
                .is_empty()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_code_is_void_after_five_tries_and_sessions_end_with_a_reset() {
        let (dir, mut people) = open("codes");
        people
            .add("admin-kim", Role::Viewer, State::Pending, 100)
            .unwrap();
        assert!(people.open_code("admin-kim", &[7; 32], 200, 100).unwrap());
        for _ in 0..4 {
            people.wrong_code("admin-kim", 5).unwrap();
        }
        let kim = people.person("admin-kim").unwrap().unwrap();
        assert_eq!((kim.code_tries, kim.code), (4, Some([7; 32])));
        people.wrong_code("admin-kim", 5).unwrap();
        assert_eq!(people.person("admin-kim").unwrap().unwrap().code, None);
        assert!(
            people
                .set_password("admin-kim", "$argon2id$x", 101)
                .unwrap()
        );
        assert_eq!(
            people.person("admin-kim").unwrap().unwrap().state,
            State::Active
        );
        let session = Session {
            person: "admin-kim".to_owned(),
            serial: "aa".to_owned(),
            digest: [1; 32],
            csrf: [2; 32],
            created: 100,
            used: 100,
        };
        people.open_session(&[9; 32], &session).unwrap();
        people.used(&[9; 32], 150).unwrap();
        assert_eq!(people.session(&[9; 32]).unwrap().unwrap().used, 150);
        people.open_code("admin-kim", &[8; 32], 300, 160).unwrap();
        assert_eq!(people.session(&[9; 32]).unwrap(), None);
        people.open_session(&[9; 32], &session).unwrap();
        // Last used at 100: it is over 30 minutes later, and 5 minutes later once an Admin chose that.
        people.purge(100 + 1799, 0).unwrap();
        assert!(people.session(&[9; 32]).unwrap().is_some());
        people
            .set_session_rule(SessionRule {
                idle_minutes: 5,
                life_hours: 12,
            })
            .unwrap();
        people.purge(100 + 299, 0).unwrap();
        assert!(people.session(&[9; 32]).unwrap().is_some());
        people.purge(100 + 300, 0).unwrap();
        assert_eq!(people.session(&[9; 32]).unwrap(), None);
        // The database itself holds no longer time.
        for (idle, life) in [(31, 12), (30, 13)] {
            let forced = people.connection.execute(
                "UPDATE session_rule SET idle_minutes = ?1, life_hours = ?2",
                [idle, life],
            );
            assert!(forced.is_err());
        }

        people.failed("admin-kim", "aa", 100).unwrap();
        people.failed("admin-kim", "aa", 120).unwrap();
        assert_eq!(people.failures("admin-kim", 110).unwrap(), [120]);
        people
            .signed_in("admin-kim", "aa", How::Password, 130)
            .unwrap();
        assert!(people.failures("admin-kim", 0).unwrap().is_empty());

        people
            .add_key("admin-kim", "sk-ssh-ed25519@openssh.com AAAA", 100)
            .unwrap();
        assert!(
            people
                .add_key("admin-kim", "sk-ssh-ed25519@openssh.com AAAA", 100)
                .is_err()
        );
        assert_eq!(people.keys().unwrap().len(), 1);
        assert!(
            people
                .remove_key("admin-kim", "sk-ssh-ed25519@openssh.com AAAA")
                .unwrap()
        );
        assert_eq!(people.list().unwrap().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_first_person_replaces_everyone_and_is_taken_in_once() {
        let (dir, mut people) = open("first");
        let first = First {
            name: "admin-ops",
            role: Role::Admin,
            hash: "$argon2id$x",
            serial: "aa",
            digest: &[1; 32],
            key: Some("sk-ssh-ed25519@openssh.com AAAA"),
        };
        assert!(people.import_first(&first, 100).unwrap());
        assert!(!people.import_first(&first, 101).unwrap());
        assert!(people.person("admin-ops").unwrap().unwrap().first);
        people
            .add("admin-kim", Role::Viewer, State::Pending, 110)
            .unwrap();
        let chosen = NewChanges {
            person: "admin-ops",
            node: "app-1",
            app: "web",
            list: b"list",
            digest: &[3; 32],
        };
        assert!(people.put_changes(&chosen, 120).unwrap());
        // Setup went back: a new name, a new certificate and no key.
        let again = First {
            name: "admin-lead",
            serial: "bb",
            digest: &[2; 32],
            key: None,
            ..first
        };
        assert!(people.import_first(&again, 200).unwrap());
        let list = people.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(
            (list[0].name.as_str(), list[0].state),
            ("admin-lead", State::Active)
        );
        assert_eq!(people.certificate("aa").unwrap(), None);
        assert!(people.keys().unwrap().is_empty());
        assert_eq!(people.changes("admin-ops", "app-1", "web").unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sign_ins_are_listed_newest_first_and_old_ones_go() {
        let (dir, mut people) = open("sign-ins");
        let day = 86_400;
        people
            .signed_in("admin-ops", "aa", How::Password, day)
            .unwrap();
        people.failed("admin-ops", "aa", day + 1).unwrap();
        people.refused_key("admin-ops", "aa", day + 2).unwrap();
        people
            .signed_in("admin-ops", "aa", How::Key, day + 3)
            .unwrap();
        let list = people.sign_ins(10).unwrap();
        let shown: Vec<(u64, How, bool)> = list.iter().map(|s| (s.at, s.how, s.ok)).collect();
        assert_eq!(
            shown,
            [
                (day + 3, How::Key, true),
                (day + 2, How::Key, false),
                (day + 1, How::Password, false),
                (day, How::Password, true)
            ]
        );
        // A refused key counts toward no lock: only the wrong password is a failure.
        assert_eq!(people.failures("admin-ops", 0).unwrap(), Vec::<u64>::new());
        people
            .signed_in("admin-ops", "aa", How::Password, 91 * day + 2)
            .unwrap();
        let kept: Vec<u64> = people.sign_ins(10).unwrap().iter().map(|s| s.at).collect();
        assert_eq!(kept, [91 * day + 2, day + 3, day + 2]);
        drop(people);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bundle_sent_twice_keeps_its_name() {
        let (dir, mut people) = open("bundles");
        let mut bundle = Bundle {
            id: "01hzy3k6q8m4t2v0b9d7f5g3j1".to_owned(),
            digest: [7; 32],
            version: 8,
            applies_to: "*".to_owned(),
            policy: b"policy".to_vec(),
            signatures: b"one".to_vec(),
            submitter: "admin-ops".to_owned(),
            created: 100,
        };
        let first = people.add_bundle(&bundle, &["web-1".to_owned()]).unwrap();
        bundle.id = "01hzy3k6q8m4t2v0b9d7f5g3j2".to_owned();
        bundle.signatures = b"two".to_vec();
        let again = people.add_bundle(&bundle, &["app-1".to_owned()]).unwrap();
        assert_eq!(first, again);
        let held = people.bundles(10).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].signatures, b"two");
        assert_eq!(held[0].version, 8);
        assert_eq!(people.bundle_nodes(&first).unwrap(), ["app-1", "web-1"]);
        drop(people);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_key_has_a_name_for_as_long_as_it_is_held_and_changes_are_kept() {
        let (dir, mut people) = open("names");
        people
            .add("admin-ops", Role::Admin, State::Active, 100)
            .unwrap();
        people.add_key("admin-ops", "key a", 100).unwrap();
        people.add_key("admin-ops", "key b", 101).unwrap();
        people.name_key("key b", "Spare").unwrap();
        people.name_key("key b", "Safe").unwrap();
        assert!(people.name_key("key c", "Nobody's").is_err());
        let names = |people: &People| -> Vec<String> {
            let held = people.held_keys("admin-ops").unwrap();
            held.into_iter().map(|held| held.name).collect()
        };
        assert_eq!(names(&people), ["", "Safe"]);
        // Its name goes with it, both ways.
        people.set_keys("admin-ops", &["key a"], 102).unwrap();
        people.add_key("admin-ops", "key b", 103).unwrap();
        assert_eq!(names(&people), ["", ""]);
        people.name_key("key a", "First").unwrap();
        assert!(people.remove_key("admin-ops", "key a").unwrap());
        assert_eq!(names(&people), [""]);

        let event = |at: u64, by: Option<&str>, what| PersonEvent {
            at,
            by: by.map(str::to_owned),
            person: "admin-ops".to_owned(),
            what,
            detail: "admin".to_owned(),
        };
        let day = 86_400;
        for change in Change::ALL {
            people.note(&event(day, None, change)).unwrap();
        }
        let held = people.person_events(100).unwrap().len();
        assert_eq!(held, Change::ALL.len());
        let last = event(92 * day, Some("admin-lee"), Change::Revoked);
        people.note(&last).unwrap();
        assert_eq!(people.person_events(100).unwrap(), [last]);
        drop(people);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_icon_is_kept_changed_and_forgotten() {
        let (dir, mut people) = open("icons");
        let logo = Some(("logos", "immich"));
        people.set_icon("web-1", Some("photos"), logo).unwrap();
        people
            .set_icon("web-1", None, Some(("letters", "W1")))
            .unwrap();
        people.set_icon("edge-1", Some("photos"), logo).unwrap();
        people
            .set_icon("web-1", Some("photos"), Some(("symbols", "camera")))
            .unwrap();
        let held = |people: &People| -> Vec<String> {
            let list = people.icons().unwrap();
            list.iter()
                .map(|i| format!("{} {} {} {}", i.node, i.app, i.library, i.name))
                .collect()
        };
        assert_eq!(
            held(&people),
            [
                "edge-1 photos logos immich",
                "web-1  letters W1",
                "web-1 photos symbols camera"
            ]
        );
        people.set_icon("web-1", Some("photos"), None).unwrap();
        assert_eq!(people.icons().unwrap().len(), 2);
        people.forget_icons("web-1").unwrap();
        assert_eq!(held(&people), ["edge-1 photos logos immich"]);
        drop(people);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// An upgraded database has the tables of a new one.
    #[test]
    fn what_comes_in_a_list_is_kept_whole_and_goes_whole() {
        let (dir, mut people) = open("lists");
        people
            .add("admin-ops", Role::Admin, State::Active, 100)
            .unwrap();
        const WEB: &str = "3m8v1x7c5n2b9k4j6h0g8f3d2s";
        const DB: &str = "5q2w8r4t6y1p9a3s7d0f5g2h4j";
        const LOCK: &str = "7d4g7j0m3q6t9w2z5b8e1h4n8k";
        let app = NewProposal {
            id: WEB,
            node: "app-1",
            app: Some("web"),
            docker: None,
            environment: Some("production"),
            action: "deploy",
            proposer: "admin-ops",
            created: 200,
            expires: 3800,
            intent: b"twelve bytes",
            digest: &[3; 32],
            generation: 1,
            files: Some(b"in the files"),
        };
        let docker = NewProposal {
            id: DB,
            app: None,
            docker: Some(&[7; 32]),
            action: "stop",
            digest: &[4; 32],
            generation: 0,
            files: None,
            expires: 900,
            ..app
        };
        let signature = StoredSignature {
            key: "key-a".to_owned(),
            person: "admin-ops".to_owned(),
            signature: b"sig".to_vec(),
            added: 200,
            over_list: true,
        };
        let beside = Beside {
            list: Some((&[9; 32], b"the list")),
            signature: Some(&signature),
            ..Beside::default()
        };
        // One that cannot be stored takes the others with it.
        let twice = people.add_proposals(&[app, docker, app], &beside, 200);
        assert!(twice.unwrap_err().is_conflict());
        assert_eq!(people.open_proposals(0).unwrap(), 0);
        assert_eq!(people.proposal_list(&[9; 32]).unwrap(), None);
        people.add_proposals(&[app, docker], &beside, 200).unwrap();
        let held = people.proposals_of_list(&[9; 32]).unwrap();
        assert_eq!(held.len(), 2);
        assert_eq!((held[0].id.as_str(), held[0].docker), (WEB, None));
        assert_eq!(
            (held[1].app.as_ref(), held[1].docker),
            (None, Some([7; 32]))
        );
        for one in &held {
            assert_eq!(one.list, Some([9; 32]));
            assert_eq!(
                people.signatures(&one.id).unwrap(),
                std::slice::from_ref(&signature)
            );
        }
        let files = people.proposal_files(WEB).unwrap();
        assert_eq!(files.as_deref(), Some(&b"in the files"[..]));
        assert_eq!(people.proposal_files(DB).unwrap(), None);
        // The draft goes with the one that it was sent with, and the next one takes its place.
        let lock = NewProposal {
            id: LOCK,
            app: None,
            environment: None,
            action: "unlock",
            files: None,
            ..app
        };
        let alone = Beside {
            draft: Some("services: {}"),
            ..Beside::default()
        };
        people.add_proposals(&[lock], &alone, 200).unwrap();
        assert_eq!(people.draft("app-1", "web").unwrap(), None);
        let kept = people.proposal(LOCK).unwrap().unwrap();
        assert_eq!((kept.app, kept.environment, kept.list), (None, None, None));
        for text in ["services: {}", "services: {web: {}}"] {
            let id = if text.len() > 12 {
                "0aaaaaaaaaaaaaaaaaaaaaaaaa"
            } else {
                "0bbbbbbbbbbbbbbbbbbbbbbbbb"
            };
            let beside = Beside {
                draft: Some(text),
                ..Beside::default()
            };
            let next = NewProposal {
                id,
                files: None,
                ..app
            };
            people.add_proposals(&[next], &beside, 200).unwrap();
            assert_eq!(people.draft("app-1", "web").unwrap().as_deref(), Some(text));
        }
        // The five approvals, one with files, and the draft.
        assert_eq!(people.bytes_of("admin-ops").unwrap(), 5 * 12 + 12 + 19);
        assert_eq!(people.bytes_of("admin-dev").unwrap(), 0);
        // The list stays for as long as one of its proposals does.
        let month = 30 * 86_400;
        forget(&mut people, 900 + month + 1);
        assert_eq!(people.proposals_of_list(&[9; 32]).unwrap().len(), 1);
        assert!(people.proposal_list(&[9; 32]).unwrap().is_some());
        forget(&mut people, 3800 + month + 1);
        assert_eq!(people.proposal_list(&[9; 32]).unwrap(), None);
        assert_eq!(people.proposal_files(WEB).unwrap(), None);
        assert_eq!(people.bytes_of("admin-ops").unwrap(), 19);
        // It counts for whoever changed it last, in bytes and not in letters.
        let draft = NewDraft {
            node: "app-1",
            app: "web",
            draft: "gr\u{fc}n",
            person: "admin-dev",
        };
        people.put_draft(&draft, 300).unwrap();
        assert_eq!(
            people.draft("app-1", "web").unwrap().as_deref(),
            Some("gr\u{fc}n")
        );
        let bytes = ["admin-ops", "admin-dev"].map(|name| people.bytes_of(name).unwrap());
        assert_eq!(bytes, [0, 5]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// C8 5: one list for each person and app, a hundred for a person, gone 30 days after its last change or when an
    /// approval carries it out.
    #[test]
    fn a_person_has_one_list_of_changes_for_an_app() {
        const DAY: u64 = 86_400;
        let (dir, mut people) = open("changes");
        let new = |person, app, list: &'static [u8], digest| NewChanges {
            person,
            node: "app-1",
            app,
            list,
            digest,
        };
        let held = |people: &People, person: &str, app: &str| {
            people.changes(person, "app-1", app).unwrap()
        };
        let one = new("admin-ops", "web", b"one", &[1; 32]);
        assert!(people.put_changes(&one, 0).unwrap());
        let theirs = new("admin-dev", "web", b"theirs", &[1; 32]);
        assert!(people.put_changes(&theirs, 20 * DAY).unwrap());
        assert_eq!(held(&people, "admin-ops", "web").unwrap(), b"one");
        assert_eq!(held(&people, "admin-dev", "web").unwrap(), b"theirs");
        assert_eq!(held(&people, "admin-ops", "db"), None);
        assert_eq!(people.changes("admin-ops", "app-2", "web").unwrap(), None);

        // A change makes the 30 days start again.
        let two = new("admin-ops", "web", b"two", &[2; 32]);
        assert!(people.put_changes(&two, 10 * DAY).unwrap());
        people.purge_changes(40 * DAY - 1).unwrap();
        assert_eq!(held(&people, "admin-ops", "web").unwrap(), b"two");
        people.purge_changes(40 * DAY).unwrap();
        assert_eq!(held(&people, "admin-ops", "web"), None);
        assert!(held(&people, "admin-dev", "web").is_some());

        // A hundred, and no more. One that is there can still change, and another person has a hundred of their own.
        let names: Vec<String> = (0..101).map(|n| format!("app-{n}")).collect();
        for name in &names[..100] {
            let next = new("admin-ops", name, b"one", &[1; 32]);
            assert!(people.put_changes(&next, 200).unwrap());
        }
        let last = new("admin-ops", &names[100], b"one", &[1; 32]);
        assert!(!people.put_changes(&last, 200).unwrap());
        assert_eq!(held(&people, "admin-ops", &names[100]), None);
        let again = new("admin-ops", &names[7], b"two", &[2; 32]);
        assert!(people.put_changes(&again, 200).unwrap());
        let theirs = new("admin-dev", &names[100], b"one", &[1; 32]);
        assert!(people.put_changes(&theirs, 200).unwrap());
        people
            .drop_changes("admin-ops", "app-1", &names[7])
            .unwrap();
        assert!(people.put_changes(&last, 200).unwrap());

        // An approval takes with it what its proposer chose for this app, when that is still the same.
        let sent = |id, digest| {
            let approval = NewProposal {
                id,
                node: "app-1",
                app: Some("app-5"),
                docker: None,
                environment: Some("production"),
                action: "deploy",
                proposer: "admin-ops",
                created: 200,
                expires: 900,
                intent: b"approval",
                digest: &[9; 32],
                generation: 1,
                files: None,
            };
            let beside = Beside {
                changes: Some(digest),
                ..Beside::default()
            };
            (approval, beside)
        };
        let theirs = new("admin-dev", "app-5", b"one", &[1; 32]);
        assert!(people.put_changes(&theirs, 200).unwrap());
        for (id, digest, stays) in &[
            ("0aaaaaaaaaaaaaaaaaaaaaaaaa", [2; 32], true),
            ("0bbbbbbbbbbbbbbbbbbbbbbbbb", [1; 32], false),
        ] {
            let (approval, beside) = sent(id, digest);
            people.add_proposals(&[approval], &beside, 200).unwrap();
            assert_eq!(held(&people, "admin-ops", "app-5").is_some(), *stays);
        }
        assert!(held(&people, "admin-ops", "app-6").is_some());
        assert!(held(&people, "admin-dev", "app-5").is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_version_3_database_takes_the_step_to_the_same_tables() {
        let tables = |people: &People| -> Vec<String> {
            let mut statement = people
                .connection
                .prepare("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
                .unwrap();
            statement
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let (fresh_dir, fresh) = open("fresh");
        let (dir, old) = open("from-3");
        old.connection
            .execute_batch(
                "DROP TABLE changes; DROP INDEX proposal_digest; ALTER TABLE proposal DROP COLUMN named; DROP TABLE draft; DROP TABLE proposal_list; DROP TABLE proposal_files; ALTER TABLE proposal_signature DROP COLUMN over_list; DROP INDEX proposal_list_of; ALTER TABLE proposal DROP COLUMN list; ALTER TABLE proposal DROP COLUMN docker;
                 INSERT INTO proposal (id, node, app, environment, action, proposer, created, expires, intent, digest, generation)
                 VALUES ('7k2f9qxm4a8b6c3d5e1g0h2j4n', 'app-1', 'shop', 'production', 'deploy', 'admin-dev', 200, 3800, x'00', zeroblob(32), 4);
                 ALTER TABLE api_session DROP COLUMN used; ALTER TABLE api_session DROP COLUMN about; DROP TABLE icon; DROP TABLE key_name; DROP TABLE person_event; DROP TABLE session_rule; DROP TABLE bundle_node; DROP TABLE bundle; DROP TABLE sign_in; PRAGMA user_version = 3;",
            )
            .unwrap();
        drop(old);
        let upgraded = People::open(&dir.join("app.db")).unwrap();
        assert_eq!(tables(&upgraded), tables(&fresh));
        // What waited is of version 1 and no server takes it. It is kept, and it waits no more.
        assert_eq!(upgraded.open_proposals(200).unwrap(), 0);
        let old = upgraded.proposal("7k2f9qxm4a8b6c3d5e1g0h2j4n").unwrap();
        assert_eq!(old.unwrap().app.as_deref(), Some("shop"));
        drop((upgraded, fresh));
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(fresh_dir).unwrap();
    }

    #[test]
    fn an_approval_stays_while_its_server_names_it() {
        const DAY: u64 = 86_400;
        const IN_FORCE: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";
        const OTHER: &str = "3m8v1x7c5n2b9k4j6h0g8f3d2s";
        let (dir, mut people) = open("kept");
        let one = |id, node, digest| NewProposal {
            id,
            node,
            app: Some("web"),
            docker: None,
            environment: Some("production"),
            action: "deploy",
            proposer: "admin-ops",
            created: 0,
            expires: 900,
            intent: b"approval",
            digest,
            generation: 1,
            files: Some(b"files"),
        };
        let (first, second, third) = ([1; 32], [2; 32], [3; 32]);
        let new = [
            one(IN_FORCE, "app-1", &first),
            one(OTHER, "app-1", &second),
            one("5q2w8r4t6y1p9a3s7d0f5g2h4j", "app-2", &third),
        ];
        people.add_proposals(&new, &Beside::default(), 0).unwrap();
        assert_eq!(people.proposal_nodes().unwrap(), ["app-1", "app-2"]);
        let held = |people: &People| {
            [first, second, third].map(|digest| people.approval(&digest).unwrap().is_some())
        };
        // What a server names stays, with its files. It says nothing about what is for another server.
        let both = BTreeSet::from([first, third]);
        let now = 100 * DAY;
        people.keep_approvals("app-1", &both, now, now).unwrap();
        assert_eq!(held(&people), [true, false, true]);
        assert!(people.proposal_files(IN_FORCE).unwrap().is_some());
        assert_eq!(people.proposal_files(OTHER).unwrap(), None);
        people
            .keep_approvals("app-2", &BTreeSet::new(), now, now)
            .unwrap();
        assert_eq!(held(&people), [true, false, false]);
        // Nobody names it any more: 30 days longer, and not a second less.
        forget(&mut people, now + 30 * DAY);
        assert_eq!(held(&people), [true, false, false]);
        forget(&mut people, now + 30 * DAY + 1);
        assert_eq!(held(&people), [false; 3]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_old_report_takes_no_approval_away() {
        const DAY: u64 = 86_400;
        const ID: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";
        let (dir, mut people) = open("old-report");
        let new = NewProposal {
            id: ID,
            node: "app-1",
            app: Some("web"),
            docker: None,
            environment: Some("production"),
            action: "deploy",
            proposer: "admin-ops",
            created: 9 * DAY,
            expires: 10 * DAY,
            intent: b"approval",
            digest: &[1; 32],
            generation: 1,
            files: None,
        };
        people.add_proposals(&[new], &Beside::default(), 0).unwrap();
        // The server spoke last before it could have taken this, or so shortly after that it may still have been at it.
        for known in [0, 9 * DAY, 10 * DAY, 11 * DAY] {
            people
                .keep_approvals("app-1", &BTreeSet::new(), known, 400 * DAY)
                .unwrap();
            assert!(people.proposal(ID).unwrap().is_some(), "{known}");
        }
        people
            .keep_approvals("app-1", &BTreeSet::new(), 11 * DAY + 1, 400 * DAY)
            .unwrap();
        assert_eq!(people.proposal(ID).unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
