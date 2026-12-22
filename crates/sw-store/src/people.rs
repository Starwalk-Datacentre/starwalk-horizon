//! `app.db`: the people, the certificates that the issuer made for them, their passwords and activation codes,
//! their sessions and signing keys (contract C7 6, 7 and 9). A certificate is accepted only if its serial and
//! the SHA-256 of the whole of it are recorded for a person who is not revoked. Only the web process opens it,
//! and root for recovery.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{Error, open_to_write, signed, unsigned};

const VERSION: i64 = 3;
const SCHEMA: &str = "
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
";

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
}

/// A proposal to store: the intent as Horizon made it, and what the lists show.
#[derive(Clone, Copy, Debug)]
pub struct NewProposal<'a> {
    /// The intent's id.
    pub id: &'a str,
    pub node: &'a str,
    pub app: &'a str,
    pub environment: &'a str,
    pub action: &'a str,
    pub proposer: &'a str,
    pub created: u64,
    pub expires: u64,
    /// The canonical bytes of the intent, which are what people sign.
    pub intent: &'a [u8],
    /// The SHA-256 of those bytes.
    pub digest: &'a [u8; 32],
    pub generation: u32,
}

/// A stored proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub id: String,
    pub node: String,
    pub app: String,
    pub environment: String,
    pub action: String,
    pub proposer: String,
    pub created: u64,
    pub expires: u64,
    pub intent: Vec<u8>,
    pub digest: [u8; 32],
    pub generation: u32,
    /// How many signatures were in the work file queued last, 0 if none was.
    pub sent: u32,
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

const PROPOSAL: &str = "SELECT id, node, app, environment, action, proposer, created, expires, intent, digest, generation, sent FROM proposal";

type ProposalRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    i64,
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
);

fn proposal_row(r: &Row<'_>) -> rusqlite::Result<ProposalRow> {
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
        r.get(10)?,
        r.get(11)?,
    ))
}

fn proposal_of(row: ProposalRow) -> Result<Proposal, Error> {
    let (
        id,
        node,
        app,
        environment,
        action,
        proposer,
        created,
        expires,
        intent,
        d,
        generation,
        sent,
    ) = row;
    Ok(Proposal {
        id,
        node,
        app,
        environment,
        action,
        proposer,
        created: unsigned(created)?,
        expires: unsigned(expires)?,
        intent,
        digest: digest(d)?,
        generation: u32::try_from(generation).map_err(|_| Error::Value)?,
        sent: u32::try_from(sent).map_err(|_| Error::Value)?,
    })
}

const PERSON: &str = "SELECT name, role, state, hash, code, code_until, code_tries, last_sign_in, first, changed FROM person";

/// `app.db`.
#[derive(Debug)]
pub struct People {
    connection: Connection,
}

impl People {
    /// Opens it, making it if there is none, mode 0600: it is the web process's alone.
    ///
    /// # Errors
    /// [`Error`].
    pub fn open(path: &Path) -> Result<People, Error> {
        Ok(People {
            connection: open_to_write(path, 0o600, VERSION, SCHEMA, &[(2, TO_VERSION_3)])?,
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
             DELETE FROM person;",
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
    pub fn signed_in(&mut self, name: &str, now: u64) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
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
    pub fn failed(&mut self, name: &str, now: u64) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO failure (person, at) VALUES (?1, ?2)",
            params![name, signed(now)?],
        )?;
        Ok(())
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

    /// Removes sessions idle since `idle` or made before `made`, and failures from before `made`.
    ///
    /// # Errors
    /// [`Error`].
    pub fn purge(&mut self, idle: u64, made: u64) -> Result<(), Error> {
        self.connection.execute(
            "DELETE FROM session WHERE used < ?1 OR created < ?2",
            params![signed(idle)?, signed(made)?],
        )?;
        self.connection
            .execute("DELETE FROM failure WHERE at < ?1", [signed(made)?])?;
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

    /// The session of a token of `sw`.
    ///
    /// # Errors
    /// [`Error`].
    pub fn api_session(&self, token: &[u8; 32]) -> Result<Option<ApiSession>, Error> {
        type Found = (String, Vec<u8>, i64, i64);
        let row: Option<Found> = self
            .connection
            .query_row(
                "SELECT person, digest, created, expires FROM api_session WHERE token = ?1",
                [token.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        row.map(|(person, d, created, expires)| {
            Ok(ApiSession {
                person,
                digest: digest(d)?,
                created: unsigned(created)?,
                expires: unsigned(expires)?,
            })
        })
        .transpose()
    }

    /// Removes the tokens that have ended, and proposals that ended 30 days ago or more.
    ///
    /// # Errors
    /// [`Error`].
    pub fn purge_api(&mut self, now: u64) -> Result<(), Error> {
        self.connection
            .execute("DELETE FROM api_session WHERE expires < ?1", [signed(now)?])?;
        let old = signed(now.saturating_sub(30 * 86_400))?;
        self.connection.execute(
            "DELETE FROM proposal_signature WHERE proposal IN (SELECT id FROM proposal WHERE expires < ?1)",
            [old],
        )?;
        self.connection
            .execute("DELETE FROM proposal WHERE expires < ?1", [old])?;
        Ok(())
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

    /// Stores a new proposal.
    ///
    /// # Errors
    /// [`Error`], which is a conflict for an id held already.
    pub fn add_proposal(&mut self, new: &NewProposal<'_>) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO proposal (id, node, app, environment, action, proposer, created, expires, intent, digest, generation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                new.id,
                new.node,
                new.app,
                new.environment,
                new.action,
                new.proposer,
                signed(new.created)?,
                signed(new.expires)?,
                new.intent,
                new.digest.as_slice(),
                new.generation
            ],
        )?;
        Ok(())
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

    /// The highest generation that a proposal of this app on this node carries, among those that end after
    /// `since`, if there is one.
    ///
    /// # Errors
    /// [`Error`].
    pub fn highest_generation(
        &self,
        node: &str,
        app: &str,
        since: u64,
    ) -> Result<Option<u32>, Error> {
        let found: Option<i64> = self.connection.query_row(
            "SELECT max(generation) FROM proposal WHERE node = ?1 AND app = ?2 AND expires > ?3",
            params![node, app, signed(since)?],
            |r| r.get(0),
        )?;
        found
            .map(|n| u32::try_from(n).map_err(|_| Error::Value))
            .transpose()
    }

    /// The signatures held for a proposal, in the order they came.
    ///
    /// # Errors
    /// [`Error`].
    pub fn signatures(&self, proposal: &str) -> Result<Vec<StoredSignature>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT key, person, signature, added FROM proposal_signature WHERE proposal = ?1 ORDER BY added, rowid",
        )?;
        let rows = statement.query_map([proposal], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (key, person, signature, added) = row?;
            Ok(StoredSignature {
                key,
                person,
                signature,
                added: unsigned(added)?,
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
        transaction.execute(
            "INSERT INTO proposal_signature (proposal, key, person, signature, added) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                proposal,
                signature.key,
                signature.person,
                signature.signature,
                signed(signature.added)?
            ],
        )?;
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
    use super::{First, NewProposal, People, Role, Session, State, StoredSignature};

    fn open(name: &str) -> (std::path::PathBuf, People) {
        let dir = std::env::temp_dir().join(format!("swh-people-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let people = People::open(&dir.join("app.db")).unwrap();
        (dir, people)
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
        assert_eq!(people.api_session(&[5; 32]).unwrap().unwrap().expires, 3610);
        drop(people);
        for version in [1, 4] {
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
            app: "shop",
            environment: "production",
            action: "deploy",
            proposer: "admin-dev",
            created,
            expires,
            intent: b"intent bytes",
            digest: &[3; 32],
            generation: 4,
        };
        people
            .add_proposal(&new("7k2f9qxm4a8b6c3d5e1g0h2j4n", 200, 3800))
            .unwrap();
        assert!(
            people
                .add_proposal(&new("7k2f9qxm4a8b6c3d5e1g0h2j4n", 201, 3801))
                .unwrap_err()
                .is_conflict()
        );
        people
            .add_proposal(&new("0aaaaaaaaaaaaaaaaaaaaaaaaa", 100, 500))
            .unwrap();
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
        assert_eq!(
            people.highest_generation("app-1", "shop", 0).unwrap(),
            Some(4)
        );
        assert_eq!(
            people.highest_generation("app-1", "other", 0).unwrap(),
            None
        );
        // One that ended before `since` is not looked at.
        assert_eq!(
            people.highest_generation("app-1", "shop", 3801).unwrap(),
            None
        );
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
        people.purge_api(3800 + 30 * 86_400 + 1).unwrap();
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
        people.purge(151, 0).unwrap();
        assert_eq!(people.session(&[9; 32]).unwrap(), None);

        people.failed("admin-kim", 100).unwrap();
        people.failed("admin-kim", 120).unwrap();
        assert_eq!(people.failures("admin-kim", 110).unwrap(), [120]);
        people.signed_in("admin-kim", 130).unwrap();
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
        std::fs::remove_dir_all(dir).unwrap();
    }
}
