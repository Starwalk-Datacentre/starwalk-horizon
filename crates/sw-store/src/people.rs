//! `app.db`: the people, the certificates that the issuer made for them, their passwords and activation codes,
//! their sessions and signing keys (contract C7 6, 7 and 9). A certificate is accepted only if its serial and
//! the SHA-256 of the whole of it are recorded for a person who is not revoked. Only the web process opens it,
//! and root for recovery.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{Error, open_to_write, signed, unsigned};

const VERSION: i64 = 2;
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
            connection: open_to_write(path, 0o600, VERSION, SCHEMA)?,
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
    use super::{First, People, Role, Session, State};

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
