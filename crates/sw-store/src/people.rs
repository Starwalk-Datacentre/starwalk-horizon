//! `app.db`: the people and the certificates that the issuer made for them (contract C7 6 and 7.1). A
//! certificate is accepted only if its serial and the SHA-256 of the whole of it are recorded for a person who
//! is not revoked. Passwords, codes and sessions come with sign in (step 1.4c).

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::{Error, open_to_write, signed};

const VERSION: i64 = 1;
const SCHEMA: &str = "
CREATE TABLE person (
    name TEXT PRIMARY KEY NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer', 'auditor')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'revoked')),
    changed INTEGER NOT NULL
) STRICT;
CREATE TABLE certificate (
    serial TEXT PRIMARY KEY NOT NULL,
    digest BLOB NOT NULL UNIQUE,
    person TEXT NOT NULL REFERENCES person (name),
    issued INTEGER NOT NULL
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

    fn of(word: &str) -> Option<Role> {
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
}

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

    /// Changes where a person stands. A revoked person stays revoked (C7 6).
    ///
    /// # Errors
    /// [`Error`].
    pub fn set_state(&mut self, name: &str, state: State, now: u64) -> Result<bool, Error> {
        let changed = self.connection.execute(
            "UPDATE person SET state = ?2, changed = ?3 WHERE name = ?1 AND state != 'revoked'",
            params![name, state.as_str(), signed(now)?],
        )?;
        Ok(changed > 0)
    }

    /// Records a certificate that the issuer made for a person.
    ///
    /// # Errors
    /// [`Error`], also for a serial recorded before or a person who is not there.
    pub fn record(
        &mut self,
        serial: &str,
        digest: &[u8; 32],
        person: &str,
        now: u64,
    ) -> Result<(), Error> {
        self.connection.execute(
            "INSERT INTO certificate (serial, digest, person, issued) VALUES (?1, ?2, ?3, ?4)",
            params![serial, digest.as_slice(), person, signed(now)?],
        )?;
        Ok(())
    }

    /// The record of a serial, with its person as they stand now.
    ///
    /// # Errors
    /// [`Error`].
    pub fn certificate(&self, serial: &str) -> Result<Option<Certificate>, Error> {
        let row: Option<(Vec<u8>, String, String, String)> = self
            .connection
            .query_row(
                "SELECT c.digest, p.name, p.role, p.state FROM certificate c
                 JOIN person p ON p.name = c.person WHERE c.serial = ?1",
                [serial],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        row.map(|(digest, person, role, state)| {
            Ok(Certificate {
                digest: digest.try_into().map_err(|_| Error::Value)?,
                person,
                role: Role::of(&role).ok_or(Error::Value)?,
                state: State::of(&state).ok_or(Error::Value)?,
            })
        })
        .transpose()
    }

    /// The serials recorded for a person.
    ///
    /// # Errors
    /// [`Error`].
    pub fn serials(&self, person: &str) -> Result<Vec<String>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT serial FROM certificate WHERE person = ?1 ORDER BY issued, serial")?;
        let rows = statement.query_map([person], |r| r.get(0))?;
        Ok(rows.collect::<Result<Vec<String>, _>>()?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{People, Role, State};

    #[test]
    fn a_certificate_belongs_to_a_person_and_a_revoked_one_stays_revoked() {
        let dir = std::env::temp_dir().join(format!("swh-people-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut people = People::open(&dir.join("app.db")).unwrap();
        people
            .add("admin-ops", Role::Admin, State::Active, 100)
            .unwrap();
        assert!(
            people
                .add("admin-ops", Role::Viewer, State::Active, 100)
                .is_err()
        );
        people.record("aa", &[1; 32], "admin-ops", 100).unwrap();
        assert!(people.record("aa", &[2; 32], "admin-ops", 100).is_err());
        assert!(people.record("bb", &[2; 32], "nobody", 100).is_err());
        let found = people.certificate("aa").unwrap().unwrap();
        assert_eq!(
            (found.person.as_str(), found.state),
            ("admin-ops", State::Active)
        );
        assert_eq!(people.certificate("cc").unwrap(), None);
        assert!(people.set_state("admin-ops", State::Revoked, 200).unwrap());
        assert!(!people.set_state("admin-ops", State::Active, 300).unwrap());
        assert_eq!(
            people.certificate("aa").unwrap().unwrap().state,
            State::Revoked
        );
        assert_eq!(people.serials("admin-ops").unwrap(), ["aa"]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
