//! Horizon's two databases (docs/phase1-plan.md section 4, CLAUDE.md: SQLite behind one storage module).
//!
//! * [`View`], `view.db`: what nodes reported, written by the parse process and read by the web process. It is
//!   a cache of signed documents: each row keeps the bytes and the signature that were checked.
//! * [`People`], `app.db`: the people and the certificates that the issuer made for them. Only the web process
//!   opens it.
//!
//! Every database has a version, and an unknown one is refused, never guessed. SQLite runs in its defensive
//! mode, trusts no schema, and does not follow a link to the file.

mod people;
mod view;

use std::fmt;
use std::fs;
use std::io;
use std::ops::RangeInclusive;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};

pub use people::{
    ApiSession, Beside, Bundle, Certificate, Change, ChosenIcon, First, HeldKey, How, NewChanges,
    NewDraft, NewProposal, PEOPLE_VERSION, People, Person, PersonEvent, Proposal, Role, Session,
    SessionRule, SignIn, State, StoredSignature, revoked_people, settle_restored,
};
pub use view::{
    Answered, FACTS_KEPT, Health, HeldFacts, HeldLogs, HeldReceipt, LOGS_KEPT, Point, Put, Reading,
    ReceiptRow, ReportRow, SignedReport, Step, Usage, VIEW_OLDEST, VIEW_VERSION, View,
};

/// Why the storage did not do what was asked.
#[derive(Debug)]
pub enum Error {
    /// SQLite refused, or the disk did.
    Sql(rusqlite::Error),
    /// A database of a version this program does not know.
    Version(i64),
    /// A value that does not fit its column, such as a time past the range.
    Value,
    /// The file system.
    File(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Sql(why) => write!(f, "the database: {why}"),
            Error::Version(found) => {
                write!(f, "the database has version {found}, which is not known")
            }
            Error::Value => f.write_str("a value that does not fit the database"),
            Error::File(why) => write!(f, "the database file: {why}"),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// Whether the database refused because a value that must be new was held already.
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        matches!(
            self,
            Error::Sql(rusqlite::Error::SqliteFailure(failure, _))
                if failure.code == rusqlite::ErrorCode::ConstraintViolation
        )
    }
}

impl From<rusqlite::Error> for Error {
    fn from(why: rusqlite::Error) -> Error {
        Error::Sql(why)
    }
}

/// A time or a count as SQLite holds it.
fn signed(n: u64) -> Result<i64, Error> {
    i64::try_from(n).map_err(|_| Error::Value)
}

fn unsigned(n: i64) -> Result<u64, Error> {
    u64::try_from(n).map_err(|_| Error::Value)
}

/// The path with its folder resolved. SQLite's no follow flag refuses a link anywhere on the way, and a
/// folder of the path may be one (`/var` on a Mac). The database file itself must not be a link.
fn resolved(path: &Path) -> Result<PathBuf, Error> {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Error::File(io::Error::other("a path with no folder")));
    };
    Ok(folder.canonicalize().map_err(Error::File)?.join(name))
}

/// What is deleted is overwritten too, so that a line of a log does not stay in the file.
fn harden(connection: &Connection) -> Result<(), Error> {
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;")?;
    Ok(())
}

/// Opens a database to write, making it if there is none, with `mode` and the tables of `schema`. The mode is
/// set here because the units' `UMask=0077` would take the group bits, and SQLite gives its journal the mode of
/// the database.
///
/// `upgrades` are the steps from an older version that this program knows how to take: a database that has
/// one of those versions gets the statements of its step and the new version. Any other version is refused.
fn open_to_write(
    path: &Path,
    mode: u32,
    version: i64,
    schema: &str,
    upgrades: &[(i64, &str)],
) -> Result<Connection, Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let path = &resolved(path)?;
    let mut connection = Connection::open_with_flags(path, flags)?;
    let has = fs::metadata(path)
        .map_err(Error::File)?
        .permissions()
        .mode()
        & 0o777;
    if has != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(Error::File)?;
    }
    harden(&connection)?;
    let transaction = connection.transaction()?;
    let found: i64 = transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if found == 0 {
        transaction.execute_batch(schema)?;
        transaction.execute_batch(&format!("PRAGMA user_version = {version};"))?;
    } else if found != version {
        // One step at a time: each takes the database up by one version.
        let mut at = found;
        while at != version {
            let step = upgrades
                .iter()
                .find(|(from, _)| *from == at)
                .ok_or(Error::Version(found))?;
            transaction.execute_batch(step.1)?;
            at += 1;
        }
        transaction.execute_batch(&format!("PRAGMA user_version = {version};"))?;
    }
    transaction.commit()?;
    Ok(connection)
}

/// Opens a database that another program writes, to read only, and gives its version, which must be one of these.
fn open_to_read(path: &Path, versions: RangeInclusive<i64>) -> Result<(Connection, i64), Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(resolved(path)?, flags)?;
    harden(&connection)?;
    let found: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if !versions.contains(&found) {
        return Err(Error::Version(found));
    }
    Ok((connection, found))
}
