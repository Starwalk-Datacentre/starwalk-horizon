//! `view.db`: what nodes reported (contract C10 9.1). The parse process writes it after checking each
//! signature again, and keeps the checked bytes beside the fields that the pages search.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::{Error, open_to_read, open_to_write, signed, unsigned};

/// The version of `view.db`.
pub const VIEW_VERSION: i64 = 2;
/// The oldest version that is still read. Until the parse process has run once after an update, the file has the
/// version of the release before.
pub const VIEW_OLDEST: i64 = 1;
/// How long the lines of a log are kept, in seconds (C6 7.1).
pub const LOGS_KEPT: u64 = 3600;
/// How long an answer to a click is kept, in seconds. Whoever clicked waits two seconds for it.
const ANSWER_KEPT: u64 = 86_400;
const SCHEMA: &str = "
CREATE TABLE report (
    node TEXT PRIMARY KEY NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
    received INTEGER NOT NULL, document BLOB NOT NULL, signature BLOB NOT NULL
) STRICT;
CREATE TABLE receipt (
    node TEXT NOT NULL, epoch INTEGER NOT NULL, rseq INTEGER NOT NULL, received INTEGER NOT NULL,
    kind TEXT NOT NULL, ref TEXT, app TEXT, item BLOB NOT NULL,
    document BLOB NOT NULL, signature BLOB NOT NULL,
    PRIMARY KEY (node, epoch, rseq)
) STRICT;
CREATE INDEX receipt_ref ON receipt (node, ref);
CREATE INDEX receipt_item ON receipt (node, item);
CREATE TABLE log (
    node TEXT NOT NULL, app TEXT NOT NULL, id TEXT NOT NULL, received INTEGER NOT NULL,
    document BLOB NOT NULL, signature BLOB NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (node, app)
) STRICT;
CREATE TABLE answer (
    node TEXT NOT NULL, id TEXT NOT NULL, received INTEGER NOT NULL, status TEXT NOT NULL, code TEXT,
    PRIMARY KEY (node, id)
) STRICT;
";
/// From version 1: the answers to clicks.
const UPGRADES: [(i64, &str); 1] = [(
    1,
    "
CREATE TABLE answer (
    node TEXT NOT NULL, id TEXT NOT NULL, received INTEGER NOT NULL, status TEXT NOT NULL, code TEXT,
    PRIMARY KEY (node, id)
) STRICT;
",
)];

/// What a server said to a click, at once (C5 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answered {
    /// `received`, `duplicate` or `refused`.
    pub status: String,
    /// Why it was refused.
    pub code: Option<String>,
}

/// A node's newest report, as the parse process checked it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedReport {
    /// When Horizon received it.
    pub received: u64,
    pub document: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A receipt as it is held, with the node it is of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldReceipt {
    pub node: String,
    /// When Horizon received it.
    pub received: u64,
    pub document: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The newest logs of an app, with the id of the read that they answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldLogs {
    pub id: String,
    /// When Horizon received them.
    pub received: u64,
    pub document: Vec<u8>,
    pub signature: Vec<u8>,
    pub body: Vec<u8>,
}

fn receipt_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(String, i64, Vec<u8>, Vec<u8>)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn held_receipts(
    rows: impl Iterator<Item = rusqlite::Result<(String, i64, Vec<u8>, Vec<u8>)>>,
) -> Result<Vec<HeldReceipt>, Error> {
    rows.map(|row| {
        let (node, received, document, signature) = row?;
        Ok(HeldReceipt {
            node,
            received: unsigned(received)?,
            document,
            signature,
        })
    })
    .collect()
}

/// A receipt to store.
#[derive(Clone, Copy, Debug)]
pub struct ReceiptRow<'a> {
    pub node: &'a str,
    pub epoch: u32,
    pub rseq: u32,
    /// When Horizon received it.
    pub received: u64,
    pub kind: &'a str,
    /// The intent's id, for an intent.
    pub reference: Option<&'a str>,
    pub app: Option<&'a str>,
    /// The SHA-256 of the item the receipt is about.
    pub item: &'a [u8; 32],
    pub document: &'a [u8],
    pub signature: &'a [u8],
}

/// What happened to a receipt that was offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    /// Stored now.
    Stored,
    /// Held already, byte for byte: a crash stores one twice (C10 9.1).
    Held,
    /// Another receipt has this place in the node's chain.
    Conflict,
}

/// `view.db`.
#[derive(Debug)]
pub struct View {
    connection: Connection,
    version: i64,
}

impl View {
    /// Opens it to write, as the parse process does, making it if there is none, mode 0640.
    ///
    /// # Errors
    /// [`Error`].
    pub fn open(path: &Path) -> Result<View, Error> {
        Ok(View {
            connection: open_to_write(path, 0o640, VIEW_VERSION, SCHEMA, &UPGRADES)?,
            version: VIEW_VERSION,
        })
    }

    /// Opens it to read, as the web process does.
    ///
    /// # Errors
    /// [`Error`], also when there is none yet.
    pub fn open_read_only(path: &Path) -> Result<View, Error> {
        let (connection, version) = open_to_read(path, VIEW_OLDEST..=VIEW_VERSION)?;
        Ok(View {
            connection,
            version,
        })
    }

    /// Keeps the report if it is newer than the one held, and says whether it did. A lower epoch, or a lower
    /// or equal number in the same epoch, is an old report (C5 15).
    ///
    /// # Errors
    /// [`Error`].
    pub fn put_report(
        &mut self,
        node: &str,
        epoch: u32,
        seq: u32,
        received: u64,
        document: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        let changed = self.connection.execute(
            "INSERT INTO report (node, epoch, seq, received, document, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (node) DO UPDATE SET epoch = ?2, seq = ?3, received = ?4, document = ?5, signature = ?6
             WHERE ?2 > report.epoch OR (?2 = report.epoch AND ?3 > report.seq)",
            params![node, epoch, seq, signed(received)?, document, signature],
        )?;
        Ok(changed > 0)
    }

    /// Stores a receipt at its place in the node's chain.
    ///
    /// # Errors
    /// [`Error`].
    pub fn put_receipt(&mut self, row: &ReceiptRow<'_>) -> Result<Put, Error> {
        let transaction = self.connection.transaction()?;
        let held: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT document FROM receipt WHERE node = ?1 AND epoch = ?2 AND rseq = ?3",
                params![row.node, row.epoch, row.rseq],
                |r| r.get(0),
            )
            .optional()?;
        let put = match held {
            Some(document) if document == row.document => Put::Held,
            Some(_) => Put::Conflict,
            None => {
                transaction.execute(
                    "INSERT INTO receipt (node, epoch, rseq, received, kind, ref, app, item, document, signature)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        row.node,
                        row.epoch,
                        row.rseq,
                        signed(row.received)?,
                        row.kind,
                        row.reference,
                        row.app,
                        row.item.as_slice(),
                        row.document,
                        row.signature,
                    ],
                )?;
                Put::Stored
            }
        };
        transaction.commit()?;
        Ok(put)
    }

    /// Keeps the latest logs of an app. For a container in Docker, `app` is `docker:` and its id.
    ///
    /// # Errors
    /// [`Error`].
    #[allow(clippy::too_many_arguments)]
    pub fn put_logs(
        &mut self,
        node: &str,
        app: &str,
        id: &str,
        received: u64,
        document: &[u8],
        signature: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        self.connection.execute(
            "INSERT OR REPLACE INTO log (node, app, id, received, document, signature, body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![node, app, id, signed(received)?, document, signature, body],
        )?;
        Ok(())
    }

    /// Deletes the lines of logs that came an hour ago or more, since an app may print a secret (C6 7.1).
    ///
    /// # Errors
    /// [`Error`].
    pub fn forget_logs(&mut self, now: u64) -> Result<usize, Error> {
        Ok(self.connection.execute(
            "DELETE FROM log WHERE received <= ?1",
            [signed(now.saturating_sub(LOGS_KEPT))?],
        )?)
    }

    /// Writes down what a server said to a click, and forgets the answers of more than a day ago. The first answer
    /// to an id stands.
    ///
    /// # Errors
    /// [`Error`].
    pub fn put_answer(
        &mut self,
        node: &str,
        id: &str,
        received: u64,
        answer: &Answered,
    ) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "DELETE FROM answer WHERE received < ?1",
            [signed(received.saturating_sub(ANSWER_KEPT))?],
        )?;
        transaction.execute(
            "INSERT OR IGNORE INTO answer (node, id, received, status, code) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![node, id, signed(received)?, answer.status, answer.code],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// What a server said to a click, once it is in.
    ///
    /// # Errors
    /// [`Error`].
    pub fn answer(&self, node: &str, id: &str) -> Result<Option<Answered>, Error> {
        if self.version < 2 {
            return Ok(None);
        }
        Ok(self
            .connection
            .query_row(
                "SELECT status, code FROM answer WHERE node = ?1 AND id = ?2",
                params![node, id],
                |r| {
                    Ok(Answered {
                        status: r.get(0)?,
                        code: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// The held report of a node: when it came, and its bytes.
    ///
    /// # Errors
    /// [`Error`].
    pub fn report(&self, node: &str) -> Result<Option<(u64, Vec<u8>)>, Error> {
        let row: Option<(i64, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT received, document FROM report WHERE node = ?1",
                [node],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(at, document)| Ok((unsigned(at)?, document)))
            .transpose()
    }

    /// The held report of a node with its signature, as the API hands it on.
    ///
    /// # Errors
    /// [`Error`].
    pub fn signed_report(&self, node: &str) -> Result<Option<SignedReport>, Error> {
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT received, document, signature FROM report WHERE node = ?1",
                [node],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        row.map(|(at, document, signature)| {
            Ok(SignedReport {
                received: unsigned(at)?,
                document,
                signature,
            })
        })
        .transpose()
    }

    /// The receipts of an intent, oldest first: when each came, and its bytes. A receipt names the intent by its
    /// `ref`, or, when the node refused it before reading it (a signature, C2 5 step 2), only by its digest.
    /// Only one node can have them (the intent names it), so the node is asked for as well, which keeps another
    /// node's receipt that names the same id from counting.
    ///
    /// # Errors
    /// [`Error`].
    pub fn receipts_of(
        &self,
        node: &str,
        reference: &str,
        item: &[u8; 32],
    ) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT received, document FROM receipt WHERE node = ?1 AND (ref = ?2 OR item = ?3)
             ORDER BY epoch, rseq LIMIT 64",
        )?;
        let rows = statement.query_map(params![node, reference, item.as_slice()], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        rows.map(|row| {
            let (received, document) = row?;
            Ok((unsigned(received)?, document))
        })
        .collect()
    }

    /// The receipts of an epoch after `after`, in order, at most `most` (C8 5).
    ///
    /// # Errors
    /// [`Error`].
    pub fn receipts_after(
        &self,
        node: &str,
        epoch: u32,
        after: u32,
        most: u32,
    ) -> Result<Vec<HeldReceipt>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT node, received, document, signature FROM receipt
             WHERE node = ?1 AND epoch = ?2 AND rseq > ?3 ORDER BY rseq LIMIT ?4",
        )?;
        let rows = statement.query_map(params![node, epoch, after, most], receipt_row)?;
        held_receipts(rows)
    }

    /// The newest receipts of every node, newest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn recent_receipts(&self, most: u32) -> Result<Vec<HeldReceipt>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT node, received, document, signature FROM receipt
             ORDER BY received DESC, node, epoch DESC, rseq DESC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![most], receipt_row)?;
        held_receipts(rows)
    }

    /// The newest receipts of an app on a node, newest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn app_receipts(
        &self,
        node: &str,
        app: &str,
        most: u32,
    ) -> Result<Vec<HeldReceipt>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT node, received, document, signature FROM receipt
             WHERE node = ?1 AND app = ?2 ORDER BY epoch DESC, rseq DESC LIMIT ?3",
        )?;
        let rows = statement.query_map(params![node, app, most], receipt_row)?;
        held_receipts(rows)
    }

    /// The newest logs held of an app.
    ///
    /// # Errors
    /// [`Error`].
    pub fn logs(&self, node: &str, app: &str) -> Result<Option<HeldLogs>, Error> {
        let row = self
            .connection
            .query_row(
                "SELECT id, received, document, signature, body FROM log WHERE node = ?1 AND app = ?2",
                params![node, app],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(id, received, document, signature, body)| {
            Ok(HeldLogs {
                id,
                received: unsigned(received)?,
                document,
                signature,
                body,
            })
        })
        .transpose()
    }

    /// The number of receipts held for a node.
    ///
    /// # Errors
    /// [`Error`].
    pub fn receipts(&self, node: &str) -> Result<u64, Error> {
        let n: i64 = self.connection.query_row(
            "SELECT count(*) FROM receipt WHERE node = ?1",
            [node],
            |r| r.get(0),
        )?;
        unsigned(n)
    }

    /// Whether a receipt for this item came at `since` or later (C10 9.2): one with its `ref`, for an intent, or
    /// with its digest, which is all that a receipt has of an item refused before it was read.
    ///
    /// # Errors
    /// [`Error`].
    pub fn answered(
        &self,
        node: &str,
        reference: Option<&str>,
        item: &[u8; 32],
        since: u64,
    ) -> Result<bool, Error> {
        let found: Option<i64> = match reference {
            Some(id) => self.connection.query_row(
                "SELECT 1 FROM receipt WHERE node = ?1 AND (ref = ?2 OR item = ?3) AND received >= ?4 LIMIT 1",
                params![node, id, item.as_slice(), signed(since)?],
                |r| r.get(0),
            ),
            None => self.connection.query_row(
                "SELECT 1 FROM receipt WHERE node = ?1 AND item = ?2 AND received >= ?3 LIMIT 1",
                params![node, item.as_slice(), signed(since)?],
                |r| r.get(0),
            ),
        }
        .optional()?;
        Ok(found.is_some())
    }

    /// The receipts of a node for the item with this digest that came at `since` or later, the newest
    /// first and at most 16 (C10 9.2).
    ///
    /// # Errors
    /// [`Error`].
    pub fn receipts_of_item(
        &self,
        node: &str,
        item: &[u8; 32],
        since: u64,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT document FROM receipt WHERE node = ?1 AND item = ?2 AND received >= ?3
             ORDER BY epoch DESC, rseq DESC LIMIT 16",
        )?;
        let rows = statement
            .query_map(params![node, item.as_slice(), signed(since)?], |r| r.get(0))?
            .collect::<Result<Vec<Vec<u8>>, _>>()?;
        Ok(rows)
    }

    /// Whether the answer to a read is in: a report since it was queued, or the logs of its id.
    ///
    /// # Errors
    /// [`Error`].
    pub fn read_answered(
        &self,
        node: &str,
        logs_id: Option<&str>,
        since: u64,
    ) -> Result<bool, Error> {
        let found: Option<i64> = match logs_id {
            Some(id) => self.connection.query_row(
                "SELECT 1 FROM log WHERE node = ?1 AND id = ?2 LIMIT 1",
                params![node, id],
                |r| r.get(0),
            ),
            None => self.connection.query_row(
                "SELECT 1 FROM report WHERE node = ?1 AND received >= ?2",
                params![node, signed(since)?],
                |r| r.get(0),
            ),
        }
        .optional()?;
        Ok(found.is_some())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Answered, Put, ReceiptRow, View};

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("swh-view-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// C6 7.1: an hour after they came, the lines are gone, and not only from the table.
    #[test]
    fn lines_go_after_an_hour() {
        let dir = scratch("lines");
        let path = dir.join("view.db");
        let mut view = View::open(&path).unwrap();
        for (app, at) in [("shop", 10_000), ("blog", 10_001)] {
            let body = format!("a secret of {app}");
            view.put_logs("app-1", app, "id", at, b"h", b"s", body.as_bytes())
                .unwrap();
        }
        assert_eq!(view.forget_logs(13_599).unwrap(), 0);
        assert_eq!(view.forget_logs(13_600).unwrap(), 1);
        assert_eq!(view.logs("app-1", "shop").unwrap(), None);
        assert!(view.logs("app-1", "blog").unwrap().is_some());
        drop(view);
        let bytes = std::fs::read(&path).unwrap();
        let holds = |what: &[u8]| bytes.windows(what.len()).any(|w| w == what);
        assert!(holds(b"a secret of blog") && !holds(b"a secret of shop"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn row<'a>(document: &'a [u8], item: &'a [u8; 32]) -> ReceiptRow<'a> {
        ReceiptRow {
            node: "web-1",
            epoch: 7,
            rseq: 1,
            received: 100,
            kind: "intent",
            reference: Some("7k2f9qxm4a8b6c3d5e1g0h2j4n"),
            app: Some("shop"),
            item,
            document,
            signature: b"signature",
        }
    }

    #[test]
    fn a_receipt_is_held_once_and_a_report_only_moves_forward() {
        let dir = scratch("once");
        let mut view = View::open(&dir.join("view.db")).unwrap();
        let item = [9u8; 32];
        assert_eq!(view.put_receipt(&row(b"one", &item)).unwrap(), Put::Stored);
        assert_eq!(view.put_receipt(&row(b"one", &item)).unwrap(), Put::Held);
        assert_eq!(
            view.put_receipt(&row(b"two", &item)).unwrap(),
            Put::Conflict
        );
        assert_eq!(view.receipts("web-1").unwrap(), 1);
        assert!(
            view.answered("web-1", Some("7k2f9qxm4a8b6c3d5e1g0h2j4n"), &item, 100)
                .unwrap()
        );
        assert!(
            !view
                .answered("web-1", Some("7k2f9qxm4a8b6c3d5e1g0h2j4n"), &item, 101)
                .unwrap()
        );
        assert!(view.answered("web-1", None, &item, 0).unwrap());

        assert!(view.put_report("web-1", 7, 5, 100, b"r5", b"s").unwrap());
        assert!(!view.put_report("web-1", 7, 4, 101, b"r4", b"s").unwrap());
        assert!(!view.put_report("web-1", 7, 5, 101, b"r5", b"s").unwrap());
        assert!(!view.put_report("web-1", 6, 9, 101, b"r9", b"s").unwrap());
        assert!(view.put_report("web-1", 8, 1, 102, b"r1", b"s").unwrap());
        assert_eq!(view.report("web-1").unwrap(), Some((102, b"r1".to_vec())));
        assert!(view.read_answered("web-1", None, 102).unwrap());
        assert!(!view.read_answered("web-1", Some("id"), 0).unwrap());

        // The web process reads the same file, and cannot write it.
        let mut reading = View::open_read_only(&dir.join("view.db")).unwrap();
        assert_eq!(reading.receipts("web-1").unwrap(), 1);
        assert!(reading.put_report("web-1", 9, 1, 1, b"x", b"s").is_err());
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(dir.join("view.db"))
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o640);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The database of 0.1.0 is read as it is, and the parse process brings it up without losing anything.
    #[test]
    fn a_database_of_version_1_is_read_and_brought_up() {
        let dir = scratch("old");
        let path = dir.join("view.db");
        let mut view = View::open(&path).unwrap();
        let item = [9u8; 32];
        view.put_receipt(&row(b"one", &item)).unwrap();
        drop(view);
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TABLE answer; PRAGMA user_version = 1;")
            .unwrap();
        let id = "7a4c2e9g1j5m8p3r6t0v4x7z2b";
        let old = View::open_read_only(&path).unwrap();
        assert_eq!(old.receipts("web-1").unwrap(), 1);
        assert_eq!(old.answer("web-1", id).unwrap(), None);
        drop(old);

        let said = |status: &str, code: Option<&str>| Answered {
            status: status.to_owned(),
            code: code.map(str::to_owned),
        };
        let mut view = View::open(&path).unwrap();
        assert_eq!(view.receipts("web-1").unwrap(), 1);
        let locked = said("refused", Some("locked"));
        view.put_answer("web-1", id, 1000, &locked).unwrap();
        view.put_answer("web-1", id, 1001, &said("received", None))
            .unwrap();
        let new = View::open_read_only(&path).unwrap();
        assert_eq!(new.answer("web-1", id).unwrap(), Some(locked));
        assert_eq!(new.answer("edge-1", id).unwrap(), None);
        // An answer is for whoever clicked, and goes after a day.
        let other = "7b4c2e9g1j5m8p3r6t0v4x7z2b";
        view.put_answer("web-1", other, 1002 + 86_400, &said("received", None))
            .unwrap();
        assert_eq!(new.answer("web-1", id).unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unknown_version_is_refused_and_a_link_is_not_followed() {
        let dir = scratch("version");
        let path = dir.join("view.db");
        drop(View::open(&path).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version = 3;")
            .unwrap();
        assert!(matches!(View::open(&path), Err(crate::Error::Version(3))));
        assert!(matches!(
            View::open_read_only(&path),
            Err(crate::Error::Version(3))
        ));
        let link = dir.join("link.db");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(View::open(&link).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
