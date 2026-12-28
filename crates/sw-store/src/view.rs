//! `view.db`: what nodes reported (contract C10 9.1). The parse process writes it after checking each
//! signature again, and keeps the checked bytes beside the fields that the pages search.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::{Error, open_to_read, open_to_write, signed, unsigned};

/// The version of `view.db`.
pub const VIEW_VERSION: i64 = 4;
/// The oldest version that is still read. Until the parse process has run once after an update, the file has the
/// version of the release before.
pub const VIEW_OLDEST: i64 = 1;
/// How long the lines of a log are kept, in seconds (C6 7.1).
pub const LOGS_KEPT: u64 = 3600;
/// How long what a server found out is kept, in seconds. Whoever asked waits about a minute for it, and `sw` takes no
/// answer that is older than two (C8 5).
pub const FACTS_KEPT: u64 = 300;
/// The most answers of one server that are kept, so that one that sends them unasked takes no room. It is asked at
/// most 43 times a minute (C5 10).
const MOST_FACTS: i64 = 256;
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
CREATE TABLE history (
    node TEXT NOT NULL, app TEXT NOT NULL, step INTEGER NOT NULL, at INTEGER NOT NULL,
    reports INTEGER NOT NULL, measured INTEGER NOT NULL,
    cpu INTEGER NOT NULL, memory INTEGER NOT NULL, disk INTEGER NOT NULL,
    well INTEGER NOT NULL, bad INTEGER NOT NULL,
    PRIMARY KEY (node, app, step, at)
) STRICT, WITHOUT ROWID;
CREATE INDEX history_at ON history (step, at, node);
CREATE TABLE fact (
    node TEXT NOT NULL, id TEXT NOT NULL, received INTEGER NOT NULL,
    document BLOB NOT NULL, signature BLOB NOT NULL,
    PRIMARY KEY (node, id)
) STRICT;
";
/// From version 1: the answers to clicks. From version 2: the numbers for the charts. From version 3: what servers
/// found out.
const UPGRADES: [(i64, &str); 3] = [
    (
        1,
        "
CREATE TABLE answer (
    node TEXT NOT NULL, id TEXT NOT NULL, received INTEGER NOT NULL, status TEXT NOT NULL, code TEXT,
    PRIMARY KEY (node, id)
) STRICT;
",
    ),
    (
        2,
        "
CREATE TABLE history (
    node TEXT NOT NULL, app TEXT NOT NULL, step INTEGER NOT NULL, at INTEGER NOT NULL,
    reports INTEGER NOT NULL, measured INTEGER NOT NULL,
    cpu INTEGER NOT NULL, memory INTEGER NOT NULL, disk INTEGER NOT NULL,
    well INTEGER NOT NULL, bad INTEGER NOT NULL,
    PRIMARY KEY (node, app, step, at)
) STRICT, WITHOUT ROWID;
CREATE INDEX history_at ON history (step, at, node);
",
    ),
    (
        3,
        "
CREATE TABLE fact (
    node TEXT NOT NULL, id TEXT NOT NULL, received INTEGER NOT NULL,
    document BLOB NOT NULL, signature BLOB NOT NULL,
    PRIMARY KEY (node, id)
) STRICT;
",
    ),
];
/// The most places that one server fills at one time: itself and the 500 apps that a report holds (C6 6). So a server
/// that makes up names takes no more room than a full one.
const MOST_PLACES: i64 = 501;

/// How far apart two points of a chart are, and how long they are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// One point a minute, for a day.
    Minute,
    /// One point each quarter of an hour, for 30 days.
    Quarter,
}

impl Step {
    /// Seconds between two points.
    #[must_use]
    pub fn seconds(self) -> u64 {
        match self {
            Step::Minute => 60,
            Step::Quarter => 900,
        }
    }

    fn kept(self) -> u64 {
        match self {
            Step::Minute => 86_400,
            Step::Quarter => 30 * 86_400,
        }
    }
}

/// What a server or an app uses. A server's load, memory and disk are in percent. An app's load is in thousandths of
/// one core and its memory in MB, and it has no disk of its own: 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub cpu: u32,
    pub memory: u32,
    pub disk: u32,
}

/// How something was when the report was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Well,
    /// It failed, or its check does.
    Bad,
    /// Stopped by somebody, starting, or in the middle of an action.
    Neither,
}

/// What one report says of the server or of one app, for the charts.
#[derive(Clone, Copy, Debug)]
pub struct Reading<'a> {
    /// `None` for the server itself.
    pub app: Option<&'a str>,
    /// `None` when the report does not say, as that of 0.1.0 for an app.
    pub usage: Option<Usage>,
    pub health: Health,
}

/// One point of a chart. Where no report came, there is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    /// When it begins.
    pub at: u64,
    /// How many reports came in this time.
    pub reports: u32,
    /// Their average, of those that say it.
    pub usage: Option<Usage>,
    /// In how many of them it was well.
    pub well: u32,
    /// And in how many it was not.
    pub bad: u32,
}

/// A report to store, and what the charts take from it.
#[derive(Clone, Copy, Debug)]
pub struct ReportRow<'a> {
    pub node: &'a str,
    pub epoch: u32,
    pub seq: u32,
    /// When Horizon received it.
    pub received: u64,
    pub document: &'a [u8],
    pub signature: &'a [u8],
    pub readings: &'a [Reading<'a>],
}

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

/// What a server found out, as the parse process checked it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldFacts {
    pub document: Vec<u8>,
    pub signature: Vec<u8>,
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

/// Adds what a report says to the points of its time, and forgets the points that are too old.
fn add_readings(
    transaction: &Transaction<'_>,
    row: &ReportRow<'_>,
    step: Step,
) -> Result<(), Error> {
    let width = signed(step.seconds())?;
    let at = signed(row.received - row.received % step.seconds())?;
    transaction.execute(
        "DELETE FROM history WHERE step = ?1 AND at < ?2",
        params![width, signed(row.received.saturating_sub(step.kept()))?],
    )?;
    let mut places: i64 = transaction.query_row(
        "SELECT count(*) FROM history WHERE step = ?1 AND at = ?2 AND node = ?3",
        params![width, at, row.node],
        |r| r.get(0),
    )?;
    let mut add = transaction.prepare_cached(
        "UPDATE history SET reports = reports + 1, measured = measured + ?5, cpu = cpu + ?6,
             memory = memory + ?7, disk = disk + ?8, well = well + ?9, bad = bad + ?10
         WHERE node = ?1 AND app = ?2 AND step = ?3 AND at = ?4",
    )?;
    let mut begin = transaction.prepare_cached(
        "INSERT INTO history (node, app, step, at, reports, measured, cpu, memory, disk, well, bad)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for reading in row.readings {
        let usage = reading.usage.unwrap_or_default();
        let values = params![
            row.node,
            reading.app.unwrap_or_default(),
            width,
            at,
            reading.usage.is_some(),
            usage.cpu,
            usage.memory,
            usage.disk,
            reading.health == Health::Well,
            reading.health == Health::Bad,
        ];
        if add.execute(values)? == 0 && places < MOST_PLACES {
            begin.execute(values)?;
            places += 1;
        }
    }
    Ok(())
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

    /// Keeps the report if it is newer than the one held, adds it to the charts, and says whether it did. A lower
    /// epoch, or a lower or equal number in the same epoch, is an old report (C5 15).
    ///
    /// # Errors
    /// [`Error`].
    pub fn put_report(&mut self, row: &ReportRow<'_>) -> Result<bool, Error> {
        let transaction = self.connection.transaction()?;
        let changed = transaction.execute(
            "INSERT INTO report (node, epoch, seq, received, document, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (node) DO UPDATE SET epoch = ?2, seq = ?3, received = ?4, document = ?5, signature = ?6
             WHERE ?2 > report.epoch OR (?2 = report.epoch AND ?3 > report.seq)",
            params![
                row.node,
                row.epoch,
                row.seq,
                signed(row.received)?,
                row.document,
                row.signature
            ],
        )?;
        if changed > 0 {
            for step in [Step::Minute, Step::Quarter] {
                add_readings(&transaction, row, step)?;
            }
        }
        transaction.commit()?;
        Ok(changed > 0)
    }

    /// The points of a server, or of one of its apps, that begin from `since` to `until`, oldest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn history(
        &self,
        node: &str,
        app: Option<&str>,
        step: Step,
        since: u64,
        until: u64,
    ) -> Result<Vec<Point>, Error> {
        if self.version < 3 {
            return Ok(Vec::new());
        }
        let mut statement = self.connection.prepare(
            "SELECT at, reports, measured, cpu, memory, disk, well, bad FROM history
             WHERE node = ?1 AND app = ?2 AND step = ?3 AND at BETWEEN ?4 AND ?5 ORDER BY at",
        )?;
        let rows = statement.query_map(
            params![
                node,
                app.unwrap_or_default(),
                signed(step.seconds())?,
                signed(since)?,
                signed(until)?
            ],
            |r| {
                let mut cells = [0i64; 8];
                for (at, cell) in cells.iter_mut().enumerate() {
                    *cell = r.get(at)?;
                }
                Ok(cells)
            },
        )?;
        rows.map(|row| {
            let [at, reports, measured, cpu, memory, disk, well, bad] = row?;
            let small = |n: i64| u32::try_from(n).map_err(|_| Error::Value);
            // To the nearest whole number.
            let average = |sum: i64| {
                sum.saturating_add(measured / 2)
                    .checked_div(measured)
                    .map(small)
                    .transpose()
            };
            let usage = match (average(cpu)?, average(memory)?, average(disk)?) {
                (Some(cpu), Some(memory), Some(disk)) => Some(Usage { cpu, memory, disk }),
                _ => None,
            };
            Ok(Point {
                at: unsigned(at)?,
                reports: small(reports)?,
                usage,
                well: small(well)?,
                bad: small(bad)?,
            })
        })
        .collect()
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

    /// Keeps what a server found out, and forgets what came five minutes ago or more. The first answer to an id stands.
    ///
    /// # Errors
    /// [`Error`].
    pub fn put_facts(
        &mut self,
        node: &str,
        id: &str,
        received: u64,
        document: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "DELETE FROM fact WHERE received <= ?1",
            [signed(received.saturating_sub(FACTS_KEPT))?],
        )?;
        transaction.execute(
            "INSERT OR IGNORE INTO fact (node, id, received, document, signature)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![node, id, signed(received)?, document, signature],
        )?;
        transaction.execute(
            "DELETE FROM fact WHERE node = ?1 AND rowid NOT IN
                 (SELECT rowid FROM fact WHERE node = ?1 ORDER BY received DESC, rowid DESC LIMIT ?2)",
            params![node, MOST_FACTS],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// What a server found out for the question with this id.
    ///
    /// # Errors
    /// [`Error`].
    pub fn facts(&self, node: &str, id: &str) -> Result<Option<HeldFacts>, Error> {
        if self.version < 4 {
            return Ok(None);
        }
        Ok(self
            .connection
            .query_row(
                "SELECT document, signature FROM fact WHERE node = ?1 AND id = ?2",
                params![node, id],
                |r| {
                    Ok(HeldFacts {
                        document: r.get(0)?,
                        signature: r.get(1)?,
                    })
                },
            )
            .optional()?)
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

    /// The newest receipts of a node, newest first.
    ///
    /// # Errors
    /// [`Error`].
    pub fn node_receipts(&self, node: &str, most: u32) -> Result<Vec<HeldReceipt>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT node, received, document, signature FROM receipt
             WHERE node = ?1 ORDER BY epoch DESC, rseq DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![node, most], receipt_row)?;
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
    use super::{
        Answered, Health, MOST_FACTS, MOST_PLACES, Point, Put, Reading, ReceiptRow, ReportRow,
        Step, Usage, View,
    };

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

    #[test]
    fn what_was_found_out_is_kept_for_five_minutes_and_not_without_end() {
        let dir = scratch("facts");
        let path = dir.join("view.db");
        let mut view = View::open(&path).unwrap();
        view.put_facts("app-1", "a", 1000, b"first", b"s").unwrap();
        view.put_facts("app-1", "a", 1001, b"second", b"s").unwrap();
        let held = view.facts("app-1", "a").unwrap().unwrap();
        assert_eq!(held.document, b"first");
        // Another server's answer to the same id is no answer.
        assert_eq!(view.facts("web-1", "a").unwrap(), None);
        view.put_facts("web-1", "b", 1299, b"d", b"s").unwrap();
        assert!(view.facts("app-1", "a").unwrap().is_some());
        view.put_facts("web-1", "c", 1300, b"d", b"s").unwrap();
        assert_eq!(view.facts("app-1", "a").unwrap(), None);
        // One that sends many pushes out its own, and nobody else's.
        for n in 0..=MOST_FACTS {
            let id = format!("n{n}");
            view.put_facts("app-1", &id, 1301, b"d", b"s").unwrap();
        }
        assert_eq!(view.facts("app-1", "n0").unwrap(), None);
        view.put_facts("web-1", "d", 1301, b"d", b"s").unwrap();
        for (node, id) in [("app-1", "n1"), ("app-1", "n256"), ("web-1", "b")] {
            assert!(view.facts(node, id).unwrap().is_some(), "{id}");
        }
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

    fn newest(epoch: u32, seq: u32, received: u64, document: &[u8]) -> ReportRow<'_> {
        ReportRow {
            node: "web-1",
            epoch,
            seq,
            received,
            document,
            signature: b"s",
            readings: &[],
        }
    }

    fn server(cpu: u32, memory: u32, disk: u32) -> Reading<'static> {
        Reading {
            app: None,
            usage: Some(Usage { cpu, memory, disk }),
            health: Health::Well,
        }
    }

    fn app(name: &str, usage: Option<Usage>, health: Health) -> Reading<'_> {
        Reading {
            app: Some(name),
            usage,
            health,
        }
    }

    /// Revision 24, J: one value a minute for a day, and one each quarter of an hour for 30 days.
    #[test]
    fn the_charts_get_one_point_for_each_time() {
        let dir = scratch("history");
        let mut view = View::open(&dir.join("view.db")).unwrap();
        // The start of a quarter of an hour.
        let start = 1_797_600_600;
        assert_eq!(start % 900, 0);
        let mut seq = 0;
        let mut put = |view: &mut View, at: u64, readings: &[Reading<'_>]| {
            seq += 1;
            assert!(
                view.put_report(&ReportRow {
                    readings,
                    ..newest(7, seq, at, b"r")
                })
                .unwrap()
            );
        };
        let shop = Some(Usage {
            cpu: 1500,
            memory: 300,
            disk: 0,
        });
        put(
            &mut view,
            start,
            &[server(10, 40, 70), app("shop", None, Health::Well)],
        );
        put(
            &mut view,
            start + 30,
            &[server(21, 40, 70), app("shop", shop, Health::Bad)],
        );
        put(
            &mut view,
            start + 60,
            &[server(50, 41, 70), app("shop", shop, Health::Neither)],
        );
        // An old report changes nothing.
        let old = [server(99, 99, 99)];
        assert!(
            !view
                .put_report(&ReportRow {
                    readings: &old,
                    ..newest(7, 1, start + 61, b"r")
                })
                .unwrap()
        );

        let point = |at, reports, cpu, memory, well| Point {
            at,
            reports,
            usage: Some(Usage {
                cpu,
                memory,
                disk: 70,
            }),
            well,
            bad: 0,
        };
        let day = |view: &View, app| {
            view.history("web-1", app, Step::Minute, start - 86_400, start + 200_000)
                .unwrap()
        };
        assert_eq!(
            day(&view, None),
            [point(start, 2, 16, 40, 2), point(start + 60, 1, 50, 41, 1)]
        );
        assert_eq!(
            view.history("web-1", None, Step::Quarter, start, start)
                .unwrap(),
            [point(start, 3, 27, 40, 3)]
        );
        // A report that does not say what an app uses does not count in its average.
        assert_eq!(
            day(&view, Some("shop")),
            [
                Point {
                    at: start,
                    reports: 2,
                    usage: shop,
                    well: 1,
                    bad: 1
                },
                Point {
                    at: start + 60,
                    reports: 1,
                    usage: shop,
                    well: 0,
                    bad: 0
                },
            ]
        );
        assert!(day(&view, Some("blog")).is_empty());

        // After a day the minutes go, after 30 days the quarters.
        put(&mut view, start + 86_400 + 60, &[server(1, 1, 1)]);
        assert_eq!(
            day(&view, None).iter().map(|p| p.at).collect::<Vec<_>>(),
            [start + 60, start + 86_460]
        );
        put(&mut view, start + 30 * 86_400 + 1, &[server(1, 1, 1)]);
        let quarters: Vec<u64> = view
            .history("web-1", None, Step::Quarter, 0, start * 2)
            .unwrap()
            .iter()
            .map(|p| p.at)
            .collect();
        assert_eq!(quarters, [start + 86_400, start + 30 * 86_400]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A server that reports other apps each time takes no more room than a full one.
    #[test]
    fn made_up_names_take_no_more_room() {
        let dir = scratch("names");
        let mut view = View::open(&dir.join("view.db")).unwrap();
        for seq in 1..=3u32 {
            let names: Vec<String> = (0..500).map(|n| format!("app-{seq}-{n}")).collect();
            let mut readings = vec![server(1, 1, 1)];
            readings.extend(names.iter().map(|n| app(n, None, Health::Well)));
            view.put_report(&ReportRow {
                readings: &readings,
                ..newest(7, seq, 9000, b"r")
            })
            .unwrap();
        }
        let rows: i64 = view
            .connection
            .query_row("SELECT count(*) FROM history", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2 * MOST_PLACES);
        // The server itself still counts.
        let own = view.history("web-1", None, Step::Minute, 0, 9999).unwrap();
        assert_eq!(own.first().map(|p| p.reports), Some(3));
        std::fs::remove_dir_all(dir).unwrap();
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

        assert!(view.put_report(&newest(7, 5, 100, b"r5")).unwrap());
        assert!(!view.put_report(&newest(7, 4, 101, b"r4")).unwrap());
        assert!(!view.put_report(&newest(7, 5, 101, b"r5")).unwrap());
        assert!(!view.put_report(&newest(6, 9, 101, b"r9")).unwrap());
        assert!(view.put_report(&newest(8, 1, 102, b"r1")).unwrap());
        assert_eq!(view.report("web-1").unwrap(), Some((102, b"r1".to_vec())));
        assert!(view.read_answered("web-1", None, 102).unwrap());
        assert!(!view.read_answered("web-1", Some("id"), 0).unwrap());

        // The web process reads the same file, and cannot write it.
        let mut reading = View::open_read_only(&dir.join("view.db")).unwrap();
        assert_eq!(reading.receipts("web-1").unwrap(), 1);
        assert!(reading.put_report(&newest(9, 1, 1, b"x")).is_err());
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
            .execute_batch(
                "DROP TABLE fact; DROP TABLE history; DROP TABLE answer; PRAGMA user_version = 1;",
            )
            .unwrap();
        let id = "7a4c2e9g1j5m8p3r6t0v4x7z2b";
        let old = View::open_read_only(&path).unwrap();
        assert_eq!(old.receipts("web-1").unwrap(), 1);
        assert_eq!(old.answer("web-1", id).unwrap(), None);
        assert_eq!(old.facts("web-1", id).unwrap(), None);
        let points = |view: &View| view.history("web-1", None, Step::Minute, 0, 9999).unwrap();
        assert!(points(&old).is_empty());
        drop(old);

        let said = |status: &str, code: Option<&str>| Answered {
            status: status.to_owned(),
            code: code.map(str::to_owned),
        };
        let mut view = View::open(&path).unwrap();
        assert_eq!(view.receipts("web-1").unwrap(), 1);
        let readings = [server(3, 40, 12)];
        view.put_report(&ReportRow {
            readings: &readings,
            ..newest(7, 1, 1000, b"r")
        })
        .unwrap();
        assert_eq!(points(&view).len(), 1);
        view.put_facts("web-1", id, 1000, b"d", b"s").unwrap();
        assert!(view.facts("web-1", id).unwrap().is_some());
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

    /// A database that was brought up, from whichever version, is the one that a new installation makes.
    #[test]
    fn every_version_is_brought_up_to_the_same_tables() {
        let dir = scratch("upgrades");
        let tables = |path: &std::path::Path| -> Vec<(String, String)> {
            let connection = rusqlite::Connection::open(path).unwrap();
            let mut all = connection
                .prepare("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
                .unwrap();
            let rows = all.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            rows.map(Result::unwrap).collect()
        };
        let new = dir.join("new.db");
        drop(View::open(&new).unwrap());
        for (version, gone) in [
            (3, "DROP TABLE fact;"),
            (2, "DROP TABLE fact; DROP TABLE history;"),
        ] {
            let path = dir.join(format!("{version}.db"));
            drop(View::open(&path).unwrap());
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch(&format!("{gone} PRAGMA user_version = {version};"))
                .unwrap();
            drop(View::open(&path).unwrap());
            assert_eq!(tables(&path), tables(&new), "{version}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unknown_version_is_refused_and_a_link_is_not_followed() {
        let dir = scratch("version");
        let path = dir.join("view.db");
        drop(View::open(&path).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version = 5;")
            .unwrap();
        assert!(matches!(View::open(&path), Err(crate::Error::Version(5))));
        assert!(matches!(
            View::open_read_only(&path),
            Err(crate::Error::Version(5))
        ));
        let link = dir.join("link.db");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(View::open(&link).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
