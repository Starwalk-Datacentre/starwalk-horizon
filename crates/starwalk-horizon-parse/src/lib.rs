//! The parse process: `starwalk-horizon-parse` (contract C10 9.1).
//!
//! It takes the frames that the agent listener stored, in the order they came, and for each one checks the
//! signature again with the node's pinned key, because the file passed through a folder that two programs
//! write. Then it parses the documents, writes `view.db` and removes the file. A file that fails a check is
//! moved to `bad/` and the reason is logged. When the database or the disk fails it stops and leaves the file,
//! so that nothing that was confirmed to a node is lost.
//!
//! It reads reports and receipts of both versions, because a server with 0.1.0 is seen until it is updated. An
//! answer to a click has no signature: the connection that it came on authenticates it (C10 9.1).

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use sw_docs::v2;
use sw_docs::{Logs, Receipt, Report};
use sw_horizon::inbox::{self, Carries, Name};
use sw_horizon::{Layout, files, registry};
use sw_sig::{Namespace, Require, verify};
use sw_store::{Answered, Health, Put, Reading, ReceiptRow, ReportRow, Usage, View};
use sw_text::Refusal;

/// What one run did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Done {
    /// Files read into `view.db` and removed.
    pub stored: usize,
    /// Files moved to `bad/`.
    pub set_aside: usize,
    /// Files left where they are, for a later run.
    pub left: usize,
}

/// What became of one file.
enum Outcome {
    Stored,
    /// It failed a check, and the reason.
    Bad(String),
    /// Something on this host is wrong with it, and it is left for later.
    Leave(String),
    /// It is gone already.
    Gone,
}

/// Reads every file of the inbox, also those that arrive while it works, until none is left to try.
///
/// # Errors
/// The database or the disk failed. The file that was being read is left in place.
pub fn run(layout: &Layout, log: fn(&str)) -> Result<Done, String> {
    let mut view = View::open(&layout.view_db()).map_err(|e| e.to_string())?;
    // This runs whenever something arrives, and each server sends a report every 30 seconds.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970".to_owned())?;
    view.forget_logs(now.as_secs()).map_err(|e| e.to_string())?;
    let folder = layout.inbox();
    let mut done = Done::default();
    let mut left = HashSet::new();
    loop {
        let names: Vec<String> = files::names(&folder, inbox::MOST_FILES)
            .map_err(|e| format!("the inbox: {e}"))?
            .into_iter()
            .filter(|n| !left.contains(n))
            .collect();
        if names.is_empty() {
            done.left = left.len();
            return Ok(done);
        }
        for name in names {
            match one(&mut view, layout, &name)? {
                Outcome::Stored => {
                    std::fs::remove_file(folder.join(&name))
                        .map_err(|e| format!("cannot remove {name}: {e}"))?;
                    done.stored += 1;
                }
                Outcome::Bad(why) => {
                    log(&format!("{name}: {why}"));
                    inbox::set_aside(&folder, &name)
                        .map_err(|e| format!("cannot set aside {name}: {e}"))?;
                    done.set_aside += 1;
                }
                Outcome::Leave(why) => {
                    log(&format!("{name} is left: {why}"));
                    left.insert(name);
                }
                Outcome::Gone => {}
            }
        }
    }
}

/// Whether the second line says that a document has version 2. The parser then checks the whole of it.
fn is_version_2(document: &[u8]) -> bool {
    document.split(|b| *b == b'\n').nth(1) == Some(b"version = 2")
}

/// What the view keeps of a report beside its bytes: the node that it names, its epoch and its number, and the
/// numbers for the charts.
struct Reported {
    node: String,
    epoch: u32,
    seq: u32,
    server: (Usage, Health),
    apps: Vec<(String, Option<Usage>, Health)>,
}

impl Reported {
    fn readings(&self) -> Vec<Reading<'_>> {
        let (usage, health) = self.server;
        let server = Reading {
            app: None,
            usage: Some(usage),
            health,
        };
        let apps = self.apps.iter().map(|(name, usage, health)| Reading {
            app: Some(name),
            usage: *usage,
            health: *health,
        });
        std::iter::once(server).chain(apps).collect()
    }
}

/// A server is well when its rules are in force.
fn health_of_server(state: &str) -> Health {
    if state == "ok" {
        Health::Well
    } else {
        Health::Bad
    }
}

fn report(document: &[u8]) -> Result<Reported, Refusal> {
    if is_version_2(document) {
        let r = v2::report::Report::parse(document)?;
        let apps = r.apps.into_iter().map(|app| {
            // An app uses what its containers use together (C6 6).
            let usage = app
                .containers
                .iter()
                .fold(Usage::default(), |sum, container| Usage {
                    cpu: sum.cpu.saturating_add(container.cpu_millis),
                    memory: sum.memory.saturating_add(container.memory_mb),
                    disk: 0,
                });
            let health = match app.state {
                v2::State::Running | v2::State::Done => Health::Well,
                // An action may stop an app, and that is no trouble.
                v2::State::Failed | v2::State::Unhealthy if app.doing.is_none() => Health::Bad,
                _ => Health::Neither,
            };
            (app.name, Some(usage), health)
        });
        Ok(Reported {
            server: (
                Usage {
                    cpu: r.cpu_percent,
                    memory: r.memory_percent,
                    disk: r.disk_percent,
                },
                health_of_server(&r.state),
            ),
            apps: apps.collect(),
            node: r.node,
            epoch: r.epoch,
            seq: r.seq,
        })
    } else {
        let r = Report::parse(document)?;
        let apps = r.apps.into_iter().map(|app| {
            let health = match app.state.as_str() {
                "running" => Health::Well,
                "failed" => Health::Bad,
                _ => Health::Neither,
            };
            (app.name, None, health)
        });
        Ok(Reported {
            server: (
                Usage {
                    cpu: r.cpu_percent,
                    memory: r.memory_percent,
                    disk: r.disk_percent,
                },
                health_of_server(&r.state),
            ),
            apps: apps.collect(),
            node: r.node,
            epoch: r.epoch,
            seq: r.seq,
        })
    }
}

/// What the view keeps of a receipt beside its bytes.
struct Read {
    node: String,
    epoch: u32,
    rseq: u32,
    kind: &'static str,
    reference: Option<String>,
    app: Option<String>,
    item: [u8; 32],
}

fn receipt(document: &[u8]) -> Result<Read, Refusal> {
    if is_version_2(document) {
        v2::receipt::Receipt::parse(document).map(|r| Read {
            node: r.node,
            epoch: r.epoch,
            rseq: r.rseq,
            kind: r.kind.as_str(),
            reference: r.reference,
            app: match r.target {
                v2::click::Target::App(app) => Some(app),
                v2::click::Target::Docker(_) | v2::click::Target::Server => None,
            },
            item: r.digest,
        })
    } else {
        Receipt::parse(document).map(|r| Read {
            node: r.node,
            epoch: r.epoch,
            rseq: r.rseq,
            kind: r.kind.as_str(),
            reference: r.reference,
            app: r.app,
            item: r.digest,
        })
    }
}

/// What the view keeps of logs beside their bytes: the node, what they are of, and the id of the question. The body
/// has been checked against the header, line by line.
fn logs(document: &[u8], body: &[u8]) -> Result<(String, String, String), Refusal> {
    if is_version_2(document) {
        let header = v2::logs::Logs::parse(document)?;
        sw_journal::lines::check(&header, body)?;
        let of = match header.target {
            v2::click::Target::App(app) => app,
            // No app has a name with a colon in it.
            v2::click::Target::Docker(id) => {
                let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
                format!("docker:{hex}")
            }
            v2::click::Target::Server => return Err(Refusal::BadFormat),
        };
        Ok((header.node, of, header.id))
    } else {
        let header = Logs::parse(document)?;
        sw_journal::logs::check(&header, body)?;
        Ok((header.node, header.app, header.id))
    }
}

/// The answer to a click: its id, its status and its code, and nothing else.
fn answer(view: &mut View, name: &Name, document: &[u8]) -> Result<Outcome, String> {
    let ack = match v2::wire::WorkAck::parse(document) {
        Ok(ack) => ack,
        Err(refusal) => return Ok(Outcome::Bad(refusal.code().to_owned())),
    };
    let said = Answered {
        status: ack.status.as_str().to_owned(),
        code: ack.code,
    };
    view.put_answer(&name.node, &ack.id, name.arrival, &said)
        .map_err(|why| why.to_string())?;
    Ok(Outcome::Stored)
}

fn one(view: &mut View, layout: &Layout, file: &str) -> Result<Outcome, String> {
    let Some(name) = Name::parse(file) else {
        return Ok(Outcome::Bad("not the name of an inbox file".to_owned()));
    };
    let bytes = match sw_files::read(&layout.inbox().join(file), inbox::MOST_FILE) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(Outcome::Gone),
        Err(why) => return Ok(Outcome::Bad(why.to_string())),
    };
    let (carries, frame) = match inbox::read_file(&bytes) {
        Ok(read) => read,
        Err(why) => return Ok(Outcome::Bad(why.as_str().to_owned())),
    };
    if carries != name.carries {
        return Ok(Outcome::Bad("its name says another kind".to_owned()));
    }
    let record = match registry::look(layout, &name.node) {
        registry::Lookup::Active(record) | registry::Lookup::Revoked(record) => record,
        registry::Lookup::Missing => return Ok(Outcome::Bad("no such node".to_owned())),
        registry::Lookup::Damaged(why) => {
            return Ok(Outcome::Leave(format!(
                "the record of {}: {why}",
                name.node
            )));
        }
    };
    if let (Carries::Answer, Some(document)) = (carries, frame.parts.first()) {
        return answer(view, &name, document);
    }
    let (Some(document), Some(signature)) = (frame.parts.first(), frame.parts.get(1)) else {
        return Ok(Outcome::Bad("too few parts".to_owned()));
    };
    if let Err(refusal) = verify(
        signature,
        document,
        Namespace::Report,
        &[record.report_key.blob()],
        Require::Software,
    ) {
        return Ok(Outcome::Bad(refusal.code().to_owned()));
    }
    let node = name.node.as_str();
    let other = || Outcome::Bad("it names another node".to_owned());
    let refused = |refusal: Refusal| Outcome::Bad(refusal.code().to_owned());
    let database = |why: sw_store::Error| why.to_string();
    Ok(match carries {
        Carries::Report => match report(document) {
            Ok(report) if report.node != node => other(),
            Ok(report) => {
                let row = ReportRow {
                    node,
                    epoch: report.epoch,
                    seq: report.seq,
                    received: name.arrival,
                    document,
                    signature,
                    readings: &report.readings(),
                };
                view.put_report(&row).map_err(database)?;
                Outcome::Stored
            }
            Err(refusal) => refused(refusal),
        },
        Carries::Receipt => match receipt(document) {
            Ok(receipt) if receipt.node != node => other(),
            Ok(receipt) => {
                let row = ReceiptRow {
                    node,
                    epoch: receipt.epoch,
                    rseq: receipt.rseq,
                    received: name.arrival,
                    kind: receipt.kind,
                    reference: receipt.reference.as_deref(),
                    app: receipt.app.as_deref(),
                    item: &receipt.item,
                    document,
                    signature,
                };
                match view.put_receipt(&row).map_err(database)? {
                    Put::Stored | Put::Held => Outcome::Stored,
                    Put::Conflict => {
                        Outcome::Bad("another receipt has its place in the chain".to_owned())
                    }
                }
            }
            Err(refusal) => refused(refusal),
        },
        Carries::Facts => match v2::facts::Facts::parse(document) {
            Ok(facts) if facts.node != node => other(),
            Ok(facts) => {
                view.put_facts(node, &facts.id, name.arrival, document, signature)
                    .map_err(database)?;
                Outcome::Stored
            }
            Err(refusal) => refused(refusal),
        },
        Carries::Answer => Outcome::Bad("too many parts".to_owned()),
        Carries::Logs => {
            let body = frame.parts.get(2).map(Vec::as_slice).unwrap_or_default();
            match logs(document, body) {
                Ok((named, _, _)) if named != node => other(),
                Ok((_, app, id)) => {
                    view.put_logs(node, &app, &id, name.arrival, document, signature, body)
                        .map_err(database)?;
                    Outcome::Stored
                }
                Err(refusal) => refused(refusal),
            }
        }
    })
}
