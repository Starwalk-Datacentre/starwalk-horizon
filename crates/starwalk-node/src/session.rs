//! One session with Horizon (C5 6 and 7), over a stream that has already done TLS.
//!
//! The session says `HELLO`, waits for `WELCOME`, then reports on time, hands work to the helper,
//! sends each receipt until a `STORED` covers it, answers reads and renews the certificate. A
//! frame that is wrong is answered with `BYE` and the connection is closed.

use std::collections::{BTreeSet, HashSet};
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::crypto::CryptoProvider;
use sw_docs::wire::{Bye, Csr, Hello, Read as ReadDoc, Stored, Welcome, Work, WorkAck, WorkStatus};
use sw_frame::{Decoder, Frame, Kind, from_horizon};
use sw_journal::position;
use sw_sig::{Namespace, Signer, sha256};
use sw_text::Refusal;

use crate::config::{Paths, Timing};
use crate::helper::{Decided, Failed, Helper, Signed};
use crate::identity::{self, Identity};
use crate::queue::{Place, Queue};

/// The seconds between two logs requests (C5 8).
const BETWEEN_LOGS: Duration = Duration::from_secs(2);

/// The least between a report and one that a `READ` asks for. The answer still comes within the
/// 5 seconds of C5 8, and a flood of reads makes no flood of reports.
const BETWEEN_ASKED_REPORTS: Duration = Duration::from_secs(2);

/// How a session ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// Horizon closed it, or the connection was lost.
    Lost(String),
    /// Horizon said `BYE` with this code.
    Bye(String),
    /// The agent said `BYE` with this code and closed.
    Left(&'static str),
    /// The agent was told to stop.
    Stopped,
}

/// What a session works with.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// The node's name, from `node.conf`.
    pub node: &'a str,
    /// The version of this agent.
    pub version: (u16, u16, u16),
    /// The agent's paths.
    pub paths: &'a Paths,
    /// The times.
    pub timing: Timing,
    /// The helper.
    pub helper: &'a Helper,
    /// The receipts waiting.
    pub queue: &'a Queue,
    /// The identity this connection was made with.
    pub identity: &'a Identity,
    /// The TLS provider.
    pub provider: &'a Arc<CryptoProvider>,
    /// Where log lines go.
    pub log: fn(&str),
    /// Set to stop.
    pub stop: &'a AtomicBool,
}

struct Session<'a, S> {
    ctx: Context<'a>,
    stream: S,
    decoder: Decoder,
    /// Since when part of a frame has been held.
    partial: Option<Instant>,
    welcome: Option<Welcome>,
    started: Instant,
    heard: Instant,
    pinged: bool,
    reported: Option<Instant>,
    /// A `READ` asked for a report that is not yet sent.
    asked: bool,
    polled: Instant,
    logged: Option<Instant>,
    stored: Place,
    /// The places sent in this session.
    sent: BTreeSet<Place>,
    /// The items accepted whose receipts are still to come.
    running: HashSet<[u8; 32]>,
    renewal: Option<Signer>,
    renewal_asked: bool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn lost<E: std::fmt::Display>(error: E) -> End {
    End::Lost(error.to_string())
}

/// Keeps a session until it ends.
pub fn run<S: Read + Write>(ctx: Context<'_>, stream: S) -> End {
    let stored = ctx.queue.stored();
    let mut session = Session {
        ctx,
        stream,
        decoder: Decoder::new(from_horizon()),
        partial: None,
        welcome: None,
        started: Instant::now(),
        heard: Instant::now(),
        pinged: false,
        reported: None,
        asked: false,
        polled: Instant::now(),
        logged: None,
        stored,
        sent: BTreeSet::new(),
        running: HashSet::new(),
        renewal: None,
        renewal_asked: false,
    };
    match session.keep() {
        Ok(never) => never,
        Err(end) => end,
    }
}

impl<S: Read + Write> Session<'_, S> {
    fn log(&self, line: &str) {
        (self.ctx.log)(line);
    }

    fn send(&mut self, kind: Kind, parts: Vec<Vec<u8>>) -> Result<(), End> {
        let bytes = Frame::new(kind.byte(), parts).to_bytes().map_err(lost)?;
        self.stream.write_all(&bytes).map_err(lost)?;
        self.stream.flush().map_err(lost)
    }

    /// Says `BYE` and ends.
    fn leave(&mut self, code: &'static str) -> End {
        let bye = Bye {
            code: code.to_owned(),
        };
        if let Ok(bytes) = bye.to_bytes() {
            let _ = self.send(Kind::Bye, vec![bytes]);
        }
        End::Left(code)
    }

    fn refused(&mut self, why: Refusal) -> End {
        self.leave(match why {
            Refusal::TooLarge => "too_large",
            Refusal::BadVersion => "bad_version",
            _ => "bad_format",
        })
    }

    fn keep(&mut self) -> Result<End, End> {
        let position = self.refill();
        let (epoch, rseq) = position.unwrap_or((0, 0));
        let hello = Hello {
            node: self.ctx.node.to_owned(),
            agent_version: self.ctx.version,
            protocols: vec![1],
            time: now(),
            epoch,
            rseq,
            stored: if self.stored.0 == epoch {
                self.stored.1
            } else {
                0
            },
        };
        let hello = hello.to_bytes().map_err(lost)?;
        self.send(Kind::Hello, vec![hello])?;
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            if self.ctx.stop.load(Ordering::SeqCst) {
                let _ = self.leave("shutdown");
                return Err(End::Stopped);
            }
            match self.stream.read(&mut buffer) {
                Ok(0) => return Err(End::Lost("closed".to_owned())),
                Ok(got) => {
                    self.decoder.push(buffer.get(..got).unwrap_or_default());
                    self.heard = Instant::now();
                    self.pinged = false;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(lost(error)),
            }
            loop {
                match self.decoder.next_frame() {
                    Ok(Some(frame)) => {
                        // The limit on a body is for one frame, not for a busy connection.
                        self.partial = None;
                        self.handle(frame)?;
                    }
                    Ok(None) => break,
                    Err(why) => return Err(self.leave(why.as_str())),
                }
            }
            self.timers()?;
        }
    }

    fn timers(&mut self) -> Result<(), End> {
        if !self.decoder.waiting() {
            self.partial = None;
        } else if self.partial.get_or_insert_with(Instant::now).elapsed() > self.ctx.timing.body {
            return Err(self.leave("timeout"));
        }
        let Some(welcome) = self.welcome else {
            if self.started.elapsed() > self.ctx.timing.welcome {
                return Err(self.leave("timeout"));
            }
            return Ok(());
        };
        if self.heard.elapsed() > Duration::from_secs(u64::from(welcome.idle)) {
            return Err(self.leave("idle"));
        }
        if !self.pinged && self.heard.elapsed() > Duration::from_secs(u64::from(welcome.ping)) {
            self.send(Kind::Ping, Vec::new())?;
            self.pinged = true;
        }
        let since = self.reported.map(|t| t.elapsed());
        if since.is_none_or(|t| t >= self.ctx.timing.report_every)
            || (self.asked && since.is_none_or(|t| t >= BETWEEN_ASKED_REPORTS))
        {
            self.report()?;
        }
        if !self.running.is_empty() && self.polled.elapsed() >= self.ctx.timing.poll {
            let _ = self.refill();
            self.send_receipts()?;
        }
        if !self.renewal_asked && self.ctx.identity.renewal_due(SystemTime::now()) {
            self.renew()?;
        }
        Ok(())
    }

    fn handle(&mut self, frame: Frame) -> Result<(), End> {
        let Some(kind) = Kind::of(frame.ftype) else {
            return Err(self.leave("bad_format"));
        };
        let first = frame.parts.first().cloned().unwrap_or_default();
        match kind {
            Kind::Bye => {
                let code = Bye::parse(&first).map_or_else(|_| "bad_format".to_owned(), |b| b.code);
                return Err(End::Bye(code));
            }
            Kind::Ping => return self.send(Kind::Pong, Vec::new()),
            Kind::Pong => return Ok(()),
            Kind::Welcome if self.welcome.is_none() => {
                let welcome = Welcome::parse(&first).map_err(|r| self.refused(r))?;
                if welcome.protocol != 1 {
                    return Err(self.leave("bad_version"));
                }
                self.welcome = Some(welcome);
                self.send_receipts()?;
                return self.report();
            }
            _ => {}
        }
        if self.welcome.is_none() {
            return Err(self.leave("bad_format"));
        }
        match kind {
            Kind::Work => self.work(frame.parts),
            Kind::Read => self.read(&first),
            Kind::Stored => self.on_stored(&first),
            Kind::Cert => self.certificate(&first),
            _ => Err(self.leave("bad_format")),
        }
    }

    fn ack(&mut self, id: &str, status: WorkStatus, code: Option<&str>) -> Result<(), End> {
        let ack = WorkAck {
            id: id.to_owned(),
            status,
            code: code.map(str::to_owned),
        };
        let bytes = ack.to_bytes().map_err(lost)?;
        self.send(Kind::WorkAck, vec![bytes])
    }

    /// Keeps a receipt until it is stored, and sends it if it has not been in this session.
    fn receipt(&mut self, (receipt, signature): Signed) -> Result<(), End> {
        let Ok(at) = position::read(&receipt) else {
            self.log("the helper gave a receipt without its place");
            return Ok(());
        };
        let place = (at.epoch, at.rseq);
        if let Ok(Some(item)) = position::item(&receipt) {
            self.running.remove(&item);
        }
        if place <= self.stored {
            return Ok(());
        }
        if let Err(error) = self.ctx.queue.add(place, &receipt, &signature) {
            self.log(&format!("cannot keep a receipt: {error}"));
        }
        // The helper writes receipts on its own too, such as after a reload. Horizon takes them only in order,
        // so one that this queue lacks is fetched and goes first.
        if self.ctx.queue.unbroken(self.stored).map_err(lost)? < place {
            let _ = self.refill();
        }
        self.send_receipts()
    }

    /// Sends every queued receipt after `stored` that this session has not sent, in order.
    fn send_receipts(&mut self) -> Result<(), End> {
        if self.welcome.is_none() {
            return Ok(());
        }
        for (epoch, rseq) in self.ctx.queue.drop_outlived().map_err(lost)? {
            self.log(&format!(
                "receipt {epoch}-{rseq} was signed before this node was added again, so it is not sent. The journal keeps it"
            ));
        }
        if self.send_queued()? {
            // A damaged file was deleted. The helper has the receipt.
            let _ = self.refill();
            self.send_queued()?;
        }
        Ok(())
    }

    /// Sends what the queue holds, and says whether a damaged file was found.
    fn send_queued(&mut self) -> Result<bool, End> {
        let mut damaged = false;
        let places = self.ctx.queue.places().map_err(lost)?;
        // Past this place one is missing, and the helper could not give it yet. What lies behind it goes too, in
        // case the missing one is lost for good, and goes again the next time, because Horizon may refuse it.
        let whole = self.ctx.queue.unbroken(self.stored).map_err(lost)?;
        for place in places {
            if place <= self.stored || self.sent.contains(&place) {
                continue;
            }
            match self.ctx.queue.get(place).map_err(lost)? {
                Some((receipt, signature)) => {
                    self.send(Kind::Receipt, vec![receipt, signature])?;
                    if place <= whole {
                        self.sent.insert(place);
                    }
                }
                None => damaged = true,
            }
        }
        Ok(damaged)
    }

    /// Asks the helper for the receipts after the last held with none missing, and keeps them.
    /// Gives the helper's position.
    fn refill(&mut self) -> Option<Place> {
        self.polled = Instant::now();
        loop {
            let after = self.ctx.queue.unbroken(self.stored).ok()?;
            let (position, pairs) = match self.ctx.helper.receipts(after) {
                Ok(answer) => answer,
                Err(error) => {
                    self.log(&error.to_string());
                    return None;
                }
            };
            let full = pairs.len() >= sw_journal::journal::RECEIPTS_A_CALL
                && pairs
                    .last()
                    .and_then(|(receipt, _)| position::read(receipt).ok())
                    .is_some_and(|at| (at.epoch, at.rseq) > after);
            for (receipt, signature) in pairs {
                let Ok(at) = position::read(&receipt) else {
                    continue;
                };
                if let Ok(Some(item)) = position::item(&receipt) {
                    self.running.remove(&item);
                }
                if (at.epoch, at.rseq) > self.stored {
                    let _ = self
                        .ctx
                        .queue
                        .add((at.epoch, at.rseq), &receipt, &signature);
                }
            }
            if !full {
                return Some(position);
            }
        }
    }

    /// C5 7: a duplicate is found by the item's own digest, never by what Horizon says.
    fn work(&mut self, parts: Vec<Vec<u8>>) -> Result<(), End> {
        let mut parts = parts.into_iter();
        let header = parts.next().unwrap_or_default();
        let work = Work::parse(&header).map_err(|r| self.refused(r))?;
        let item = parts.next().unwrap_or_default();
        let signatures: Vec<Vec<u8>> = parts.collect();
        if signatures.len() != work.signatures as usize {
            return Err(self.leave("bad_format"));
        }
        let Ok(digest) = sha256(&item) else {
            return self.ack(&work.id, WorkStatus::Refused, Some("internal"));
        };
        match self.ctx.helper.find(digest) {
            Ok(Some(found)) => {
                self.ack(&work.id, WorkStatus::Duplicate, None)?;
                if let Ok(at) = position::read(&found.0) {
                    self.sent.remove(&(at.epoch, at.rseq));
                }
                return self.receipt(found);
            }
            Ok(None) => {}
            Err(error) => {
                self.log(&error.to_string());
                let code = if error == Failed::Code("busy".to_owned()) {
                    "busy"
                } else {
                    "internal"
                };
                return self.ack(&work.id, WorkStatus::Refused, Some(code));
            }
        }
        match self.ctx.helper.decide(work.kind, item, signatures) {
            Ok(Decided::Accepted) => {
                self.running.insert(digest);
                self.ack(&work.id, WorkStatus::Received, None)
            }
            Ok(Decided::Receipt(receipt)) => {
                self.ack(&work.id, WorkStatus::Received, None)?;
                self.receipt(receipt)
            }
            Err(error) => {
                self.log(&error.to_string());
                let code = match &error {
                    Failed::Code(code)
                        if ["busy", "internal", "too_large", "bad_format"]
                            .contains(&code.as_str()) =>
                    {
                        code.as_str()
                    }
                    _ => "internal",
                };
                self.ack(&work.id, WorkStatus::Refused, Some(code))
            }
        }
    }

    fn report(&mut self) -> Result<(), End> {
        self.reported = Some(Instant::now());
        self.asked = false;
        let expires = self.ctx.identity.expires();
        match self.ctx.helper.report(expires) {
            Ok((report, signature)) => {
                // Every receipt the report may name goes first, those that the helper wrote on its
                // own too, or Horizon would seem to hold one back (C6 9).
                let _ = self.refill();
                self.send_receipts()?;
                self.send(Kind::Report, vec![report, signature])
            }
            Err(error) => {
                self.log(&error.to_string());
                Ok(())
            }
        }
    }

    /// C5 8: a report at once, or bounded logs.
    fn read(&mut self, part: &[u8]) -> Result<(), End> {
        let read = ReadDoc::parse(part).map_err(|r| self.refused(r))?;
        if !read.logs {
            self.asked = true;
            return Ok(());
        }
        let Some(app) = read.app else {
            return Ok(());
        };
        if self.logged.is_some_and(|t| t.elapsed() < BETWEEN_LOGS) {
            return Ok(());
        }
        self.logged = Some(Instant::now());
        match self.ctx.helper.logs(&read.id, &app, read.lines, read.since) {
            Ok((header, signature, body)) => self.send(Kind::Logs, vec![header, signature, body]),
            Err(error) => {
                self.log(&error.to_string());
                Ok(())
            }
        }
    }

    /// C10 9.3: a `STORED` is believed, also when it is lower, and then what follows it is sent
    /// again.
    fn on_stored(&mut self, part: &[u8]) -> Result<(), End> {
        let stored = Stored::parse(part).map_err(|r| self.refused(r))?;
        let place = (stored.epoch, stored.rseq);
        let lower = place < self.stored;
        self.stored = place;
        if let Err(error) = self.ctx.queue.set_stored(place) {
            self.log(&format!("cannot keep the stored position: {error}"));
        }
        if lower {
            self.sent.retain(|sent| *sent <= place);
            let _ = self.refill();
            self.send_receipts()?;
        }
        Ok(())
    }

    /// C5 9: a new key, and a request that proves it is held.
    fn renew(&mut self) -> Result<(), End> {
        self.renewal_asked = true;
        let signer = match identity::start_renewal(self.ctx.paths) {
            Ok(signer) => signer,
            Err(error) => {
                self.log(&format!("cannot start a renewal: {error}"));
                return Ok(());
            }
        };
        let csr = Csr {
            node: self.ctx.node.to_owned(),
            purpose: "renew".to_owned(),
            public_key: signer.public().clone(),
            time: now(),
        };
        let bytes = csr.to_bytes().map_err(lost)?;
        let signature = signer.sign(Namespace::Csr, &bytes).map_err(lost)?;
        self.renewal = Some(signer);
        self.send(Kind::Renew, vec![bytes, signature])
    }

    fn certificate(&mut self, pem: &[u8]) -> Result<(), End> {
        if self.renewal.is_none() {
            return Ok(());
        }
        match identity::install(
            self.ctx.paths,
            pem,
            &self.ctx.identity.roots,
            self.ctx.provider,
        ) {
            Ok(true) => {
                self.renewal = None;
                self.log("the new certificate is installed and used from the next connection");
            }
            Ok(false) => self.log("a certificate that does not fit, or not of our CA, is ignored"),
            Err(error) => self.log(&format!("cannot install the certificate: {error}")),
        }
        Ok(())
    }
}
