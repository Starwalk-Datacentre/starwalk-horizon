//! One session with a node (contract C5 6 to 10, C10 9.3). The task reads frames and answers them, sends what is
//! queued, and keeps the timers. Anything out of order or out of bounds ends the session with `BYE`.
//!
//! A server speaks version 1 of the protocol, as 0.1.0 does, or version 2. From one of version 1 Horizon takes
//! reports, receipts and logs, and renews its certificate. It sends it no work and no click (C5 3).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sw_docs::v2::wire::WorkAck;
use sw_docs::{Bye, Csr, Hello, Icall, NodeRecord, Op, Stored, Welcome, WorkStatus};
use sw_frame::{Decoder, Frame, Kind, Reject};
use sw_horizon::inbox::{Carries, Refused};
use sw_horizon::outbox::{Asks, Name};
use sw_horizon::{issuer, outbox, registry};
use sw_pki::ClientCert;
use sw_sig::{Namespace, Require, verify};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;

use crate::positions;
use crate::server::Shared;

/// Why the listener is told to end a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Control {
    /// Another session of the same node took its place (C5 3).
    Replaced,
}

/// How a session ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// With `BYE` and this code.
    Bye(&'static str),
    /// The connection is gone, or the node said `BYE`.
    Closed,
}

/// An enrolment takes this long at most, in seconds, from the certificate to the registry's record (C5 3).
const ENROLLING: u64 = 300;

/// The codes of frames that count against a node (C5 10).
fn counts_against(code: &str) -> bool {
    matches!(code, "bad_format" | "too_large" | "bad_signature")
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The `BYE` code of a frame that the reader refused.
fn bye_of(reject: Reject) -> &'static str {
    match reject {
        Reject::TooLarge => "too_large",
        Reject::BadFormat | Reject::WrongDoor => "bad_format",
    }
}

/// The `BYE` code of a header document that did not parse.
fn bye_of_refusal(code: &str) -> &'static str {
    match code {
        "bad_version" => "bad_version",
        "too_large" => "too_large",
        _ => "bad_format",
    }
}

/// The first line of a document, which names its format.
fn first_line(document: &[u8]) -> &[u8] {
    document.split(|b| *b == b'\n').next().unwrap_or_default()
}

/// The third line of a document.
fn third_line(document: &[u8]) -> &[u8] {
    document.split(|b| *b == b'\n').nth(2).unwrap_or_default()
}

/// Whether the second line of a document is this version.
fn has_version(document: &[u8], version: u32) -> bool {
    document
        .split(|b| *b == b'\n')
        .nth(1)
        .is_some_and(|line| line == format!("version = {version}").as_bytes())
}

struct Session {
    stream: TlsStream<TcpStream>,
    node: String,
    serial: String,
    /// When the node's certificate was made, in seconds.
    made: u64,
    shared: Arc<Shared>,
    /// `None` until `HELLO` has passed, then the registry's record of the node.
    record: Option<Box<NodeRecord>>,
    /// The version of the protocol that was chosen, 1 or 2. It has a meaning from `HELLO` on.
    speaks: u32,
    /// When `HELLO` had passed, in seconds. A click from before is not for this session.
    since: u64,
    /// The number of this session in the listener's list of sessions.
    number: u64,
    control: mpsc::Sender<Control>,
    decoder: Decoder,
    opened: Instant,
    last_heard: Instant,
    pinged: bool,
    body_since: Option<Instant>,
    /// The queued files sent in this session.
    sent: HashSet<String>,
    /// The clicks sent in this session that the node has not answered, by their ids.
    clicks: HashSet<String>,
    /// Work that the node was busy for, and when to send it again.
    retry: HashMap<String, Instant>,
    looked_outbox: Option<Instant>,
    looked_registry: Instant,
    looked_denylist: Instant,
    /// When a renewal was refused.
    renewal_refused: Option<Instant>,
}

/// Runs a session until it ends, and takes it off the list of sessions.
pub(crate) async fn run(
    stream: TlsStream<TcpStream>,
    node: String,
    client: &ClientCert,
    shared: Arc<Shared>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let (sender, mut control) = mpsc::channel(2);
    let now = Instant::now();
    let mut session = Session {
        stream,
        node,
        serial: client.serial.to_hex(),
        made: u64::try_from(client.made).unwrap_or(0),
        number: shared.next_number(),
        shared,
        record: None,
        speaks: 1,
        since: 0,
        control: sender,
        // The limits of version 2. A server of version 1 stays under them (C5 4).
        decoder: Decoder::new(sw_frame::v2::from_node()),
        opened: now,
        last_heard: now,
        pinged: false,
        body_since: None,
        sent: HashSet::new(),
        clicks: HashSet::new(),
        retry: HashMap::new(),
        looked_outbox: None,
        looked_registry: now,
        looked_denylist: now,
        renewal_refused: None,
    };
    let mut buffer = vec![0u8; 16 * 1024];
    let mut tick = tokio::time::interval(session.shared.timing.tick);
    let end = loop {
        let step = tokio::select! {
            read = session.stream.read(&mut buffer) => match read {
                Ok(0) | Err(_) => Err(End::Closed),
                Ok(got) => session.take(buffer.get(..got).unwrap_or_default()).await,
            },
            Some(Control::Replaced) = control.recv() => Err(End::Bye("replaced")),
            _ = stop.changed() => Err(End::Bye("shutdown")),
            _ = tick.tick() => session.timers().await,
        };
        if let Err(end) = step {
            break end;
        }
    };
    session.finish(end).await;
}

impl Session {
    fn log(&self, line: &str) {
        (self.shared.log)(&format!("{}: {line}", self.node));
    }

    /// Sends a frame, in the time a frame body has.
    async fn send(&mut self, kind: Kind, parts: Vec<Vec<u8>>) -> Result<(), End> {
        let bytes = Frame::new(kind.byte(), parts)
            .to_bytes()
            .map_err(|_| End::Bye("internal"))?;
        self.write(&bytes).await
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), End> {
        let within = self.shared.timing.body;
        let written = tokio::time::timeout(within, async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        })
        .await;
        match written {
            Ok(Ok(())) => Ok(()),
            _ => Err(End::Closed),
        }
    }

    /// The bytes that were read: whole frames are answered, and a frame begun has the body time limit.
    async fn take(&mut self, bytes: &[u8]) -> Result<(), End> {
        self.last_heard = Instant::now();
        self.pinged = false;
        self.decoder.push(bytes);
        loop {
            let frame = match self.decoder.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(reject) => return Err(End::Bye(bye_of(reject))),
            };
            self.body_since = None;
            if self.shared.frame_over(&self.node) {
                return Err(End::Bye("rate"));
            }
            self.frame(frame).await?;
        }
        if !self.decoder.waiting() {
            self.body_since = None;
        } else if self.body_since.is_none() {
            self.body_since = Some(Instant::now());
        }
        Ok(())
    }

    async fn frame(&mut self, frame: Frame) -> Result<(), End> {
        let kind = Kind::of(frame.ftype).ok_or(End::Bye("bad_format"))?;
        if self.record.is_none() {
            return match kind {
                Kind::Hello => self.hello(&frame).await,
                Kind::Bye => Err(End::Closed),
                _ => Err(End::Bye("bad_format")),
            };
        }
        match kind {
            Kind::Ping => self.send(Kind::Pong, Vec::new()).await,
            Kind::Pong => Ok(()),
            Kind::Bye => Err(End::Closed),
            Kind::WorkAck => self.work_ack(&frame).await,
            Kind::Report => {
                self.document(&frame, Carries::Report, b"format = starwalk-report")
                    .await
            }
            Kind::Receipt => self.receipt(&frame).await,
            Kind::Logs => {
                self.document(&frame, Carries::Logs, b"format = starwalk-logs")
                    .await
            }
            Kind::Facts if self.speaks >= 2 => {
                self.document(&frame, Carries::Facts, b"format = starwalk-facts")
                    .await
            }
            Kind::Renew => self.renew(&frame).await,
            _ => Err(End::Bye("bad_format")),
        }
    }

    fn part(frame: &Frame, at: usize) -> Result<&[u8], End> {
        frame
            .parts
            .get(at)
            .map(Vec::as_slice)
            .ok_or(End::Bye("bad_format"))
    }

    async fn hello(&mut self, frame: &Frame) -> Result<(), End> {
        let hello =
            Hello::parse(Self::part(frame, 0)?).map_err(|r| End::Bye(bye_of_refusal(r.code())))?;
        if hello.node != self.node {
            return Err(End::Bye("denied"));
        }
        self.speaks = [2, 1]
            .into_iter()
            .find(|version| hello.protocols.contains(version))
            .ok_or(End::Bye("bad_version"))?;
        self.record = Some(self.enrolled()?);
        self.since = unix_now();
        if self.speaks < 2 {
            self.log("it has the agent of 0.1.0 and gets no work until it is updated");
        }
        self.looked_registry = Instant::now();
        self.shared
            .open(&self.node, self.number, self.control.clone());
        let timing = self.shared.timing;
        let seconds = |d: std::time::Duration, low: u64, high: u64| {
            u32::try_from(d.as_secs().clamp(low, high)).unwrap_or(u32::MAX)
        };
        let welcome = Welcome {
            protocol: self.speaks,
            time: self.since,
            ping: seconds(timing.ping, 5, 300),
            idle: seconds(timing.idle, 15, 900),
        };
        let bytes = welcome.to_bytes().map_err(|_| End::Bye("internal"))?;
        self.send(Kind::Welcome, vec![bytes]).await
    }

    /// The registry's record of this node, or the `BYE` that a node without one gets.
    fn enrolled(&self) -> Result<Box<NodeRecord>, End> {
        match registry::look(&self.shared.layout, &self.node) {
            // A certificate from before the enrolment opens nothing, whatever the issuer remembers of it (C5 3).
            registry::Lookup::Active(record)
                if self.made.saturating_add(ENROLLING) < record.changed =>
            {
                self.log("its certificate is from before it was enrolled");
                Err(End::Bye("denied"))
            }
            registry::Lookup::Active(record) => Ok(record),
            registry::Lookup::Damaged(why) => {
                self.log(&format!("its record is damaged: {why}"));
                Err(End::Bye("denied"))
            }
            registry::Lookup::Revoked(_) | registry::Lookup::Missing => Err(End::Bye("denied")),
        }
    }

    /// The answer to a `WORK` or to a `CLICK`. That to a click goes to the parse process, once, and only for a click
    /// that was sent in this session.
    async fn work_ack(&mut self, frame: &Frame) -> Result<(), End> {
        if self.speaks < 2 {
            // It was sent no work.
            return Err(End::Bye("bad_format"));
        }
        let ack = WorkAck::parse(Self::part(frame, 0)?)
            .map_err(|r| End::Bye(bye_of_refusal(r.code())))?;
        if self.clicks.remove(&ack.id) {
            return self.store(Carries::Answer, frame).await;
        }
        if ack.status == WorkStatus::Refused {
            match ack.code.as_deref() {
                Some("busy" | "internal") => {
                    if let Some(at) = Instant::now().checked_add(self.shared.timing.retry) {
                        self.retry.insert(ack.id, at);
                    }
                }
                code => self.log(&format!(
                    "work {} refused: {}",
                    ack.id,
                    code.unwrap_or("no code")
                )),
            }
        }
        Ok(())
    }

    /// Checks the second part as a signature of the first, by the node's pinned key.
    fn signed(&self, frame: &Frame) -> Result<(), End> {
        let record = self.record.as_ref().ok_or(End::Bye("internal"))?;
        verify(
            Self::part(frame, 1)?,
            Self::part(frame, 0)?,
            Namespace::Report,
            &[record.report_key.blob()],
            Require::Software,
        )
        .map(|_| ())
        .map_err(|_| End::Bye("bad_signature"))
    }

    /// Writes a verified frame to the inbox, away from the other sessions.
    async fn store(&mut self, carries: Carries, frame: &Frame) -> Result<(), End> {
        let bytes = frame.to_bytes().map_err(|_| End::Bye("internal"))?;
        let shared = self.shared.clone();
        let node = self.node.clone();
        let stored = tokio::task::spawn_blocking(move || {
            shared.inbox.store(carries, &node, &bytes, unix_now())
        })
        .await;
        match stored {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(Refused::Full)) => {
                self.log("the inbox is full");
                Err(End::Bye("busy"))
            }
            Ok(Err(Refused::Failed(why))) => {
                self.log(&format!("cannot store: {why}"));
                Err(End::Bye("internal"))
            }
            Err(_) => Err(End::Bye("internal")),
        }
    }

    /// A signed document that is passed on as it came. Only its first line is read, which names its format.
    async fn document(
        &mut self,
        frame: &Frame,
        carries: Carries,
        format: &[u8],
    ) -> Result<(), End> {
        self.signed(frame)?;
        if first_line(Self::part(frame, 0)?) != format {
            return Err(End::Bye("bad_format"));
        }
        self.store(carries, frame).await
    }

    /// The table of C10 9.3: the receipt is stored when it is the next one, and `STORED` says what is held.
    async fn receipt(&mut self, frame: &Frame) -> Result<(), End> {
        self.signed(frame)?;
        let document = Self::part(frame, 0)?;
        if third_line(document) != format!("node = {}", self.node).as_bytes() {
            return Err(End::Bye("bad_format"));
        }
        let new = sw_journal::position::read(document).map_err(|_| End::Bye("bad_format"))?;
        let held = positions::load(&self.shared.layout, &self.node);
        let next = (new.epoch == held.epoch && Some(new.rseq) == held.rseq.checked_add(1))
            || (new.epoch > held.epoch && new.rseq == 1);
        let answer = if next {
            self.store(Carries::Receipt, frame).await?;
            let position = Stored {
                epoch: new.epoch,
                rseq: new.rseq,
            };
            let shared = self.shared.clone();
            let node = self.node.clone();
            let saved = tokio::task::spawn_blocking(move || {
                positions::save(&shared.layout, &node, &position).map(|()| position)
            })
            .await;
            match saved {
                Ok(Ok(position)) => position,
                _ => {
                    self.log("cannot save the position");
                    return Err(End::Bye("internal"));
                }
            }
        } else {
            if new.epoch < held.epoch {
                self.log("a receipt of an older epoch was not stored");
            }
            held
        };
        let bytes = answer.to_bytes().map_err(|_| End::Bye("internal"))?;
        self.send(Kind::Stored, vec![bytes]).await
    }

    /// A new certificate for the node's new key (C5 9). The proof is checked against the key in the
    /// document, which is the one place a document is read before its signature.
    async fn renew(&mut self, frame: &Frame) -> Result<(), End> {
        let document = Self::part(frame, 0)?;
        let csr = Csr::parse(document).map_err(|r| End::Bye(bye_of_refusal(r.code())))?;
        if csr.purpose != "renew" {
            return Err(End::Bye("bad_format"));
        }
        if csr.node != self.node {
            return Err(End::Bye("denied"));
        }
        if unix_now().abs_diff(csr.time) > 300 {
            return Err(End::Bye("denied"));
        }
        verify(
            Self::part(frame, 1)?,
            document,
            Namespace::Csr,
            &[csr.public_key.blob()],
            Require::Software,
        )
        .map_err(|_| End::Bye("bad_signature"))?;
        let socket = self.shared.layout.issuer_socket();
        let call = Icall {
            node: Some(self.node.clone()),
            public_key: Some(csr.public_key.clone()),
            serial: Some(self.serial.clone()),
            ..Icall::default()
        };
        let asked =
            tokio::task::spawn_blocking(move || issuer::call(&socket, Op::IssueNode, &call)).await;
        match asked {
            Ok(Ok(answer)) => match answer.rest.first() {
                Some(certificate) => {
                    self.log("a new certificate");
                    self.send(Kind::Cert, vec![certificate.clone()]).await
                }
                None => Err(End::Bye("internal")),
            },
            // The node asks once in a session, so this one ends in a day.
            Ok(Err(why)) => {
                self.log(&format!("no new certificate: {why}"));
                if matches!(&why, issuer::Error::Refused { code, .. } if code == "denied") {
                    self.log("Horizon does not know its certificate: add the server again");
                }
                self.renewal_refused = Some(Instant::now());
                Ok(())
            }
            Err(_) => Err(End::Bye("internal")),
        }
    }

    /// Whether a queued click goes out now, which it does once and never again (C5 7.1). One from before this session
    /// was for a server that did not answer, and whoever clicked was told so: it must not act later.
    fn click_goes(&self, name: &Name, file: &str) -> bool {
        self.speaks >= 2
            && name.queued >= self.since
            && name.queued > self.shared.started
            && unix_now().abs_diff(name.queued) <= outbox::CLICK_LIFE
            && self.shared.click_once(&self.node, file)
    }

    /// Sends what is queued for the node and not yet sent in this session, in name order.
    async fn outbox(&mut self) -> Result<(), End> {
        let layout = self.shared.layout.clone();
        let names = match outbox::list(&layout, &self.node) {
            Ok(names) => names,
            Err(why) => {
                self.log(&format!("the outbox: {why}"));
                return Ok(());
            }
        };
        self.shared.clicks_there(&self.node, &names);
        let now = Instant::now();
        let due: Vec<String> = self
            .retry
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            self.retry.remove(&id);
            self.sent
                .retain(|file| Name::parse(file).is_none_or(|n| n.id != id));
        }
        for name in names {
            let file = name.file_name();
            if self.sent.contains(&file) {
                continue;
            }
            match name.asks {
                // Work waits its turn in name order. Clicks and reads are not held up by it.
                Asks::Work => {
                    if self.speaks < 2
                        || self.retry.contains_key(&name.id)
                        || !self.shared.work_allowed(&self.node)
                    {
                        continue;
                    }
                }
                Asks::Click => {
                    if !self.click_goes(&name, &file) {
                        self.sent.insert(file);
                        continue;
                    }
                }
                Asks::Read => {}
            }
            match outbox::read(&layout, &self.node, &name) {
                Ok(Some(queued)) => {
                    // A click has one version. The others have one for each version of the protocol, and a server
                    // ends the session at one that it does not know.
                    let header = queued.parts.first().map_or(&[][..], Vec::as_slice);
                    if name.asks != Asks::Click && !has_version(header, self.speaks) {
                        self.log(&format!(
                            "skipped {file}: it is not in version {}",
                            self.speaks
                        ));
                        self.sent.insert(file);
                        continue;
                    }
                    if name.asks == Asks::Click {
                        self.clicks.insert(name.id.clone());
                    }
                    let bytes = queued.to_bytes().map_err(|_| End::Bye("internal"))?;
                    self.write(&bytes).await?;
                    self.sent.insert(file);
                }
                Ok(None) => {}
                Err(why) => {
                    self.log(&format!("skipped {file}: {why}"));
                    self.sent.insert(file);
                }
            }
        }
        Ok(())
    }

    async fn timers(&mut self) -> Result<(), End> {
        let timing = self.shared.timing;
        let now = Instant::now();
        let since = |then: Instant| now.saturating_duration_since(then);
        if self.record.is_none() && since(self.opened) > timing.hello {
            return Err(End::Bye("timeout"));
        }
        if self.body_since.is_some_and(|at| since(at) > timing.body) {
            return Err(End::Bye("timeout"));
        }
        let quiet = since(self.last_heard);
        if quiet > timing.idle {
            return Err(End::Bye("idle"));
        }
        if self.record.is_some() && !self.pinged && quiet > timing.ping {
            self.pinged = true;
            self.send(Kind::Ping, Vec::new()).await?;
        }
        if self
            .renewal_refused
            .is_some_and(|at| since(at) > timing.renew_again)
        {
            return Err(End::Bye("timeout"));
        }
        if since(self.looked_denylist) >= timing.denylist {
            self.looked_denylist = now;
            if self.shared.denylist.lists(&self.serial) {
                return Err(End::Bye("denied"));
            }
        }
        if self.record.is_some() {
            if since(self.looked_registry) >= timing.registry {
                self.looked_registry = now;
                self.record = Some(self.enrolled()?);
            }
            if self
                .looked_outbox
                .is_none_or(|at| since(at) >= timing.outbox)
            {
                self.looked_outbox = Some(now);
                self.outbox().await?;
            }
        }
        Ok(())
    }

    async fn finish(mut self, end: End) {
        if let End::Bye(code) = end {
            if counts_against(code) {
                self.shared.bad_frame(&self.node);
            }
            self.log(&format!("closed: {code}"));
            let bye = Bye {
                code: code.to_owned(),
            };
            if let Ok(bytes) = bye.to_bytes() {
                let _ = self.send(Kind::Bye, vec![bytes]).await;
            }
        }
        let _ = tokio::time::timeout(self.shared.timing.hello, self.stream.shutdown()).await;
        self.shared.close(&self.node, self.number);
    }
}
