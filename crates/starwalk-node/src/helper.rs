//! The agent's calls to the helper on `priv.sock` (C10 4.2): `decide`, `find`, `receipts`, `report`,
//! `logs`, `click`, `facts` and `look`.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use sw_docs::ErrorDoc;
use sw_docs::hcall::Direction;
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::wire::{Parts, Read, ReadKind};
use sw_docs::wire::WorkKind;
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE};

/// What the helper's own time is given on top, for the way there and back.
const ROOM: Duration = Duration::from_secs(1);

/// A receipt or a report with its signature.
pub type Signed = (Vec<u8>, Vec<u8>);

/// A logs header, its signature and the body.
pub type LogsAnswer = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Why a call to the helper failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failed {
    /// The helper answered `ERROR` with this code.
    Code(String),
    /// The helper could not be reached, or did not answer as a helper does.
    Unreachable(String),
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Code(code) => write!(f, "the helper said {code}"),
            Failed::Unreachable(why) => write!(f, "cannot ask the helper: {why}"),
        }
    }
}

/// What a `decide` gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decided {
    /// Accepted: the action runs, and its receipt comes later.
    Accepted,
    /// Decided now, with this receipt.
    Receipt(Signed),
}

/// The helper.
#[derive(Clone, Debug)]
pub struct Helper {
    /// Its socket for the agent.
    pub socket: PathBuf,
}

fn odd() -> Failed {
    Failed::Unreachable("an answer of the wrong shape".to_owned())
}

/// How long the helper may take for a verb (C10 4.5). After that it says `busy` itself.
const fn within(verb: Verb) -> Duration {
    Duration::from_secs(match verb {
        Verb::Click => 2,
        Verb::Report => 3,
        Verb::Logs => 6,
        _ => 10,
    })
}

/// How long it may take to find something out.
const fn within_facts(kind: ReadKind) -> Duration {
    Duration::from_secs(match kind {
        ReadKind::Docker => 20,
        ReadKind::Writes => 60,
        _ => 30,
    })
}

/// The two parts of an answer that hold something signed.
fn signed(answer: Vec<Vec<u8>>) -> Result<Signed, Failed> {
    let mut parts = answer.into_iter().skip(1);
    match (parts.next(), parts.next()) {
        (Some(document), Some(signature)) => Ok((document, signature)),
        _ => Err(odd()),
    }
}

/// An answer with a receipt, or with none because the action runs.
fn decided(answer: Vec<Vec<u8>>) -> Result<Decided, Failed> {
    if answer.len() == 1 {
        return Ok(Decided::Accepted);
    }
    signed(answer).map(Decided::Receipt)
}

impl Helper {
    fn ask(
        &self,
        verb: Verb,
        call: &Hcall,
        parts: Vec<Vec<u8>>,
        within: Duration,
    ) -> Result<Vec<Vec<u8>>, Failed> {
        let call = call
            .to_bytes(verb, Direction::Request)
            .map_err(|e| Failed::Unreachable(e.to_string()))?;
        let mut all = vec![call];
        all.extend(parts);
        let request = Frame::new(verb.type_byte(), all);
        let answer = sw_frame::ask_v2(&self.socket, &request, within + ROOM)
            .map_err(|e| Failed::Unreachable(e.to_string()))?;
        match answer.ftype {
            OK_TYPE => Ok(answer.parts),
            ERROR_TYPE => {
                let code = answer
                    .parts
                    .first()
                    .and_then(|p| ErrorDoc::parse(p).ok())
                    .map_or_else(|| "internal".to_owned(), |e| e.code);
                Err(Failed::Code(code))
            }
            _ => Err(odd()),
        }
    }

    fn call(&self, verb: Verb, call: &Hcall) -> Result<Vec<Vec<u8>>, Failed> {
        self.ask(verb, call, Vec::new(), within(verb))
    }

    /// Asks the helper to decide on an item. `sent` is everything that came after the header of `WORK`, in its order.
    ///
    /// # Errors
    /// `busy` and the other codes of C10 4.4.
    pub fn decide(
        &self,
        kind: WorkKind,
        parts: Parts,
        sent: Vec<Vec<u8>>,
    ) -> Result<Decided, Failed> {
        let call = Hcall {
            kind: Some(kind.as_str().to_owned()),
            parts: Some(parts),
            ..Hcall::default()
        };
        decided(self.ask(Verb::Decide, &call, sent, within(Verb::Decide))?)
    }

    /// Hands over a click as it came.
    ///
    /// # Errors
    /// The codes of C2 9.3.
    pub fn click(&self, click: Vec<u8>) -> Result<Decided, Failed> {
        let call = Hcall::default();
        decided(self.ask(Verb::Click, &call, vec![click], within(Verb::Click))?)
    }

    /// The receipt of the item with this digest, or `None`.
    ///
    /// # Errors
    /// Any code but `not_found`.
    pub fn find(&self, digest: [u8; 32]) -> Result<Option<Signed>, Failed> {
        let call = Hcall {
            digest: Some(digest),
            ..Hcall::default()
        };
        match self.call(Verb::Find, &call) {
            Ok(answer) => signed(answer).map(Some),
            Err(Failed::Code(code)) if code == "not_found" => Ok(None),
            Err(other) => Err(other),
        }
    }

    /// The helper's position, and up to 15 receipts after the one given.
    ///
    /// # Errors
    /// The codes of C10 4.4.
    pub fn receipts(&self, after: (u32, u32)) -> Result<((u32, u32), Vec<Signed>), Failed> {
        let call = Hcall {
            epoch: Some(after.0),
            rseq: Some(after.1),
            ..Hcall::default()
        };
        let mut parts = self.call(Verb::Receipts, &call)?.into_iter();
        let position = parts.next().ok_or_else(odd)?;
        let position =
            Hcall::parse(&position, Verb::Receipts, Direction::Answer).map_err(|_| odd())?;
        let (Some(epoch), Some(rseq)) = (position.epoch, position.rseq) else {
            return Err(odd());
        };
        let mut pairs = Vec::new();
        while let Some(receipt) = parts.next() {
            let signature = parts.next().ok_or_else(odd)?;
            pairs.push((receipt, signature));
        }
        Ok(((epoch, rseq), pairs))
    }

    /// A signed report.
    ///
    /// # Errors
    /// The codes of C10 4.4.
    pub fn report(&self, cert_expires: u64) -> Result<Signed, Failed> {
        let call = Hcall {
            cert_expires: Some(cert_expires),
            ..Hcall::default()
        };
        signed(self.call(Verb::Report, &call)?)
    }

    /// The signed header and the body of the lines that a `READ` asks for.
    ///
    /// # Errors
    /// The codes of C10 4.4, `not_found` for what the server does not have.
    pub fn logs(&self, read: &Read) -> Result<LogsAnswer, Failed> {
        let target = match (&read.app, read.docker.first()) {
            (Some(app), _) => Target::App(app.clone()),
            (None, Some(id)) => Target::Docker(*id),
            (None, None) => return Err(odd()),
        };
        let call = Hcall {
            id: Some(read.id.clone()),
            target,
            container: read.container.clone(),
            lines: read.lines.clone(),
            ..Hcall::default()
        };
        let mut parts = self.call(Verb::Logs, &call)?.into_iter().skip(1);
        match (parts.next(), parts.next(), parts.next()) {
            (Some(header), Some(signature), Some(body)) => Ok((header, signature, body)),
            _ => Err(odd()),
        }
    }

    /// Signed facts. `sent` is the `starwalk-read` as it came.
    ///
    /// # Errors
    /// The codes of C10 4.4. Why there is no fact stands in the facts themselves.
    pub fn facts(&self, kind: ReadKind, sent: Vec<u8>) -> Result<Signed, Failed> {
        let call = Hcall::default();
        signed(self.ask(Verb::Facts, &call, vec![sent], within_facts(kind))?)
    }

    /// Asks the helper to look for new versions. The next report says what it found.
    ///
    /// # Errors
    /// The codes of C10 4.4.
    pub fn look(&self) -> Result<(), Failed> {
        self.call(Verb::Look, &Hcall::default()).map(|_| ())
    }
}
