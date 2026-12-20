//! The agent's calls to the helper on `priv.sock` (C10 4.2): `decide`, `find`, `receipts`,
//! `report` and `logs`.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use sw_docs::ErrorDoc;
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::wire::WorkKind;
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE};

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
    /// How long it has to answer.
    pub within: Duration,
}

fn odd() -> Failed {
    Failed::Unreachable("an answer of the wrong shape".to_owned())
}

impl Helper {
    fn ask(&self, verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, Failed> {
        let mut all = vec![
            call.to_bytes()
                .map_err(|e| Failed::Unreachable(e.to_string()))?,
        ];
        all.extend(parts);
        let answer = sw_frame::ask(
            &self.socket,
            &Frame::new(verb.type_byte(), all),
            self.within,
        )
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

    /// Asks the helper to decide on an item.
    ///
    /// # Errors
    /// `busy` and the other codes of C10 4.4.
    pub fn decide(
        &self,
        kind: WorkKind,
        item: Vec<u8>,
        signatures: Vec<Vec<u8>>,
    ) -> Result<Decided, Failed> {
        let call = Hcall {
            kind: Some(kind.as_str().to_owned()),
            ..Hcall::default()
        };
        let mut parts = vec![item];
        parts.extend(signatures);
        let mut answer = self.ask(Verb::Decide, &call, parts)?.into_iter().skip(1);
        match (answer.next(), answer.next()) {
            (None, _) => Ok(Decided::Accepted),
            (Some(receipt), Some(signature)) => Ok(Decided::Receipt((receipt, signature))),
            (Some(_), None) => Err(odd()),
        }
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
        match self.ask(Verb::Find, &call, Vec::new()) {
            Ok(parts) => {
                let mut parts = parts.into_iter().skip(1);
                match (parts.next(), parts.next()) {
                    (Some(receipt), Some(signature)) => Ok(Some((receipt, signature))),
                    _ => Err(odd()),
                }
            }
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
        let mut parts = self.ask(Verb::Receipts, &call, Vec::new())?.into_iter();
        let position = Hcall::parse(&parts.next().ok_or_else(odd)?).map_err(|_| odd())?;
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
        let mut parts = self
            .ask(Verb::Report, &call, Vec::new())?
            .into_iter()
            .skip(1);
        match (parts.next(), parts.next()) {
            (Some(report), Some(signature)) => Ok((report, signature)),
            _ => Err(odd()),
        }
    }

    /// The signed header and the body of an app's logs.
    ///
    /// # Errors
    /// The codes of C10 4.4, `not_found` for an app the node does not have.
    pub fn logs(
        &self,
        id: &str,
        app: &str,
        lines: Option<u32>,
        since: Option<u64>,
    ) -> Result<LogsAnswer, Failed> {
        let call = Hcall {
            id: Some(id.to_owned()),
            app: Some(app.to_owned()),
            lines,
            since,
            ..Hcall::default()
        };
        let mut parts = self.ask(Verb::Logs, &call, Vec::new())?.into_iter().skip(1);
        match (parts.next(), parts.next(), parts.next()) {
            (Some(header), Some(signature), Some(body)) => Ok((header, signature, body)),
            _ => Err(odd()),
        }
    }
}
