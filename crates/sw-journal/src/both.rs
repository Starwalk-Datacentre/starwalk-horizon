//! A receipt and a report of either version (contract C6 5.1 and 6.1). A server with 0.1.0 writes version 1, and its
//! journal keeps what it wrote after the update, so one chain can hold both.

use sw_docs::{reports, v2};
use sw_text::Refusal;

/// A receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Receipt {
    /// Version 1.
    One(Box<reports::Receipt>),
    /// Version 2.
    Two(Box<v2::receipt::Receipt>),
}

/// The same field of either version.
macro_rules! either {
    ($receipt:expr, $r:ident => $field:expr) => {
        match $receipt {
            Receipt::One($r) => $field,
            Receipt::Two($r) => $field,
        }
    };
}

impl Receipt {
    /// Reads a receipt. A document names its version, so no bytes are both.
    ///
    /// # Errors
    /// What the reader of version 2 says.
    pub fn parse(bytes: &[u8]) -> Result<Receipt, Refusal> {
        if let Ok(receipt) = reports::Receipt::parse(bytes) {
            return Ok(Receipt::One(Box::new(receipt)));
        }
        v2::receipt::Receipt::parse(bytes).map(|receipt| Receipt::Two(Box::new(receipt)))
    }

    /// The node.
    #[must_use]
    pub fn node(&self) -> &str {
        either!(self, r => &r.node)
    }

    /// The journal epoch.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        either!(self, r => r.epoch)
    }

    /// The place in the epoch, from 1.
    #[must_use]
    pub fn rseq(&self) -> u32 {
        either!(self, r => r.rseq)
    }

    /// The digest of the receipt before this one.
    #[must_use]
    pub fn prev(&self) -> [u8; 32] {
        either!(self, r => r.prev)
    }

    /// When the server decided.
    #[must_use]
    pub fn time(&self) -> u64 {
        either!(self, r => r.time)
    }

    /// The word for what it is about.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        either!(self, r => r.kind.as_str())
    }

    /// What became of it.
    #[must_use]
    pub fn result(&self) -> &str {
        either!(self, r => &r.result)
    }

    /// `ok`, or why not.
    #[must_use]
    pub fn code(&self) -> &str {
        either!(self, r => &r.code)
    }
}

/// What the check of a chain needs of a report. Both versions have it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The node.
    pub node: String,
    /// The journal epoch.
    pub epoch: u32,
    /// The report's number in the epoch.
    pub seq: u32,
    /// When it was made.
    pub time: u64,
    /// The newest receipt's `rseq`, 0 if none.
    pub rseq: u32,
    /// The digest of that receipt, zeros if none.
    pub rdigest: [u8; 32],
    /// The policy in force, 0 if none.
    pub policy_version: u32,
    /// The version of the node's software.
    pub agent_version: (u16, u16, u16),
}

impl Report {
    /// Reads a report, all of it, and keeps what the check needs.
    ///
    /// # Errors
    /// What the reader of version 2 says.
    pub fn parse(bytes: &[u8]) -> Result<Report, Refusal> {
        if let Ok(r) = reports::Report::parse(bytes) {
            return Ok(Report {
                node: r.node,
                epoch: r.epoch,
                seq: r.seq,
                time: r.time,
                rseq: r.rseq,
                rdigest: r.rdigest,
                policy_version: r.policy_version,
                agent_version: r.agent_version,
            });
        }
        v2::report::Report::parse(bytes).map(|r| Report {
            node: r.node,
            epoch: r.epoch,
            seq: r.seq,
            time: r.time,
            rseq: r.rseq,
            rdigest: r.rdigest,
            policy_version: r.policy_version,
            agent_version: r.agent_version,
        })
    }
}
