//! How Horizon's listener answers `STORED` for a receipt (C10 9.3), as a pure function of the
//! position it holds for the node and the receipt's own epoch and number.

/// What to do with a receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Store it, save the new position, then answer.
    Store,
    /// It is already held: store nothing.
    Have,
    /// A receipt before it is missing: store nothing. The node sends them in order.
    Gap,
    /// Its epoch is older than the one held: store nothing and log it. For `sw` this is
    /// `forged` (C6 9).
    OlderEpoch,
}

/// The verdict and the position that `STORED` answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    /// What to do.
    pub verdict: Verdict,
    /// The epoch to answer.
    pub epoch: u32,
    /// The number to answer.
    pub rseq: u32,
}

/// The table of C10 9.3. A position that is missing or damaged is `None`, which counts as 0 and 0.
#[must_use]
pub fn stored(held: Option<(u32, u32)>, epoch: u32, rseq: u32) -> Stored {
    let (held_epoch, held_rseq) = held.unwrap_or((0, 0));
    let next = epoch == held_epoch && held_rseq.checked_add(1) == Some(rseq);
    let new_epoch = epoch > held_epoch && rseq == 1;
    let verdict = if next || new_epoch {
        Verdict::Store
    } else if epoch < held_epoch {
        Verdict::OlderEpoch
    } else if epoch == held_epoch && rseq <= held_rseq {
        Verdict::Have
    } else {
        Verdict::Gap
    };
    let (epoch, rseq) = if verdict == Verdict::Store {
        (epoch, rseq)
    } else {
        (held_epoch, held_rseq)
    };
    Stored {
        verdict,
        epoch,
        rseq,
    }
}
