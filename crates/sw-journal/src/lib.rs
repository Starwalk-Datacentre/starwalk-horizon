//! Receipts and what rests on them (contract C6).
//!
//! * [`position`]: the two fixed lines of a receipt that the listener and the helper read without
//!   parsing it (C10 9.3).
//! * [`journal`]: the helper's journal, a file of `RECEIPT` frames that is only appended to
//!   (C10 6.2), and where the next receipt goes (C6 4).
//! * [`both`]: a receipt and a report of either version, as one chain can hold them.
//! * [`chain`]: what `sw` checks of receipts and reports against the key it pinned (C6 9).
//! * [`logs`]: the body of a logs answer, bounded and cleaned before it is signed (C6 7).

pub mod both;
pub mod chain;
pub mod fuzz;
pub mod journal;
pub mod lines;
pub mod logs;
pub mod position;
