//! The documents of contracts C2 to C6, C8 (enrolment and errors) and C10, on top of `sw-text`.
//!
//! One schema for each document, a typed value for each, and the rules that are decided from the
//! bytes of one document alone. What needs state, a clock or a policy is decided in `sw-policy`.
//!
//! Every reader here is strict as `sw-text` is: the bytes must be the one canonical form, and a
//! refusal is a fixed code of C1 section 7 (`sw_text::Refusal`) that never holds text from the
//! sender. A rule that the bytes break is `bad_format`. Each type has `parse` and `to_bytes`, and
//! what `parse` accepts, `to_bytes` gives back byte for byte.

pub mod api;
pub mod bundle;
mod common;
pub mod config;
pub mod denylist;
pub mod fuzz;
pub mod hcall;
pub mod icall;
pub mod intent;
pub mod internal;
pub mod nodestate;
pub mod owner;
pub mod person;
pub mod policy;
pub mod reports;
pub mod v2;
pub mod wire;

pub use api::{Challenge, Enrol, ErrorDoc, Keys, NodeConf, SwConf, SwNode};
pub use bundle::Bundle;
pub use common::Secret;
pub use config::Config;
pub use denylist::{Denylist, Entry as DenylistEntry, EntryKind, Reason};
pub use hcall::{Door, Hcall, Verb};
pub use icall::{Icall, Op};
pub use intent::{Action, Deploy, Intent};
pub use internal::{IssuerState, NodeKey, NodeRecord, NodeSerials, RecordState};
pub use nodestate::{AppRecord, NodeState, Open, Seen};
pub use owner::OwnerFile;
pub use person::Person;
pub use policy::{AppPin, Environment, Policy, Signer, Star};
pub use reports::{Logs, Receipt, ReceiptKind, ReceiptSignature, Report, ReportApp};
pub use v2::open::SessionDoc;
pub use v2::sending::{Proposal, Proposals, Sending};
pub use wire::{Bye, Csr, Hello, Read, Stored, Welcome, Work, WorkAck, WorkKind, WorkStatus};
