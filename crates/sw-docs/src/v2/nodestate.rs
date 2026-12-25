//! What a server keeps about itself, contract C10 6.1: `starwalk-nodestate`, version 2.
//!
//! Each app has a file of its own ([`super::appstate`]), so a click writes one small file. Version 1, which held the
//! apps too, is [`crate::nodestate`]. It is read once, when a server of 0.1.0 is updated.

use sw_text::{Cell, Document, Field, Fields, Order, Refusal, Scalar, Schema, Type, Value};

use super::{Add, Used, all_differ, rows, shape};
use crate::common::{opt_digest, put_opt, rule, text, time, uint};

/// The most ids of clicks and approvals that the server remembers for itself.
pub const MAX_USED: usize = 1000;

const CLICKS: Type = Type::Row(&[Cell::Is(Scalar::Uint), Cell::Is(Scalar::Uint)]);

const FIELDS: [Field<'static>; 10] = [
    Field::required("node", Type::NAME),
    Field::required("epoch", Type::UINT),
    Field::required("seq", Type::UINT),
    Field::optional("bundle_version", Type::UINT),
    Field::optional("bundle_digest", Type::DIGEST),
    Field::optional("quarantine_until", Type::TIME),
    Field::required("created", Type::TIME),
    Field::optional("locked", Type::TIME),
    Field::optional("clicks", CLICKS),
    Field::optional("used", shape::USED).repeated(Order::SortedBy(0), MAX_USED),
];

/// The format of a server's state, version 2: at most 131072 bytes and 2048 lines.
pub const SCHEMA: Schema<'static> =
    Schema::new("starwalk-nodestate", 2, &FIELDS, &[]).with_max_bytes(131_072);

/// What a server keeps about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeState {
    /// This node.
    pub node: String,
    /// The journal's epoch.
    pub epoch: u32,
    /// A ceiling, higher than every report `seq` used so far.
    pub seq: u32,
    /// The highest bundle accepted and its digest: both or neither.
    pub bundle: Option<(u32, [u8; 32])>,
    /// Set when the state was lost. Every approval is `state_lost` until then.
    pub quarantine_until: Option<u64>,
    /// When the state was made.
    pub created: u64,
    /// Since when this server takes no click.
    pub locked: Option<u64>,
    /// A day since 1 January 1970, and how many clicks that count it took on that day.
    pub clicks: Option<(u32, u32)>,
    /// The ids that were used and are about no app of StarWalk.
    pub used: Vec<Used>,
}

impl NodeState {
    /// Reads a server's state.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`. A state that breaks a rule is damaged.
    pub fn parse(bytes: &[u8]) -> Result<NodeState, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let bundle = match (
            doc.uint("bundle_version"),
            opt_digest(&doc, "bundle_digest"),
        ) {
            (Some(version), Some(digest)) => Some((version, digest)),
            (None, None) => None,
            // Both or neither.
            _ => return Err(Refusal::BadFormat),
        };
        let clicks = doc.get("clicks").and_then(Value::as_row);
        let clicks =
            clicks.and_then(|parts| Some((parts.first()?.as_uint()?, parts.get(1)?.as_uint()?)));
        let state = NodeState {
            node: text(&doc, "node")?,
            epoch: uint(&doc, "epoch")?,
            seq: uint(&doc, "seq")?,
            bundle,
            quarantine_until: doc.time("quarantine_until"),
            created: time(&doc, "created")?,
            locked: doc.time("locked"),
            clicks,
            used: rows(&doc, "used")?,
        };
        state.check()?;
        Ok(state)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule(all_differ(self.used.iter().map(|used| &used.id)))
    }

    /// Writes the state in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken, and `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("epoch", Value::Uint(self.epoch));
        doc.set("seq", Value::Uint(self.seq));
        if let Some((version, digest)) = self.bundle {
            doc.set("bundle_version", Value::Uint(version));
            doc.set("bundle_digest", Value::Digest(digest));
        }
        put_opt(
            &mut doc,
            "quarantine_until",
            self.quarantine_until.map(Value::Time),
        );
        doc.set("created", Value::Time(self.created));
        put_opt(&mut doc, "locked", self.locked.map(Value::Time));
        let clicks = |(day, number)| Value::Row(vec![Value::Uint(day), Value::Uint(number)]);
        put_opt(&mut doc, "clicks", self.clicks.map(clicks));
        doc.put_rows("used", &self.used);
        sw_text::write(&doc, &SCHEMA)
    }
}
