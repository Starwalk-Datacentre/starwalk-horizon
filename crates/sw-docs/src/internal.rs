//! The small documents of contract C10: the report key (6.3), the node record of Horizon's
//! registry (9.4), and the issuer's own state and record of a node's serials (8).
//!
//! Each is a versioned `sw-text` document with its own schema and size limit. A file is opened and
//! replaced as C10 3.3 says, which is the work of the programs that own the files. This module
//! holds the schemas, the typed documents and the rules that their bytes decide.

use sw_text::{Document, Field, Fields, KeyKind, PublicKey, Refusal, Schema, Type, Value};

use crate::common::{Secret, hex_decode_32, is_serial, one_of, pubkey, rule, text, time};

// ---- starwalk-nodekey ---------------------------------------------------------------------

const NODEKEY: [Field<'static>; 2] = [
    Field::required("public", Type::PUBKEY),
    Field::required("seed", Type::TEXT),
];

/// The format of the report key file: `starwalk-nodekey`, version 1, at most 512 bytes.
pub const NODEKEY_SCHEMA: Schema<'static> =
    Schema::new("starwalk-nodekey", 1, &NODEKEY, &[]).with_max_bytes(512);

/// The node's report key: the public key and the Ed25519 seed that it belongs to (C10 6.3).
///
/// The seed is a secret. It is wiped when the key is dropped, and it is never in `Debug`. Whether
/// the public key belongs to the seed is a computation, and the helper does it at load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeKey {
    /// The report public key, a software key (`ssh-ed25519`).
    pub public: PublicKey,
    seed: Secret,
}

impl NodeKey {
    /// A report key from its public key and its 32 byte seed.
    ///
    /// # Errors
    /// `bad_format` if the public key is not a software key.
    pub fn new(public: PublicKey, seed: [u8; 32]) -> Result<NodeKey, Refusal> {
        rule(public.kind() == KeyKind::Software)?;
        Ok(NodeKey {
            public,
            seed: Secret::new(seed.to_vec()),
        })
    }

    /// The 32 byte seed.
    #[must_use]
    pub fn seed(&self) -> &Secret {
        &self.seed
    }

    /// Reads the file: `public` is a software key and `seed` is 64 lowercase hex characters.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// key or a seed of the wrong form.
    pub fn parse(bytes: &[u8]) -> Result<NodeKey, Refusal> {
        let doc = sw_text::parse(bytes, &NODEKEY_SCHEMA)?;
        let seed = doc
            .string("seed")
            .and_then(hex_decode_32)
            .ok_or(Refusal::BadFormat)?;
        NodeKey::new(pubkey(&doc, "public")?, seed)
    }

    /// Writes the file. The bytes hold the seed, so they come back as a secret.
    ///
    /// # Errors
    /// `bad_format` if the key is not a software key.
    pub fn to_bytes(&self) -> Result<Secret, Refusal> {
        rule(self.public.kind() == KeyKind::Software)?;
        let hex: String = self
            .seed
            .expose()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut doc = Document::new();
        doc.set("public", Value::Pubkey(self.public.clone()));
        doc.set("seed", Value::Text(hex));
        sw_text::write(&doc, &NODEKEY_SCHEMA).map(Secret::new)
    }
}

// ---- starwalk-noderecord ------------------------------------------------------------------

const NODERECORD: [Field<'static>; 6] = [
    Field::required("node", Type::NAME),
    Field::required("report_key", Type::PUBKEY),
    Field::required("state", Type::CODE),
    Field::required("enrolled", Type::TIME),
    Field::required("by", Type::NAME),
    Field::required("changed", Type::TIME),
];

/// The format of a node record: `starwalk-noderecord`, version 1, at most 1024 bytes.
///
/// The order of the keys is that of the worked example, `examples/internal/noderecord`: `enrolled`,
/// `by`, `changed`. The table of C10 9.4 lists `enrolled` and `changed` in one row, before `by`.
pub const NODERECORD_SCHEMA: Schema<'static> =
    Schema::new("starwalk-noderecord", 1, &NODERECORD, &[]).with_max_bytes(1024);

/// The state of a node in Horizon's registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordState {
    /// The node may connect.
    Active,
    /// The node is cut off.
    Revoked,
}

impl RecordState {
    /// The value of the `state` key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RecordState::Active => "active",
            RecordState::Revoked => "revoked",
        }
    }
}

/// A node as Horizon's registry holds it: the key that its reports are checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRecord {
    /// The node. It equals the name of the file.
    pub node: String,
    /// The pinned report key: a software key, so a hardware key is refused.
    pub report_key: PublicKey,
    /// `active` or `revoked`.
    pub state: RecordState,
    /// When the record was first written.
    pub enrolled: u64,
    /// The admin who enrolled the node.
    pub by: String,
    /// When the record last changed.
    pub changed: u64,
}

impl NodeRecord {
    /// Reads a record.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// hardware key or a `state` that is not `active` or `revoked`.
    pub fn parse(bytes: &[u8]) -> Result<NodeRecord, Refusal> {
        let doc = sw_text::parse(bytes, &NODERECORD_SCHEMA)?;
        let state = text(&doc, "state")?;
        one_of(&state, &["active", "revoked"])?;
        let record = NodeRecord {
            node: text(&doc, "node")?,
            report_key: pubkey(&doc, "report_key")?,
            state: if state == "active" {
                RecordState::Active
            } else {
                RecordState::Revoked
            },
            enrolled: time(&doc, "enrolled")?,
            by: text(&doc, "by")?,
            changed: time(&doc, "changed")?,
        };
        record.check()?;
        Ok(record)
    }

    /// The rules that one record decides: the report key is a software key.
    ///
    /// # Errors
    /// `bad_format` for a hardware key.
    pub fn check(&self) -> Result<(), Refusal> {
        rule(self.report_key.kind() == KeyKind::Software)
    }

    /// The record belongs in the file of this name: `node` equals it.
    ///
    /// # Errors
    /// `bad_format` if it does not.
    pub fn check_file_name(&self, file_name: &str) -> Result<(), Refusal> {
        rule(self.node == file_name)
    }

    /// Writes the record in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken or a value is not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("report_key", Value::Pubkey(self.report_key.clone()));
        doc.set("state", Value::Code(self.state.as_str().to_owned()));
        doc.set("enrolled", Value::Time(self.enrolled));
        doc.set("by", Value::Name(self.by.clone()));
        doc.set("changed", Value::Time(self.changed));
        sw_text::write(&doc, &NODERECORD_SCHEMA)
    }
}

// ---- starwalk-issuerstate -----------------------------------------------------------------

const ISSUERSTATE: [Field<'static>; 3] = [
    Field::required("org", Type::TEXT),
    Field::required("address", Type::HOST),
    Field::required("created", Type::TIME),
];

/// The format of the issuer's state: `starwalk-issuerstate`, version 1, at most 1024 bytes.
pub const ISSUERSTATE_SCHEMA: Schema<'static> =
    Schema::new("starwalk-issuerstate", 1, &ISSUERSTATE, &[]).with_max_bytes(1024);

/// What the issuer keeps about itself: the address that the name constraints fix (C7 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerState {
    /// The organisation.
    pub org: String,
    /// The address of the Horizon host.
    pub address: String,
    /// When `init` made the authorities.
    pub created: u64,
}

impl IssuerState {
    /// Reads the issuer's state.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them.
    pub fn parse(bytes: &[u8]) -> Result<IssuerState, Refusal> {
        let doc = sw_text::parse(bytes, &ISSUERSTATE_SCHEMA)?;
        Ok(IssuerState {
            org: text(&doc, "org")?,
            address: text(&doc, "address")?,
            created: time(&doc, "created")?,
        })
    }

    /// Writes the state in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a value is not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("org", Value::Text(self.org.clone()));
        doc.set("address", Value::Host(self.address.clone()));
        doc.set("created", Value::Time(self.created));
        sw_text::write(&doc, &ISSUERSTATE_SCHEMA)
    }
}

// ---- starwalk-nodeserials -----------------------------------------------------------------

const NODESERIALS: [Field<'static>; 5] = [
    Field::required("node", Type::NAME),
    Field::required("serial", Type::NAME),
    Field::required("issued", Type::TIME),
    Field::optional("previous", Type::NAME),
    Field::optional("previous_issued", Type::TIME),
];

/// The format of the record of a node's serials: `starwalk-nodeserials`, version 1, at most 512
/// bytes.
pub const NODESERIALS_SCHEMA: Schema<'static> =
    Schema::new("starwalk-nodeserials", 1, &NODESERIALS, &[]).with_max_bytes(512);

/// A certificate serial and when it was issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedSerial {
    /// 32 lowercase hex characters.
    pub serial: String,
    /// When it was issued.
    pub issued: u64,
}

/// The serials of a node's two newest certificates, so that a revoke by name needs no serial from
/// the caller (C10 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSerials {
    /// The node. It equals the name of the file.
    pub node: String,
    /// The newest certificate.
    pub current: IssuedSerial,
    /// The one before it, which is valid until it ends. Its serial differs from the current one,
    /// and it was issued before it.
    pub previous: Option<IssuedSerial>,
}

impl NodeSerials {
    /// Reads a record of serials.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// serial of the wrong form, a `previous` with no date or a date with no `previous`, a
    /// `previous` that equals the current serial, and one that was not issued before it.
    pub fn parse(bytes: &[u8]) -> Result<NodeSerials, Refusal> {
        let doc = sw_text::parse(bytes, &NODESERIALS_SCHEMA)?;
        let previous = match (doc.string("previous"), doc.time("previous_issued")) {
            (Some(serial), Some(issued)) => Some(IssuedSerial {
                serial: serial.to_owned(),
                issued,
            }),
            (None, None) => None,
            // Both or neither.
            _ => return Err(Refusal::BadFormat),
        };
        let serials = NodeSerials {
            node: text(&doc, "node")?,
            current: IssuedSerial {
                serial: text(&doc, "serial")?,
                issued: time(&doc, "issued")?,
            },
            previous,
        };
        serials.check()?;
        Ok(serials)
    }

    /// The rules that one record decides: each serial is 32 lowercase hex characters, and the
    /// previous one is not the current one.
    ///
    /// # Errors
    /// `bad_format` for a rule that is broken.
    pub fn check(&self) -> Result<(), Refusal> {
        rule(is_serial(&self.current.serial))?;
        if let Some(previous) = &self.previous {
            rule(is_serial(&previous.serial))?;
            rule(previous.serial != self.current.serial)?;
            rule(previous.issued < self.current.issued)?;
        }
        Ok(())
    }

    /// The record belongs in the file of this name: `node` equals it.
    ///
    /// # Errors
    /// `bad_format` if it does not.
    pub fn check_file_name(&self, file_name: &str) -> Result<(), Refusal> {
        rule(self.node == file_name)
    }

    /// Writes the record in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken or a value is not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("serial", Value::Name(self.current.serial.clone()));
        doc.set("issued", Value::Time(self.current.issued));
        if let Some(previous) = &self.previous {
            doc.set("previous", Value::Name(previous.serial.clone()));
            doc.set("previous_issued", Value::Time(previous.issued));
        }
        sw_text::write(&doc, &NODESERIALS_SCHEMA)
    }
}
