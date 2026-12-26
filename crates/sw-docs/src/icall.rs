//! The call document of the issuer's sockets (contract C10 8): `starwalk-icall`.
//!
//! The first part of every request and of every `OK` answer on the issuer's three sockets. Every
//! key is optional in the format, and an operation takes exactly the keys that its row names. This
//! module holds the schema, the typed call, the table of operations and their rules. Who may call
//! what, and the rates, are the issuer's and `sw-policy`'s.

use sw_text::{Document, Field, Fields, KeyKind, PublicKey, Refusal, Schema, Type, Value};

use crate::common::{Secret, is_serial, one_of, put_opt, rule};

const FIELDS: [Field<'static>; 11] = [
    Field::optional("org", Type::TEXT),
    Field::optional("address", Type::HOST),
    Field::optional("name", Type::NAME),
    Field::optional("node", Type::NAME),
    Field::optional("public_key", Type::PUBKEY),
    Field::optional("serial", Type::NAME),
    Field::optional("digest", Type::DIGEST),
    Field::optional("kind", Type::CODE),
    Field::optional("who", Type::NAME),
    Field::optional("reason", Type::CODE),
    Field::optional("passphrase", Type::TEXT),
];

/// The format of an issuer call: `starwalk-icall`, version 1, at most 2048 bytes and 16 lines.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-icall", 1, &FIELDS, &[])
    .with_max_bytes(2048)
    .with_max_lines(16);

/// The reasons of a revocation (C7 10).
pub const REVOKE_REASONS: [&str; 5] = ["revoked", "replaced", "lost", "left", "recovered"];

/// The reasons to export the keys (C10 8).
pub const EXPORT_REASONS: [&str; 2] = ["seal", "backup"];

/// The operations of the issuer (C10 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    /// 0x01: make both CAs and the two listeners' certificates.
    Init,
    /// 0x02: make an access package for a person.
    IssuePerson,
    /// 0x03: make a certificate for a node.
    IssueNode,
    /// 0x04: add denylist entries.
    Revoke,
    /// 0x05: renew the listeners' certificates now.
    ServerCerts,
    /// 0x06: export the CA keys, for root only.
    ExportKeys,
}

/// Whether a call document opens a request or an `OK` answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The first part of a request.
    Request,
    /// The first part of an `OK` answer.
    Answer,
}

impl Op {
    /// Every operation.
    pub const ALL: [Op; 6] = [
        Op::Init,
        Op::IssuePerson,
        Op::IssueNode,
        Op::Revoke,
        Op::ServerCerts,
        Op::ExportKeys,
    ];

    /// The type byte of the request frame.
    #[must_use]
    pub const fn type_byte(self) -> u8 {
        match self {
            Op::Init => 0x01,
            Op::IssuePerson => 0x02,
            Op::IssueNode => 0x03,
            Op::Revoke => 0x04,
            Op::ServerCerts => 0x05,
            Op::ExportKeys => 0x06,
        }
    }

    /// The operation of a type byte, or `None` for a byte that is none.
    #[must_use]
    pub fn from_type(byte: u8) -> Option<Op> {
        Op::ALL.into_iter().find(|op| op.type_byte() == byte)
    }

    /// The name of the operation, as C10 writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Op::Init => "init",
            Op::IssuePerson => "issue-person",
            Op::IssueNode => "issue-node",
            Op::Revoke => "revoke",
            Op::ServerCerts => "server-certs",
            Op::ExportKeys => "export-keys",
        }
    }

    /// The keys of the call document that must be there. A `revoke` has one more, `serial`, which
    /// is there for a person and not there for a node (see [`Icall::check`]).
    #[must_use]
    pub fn required(self, direction: Direction) -> &'static [&'static str] {
        match (direction, self) {
            (Direction::Request, Op::Init) => &["org", "address"],
            (Direction::Request, Op::IssuePerson) => &["name"],
            (Direction::Request, Op::IssueNode) => &["node", "public_key"],
            (Direction::Request, Op::Revoke) => &["kind", "who", "reason"],
            (Direction::Request, Op::ExportKeys) => &["reason"],
            (Direction::Answer, Op::IssuePerson) => &["serial", "digest", "passphrase"],
            (Direction::Answer, Op::IssueNode) => &["serial"],
            _ => &[],
        }
    }
}

/// The issuer's call document: every key is optional.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Icall {
    /// `init`: the organisation, which goes into the certificates.
    pub org: Option<String>,
    /// `init`: the address that the name constraints fix.
    pub address: Option<String>,
    /// `issue-person`: the person's name.
    pub name: Option<String>,
    /// `issue-node`: the node's name.
    pub node: Option<String>,
    /// `issue-node`: the node's new TLS key, a software key (`ssh-ed25519`).
    pub public_key: Option<PublicKey>,
    /// 32 lowercase hex characters. `revoke` of a person, and the answers of `issue-person` and
    /// `issue-node`. In a request of `issue-node`: the certificate that asks for a renewal.
    pub serial: Option<String>,
    /// The answer of `issue-person`: the SHA-256 of the certificate.
    pub digest: Option<[u8; 32]>,
    /// `revoke`: `person` or `node`.
    pub kind: Option<String>,
    /// `revoke`: the person or the node.
    pub who: Option<String>,
    /// `revoke`: one of [`REVOKE_REASONS`]. `export-keys`: one of [`EXPORT_REASONS`].
    pub reason: Option<String>,
    /// The answer of `issue-person`: the passphrase of the access package. A secret.
    pub passphrase: Option<Secret>,
}

impl Icall {
    /// Reads a call document: the format of C1 3 under [`SCHEMA`], then the rules of the keys.
    /// Which keys an operation takes is [`Icall::check`].
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// value that is not of the form its key needs.
    pub fn parse(bytes: &[u8]) -> Result<Icall, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let call = Icall {
            org: doc.string("org").map(str::to_owned),
            address: doc.string("address").map(str::to_owned),
            name: doc.string("name").map(str::to_owned),
            node: doc.string("node").map(str::to_owned),
            public_key: doc.get("public_key").and_then(Value::as_pubkey).cloned(),
            serial: doc.string("serial").map(str::to_owned),
            digest: doc.get("digest").and_then(Value::as_digest).copied(),
            kind: doc.string("kind").map(str::to_owned),
            who: doc.string("who").map(str::to_owned),
            reason: doc.string("reason").map(str::to_owned),
            passphrase: doc
                .string("passphrase")
                .map(|s| Secret::new(s.as_bytes().to_vec())),
        };
        call.check_values()?;
        Ok(call)
    }

    /// The names of the keys that are set, in the order of the format.
    #[must_use]
    pub fn keys_set(&self) -> Vec<&'static str> {
        let present = [
            ("org", self.org.is_some()),
            ("address", self.address.is_some()),
            ("name", self.name.is_some()),
            ("node", self.node.is_some()),
            ("public_key", self.public_key.is_some()),
            ("serial", self.serial.is_some()),
            ("digest", self.digest.is_some()),
            ("kind", self.kind.is_some()),
            ("who", self.who.is_some()),
            ("reason", self.reason.is_some()),
            ("passphrase", self.passphrase.is_some()),
        ];
        present
            .into_iter()
            .filter(|(_, set)| *set)
            .map(|(name, _)| name)
            .collect()
    }

    /// The forms that a key has whatever the operation: a serial is 32 lowercase hex characters,
    /// the key of a node is a software key, and a kind is `person` or `node`.
    fn check_values(&self) -> Result<(), Refusal> {
        if let Some(serial) = &self.serial {
            rule(is_serial(serial))?;
        }
        if let Some(key) = &self.public_key {
            rule(key.kind() == KeyKind::Software)?;
        }
        if let Some(kind) = &self.kind {
            one_of(kind, &["person", "node"])?;
        }
        Ok(())
    }

    /// The rules of the operation (C10 3.2 step 5 and the table of section 8): exactly the keys of
    /// its row and no other, the reasons that are allowed, for a `revoke` the `serial` that a
    /// person has and a node has not, and for an `issue-node` the `serial` that a renewal has.
    ///
    /// # Errors
    /// `bad_format` for a missing key, an extra key or a value that the operation does not allow.
    pub fn check(&self, op: Op, direction: Direction) -> Result<(), Refusal> {
        self.check_values()?;
        let required = op.required(direction);
        let mut allowed: Vec<&str> = required.to_vec();
        if (direction, op) == (Direction::Request, Op::Revoke) {
            // The caller gives the serial of a person, which the web process recorded. For a node
            // it gives none: the issuer takes the serials from its own record.
            match self.kind.as_deref() {
                Some("person") => {
                    rule(self.serial.is_some())?;
                    allowed.push("serial");
                }
                Some("node") => rule(self.serial.is_none())?,
                _ => return Err(Refusal::BadFormat),
            }
        }
        if (direction, op) == (Direction::Request, Op::IssueNode) {
            // A renewal names the certificate that asks. An enrolment has none.
            allowed.push("serial");
        }
        let set = self.keys_set();
        rule(required.iter().all(|key| set.contains(key)))?;
        rule(set.iter().all(|key| allowed.contains(key)))?;
        if direction == Direction::Request {
            match (op, &self.reason) {
                (Op::Revoke, Some(reason)) => one_of(reason, &REVOKE_REASONS)?,
                (Op::ExportKeys, Some(reason)) => one_of(reason, &EXPORT_REASONS)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// The document that holds this call, in the form of [`SCHEMA`].
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        put_opt(&mut doc, "org", self.org.clone().map(Value::Text));
        put_opt(&mut doc, "address", self.address.clone().map(Value::Host));
        put_opt(&mut doc, "name", self.name.clone().map(Value::Name));
        put_opt(&mut doc, "node", self.node.clone().map(Value::Name));
        put_opt(
            &mut doc,
            "public_key",
            self.public_key.clone().map(Value::Pubkey),
        );
        put_opt(&mut doc, "serial", self.serial.clone().map(Value::Name));
        put_opt(&mut doc, "digest", self.digest.map(Value::Digest));
        put_opt(&mut doc, "kind", self.kind.clone().map(Value::Code));
        put_opt(&mut doc, "who", self.who.clone().map(Value::Name));
        put_opt(&mut doc, "reason", self.reason.clone().map(Value::Code));
        put_opt(
            &mut doc,
            "passphrase",
            self.passphrase
                .as_ref()
                .and_then(Secret::expose_str)
                .map(|s| Value::Text(s.to_owned())),
        );
        doc
    }

    /// Writes the call in its one canonical form. The bytes hold the passphrase if it is set, so
    /// they are a secret: keep them out of logs.
    ///
    /// # Errors
    /// `bad_format` if a value is not of the form its key needs or not the canonical form of its
    /// type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check_values()?;
        sw_text::write(&self.to_document(), &SCHEMA)
    }
}
