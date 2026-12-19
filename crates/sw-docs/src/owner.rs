//! The owner file of contract C4: the keys that a node trusts for policy bundles.
//!
//! Format `starwalk-owner`, version 1, at most 2048 bytes. Root writes it at enrolment, and no
//! bundle and no network message can change it. The node checks the file on disk like the policy
//! (C3 4), which is `sw-policy`'s work. This module holds the schema, the typed file and the rules
//! that its bytes decide.

use sw_text::{Document, Field, Fields, KeyKind, PublicKey, Refusal, Schema, Type, Value};

use crate::common::{in_range, rule, uint};

const FIELDS: [Field<'static>; 4] = [
    Field::required("required", Type::UINT),
    Field::required("key_1", Type::PUBKEY),
    Field::optional("key_2", Type::PUBKEY),
    Field::optional("key_3", Type::PUBKEY),
];
const KEY_NAMES: [&str; 3] = ["key_1", "key_2", "key_3"];

/// The format of an owner file: `starwalk-owner`, version 1, at most 2048 bytes.
pub const SCHEMA: Schema<'static> =
    Schema::new("starwalk-owner", 1, &FIELDS, &[]).with_max_bytes(2048);

/// The keys that a node trusts for policy bundles, and how many of them must sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerFile {
    /// How many different owner keys must sign a bundle, 1 to 3. Not more than the keys.
    pub required: u32,
    /// One to three owner keys, in order. They are hardware keys.
    pub keys: Vec<PublicKey>,
}

impl OwnerFile {
    /// Reads an owner file: the format of C1 3 under [`SCHEMA`], then the rules of C4 3.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a
    /// rule that the bytes break.
    pub fn parse(bytes: &[u8]) -> Result<OwnerFile, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let mut keys = Vec::new();
        let mut gap = false;
        for name in KEY_NAMES {
            match doc.get(name).and_then(Value::as_pubkey) {
                Some(key) if !gap => keys.push(key.clone()),
                // The keys are used in order: `key_2` only if `key_1` is there, and so on.
                Some(_) => return Err(Refusal::BadFormat),
                None => gap = true,
            }
        }
        let file = OwnerFile {
            required: uint(&doc, "required")?,
            keys,
        };
        file.check()?;
        Ok(file)
    }

    /// The rules of C4 3 that one owner file decides. The reader and the writer both run it.
    ///
    /// # Errors
    /// `bad_format` for a rule that is broken.
    pub fn check(&self) -> Result<(), Refusal> {
        in_range(self.required, 1, 3)?;
        rule((1..=3).contains(&self.keys.len()))?;
        // `required` is not more than the number of keys.
        rule(usize::try_from(self.required).is_ok_and(|n| n <= self.keys.len()))?;
        for (i, key) in self.keys.iter().enumerate() {
            // Owner keys are hardware keys. A software owner key is refused, with no power to
            // allow it.
            rule(key.kind() == KeyKind::Hardware)?;
            // Stricter reading of C4 3: "different owner keys" must sign, so one key listed twice
            // would make `required` mean less than it says. The file is refused.
            rule(!self.keys.iter().take(i).any(|other| other == key))?;
        }
        Ok(())
    }

    /// The document that holds this file, in the form of [`SCHEMA`].
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("required", Value::Uint(self.required));
        for (name, key) in KEY_NAMES.iter().zip(&self.keys) {
            doc.set(name, Value::Pubkey(key.clone()));
        }
        doc
    }

    /// Writes the file in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken, and `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        sw_text::write(&self.to_document(), &SCHEMA)
    }
}
