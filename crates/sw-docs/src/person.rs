//! `starwalk-person`, the first person (contract C9 8): the setup program writes it into `bootstrap/` when
//! Horizon goes live, and the web process imports it while setup is unfinished.

use sw_text::{Document, Field, Fields, PublicKey, Refusal, Schema, Type, Value};

use crate::common::{digest, is_serial, one_of, pubkey, put_opt, rule, text, time};

const FIELDS: [Field<'static>; 7] = [
    Field::required("name", Type::NAME),
    Field::required("role", Type::CODE),
    Field::required("hash", Type::TEXT),
    Field::required("serial", Type::NAME),
    Field::required("digest", Type::DIGEST),
    Field::optional("key_1", Type::PUBKEY),
    Field::required("created", Type::TIME),
];

/// The format: `starwalk-person`, version 1, at most 2048 bytes.
pub const SCHEMA: Schema<'static> =
    Schema::new("starwalk-person", 1, &FIELDS, &[]).with_max_bytes(2048);

/// The roles of C7 8.
const ROLES: [&str; 4] = ["admin", "operator", "viewer", "auditor"];

/// The first person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// The person's name, and the certificate's common name.
    pub name: String,
    /// `admin`, `operator`, `viewer` or `auditor`. Setup writes `admin`.
    pub role: String,
    /// The argon2id PHC string of their password.
    pub hash: String,
    /// The serial of their certificate, 32 lowercase hex characters.
    pub serial: String,
    /// The SHA-256 of the whole certificate.
    pub digest: [u8; 32],
    /// The signing key pasted in setup, if one was.
    pub key_1: Option<PublicKey>,
    /// When it was written.
    pub created: u64,
}

impl Person {
    /// Reads the document.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format` as `sw-text` gives them, and `bad_format` for a role
    /// that is not one, a serial that is not 32 hex characters or a hash that is not argon2id.
    pub fn parse(bytes: &[u8]) -> Result<Person, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let person = Person {
            name: text(&doc, "name")?,
            role: text(&doc, "role")?,
            hash: text(&doc, "hash")?,
            serial: text(&doc, "serial")?,
            digest: digest(&doc, "digest")?,
            key_1: doc
                .get("key_1")
                .map(|_| pubkey(&doc, "key_1"))
                .transpose()?,
            created: time(&doc, "created")?,
        };
        person.check()?;
        Ok(person)
    }

    /// The rules of the values that their types do not hold.
    ///
    /// # Errors
    /// `bad_format` if one is broken.
    pub fn check(&self) -> Result<(), Refusal> {
        one_of(&self.role, &ROLES)?;
        rule(is_serial(&self.serial))?;
        rule(self.hash.starts_with("$argon2id$"))
    }

    /// Writes the document in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken or a value is not the canonical form of its type.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("name", Value::Name(self.name.clone()));
        doc.set("role", Value::Code(self.role.clone()));
        doc.set("hash", Value::Text(self.hash.clone()));
        doc.set("serial", Value::Name(self.serial.clone()));
        doc.set("digest", Value::Digest(self.digest));
        put_opt(&mut doc, "key_1", self.key_1.clone().map(Value::Pubkey));
        doc.set("created", Value::Time(self.created));
        sw_text::write(&doc, &SCHEMA)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::Person;

    const EXAMPLE: &str = "format = starwalk-person\nversion = 1\nname = admin-ops\nrole = admin\nhash = $argon2id$v=19$m=65536,t=3,p=1$SDgGvyIbYk/G9claBBjJBA$hvTKS2f8/svhV0RxYA8QIyuwRcOjTmLm+nhNEpgudBo\nserial = 5c1e7b4d0a93f2e86d1b3c5a7f409a02\ndigest = sha256:280a7655f3abe9e60f977153e9f5509102e8c958a94e649fa29bd54c58ec3c5e\ncreated = 1797603000\n";

    #[test]
    fn the_worked_example_reads_and_writes_back() {
        let person = Person::parse(EXAMPLE.as_bytes()).unwrap();
        assert_eq!(person.name, "admin-ops");
        assert_eq!(person.key_1, None);
        assert_eq!(person.to_bytes().unwrap(), EXAMPLE.as_bytes());
    }

    #[test]
    fn a_wrong_role_serial_or_hash_is_refused() {
        for (from, to) in [
            ("role = admin", "role = owner"),
            ("serial = 5c1e", "serial = 5C1E"),
            ("$argon2id$", "$argon2i$"),
            ("digest = sha256:280a", "digest = sha256:80a"),
        ] {
            let broken = EXAMPLE.replace(from, to);
            assert!(Person::parse(broken.as_bytes()).is_err(), "{to}");
        }
        let without = EXAMPLE.replace(
            "digest = sha256:280a7655f3abe9e60f977153e9f5509102e8c958a94e649fa29bd54c58ec3c5e\n",
            "",
        );
        assert!(Person::parse(without.as_bytes()).is_err());
    }
}
