//! Helpers shared by the documents: typed reading out of a `sw-text` document, setting values, and
//! small rule checks. A rule that the bytes break is `bad_format`.

use std::fmt;

use sw_text::{Document, Fields, Image, PublicKey, Refusal, Section, Value};

/// Says whether a rule of the document holds. A rule that fails is `bad_format`.
pub(crate) fn rule(holds: bool) -> Result<(), Refusal> {
    if holds {
        Ok(())
    } else {
        Err(Refusal::BadFormat)
    }
}

/// A number is inside `low` to `high`, both included.
pub(crate) fn in_range(n: u32, low: u32, high: u32) -> Result<(), Refusal> {
    rule((low..=high).contains(&n))
}

/// A text is one of the values that the format allows.
pub(crate) fn one_of(value: &str, allowed: &[&str]) -> Result<(), Refusal> {
    rule(allowed.contains(&value))
}

/// 32 lowercase hex characters: the form of a certificate serial (C7 4).
pub(crate) fn is_serial(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// 64 lowercase hex characters as 32 bytes, or `None` for anything else.
pub(crate) fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if pairs.len() != 32 || !rest.is_empty() {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Some(out)
}

// The readers below take a key that the schema requires, or that is optional. The schema has
// already checked the type, so a miss of a required key is a fault of ours and not of the input.

/// The text of a value. One of another type than the table says is our fault, and never left out.
pub(crate) fn words_of(value: &Value) -> Result<String, Refusal> {
    let text = value.as_str().or_else(|| value.as_any_text());
    text.map(str::to_owned).ok_or(Refusal::Internal)
}

/// The text of a key that may be there, whatever its type is.
pub(crate) fn one_text(doc: &Document, key: &str) -> Result<Option<String>, Refusal> {
    doc.get(key).map(words_of).transpose()
}

pub(crate) fn text<F: Fields>(f: &F, key: &str) -> Result<String, Refusal> {
    f.string(key).map(str::to_owned).ok_or(Refusal::Internal)
}

pub(crate) fn uint<F: Fields>(f: &F, key: &str) -> Result<u32, Refusal> {
    f.uint(key).ok_or(Refusal::Internal)
}

pub(crate) fn time<F: Fields>(f: &F, key: &str) -> Result<u64, Refusal> {
    f.time(key).ok_or(Refusal::Internal)
}

pub(crate) fn boolean<F: Fields>(f: &F, key: &str) -> Result<bool, Refusal> {
    f.boolean(key).ok_or(Refusal::Internal)
}

pub(crate) fn pubkey<F: Fields>(f: &F, key: &str) -> Result<PublicKey, Refusal> {
    f.get(key)
        .and_then(Value::as_pubkey)
        .cloned()
        .ok_or(Refusal::Internal)
}

pub(crate) fn opt_digest<F: Fields>(f: &F, key: &str) -> Option<[u8; 32]> {
    f.get(key).and_then(Value::as_digest).copied()
}

pub(crate) fn digest<F: Fields>(f: &F, key: &str) -> Result<[u8; 32], Refusal> {
    opt_digest(f, key).ok_or(Refusal::Internal)
}

pub(crate) fn version<F: Fields>(f: &F, key: &str) -> Result<(u16, u16, u16), Refusal> {
    f.get(key)
        .and_then(Value::as_version)
        .ok_or(Refusal::Internal)
}

pub(crate) fn image<F: Fields>(f: &F, key: &str) -> Result<Image, Refusal> {
    f.get(key)
        .and_then(Value::as_image)
        .cloned()
        .ok_or(Refusal::Internal)
}

pub(crate) fn port_opt<F: Fields>(f: &F, key: &str) -> Option<u16> {
    f.get(key).and_then(Value::as_port)
}

/// A `list(uint)` as its numbers, in the order it was written.
pub(crate) fn uint_list<F: Fields>(f: &F, key: &str) -> Result<Vec<u32>, Refusal> {
    f.get(key)
        .and_then(Value::as_list)
        .ok_or(Refusal::Internal)?
        .iter()
        .map(|item| item.as_uint().ok_or(Refusal::Internal))
        .collect()
}

/// Anything that holds keys and values and can be given one.
pub(crate) trait Put {
    fn put(&mut self, key: &str, value: Value);
}

impl Put for Document {
    fn put(&mut self, key: &str, value: Value) {
        self.set(key, value);
    }
}

impl Put for Section {
    fn put(&mut self, key: &str, value: Value) {
        self.set(key, value);
    }
}

/// Sets a key only if there is a value for it: an optional key appears only when it is set.
pub(crate) fn put_opt<P: Put>(target: &mut P, key: &str, value: Option<Value>) {
    if let Some(value) = value {
        target.put(key, value);
    }
}

/// A secret that a document carries: the seed of the report key, a passphrase.
///
/// It is wiped when it is dropped, it never shows in `Debug`, and it has no `Display`. The wipe is
/// plain safe code and `black_box`, which keeps the compiler from dropping the stores. The
/// `zeroize` crate does this with more guarantees. A copy of the text that `sw-text` held while
/// it read the document is not wiped.
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Takes the bytes of a secret.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Secret {
        Secret(bytes)
    }

    /// The bytes. Keep them out of logs and out of argv.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The text of a secret that is text, such as a passphrase.
    #[must_use]
    pub fn expose_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

impl PartialEq for Secret {
    /// Equal if the bytes are equal. The comparison does not stop at the first difference.
    fn eq(&self, other: &Secret) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(&other.0)
                .fold(0u8, |diff, (a, b)| diff | (a ^ b))
                == 0
    }
}

impl Eq for Secret {}

#[cfg(test)]
mod tests {
    use super::{Secret, is_serial};

    #[test]
    fn serials_are_32_lowercase_hex_characters() {
        assert!(is_serial("5c1e7b4d0a93f2e86d1b3c5a7f409a02"));
        assert!(!is_serial("5c1e7b4d0a93f2e86d1b3c5a7f409a0"));
        assert!(!is_serial("5c1e7b4d0a93f2e86d1b3c5a7f409a022"));
        assert!(!is_serial("5C1e7b4d0a93f2e86d1b3c5a7f409a02"));
        assert!(!is_serial("5c1e7b4d0a93f2e86d1b3c5a7f409a0g"));
    }

    #[test]
    fn a_secret_hides_itself_and_compares_by_content() {
        let a = Secret::new(b"abc".to_vec());
        assert_eq!(format!("{a:?}"), "Secret(redacted)");
        assert_eq!(a, Secret::new(b"abc".to_vec()));
        assert_ne!(a, Secret::new(b"abd".to_vec()));
        assert_ne!(a, Secret::new(b"ab".to_vec()));
        assert_eq!(a.expose_str(), Some("abc"));
    }
}
