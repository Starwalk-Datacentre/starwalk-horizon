//! The `pubkey` type of C1 section 3.4: an OpenSSH public key, written as OpenSSH writes it.

use std::fmt;

use crate::base64;
use crate::limits::MAX_VALUE_CHARS;
use crate::refusal::Refusal;

const SOFTWARE_TYPE: &str = "ssh-ed25519";
const HARDWARE_TYPE: &str = "sk-ssh-ed25519@openssh.com";

/// The two key types of C1 section 6.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// `ssh-ed25519`: a software key.
    Software,
    /// `sk-ssh-ed25519@openssh.com`: a hardware key.
    Hardware,
}

impl KeyKind {
    /// The type name that OpenSSH writes in front of the key.
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            KeyKind::Software => SOFTWARE_TYPE,
            KeyKind::Hardware => HARDWARE_TYPE,
        }
    }
}

/// A public key that is valid under the `pubkey` type.
///
/// The key is held as the blob that OpenSSH uses on the wire. Two keys are the same key only if
/// their blobs are equal byte for byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    kind: KeyKind,
    key: [u8; 32],
    application: String,
    blob: Vec<u8>,
}

/// Reads length prefixed strings, as in the SSH wire format. Never reads past the end.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (head, tail) = self.0.split_first_chunk::<4>()?;
        self.0 = tail;
        Some(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        let (s, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(s)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn put_string(buf: &mut Vec<u8>, s: &[u8]) -> Result<(), Refusal> {
    let len = u32::try_from(s.len()).map_err(|_| Refusal::TooLarge)?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s);
    Ok(())
}

/// The application string of a hardware key: 1 to 64 printable ASCII characters.
///
/// Stricter reading of C1 3.4, which says only "a key blob of that type". OpenSSH itself makes
/// only applications that start with `ssh:`, so this refuses nothing it can produce.
fn application_ok(a: &[u8]) -> bool {
    (1..=64).contains(&a.len()) && a.iter().all(|c| (0x20..=0x7e).contains(c))
}

impl PublicKey {
    /// A software key (`ssh-ed25519`) from its 32 byte public key.
    ///
    /// # Errors
    /// Never in practice. The blob of a software key is 51 bytes.
    pub fn software(key: [u8; 32]) -> Result<PublicKey, Refusal> {
        let mut blob = Vec::with_capacity(51);
        put_string(&mut blob, SOFTWARE_TYPE.as_bytes())?;
        put_string(&mut blob, &key)?;
        Ok(PublicKey {
            kind: KeyKind::Software,
            key,
            application: String::new(),
            blob,
        })
    }

    /// A hardware key (`sk-ssh-ed25519@openssh.com`) from its 32 byte public key and the
    /// application string, which is `ssh:` for a key that OpenSSH made without a choice of name.
    ///
    /// # Errors
    /// `bad_format` if the application is empty, longer than 64, or has a character outside 0x20
    /// to 0x7E.
    pub fn hardware(key: [u8; 32], application: &str) -> Result<PublicKey, Refusal> {
        if !application_ok(application.as_bytes()) {
            return Err(Refusal::BadFormat);
        }
        let mut blob = Vec::with_capacity(70usize.saturating_add(application.len()));
        put_string(&mut blob, HARDWARE_TYPE.as_bytes())?;
        put_string(&mut blob, &key)?;
        put_string(&mut blob, application.as_bytes())?;
        Ok(PublicKey {
            kind: KeyKind::Hardware,
            key,
            application: application.to_owned(),
            blob,
        })
    }

    /// Reads a key blob in the SSH wire format. The blob must be exactly one key of one of the two
    /// types, with nothing after it.
    ///
    /// # Errors
    /// `bad_format` for anything else.
    pub fn from_blob(blob: &[u8]) -> Result<PublicKey, Refusal> {
        let mut wire = Wire(blob);
        let kind = match wire.string().ok_or(Refusal::BadFormat)? {
            t if t == SOFTWARE_TYPE.as_bytes() => KeyKind::Software,
            t if t == HARDWARE_TYPE.as_bytes() => KeyKind::Hardware,
            _ => return Err(Refusal::BadFormat),
        };
        let key: [u8; 32] = wire
            .string()
            .ok_or(Refusal::BadFormat)?
            .try_into()
            .map_err(|_| Refusal::BadFormat)?;
        let application = match kind {
            KeyKind::Software => String::new(),
            KeyKind::Hardware => {
                let a = wire.string().ok_or(Refusal::BadFormat)?;
                if !application_ok(a) {
                    return Err(Refusal::BadFormat);
                }
                String::from_utf8(a.to_vec()).map_err(|_| Refusal::BadFormat)?
            }
        };
        if !wire.is_empty() {
            return Err(Refusal::BadFormat);
        }
        Ok(PublicKey {
            kind,
            key,
            application,
            blob: blob.to_vec(),
        })
    }

    /// Reads the text form: `ssh-ed25519 <base64>` or `sk-ssh-ed25519@openssh.com <base64>`, with
    /// one space and no comment. The base64 must decode to a blob of that type and encode back to
    /// the same text.
    ///
    /// # Errors
    /// `too_large` for text over the value limit, and `bad_format` for anything else that is not
    /// exactly this form.
    pub fn parse(text: &str) -> Result<PublicKey, Refusal> {
        if text.len() > MAX_VALUE_CHARS {
            return Err(Refusal::TooLarge);
        }
        let (kind, rest) = if let Some(rest) = text.strip_prefix("ssh-ed25519 ") {
            (KeyKind::Software, rest)
        } else if let Some(rest) = text.strip_prefix("sk-ssh-ed25519@openssh.com ") {
            (KeyKind::Hardware, rest)
        } else {
            return Err(Refusal::BadFormat);
        };
        let blob = base64::decode(rest.as_bytes()).ok_or(Refusal::BadFormat)?;
        let key = PublicKey::from_blob(&blob)?;
        if key.kind != kind {
            return Err(Refusal::BadFormat);
        }
        Ok(key)
    }

    /// The kind of key.
    #[must_use]
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The 32 byte Ed25519 public key.
    #[must_use]
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The application string of a hardware key, and `None` for a software key.
    #[must_use]
    pub fn application(&self) -> Option<&str> {
        match self.kind {
            KeyKind::Software => None,
            KeyKind::Hardware => Some(&self.application),
        }
    }

    /// The key blob in the SSH wire format. This is what a signature names its key by.
    #[must_use]
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}",
            self.kind.type_name(),
            base64::encode(&self.blob)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyKind, PublicKey};
    use crate::refusal::Refusal;

    // Keys of the worked examples in docs/contracts/examples (public keys, made for the examples).
    const HARDWARE: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=";
    const SOFTWARE: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH";

    #[test]
    fn the_example_keys_parse_and_write_back() {
        let hw = PublicKey::parse(HARDWARE);
        let sw = PublicKey::parse(SOFTWARE);
        assert_eq!(hw.as_ref().map(PublicKey::kind), Ok(KeyKind::Hardware));
        assert_eq!(sw.as_ref().map(PublicKey::kind), Ok(KeyKind::Software));
        assert_eq!(
            hw.as_ref().ok().and_then(PublicKey::application),
            Some("ssh:")
        );
        assert_eq!(hw.map(|k| k.to_string()).as_deref(), Ok(HARDWARE));
        assert_eq!(sw.map(|k| k.to_string()).as_deref(), Ok(SOFTWARE));
    }

    #[test]
    fn built_keys_equal_parsed_keys() {
        let parsed = PublicKey::parse(SOFTWARE);
        let key = parsed.as_ref().map_or([0; 32], |k| *k.key());
        assert_eq!(PublicKey::software(key), parsed);
        let hw = PublicKey::parse(HARDWARE);
        let hw_key = hw.as_ref().map_or([0; 32], |k| *k.key());
        assert_eq!(PublicKey::hardware(hw_key, "ssh:"), hw);
    }

    #[test]
    fn refuses_what_is_not_exactly_one_key() {
        let bad = [
            "",
            "ssh-ed25519",
            "ssh-ed25519 ",
            "ssh-ed25519  AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH comment",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRx",
            "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
            "SSH-ED25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
            // The software prefix over a hardware blob, and the other way round.
            "ssh-ed25519 AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=",
            "sk-ssh-ed25519@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
        ];
        for text in bad {
            assert_eq!(PublicKey::parse(text), Err(Refusal::BadFormat), "{text:?}");
        }
    }

    #[test]
    fn blob_must_be_exact() {
        let key = PublicKey::software([7; 32]);
        let blob = key.as_ref().map(|k| k.blob().to_vec()).unwrap_or_default();
        assert_eq!(PublicKey::from_blob(&blob), key);
        for len in 0..blob.len() {
            assert!(
                PublicKey::from_blob(blob.get(..len).unwrap_or_default()).is_err(),
                "{len}"
            );
        }
        let mut longer = blob;
        longer.push(0);
        assert_eq!(PublicKey::from_blob(&longer), Err(Refusal::BadFormat));
        assert_eq!(PublicKey::hardware([1; 32], ""), Err(Refusal::BadFormat));
        assert_eq!(
            PublicKey::hardware([1; 32], "ssh:\u{e9}"),
            Err(Refusal::BadFormat)
        );
    }
}
