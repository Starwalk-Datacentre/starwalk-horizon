//! The `pubkey` type of C1 section 3.4: an OpenSSH public key, written as OpenSSH writes it.

use std::fmt;

use crate::base64;
use crate::limits::MAX_VALUE_CHARS;
use crate::refusal::Refusal;

const SOFTWARE_TYPE: &str = "ssh-ed25519";
const HARDWARE_TYPE: &str = "sk-ssh-ed25519@openssh.com";
const HARDWARE_P256_TYPE: &str = "sk-ecdsa-sha2-nistp256@openssh.com";

/// The name of the curve inside a key on P-256.
const P256: &[u8] = b"nistp256";

/// What a key is worth (C1 section 6.5), whatever its mathematics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// `ssh-ed25519`: a software key.
    Software,
    /// `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`: a hardware key.
    Hardware,
}

/// The public half itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Point {
    /// Ed25519, 32 bytes.
    Ed25519([u8; 32]),
    /// P-256: 65 bytes that start with `0x04`. Whether they are a point of the curve shows only
    /// when a signature is checked, and one that is not verifies nothing.
    P256([u8; 65]),
}

/// A public key that is valid under the `pubkey` type.
///
/// The key is held as the blob that OpenSSH uses on the wire. Two keys are the same key only if
/// their blobs are equal byte for byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    kind: KeyKind,
    point: Point,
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
/// C1 3.4. OpenSSH itself makes only applications that start with `ssh:`, so this refuses
/// nothing it can produce.
fn application_ok(a: &[u8]) -> bool {
    (1..=64).contains(&a.len()) && a.iter().all(|c| (0x20..=0x7e).contains(c))
}

/// A public key on P-256 is written in full, which its first byte says.
fn uncompressed(key: &[u8; 65]) -> bool {
    key.first() == Some(&0x04)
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
            point: Point::Ed25519(key),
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
            point: Point::Ed25519(key),
            application: application.to_owned(),
            blob,
        })
    }

    /// A hardware key on P-256 (`sk-ecdsa-sha2-nistp256@openssh.com`) from its 65 byte public key
    /// and the application string. A key in a computer's own chip is one, and so are many older
    /// security keys.
    ///
    /// # Errors
    /// `bad_format` if the key does not start with `0x04`, and for the application as in
    /// [`PublicKey::hardware`].
    pub fn hardware_p256(key: [u8; 65], application: &str) -> Result<PublicKey, Refusal> {
        if !uncompressed(&key) || !application_ok(application.as_bytes()) {
            return Err(Refusal::BadFormat);
        }
        let mut blob = Vec::with_capacity(123usize.saturating_add(application.len()));
        put_string(&mut blob, HARDWARE_P256_TYPE.as_bytes())?;
        put_string(&mut blob, P256)?;
        put_string(&mut blob, &key)?;
        put_string(&mut blob, application.as_bytes())?;
        Ok(PublicKey {
            kind: KeyKind::Hardware,
            point: Point::P256(key),
            application: application.to_owned(),
            blob,
        })
    }

    /// Reads a key blob in the SSH wire format. The blob must be exactly one key of one of the
    /// three types, with nothing after it.
    ///
    /// # Errors
    /// `bad_format` for anything else.
    pub fn from_blob(blob: &[u8]) -> Result<PublicKey, Refusal> {
        let mut wire = Wire(blob);
        let (kind, p256) = match wire.string().ok_or(Refusal::BadFormat)? {
            t if t == SOFTWARE_TYPE.as_bytes() => (KeyKind::Software, false),
            t if t == HARDWARE_TYPE.as_bytes() => (KeyKind::Hardware, false),
            t if t == HARDWARE_P256_TYPE.as_bytes() => (KeyKind::Hardware, true),
            _ => return Err(Refusal::BadFormat),
        };
        if p256 && wire.string() != Some(P256) {
            return Err(Refusal::BadFormat);
        }
        let key = wire.string().ok_or(Refusal::BadFormat)?;
        let point = if p256 {
            let key = key.try_into().map_err(|_| Refusal::BadFormat)?;
            if !uncompressed(&key) {
                return Err(Refusal::BadFormat);
            }
            Point::P256(key)
        } else {
            Point::Ed25519(key.try_into().map_err(|_| Refusal::BadFormat)?)
        };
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
            point,
            application,
            blob: blob.to_vec(),
        })
    }

    /// Reads the text form: the name of one of the three types, one space and the base64, with no
    /// comment. The base64 must decode to a blob of that type and encode back to the same text.
    ///
    /// # Errors
    /// `too_large` for text over the value limit, and `bad_format` for anything else that is not
    /// exactly this form.
    pub fn parse(text: &str) -> Result<PublicKey, Refusal> {
        if text.len() > MAX_VALUE_CHARS {
            return Err(Refusal::TooLarge);
        }
        let (name, rest) = text.split_once(' ').ok_or(Refusal::BadFormat)?;
        let blob = base64::decode(rest.as_bytes()).ok_or(Refusal::BadFormat)?;
        let key = PublicKey::from_blob(&blob)?;
        if key.type_name() != name {
            return Err(Refusal::BadFormat);
        }
        Ok(key)
    }

    /// The kind of key.
    #[must_use]
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The type name that OpenSSH writes in front of the key.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match (self.kind, self.point) {
            (KeyKind::Software, _) => SOFTWARE_TYPE,
            (KeyKind::Hardware, Point::Ed25519(_)) => HARDWARE_TYPE,
            (KeyKind::Hardware, Point::P256(_)) => HARDWARE_P256_TYPE,
        }
    }

    /// The public half itself.
    #[must_use]
    pub const fn point(&self) -> &Point {
        &self.point
    }

    /// The 32 bytes of an Ed25519 key, and `None` for a key on P-256. Every software key is Ed25519.
    #[must_use]
    pub const fn ed25519(&self) -> Option<&[u8; 32]> {
        match &self.point {
            Point::Ed25519(key) => Some(key),
            Point::P256(_) => None,
        }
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
        write!(f, "{} {}", self.type_name(), base64::encode(&self.blob))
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
        let key = parsed.as_ref().map_or([0; 32], |k| *k.ed25519().unwrap());
        assert_eq!(PublicKey::software(key), parsed);
        let hw = PublicKey::parse(HARDWARE);
        let hw_key = hw.as_ref().map_or([0; 32], |k| *k.ed25519().unwrap());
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
