//! The raw primitives, and nothing else: SHA-256, SHA-512, Ed25519 signing from a fixed test
//! seed, and verification of Ed25519 and of ECDSA on P-256. All of it comes from aws-lc-rs. This crate writes no
//! cryptography of its own.
//!
//! Two checks are written here by hand, because C1 6.4 asks for them in so many words: the second
//! half of an Ed25519 signature must be below the group order, and both numbers of an ECDSA
//! signature must be from 1 to the order of the curve minus 1. They compare numbers of 32 bytes,
//! and are not cryptography.

use aws_lc_rs::digest::{self, SHA256, SHA512};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey,
};

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&SHA256, data);
    let mut out = [0u8; 32];
    for (slot, byte) in out.iter_mut().zip(d.as_ref()) {
        *slot = *byte;
    }
    out
}

/// SHA-512 of `data`.
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let d = digest::digest(&SHA512, data);
    let mut out = [0u8; 64];
    for (slot, byte) in out.iter_mut().zip(d.as_ref()) {
        *slot = *byte;
    }
    out
}

/// Lowercase hex of `data`.
#[must_use]
pub fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len().saturating_mul(2));
    for byte in data {
        for nibble in [byte >> 4, byte & 15] {
            if let Some(d) = DIGITS.get(usize::from(nibble)) {
                out.push(char::from(*d));
            }
        }
    }
    out
}

/// `sha256:` and the 64 hex characters of SHA-256 of `data`: the `digest` type of C1 3.4.
#[must_use]
pub fn digest_text(data: &[u8]) -> String {
    format!("sha256:{}", hex(&sha256(data)))
}

/// The public key of the Ed25519 key made from a 32 byte seed. `None` if the library refuses it.
#[must_use]
pub fn ed25519_public(seed: &[u8; 32]) -> Option<[u8; 32]> {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).ok()?;
    let mut out = [0u8; 32];
    let public = pair.public_key().as_ref();
    if public.len() != out.len() {
        return None;
    }
    for (slot, byte) in out.iter_mut().zip(public) {
        *slot = *byte;
    }
    Some(out)
}

/// An Ed25519 signature (RFC 8032) of `message` by the key made from `seed`.
#[must_use]
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Option<[u8; 64]> {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).ok()?;
    let signature = pair.try_sign(message).ok()?;
    let bytes = signature.as_ref();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 64];
    for (slot, byte) in out.iter_mut().zip(bytes) {
        *slot = *byte;
    }
    Some(out)
}

/// The order of the Ed25519 group, 2^252 + 27742317777372353535851937790883648493, as 32 bytes,
/// least significant byte first, as RFC 8032 writes the second half of a signature.
const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// `a < b` for two numbers of the same length, least significant byte first.
fn less_than_le(a: &[u8], b: &[u8]) -> bool {
    for (x, y) in a.iter().rev().zip(b.iter().rev()) {
        if x != y {
            return x < y;
        }
    }
    false
}

/// Is the second half of this 64 byte signature below the group order?
#[must_use]
pub fn scalar_below_order(signature: &[u8]) -> bool {
    match signature.split_at_checked(32) {
        Some((_, s)) if s.len() == 32 => less_than_le(s, &GROUP_ORDER_LE),
        _ => false,
    }
}

/// Ed25519 verification as RFC 8032 section 5.1.7 describes it: a 32 byte key, a 64 byte
/// signature, and the second half of the signature below the group order, which is checked here
/// first. The curve arithmetic is aws-lc-rs.
#[must_use]
pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public.len() != 32 || signature.len() != 64 || !scalar_below_order(signature) {
        return false;
    }
    UnparsedPublicKey::new(&ED25519, public)
        .verify(message, signature)
        .is_ok()
}

/// The order of the curve P-256 in hex, as NIST writes it.
const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

/// Is this number, as 32 bytes with the most significant first, from 1 to the order of P-256
/// minus 1?
#[must_use]
pub fn p256_number(n: &[u8; 32]) -> bool {
    // Hex of one length sorts as the numbers do.
    let text = hex(n);
    text.bytes().any(|c| c != b'0') && text.as_str() < P256_ORDER
}

/// ECDSA on P-256 with SHA-256: a key of 65 bytes that starts with 4, and two numbers in range,
/// which is checked here first. The curve arithmetic is aws-lc-rs.
#[must_use]
pub fn p256_verify(public: &[u8], message: &[u8], r: &[u8; 32], s: &[u8; 32]) -> bool {
    if public.len() != 65 || public.first() != Some(&4) || !p256_number(r) || !p256_number(s) {
        return false;
    }
    let both = [r.as_slice(), s.as_slice()].concat();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public)
        .verify(message, &both)
        .is_ok()
}

/// Verification by the library alone, with no check of ours. Only the tests use it, to learn what
/// the library does by itself.
#[cfg(test)]
pub(crate) fn library_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public)
        .verify(message, signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8032 section 7.1, test 1: the empty message.
    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const SIGNATURE: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    fn seed() -> [u8; 32] {
        unhex(SEED).try_into().unwrap()
    }

    #[test]
    fn rfc8032_test_vector_1() {
        let public = ed25519_public(&seed()).unwrap();
        assert_eq!(public.to_vec(), unhex(PUBLIC));
        let signature = ed25519_sign(&seed(), b"").unwrap();
        assert_eq!(signature.to_vec(), unhex(SIGNATURE));
        assert!(ed25519_verify(&public, b"", &signature));
        assert!(!ed25519_verify(&public, b"x", &signature));
    }

    #[test]
    fn sha_known_answers() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            digest_text(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// Adds the group order to the second half of the signature: the same point, a number that
    /// is no longer below the order. RFC 8032 says refuse it.
    fn with_scalar_plus_order(signature: &[u8]) -> Vec<u8> {
        let mut out = signature.to_vec();
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(out[32 + i]) + u16::from(GROUP_ORDER_LE[i]) + carry;
            out[32 + i] = u8::try_from(sum & 0xff).unwrap();
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        out
    }

    #[test]
    fn a_scalar_not_below_the_order_is_refused() {
        let public = ed25519_public(&seed()).unwrap();
        let signature = ed25519_sign(&seed(), b"msg").unwrap();
        assert!(scalar_below_order(&signature));
        let malleable = with_scalar_plus_order(&signature);
        assert!(!scalar_below_order(&malleable));
        assert!(!ed25519_verify(&public, b"msg", &malleable));
        // what the library does alone is recorded here, so that a change in it is noticed
        assert!(!library_verify(&public, b"msg", &malleable));
    }

    #[test]
    fn the_order_comparison_is_exact() {
        let mut signature = [0u8; 64];
        signature[32..].copy_from_slice(&GROUP_ORDER_LE);
        assert!(!scalar_below_order(&signature), "equal to the order");
        signature[32] -= 1;
        assert!(scalar_below_order(&signature), "one below the order");
        signature[63] = 0xff;
        assert!(!scalar_below_order(&signature), "far above the order");
    }

    #[test]
    fn wrong_lengths_are_refused() {
        assert!(!ed25519_verify(&[0u8; 31], b"", &[0u8; 64]));
        assert!(!ed25519_verify(&[0u8; 32], b"", &[0u8; 63]));
        assert!(!scalar_below_order(&[0u8; 63]));
    }
}
