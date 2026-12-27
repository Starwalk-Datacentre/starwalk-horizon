//! The signature of a hardware key on the curve P-256, as C1 section 6.4 step 6 describes it, on aws-lc-rs.
//!
//! ```text
//! string   "sk-ecdsa-sha2-nistp256@openssh.com"
//! string   mpint r || mpint s
//! byte     flags
//! uint32   counter
//! ```
//!
//! The two numbers have one form each: positive, shortest, at most 33 bytes, and from 1 to the
//! order of the curve minus 1. That is checked here and not left to the library.
//!
//! For each signature `(r, s)` a second one, `(r, n - s)`, verifies too, and a security key may
//! give either. So the bytes of a signature never stand for the thing that was signed.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sw_text::Refusal;

use crate::wire::{Wire, put_string};

pub(crate) const TYPE: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";

/// The order of the curve P-256, as 32 bytes in big endian order (FIPS 186-4, D.1.2.3).
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// What the signature blob holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Signature {
    r: [u8; 32],
    s: [u8; 32],
    pub(crate) flags: u8,
    pub(crate) counter: u32,
}

/// An `mpint` from 1 to the order minus 1, in its shortest form.
fn number(wire: &mut Wire<'_>) -> Result<[u8; 32], Refusal> {
    let written = wire.string()?;
    let digits = match written {
        // A zero in front keeps a number positive whose first bit is set. Anywhere else it is one too many.
        [0, rest @ ..] if rest.first().is_some_and(|first| *first >= 0x80) => rest,
        [1..=0x7f, ..] => written,
        // Nothing at all is the number 0, and a first bit that is set makes a negative number.
        _ => return Err(Refusal::BadSignature),
    };
    let mut number = [0u8; 32];
    let room = number
        .len()
        .checked_sub(digits.len())
        .ok_or(Refusal::BadSignature)?;
    for (to, from) in number.iter_mut().skip(room).zip(digits) {
        *to = *from;
    }
    if number >= ORDER {
        return Err(Refusal::BadSignature);
    }
    Ok(number)
}

/// Appends a number as an `mpint` in its shortest form.
fn put_number(out: &mut Vec<u8>, number: &[u8; 32]) -> Result<(), Refusal> {
    let mut digits: Vec<u8> = number.iter().copied().skip_while(|b| *b == 0).collect();
    if digits.first().is_some_and(|first| *first >= 0x80) {
        digits.insert(0, 0);
    }
    put_string(out, &digits)
}

impl Signature {
    /// Reads a signature blob.
    pub(crate) fn parse(blob: &[u8]) -> Result<Signature, Refusal> {
        let mut wire = Wire::new(blob);
        if wire.string()? != TYPE {
            return Err(Refusal::BadSignature);
        }
        let mut numbers = Wire::new(wire.string()?);
        let r = number(&mut numbers)?;
        let s = number(&mut numbers)?;
        let flags = wire.u8()?;
        let counter = wire.u32()?;
        if !numbers.is_empty() || !wire.is_empty() {
            return Err(Refusal::BadSignature);
        }
        Ok(Signature {
            r,
            s,
            flags,
            counter,
        })
    }

    /// The bytes that [`Signature::parse`] reads this signature from.
    pub(crate) fn to_bytes(self) -> Result<Vec<u8>, Refusal> {
        let mut numbers = Vec::new();
        put_number(&mut numbers, &self.r)?;
        put_number(&mut numbers, &self.s)?;
        let mut out = Vec::new();
        put_string(&mut out, TYPE)?;
        put_string(&mut out, &numbers)?;
        out.push(self.flags);
        out.extend_from_slice(&self.counter.to_be_bytes());
        Ok(out)
    }

    /// ECDSA on P-256 with SHA-256 over `message`. `point` is `Q`, 65 bytes, and one that is no
    /// point of the curve verifies nothing.
    pub(crate) fn verifies(&self, point: &[u8; 65], message: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(message, &[self.r, self.s].concat())
            .is_ok()
    }
}

/// Whether `blob` has the shape of the signature of a hardware key on P-256. Nothing in it is
/// verified or trusted.
///
/// # Errors
/// `bad_signature` for anything else.
pub fn check_ecdsa(blob: &[u8]) -> Result<(), Refusal> {
    Signature::parse(blob).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::{ORDER, Signature, number, put_number};
    use crate::wire::{Wire, put_string};
    use sw_text::Refusal;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// The signature of the message `sample` in RFC 6979, appendix A.2.5.
    #[test]
    fn the_answer_of_rfc_6979() {
        let point = unhex(
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
             7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        );
        let r = unhex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        let s = unhex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        let signature = Signature {
            r: r.try_into().unwrap(),
            s: s.try_into().unwrap(),
            flags: 0,
            counter: 0,
        };
        let mut point: [u8; 65] = point.try_into().unwrap();
        assert!(signature.verifies(&point, b"sample"));
        assert!(!signature.verifies(&point, b"samplf"));
        // No point of the curve.
        point[64] ^= 1;
        assert!(!signature.verifies(&point, b"sample"));
    }

    #[test]
    fn numbers_end_below_the_order() {
        let read = |n: &[u8; 32]| {
            let mut written = Vec::new();
            put_number(&mut written, n).unwrap();
            number(&mut Wire::new(&written))
        };
        for (last, below) in [(0x50, true), (0x51, false), (0x52, false)] {
            let mut n = ORDER;
            n[31] = last;
            let expected = if below {
                Ok(n)
            } else {
                Err(Refusal::BadSignature)
            };
            assert_eq!(read(&n), expected, "{last:#04x}");
        }
        assert_eq!(read(&[0; 32]), Err(Refusal::BadSignature));
        assert_eq!(read(&[0xff; 32]), Err(Refusal::BadSignature));
        let mut one = [0; 32];
        one[31] = 1;
        assert_eq!(read(&one), Ok(one));
        // Every length comes back as it was.
        for len in 1..=32 {
            for first in [0x01, 0x7f, 0x80, 0xfe] {
                let mut n = [0; 32];
                n[32 - len..].fill(0x11);
                n[32 - len] = first;
                assert_eq!(read(&n), Ok(n), "{len} {first:#04x}");
            }
        }
    }

    #[test]
    fn a_length_past_the_end_is_refused() {
        let mut long = Vec::new();
        put_string(&mut long, &[1; 4]).unwrap();
        long[3] = 5;
        assert_eq!(number(&mut Wire::new(&long)), Err(Refusal::BadSignature));
    }
}
