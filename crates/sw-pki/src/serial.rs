//! The serial of a certificate (contract C7 section 4): 128 random bits, written as 32 lowercase hex
//! characters. In the certificate it is a positive DER INTEGER, so its content is 1 to 17 bytes: a leading
//! zero byte is dropped, or added when the top bit is set. A reader pads to 16 bytes, and refuses zero, a
//! negative number, a form that is not minimal, and anything over 128 bits. It never cuts one. The
//! verifier library's own reader accepts all of those forms (spike S2), so the rule lives here.

use crate::Error;

/// A serial: 16 bytes, never all zero.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Serial([u8; 16]);

impl core::fmt::Debug for Serial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Serial({})", self.to_hex())
    }
}

impl Serial {
    /// 128 random bits that are not all zero.
    ///
    /// # Errors
    /// [`Error::Build`] if the random source fails.
    pub fn random() -> Result<Serial, Error> {
        loop {
            let mut bytes = [0u8; 16];
            aws_lc_rs::rand::fill(&mut bytes)
                .map_err(|_| Error::Build("the random source failed"))?;
            if bytes.iter().any(|b| *b != 0) {
                return Ok(Serial(bytes));
            }
        }
    }

    /// A serial from its 16 bytes. All zero is refused.
    ///
    /// # Errors
    /// [`Error::Serial`] for zero.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Serial, Error> {
        if bytes.iter().all(|b| *b == 0) {
            Err(Error::Serial("zero"))
        } else {
            Ok(Serial(bytes))
        }
    }

    /// The 16 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The 32 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Exactly 32 lowercase hex characters, not all zero.
    ///
    /// # Errors
    /// [`Error::Serial`].
    pub fn from_hex(text: &str) -> Result<Serial, Error> {
        if text.len() != 32 {
            return Err(Error::Serial("not 32 characters"));
        }
        let mut bytes = [0u8; 16];
        for (slot, [hi, lo]) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            *slot = (nibble(*hi)? << 4) | nibble(*lo)?;
        }
        Serial::from_bytes(bytes)
    }

    /// The serial of the content bytes of a DER INTEGER, under the rules above.
    ///
    /// # Errors
    /// [`Error::Serial`] for every form C7 section 4 refuses.
    pub fn from_der_integer(content: &[u8]) -> Result<Serial, Error> {
        let (&first, rest) = content.split_first().ok_or(Error::Serial("empty"))?;
        let magnitude = if first == 0 {
            // A pad byte is allowed only when the next byte has its top bit set.
            match rest.first() {
                Some(&second) if second >= 0x80 => rest,
                Some(_) => return Err(Error::Serial("not minimal")),
                None => return Err(Error::Serial("zero")),
            }
        } else if first >= 0x80 {
            return Err(Error::Serial("negative"));
        } else {
            content
        };
        if magnitude.len() > 16 {
            return Err(Error::Serial("more than 128 bits"));
        }
        let mut bytes = [0u8; 16];
        let offset = 16usize.saturating_sub(magnitude.len());
        for (slot, byte) in bytes.iter_mut().skip(offset).zip(magnitude) {
            *slot = *byte;
        }
        Serial::from_bytes(bytes)
    }
}

fn nibble(byte: u8) -> Result<u8, Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(Error::Serial("not lowercase hex")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn the_forms_of_c7_section_4() {
        // minimal forms, short and long
        assert_eq!(
            Serial::from_der_integer(&[0x01]).unwrap().to_hex(),
            "00000000000000000000000000000001"
        );
        assert_eq!(
            Serial::from_der_integer(&[0x7f; 16]).unwrap().to_hex(),
            "7f".repeat(16)
        );
        // the top bit set: a pad byte makes 17 bytes
        let mut seventeen = vec![0u8];
        seventeen.extend_from_slice(&[0x80; 16]);
        assert_eq!(
            Serial::from_der_integer(&seventeen).unwrap().to_hex(),
            "80".repeat(16)
        );
        // a pad byte that is not needed, zero, negative, too big, empty
        assert_eq!(
            Serial::from_der_integer(&[0, 1]),
            Err(Error::Serial("not minimal"))
        );
        assert_eq!(Serial::from_der_integer(&[0]), Err(Error::Serial("zero")));
        assert_eq!(
            Serial::from_der_integer(&[0x80]),
            Err(Error::Serial("negative"))
        );
        assert_eq!(
            Serial::from_der_integer(&[0xff, 1]),
            Err(Error::Serial("negative"))
        );
        assert_eq!(Serial::from_der_integer(&[]), Err(Error::Serial("empty")));
        assert_eq!(
            Serial::from_der_integer(&[0x01; 17]),
            Err(Error::Serial("more than 128 bits"))
        );
        // OpenSSL's default of 159 bits is refused, and never cut
        let mut openssl_default = vec![0x40];
        openssl_default.extend_from_slice(&[0xab; 19]);
        assert_eq!(
            Serial::from_der_integer(&openssl_default),
            Err(Error::Serial("more than 128 bits"))
        );
    }

    #[test]
    fn hex_is_32_lowercase_characters_and_round_trips() {
        let s = Serial::random().unwrap();
        assert_eq!(Serial::from_hex(&s.to_hex()), Ok(s));
        for bad in [
            "",
            "0",
            &"0".repeat(32),
            &"A".repeat(32),
            &"g".repeat(32),
            &"1".repeat(31),
            &"1".repeat(33),
        ] {
            assert!(Serial::from_hex(bad).is_err(), "{bad}");
        }
    }
}
