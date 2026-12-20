//! Just enough DER for PKCS#12. The writer builds the few shapes the package needs. The
//! reader is strict and bounded: definite lengths only, in the shortest form, at most three
//! length bytes, nothing allocated from a length it has read, and no recursion (callers walk
//! the known shape, so the depth is fixed by the code and not by the input).

use crate::Error;

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const NULL: u8 = 0x05;
pub(crate) const OID: u8 = 0x06;
pub(crate) const BMP_STRING: u8 = 0x1e;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
/// `[0]` constructed: an EXPLICIT wrapper.
pub(crate) const EXPLICIT_0: u8 = 0xa0;
/// `[0]` primitive: an IMPLICIT OCTET STRING.
pub(crate) const IMPLICIT_0: u8 = 0x80;

// ---- writer ----

pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let be = len.to_be_bytes();
            let skip = be.iter().take_while(|b| **b == 0).count();
            let sig = be.get(skip..).unwrap_or_default();
            out.push(0x80 | u8::try_from(sig.len()).unwrap_or(0));
            out.extend_from_slice(sig);
        }
    }
    out.extend_from_slice(content);
    out
}

pub(crate) fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

pub(crate) fn oid(content: &[u8]) -> Vec<u8> {
    tlv(OID, content)
}

pub(crate) fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(OCTET_STRING, bytes)
}

pub(crate) fn explicit0(inner: &[u8]) -> Vec<u8> {
    tlv(EXPLICIT_0, inner)
}

/// A non negative INTEGER in its shortest form.
pub(crate) fn integer(value: u32) -> Vec<u8> {
    let be = value.to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count().min(3);
    let mut content = Vec::with_capacity(5);
    let digits = be.get(skip..).unwrap_or_default();
    if digits.first().is_some_and(|b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(digits);
    tlv(INTEGER, &content)
}

/// SET OF, with the elements in DER order (sorted by their encoding).
pub(crate) fn set_of(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    tlv(SET, &items.concat())
}

/// A BMPString value (UTF-16, big endian, no terminator: the terminator belongs to the
/// passphrase only).
pub(crate) fn bmp_string(text: &str) -> Vec<u8> {
    let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    tlv(BMP_STRING, &units)
}

// ---- reader ----

#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The next element: its tag and its content.
    pub(crate) fn any(&mut self) -> Result<(u8, &'a [u8]), Error> {
        let truncated = Error::Der("truncated");
        let (&tag, rest) = self.0.split_first().ok_or(truncated)?;
        if tag & 0x1f == 0x1f {
            return Err(Error::Der("high tag number"));
        }
        let (&first, rest) = rest.split_first().ok_or(truncated)?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            // 0x80 is the indefinite form (BER), and four length bytes or more is not a
            // length a package can have.
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 3 {
                return Err(Error::Der("length form"));
            }
            let (len_bytes, rest) = rest.split_at_checked(count).ok_or(truncated)?;
            let len = len_bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            let least = match count {
                1 => 0x80,
                2 => 0x100,
                _ => 0x1_0000,
            };
            if len < least {
                return Err(Error::Der("length not in shortest form"));
            }
            (len, rest)
        };
        let (content, rest) = rest
            .split_at_checked(len)
            .ok_or(Error::Der("length exceeds input"))?;
        self.0 = rest;
        Ok((tag, content))
    }

    pub(crate) fn expect(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        match self.any()? {
            (got, content) if got == tag => Ok(content),
            _ => Err(Error::Der("unexpected tag")),
        }
    }

    /// Ends the element: anything left over is refused.
    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Der("trailing bytes"))
        }
    }
}

/// The content of an INTEGER that must fit in a `u32` and be non negative and minimal.
pub(crate) fn uint(content: &[u8]) -> Result<u32, Error> {
    let (&first, rest) = content.split_first().ok_or(Error::Der("empty integer"))?;
    if first & 0x80 != 0 {
        return Err(Error::Der("negative integer"));
    }
    let digits = if first == 0 && !rest.is_empty() {
        if rest.first().is_some_and(|b| b & 0x80 == 0) {
            return Err(Error::Der("integer not in shortest form"));
        }
        rest
    } else {
        content
    };
    if digits.len() > 4 {
        return Err(Error::Der("integer too large"));
    }
    Ok(digits
        .iter()
        .fold(0u32, |acc, b| (acc << 8) | u32::from(*b)))
}
