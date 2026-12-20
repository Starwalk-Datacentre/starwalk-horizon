//! A tiny DER writer, and a strict, bounded DER reader. Definite lengths only, in the shortest form, at
//! most three length bytes, one byte tags, no recursion: callers walk the known shape of a certificate, so
//! the depth is fixed by the code and not by the input.

use crate::Error;

pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const UTF8_STRING: u8 = 0x0c;
pub(crate) const PRINTABLE_STRING: u8 = 0x13;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
pub(crate) const BOOLEAN: u8 = 0x01;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;

/// Tag, length, content.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 5);
    out.push(tag);
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let be = len.to_be_bytes();
            let skip = be.iter().take_while(|b| **b == 0).count();
            let significant = be.get(skip..).unwrap_or_default();
            out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
            out.extend_from_slice(significant);
        }
    }
    out.extend_from_slice(content);
    out
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.0.first().copied()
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
            // 0x80 is the indefinite form (BER), and four length bytes or more is not a length that
            // a certificate can have.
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

    /// The next element, whole: its header and its content.
    pub(crate) fn raw(&mut self) -> Result<&'a [u8], Error> {
        let before = self.0;
        self.any()?;
        let used = before.len().saturating_sub(self.0.len());
        before.get(..used).ok_or(Error::Der("truncated"))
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn lengths_round_trip_and_the_shortest_form_is_the_only_one() {
        for len in [0usize, 1, 127, 128, 255, 256, 65_535, 65_536, 70_000] {
            let bytes = tlv(OCTET_STRING, &vec![7u8; len]);
            let mut r = Reader::new(&bytes);
            assert_eq!(r.expect(OCTET_STRING).unwrap().len(), len);
            r.finish().unwrap();
        }
        // 5 written in two length bytes, and the indefinite form, are refused
        assert_eq!(
            Reader::new(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).any(),
            Err(Error::Der("length not in shortest form"))
        );
        assert_eq!(
            Reader::new(&[0x30, 0x80, 0, 0]).any(),
            Err(Error::Der("length form"))
        );
        assert_eq!(
            Reader::new(&[0x30, 0x84, 0, 0, 0, 1, 0]).any(),
            Err(Error::Der("length form"))
        );
        assert_eq!(
            Reader::new(&[0x1f, 0x01, 0x00]).any(),
            Err(Error::Der("high tag number"))
        );
        assert_eq!(
            Reader::new(&[0x30, 0x05, 1]).any(),
            Err(Error::Der("length exceeds input"))
        );
    }
}
