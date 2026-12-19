//! The SSH wire format: big endian numbers and length prefixed strings.
//!
//! A reader never trusts a length it has not checked against what is left.

use sw_text::Refusal;

/// A cursor over bytes. Every read that runs past the end is `bad_signature`, because this is
/// only used on the parts of a signature.
pub(crate) struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Wire<'a> {
        Wire(data)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Refusal> {
        let (first, tail) = self.0.split_first().ok_or(Refusal::BadSignature)?;
        self.0 = tail;
        Ok(*first)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Refusal> {
        let (head, tail) = self
            .0
            .split_first_chunk::<4>()
            .ok_or(Refusal::BadSignature)?;
        self.0 = tail;
        Ok(u32::from_be_bytes(*head))
    }

    /// A `string`: a uint32 length and that many bytes.
    pub(crate) fn string(&mut self) -> Result<&'a [u8], Refusal> {
        let len = usize::try_from(self.u32()?).map_err(|_| Refusal::BadSignature)?;
        let (s, tail) = self.0.split_at_checked(len).ok_or(Refusal::BadSignature)?;
        self.0 = tail;
        Ok(s)
    }

    /// True when every byte has been read. Nothing may follow the last field.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Appends a `string`: a uint32 length and the bytes.
pub(crate) fn put_string(buf: &mut Vec<u8>, s: &[u8]) -> Result<(), Refusal> {
    let len = u32::try_from(s.len()).map_err(|_| Refusal::Internal)?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Wire, put_string};
    use sw_text::Refusal;

    #[test]
    fn strings_round_trip_and_stop_at_the_end() {
        let mut buf = Vec::new();
        assert_eq!(put_string(&mut buf, b"abc"), Ok(()));
        assert_eq!(put_string(&mut buf, b""), Ok(()));
        buf.push(7);
        let mut w = Wire::new(&buf);
        assert_eq!(w.string(), Ok(&b"abc"[..]));
        assert_eq!(w.string(), Ok(&b""[..]));
        assert_eq!(w.u8(), Ok(7));
        assert!(w.is_empty());
        assert_eq!(w.u8(), Err(Refusal::BadSignature));
        assert_eq!(w.u32(), Err(Refusal::BadSignature));
    }

    #[test]
    fn a_length_past_the_end_is_refused() {
        for data in [
            &[0u8, 0, 0, 4, 1, 2, 3][..],
            &[0xff, 0xff, 0xff, 0xff][..],
            &[0, 0, 0][..],
        ] {
            assert_eq!(
                Wire::new(data).string(),
                Err(Refusal::BadSignature),
                "{data:?}"
            );
        }
    }
}
