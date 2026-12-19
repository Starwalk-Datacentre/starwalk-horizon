//! The SSH wire pieces that C1 6.3 uses: a big endian `uint32`, and a `string`, which is a
//! `uint32` length and that many bytes. Reading is by a cursor that never runs past the end.

/// A cursor over bytes. Every read says `None` when the bytes are not there.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A cursor at the start of `data`.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Bytes not yet read.
    #[must_use]
    pub fn left(&self) -> usize {
        self.data.len()
    }

    /// Nothing left to read.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.data.is_empty()
    }

    /// The next `n` bytes.
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.data.split_at_checked(n)?;
        self.data = tail;
        Some(head)
    }

    /// One byte.
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    /// A big endian `uint32`.
    pub fn u32(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }

    /// An SSH `string`: a `uint32` length and that many bytes.
    pub fn string(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }
}

/// An SSH `string`.
#[must_use]
pub fn put_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_add(4));
    // a length above 4 GiB cannot be written: nothing here is anywhere near it
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_round_trip() {
        let mut data = put_string(b"abc");
        data.extend_from_slice(&put_string(b""));
        data.push(7);
        let mut r = Reader::new(&data);
        assert_eq!(r.string(), Some(&b"abc"[..]));
        assert_eq!(r.string(), Some(&b""[..]));
        assert_eq!(r.u8(), Some(7));
        assert!(r.is_done());
        assert_eq!(r.u8(), None);
    }

    #[test]
    fn a_length_past_the_end_is_none() {
        let mut data = 5u32.to_be_bytes().to_vec();
        data.extend_from_slice(b"abcd");
        assert_eq!(Reader::new(&data).string(), None);
        assert_eq!(Reader::new(&[0, 0, 0]).u32(), None);
        assert_eq!(Reader::new(&[0xff, 0xff, 0xff, 0xff]).string(), None);
    }
}
