//! The encrypted parts of a backup (C9 10.2): AES-256-GCM with the header as additional data, each part 65536
//! bytes of body except the last. The nonce is the part's number, from 0, in 11 bytes, and then one byte that is
//! 1 for the last part and 0 otherwise. So a part that is cut off, moved, repeated or left out is a refusal.

use std::io::{self, Read, Write};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroizing;

use crate::{Error, refused};

/// The bytes of body in a part.
pub const PART: usize = 65_536;
/// What a part is longer than its bytes of body.
const TAG: usize = 16;

fn key(bytes: &[u8; 32]) -> Result<LessSafeKey, Error> {
    UnboundKey::new(&AES_256_GCM, bytes)
        .map(LessSafeKey::new)
        .map_err(|_| refused("the cipher could not be set up"))
}

fn nonce(part: u64, last: bool) -> Nonce {
    let mut bytes = [0u8; 12];
    for (slot, byte) in bytes.iter_mut().skip(3).zip(part.to_be_bytes()) {
        *slot = byte;
    }
    if let Some(slot) = bytes.last_mut() {
        *slot = u8::from(last);
    }
    Nonce::assume_unique_for_key(bytes)
}

/// Encrypts what is written to it. Every file has its own key, from its own salt, so that a nonce is never
/// used twice.
pub struct Sealer<W: Write> {
    out: W,
    key: LessSafeKey,
    header: Vec<u8>,
    number: u64,
    /// The part being filled. It never grows past its first room, so no copy of it is left behind.
    part: Zeroizing<Vec<u8>>,
}

impl<W: Write> std::fmt::Debug for Sealer<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealer")
            .field("parts", &self.number)
            .finish_non_exhaustive()
    }
}

impl<W: Write> Sealer<W> {
    /// Writes the header and the empty line, and encrypts what follows.
    ///
    /// # Errors
    /// [`Error`].
    pub fn new(mut out: W, header: &[u8], secret: &[u8; 32]) -> Result<Sealer<W>, Error> {
        out.write_all(header)?;
        out.write_all(b"\n")?;
        Ok(Sealer {
            out,
            key: key(secret)?,
            header: header.to_vec(),
            number: 0,
            part: Zeroizing::new(Vec::with_capacity(PART + TAG)),
        })
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        self.key
            .seal_in_place_append_tag(
                nonce(self.number, last),
                Aad::from(self.header.as_slice()),
                &mut *self.part,
            )
            .map_err(|_| io::Error::other("a part could not be encrypted"))?;
        self.out.write_all(&self.part)?;
        self.part.clear();
        self.number = self.number.saturating_add(1);
        Ok(())
    }

    /// Writes the last part. A file without it is not whole.
    ///
    /// # Errors
    /// As the stream says.
    pub fn finish(mut self) -> io::Result<W> {
        self.seal(true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        // Only now is it known that the part in hand is not the last.
        if self.part.len() == PART {
            self.seal(false)?;
        }
        let taken = data.len().min(PART - self.part.len());
        self.part.extend_from_slice(data.split_at(taken).0);
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        // A part is written whole, when it is full or at the end.
        Ok(())
    }
}

/// Decrypts what a [`Sealer`] wrote, after its header and empty line. Nothing is given before the part it is in
/// has been authenticated.
pub struct Opener<R: Read> {
    input: R,
    key: LessSafeKey,
    header: Vec<u8>,
    number: u64,
    /// The part in hand, decrypted, and how far it has been read.
    plain: Zeroizing<Vec<u8>>,
    at: usize,
    /// The next part as it is in the file, so that the one before it is known to be the last or not.
    ahead: Vec<u8>,
    ended: bool,
}

impl<R: Read> std::fmt::Debug for Opener<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opener")
            .field("parts", &self.number)
            .finish_non_exhaustive()
    }
}

fn chunk(input: &mut dyn Read) -> io::Result<Vec<u8>> {
    let most = u64::try_from(PART + TAG).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(PART + TAG);
    input.take(most).read_to_end(&mut bytes)?;
    Ok(bytes)
}

impl<R: Read> Opener<R> {
    /// # Errors
    /// [`Error`].
    pub fn new(mut input: R, header: &[u8], secret: &[u8; 32]) -> Result<Opener<R>, Error> {
        let ahead = chunk(&mut input)?;
        Ok(Opener {
            input,
            key: key(secret)?,
            header: header.to_vec(),
            number: 0,
            plain: Zeroizing::new(Vec::new()),
            at: 0,
            ahead,
            ended: false,
        })
    }

    fn load(&mut self) -> io::Result<()> {
        let next = chunk(&mut self.input)?;
        let mut part = Zeroizing::new(std::mem::replace(&mut self.ahead, next));
        let last = self.ahead.is_empty();
        let damaged = || io::Error::other(refused("the file is cut off or damaged"));
        if part.len() < TAG {
            return Err(damaged());
        }
        let length = self
            .key
            .open_in_place(
                nonce(self.number, last),
                Aad::from(self.header.as_slice()),
                &mut part,
            )
            .map_err(|_| {
                io::Error::other(refused("the passphrase is wrong, or the file is damaged"))
            })?
            .len();
        part.truncate(length);
        // A writer never ends with an empty part after others.
        if part.is_empty() && self.number > 0 {
            return Err(damaged());
        }
        self.plain = part;
        self.at = 0;
        self.number = self.number.saturating_add(1);
        self.ended = last;
        Ok(())
    }
}

impl<R: Read> Read for Opener<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        while self.at >= self.plain.len() {
            if self.ended {
                return Ok(0);
            }
            self.load()?;
        }
        let rest = self.plain.get(self.at..).unwrap_or_default();
        let taken = rest.len().min(into.len());
        into.split_at_mut(taken)
            .0
            .copy_from_slice(rest.split_at(taken).0);
        self.at += taken;
        Ok(taken)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::{Opener, PART, Sealer, TAG};
    use crate::{Error, read_header};

    const HEADER: &[u8] = b"format = made-up\n";

    fn sealed(body: &[u8], key: &[u8; 32]) -> Vec<u8> {
        let mut sealer = Sealer::new(Vec::new(), HEADER, key).unwrap();
        // In pieces, as a copy writes.
        for piece in body.chunks(1000) {
            sealer.write_all(piece).unwrap();
        }
        sealer.finish().unwrap()
    }

    fn opened(file: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let mut input = file;
        let header = read_header(&mut input)?;
        let mut body = Vec::new();
        Opener::new(input, &header, key)?.read_to_end(&mut body)?;
        Ok(body)
    }

    #[test]
    fn parts_open_only_whole_unchanged_and_with_the_key() {
        let key = [3; 32];
        for size in [1, PART - 1, PART, PART + 1, 3 * PART, 3 * PART + 7] {
            let body: Vec<u8> = (0..size).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let file = sealed(&body, &key);
            let parts = size.div_ceil(PART);
            assert_eq!(file.len(), HEADER.len() + 1 + size + parts * TAG, "{size}");
            assert_eq!(opened(&file, &key).unwrap(), body, "{size}");

            let why = opened(&file, &[4; 32]).unwrap_err().to_string();
            assert!(why.contains("passphrase is wrong"), "{why}");
            assert!(
                opened(file.split_last().unwrap().1, &key).is_err(),
                "{size}"
            );
            let mut longer = file.clone();
            longer.push(0);
            assert!(opened(&longer, &key).is_err(), "{size}");
            let mut changed = file.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(opened(&changed, &key).is_err(), "{size}");
            // The header is authenticated by every part.
            let mut other = file.clone();
            *other.get_mut(9).unwrap() ^= 1;
            assert!(opened(&other, &key).is_err(), "{size}");
        }
        // A whole part cut off the end, and two parts in the other order.
        let body = vec![9; 3 * PART];
        let file = sealed(&body, &key);
        let start = HEADER.len() + 1;
        assert!(opened(file.get(..file.len() - PART - TAG).unwrap(), &key).is_err());
        let mut moved = file.clone();
        let (first, second) = moved
            .get_mut(start..start + 2 * (PART + TAG))
            .unwrap()
            .split_at_mut(PART + TAG);
        first.swap_with_slice(second);
        assert!(opened(&moved, &key).is_err());
        // A part that is there twice.
        let mut twice = file.get(..start + PART + TAG).unwrap().to_vec();
        twice.extend_from_slice(file.get(start..).unwrap());
        assert!(opened(&twice, &key).is_err());
    }
}
