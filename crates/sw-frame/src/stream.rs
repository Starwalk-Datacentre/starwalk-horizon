//! Frames from a stream that is read with a time limit, and one request and answer on a local
//! socket.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::{Frame, ReadError, Reject, Table, answers, check_lengths, check_start, read_frame};

/// Takes bytes as they arrive and gives whole frames, so that half a frame is not lost when a read
/// times out. A header is checked as soon as it is there, before its body.
#[derive(Debug)]
pub struct Decoder {
    table: Table,
    buffer: Vec<u8>,
}

impl Decoder {
    /// A decoder for the frames of one table.
    #[must_use]
    pub fn new(table: Table) -> Decoder {
        Decoder {
            table,
            buffer: Vec::new(),
        }
    }

    /// Adds bytes that were read.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// True while part of a frame is held, so that the caller can give its body a time limit.
    #[must_use]
    pub fn waiting(&self) -> bool {
        !self.buffer.is_empty()
    }

    /// The next whole frame, or `None` until more bytes come.
    ///
    /// # Errors
    /// The frame is refused. The connection is of no more use.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, Reject> {
        let Some((start, rest)) = self.buffer.split_first_chunk::<2>() else {
            return Ok(None);
        };
        let (spec, count) = check_start(&self.table, *start)?;
        let header = count.saturating_mul(4);
        let Some(raw) = rest.get(..header) else {
            return Ok(None);
        };
        let lengths = check_lengths(&spec, spec.ftype, raw)?.lengths;
        let total: usize = lengths.iter().sum();
        let Some(mut body) = rest.get(header..).and_then(|body| body.get(..total)) else {
            return Ok(None);
        };
        let mut parts = Vec::with_capacity(lengths.len());
        for length in lengths {
            let (part, tail) = body.split_at_checked(length).ok_or(Reject::BadFormat)?;
            parts.push(part.to_vec());
            body = tail;
        }
        self.buffer.drain(..2 + header + total);
        Ok(Some(Frame {
            ftype: spec.ftype,
            parts,
        }))
    }
}

/// Sends one request on a socket of the helper and reads its answer: `OK` or `ERROR`.
///
/// # Errors
/// The socket failed, or the request or the answer is no frame of the helper.
pub fn ask(socket: &Path, request: &Frame, within: Duration) -> Result<Frame, ReadError> {
    let table = answers(request.ftype).ok_or(ReadError::Refused(Reject::BadFormat))?;
    let bytes = request.to_bytes().map_err(ReadError::Refused)?;
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(within))?;
    stream.set_write_timeout(Some(within))?;
    stream.write_all(&bytes)?;
    read_frame(&mut stream, &table)
}

#[cfg(test)]
mod tests {
    use super::Decoder;
    use crate::{Frame, Reject, from_horizon};

    /// Frames come out whole however the bytes are cut.
    #[test]
    fn bytes_one_at_a_time() {
        let frames = [
            Frame::new(0x04, Vec::new()),
            Frame::new(0x22, vec![b"abc".to_vec()]),
            Frame::new(0x10, vec![b"h".to_vec(), b"i".to_vec(), b"s".to_vec()]),
        ];
        let bytes: Vec<u8> = frames.iter().flat_map(|f| f.to_bytes().unwrap()).collect();
        let mut decoder = Decoder::new(from_horizon());
        let mut got = Vec::new();
        for byte in bytes {
            decoder.push(&[byte]);
            while let Some(frame) = decoder.next_frame().unwrap() {
                got.push(frame);
            }
        }
        assert_eq!(got, frames);
        assert!(!decoder.waiting());
        // A header that is too long is refused before its body.
        decoder.push(&[0x22, 1, 0, 0, 0x04, 0x01]);
        assert_eq!(decoder.next_frame(), Err(Reject::TooLarge));
    }
}
