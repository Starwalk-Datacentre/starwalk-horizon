//! Frames (contract C5 4, and C10 3 for the local sockets).
//!
//! ```text
//! byte    type
//! byte    part count
//! uint32  part length, once for each part    (big endian, each at least 1)
//! bytes   the parts, one after another
//! ```
//!
//! The reader reads the two start bytes, then the lengths, and checks all of this before it reads
//! any body: the type is known, the sender may send it, the part count is in the range for the
//! type, every length is at least 1, and the lengths add up to no more than the limit. Nothing is
//! allocated for a frame that fails. Time limits belong to the caller, which sets them on the
//! socket.
//!
//! The tables are [`from_node`] and [`from_horizon`] for the agent protocol, [`AGENT_DOOR`],
//! [`ROOT_DOOR`] and [`answers`] for the helper's sockets, [`v2`] for the same in version 2, [`ISSUER_DOOR`] for the
//! issuer's, and [`window`] for StarWalk's window.

pub mod fuzz;
mod local;
mod stream;
pub mod v2;
pub mod window;
mod wire;

use std::fmt;
use std::io::{self, Read};

pub use local::{
    AGENT_DOOR, ANSWER_ANY, ERROR_TYPE, ISSUER_DOOR, LOOKUP_ANSWER, LOOKUP_DOOR, OK_TYPE,
    ROOT_DOOR, answers, issuer_answers,
};
pub use stream::{Deadline, Decoder, Timed, ask, ask_issuer, ask_lookup, ask_v2};
pub use wire::{Kind, from_horizon, from_node};

/// The most parts in any frame of the local sockets (C10 3.1). The agent protocol has fewer.
pub const MAX_PARTS: usize = 32;

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Not the form of a frame, an unknown type, a count out of range, an empty part, or bytes
    /// missing or left over.
    BadFormat,
    /// The parts add up to more than the limit of the type.
    TooLarge,
    /// A verb of the other door of the helper (C10 3.2).
    WrongDoor,
}

impl Reject {
    /// The fixed code word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Reject::BadFormat => "bad_format",
            Reject::TooLarge => "too_large",
            Reject::WrongDoor => "wrong_door",
        }
    }
}

impl std::error::Error for Reject {}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What one type of frame may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    /// The type byte.
    pub ftype: u8,
    /// The fewest parts.
    pub min_parts: usize,
    /// The most parts.
    pub max_parts: usize,
    /// The most bytes in all the parts together.
    pub max_total: usize,
}

impl Spec {
    /// A type with between `min_parts` and `max_parts` parts, at most `max_total` bytes together.
    #[must_use]
    pub const fn new(ftype: u8, min_parts: usize, max_parts: usize, max_total: usize) -> Spec {
        Spec {
            ftype,
            min_parts,
            max_parts,
            max_total,
        }
    }
}

/// The types that one side of one socket accepts.
#[derive(Clone, Copy, Debug)]
pub struct Table {
    /// The types.
    pub specs: &'static [Spec],
    /// Types of the other door of the helper, refused as [`Reject::WrongDoor`].
    pub other_door: &'static [u8],
}

impl Table {
    /// The spec of a type byte.
    #[must_use]
    pub fn spec(&self, ftype: u8) -> Option<&Spec> {
        self.specs.iter().find(|s| s.ftype == ftype)
    }

    fn find(&self, ftype: u8) -> Result<Spec, Reject> {
        match self.spec(ftype) {
            Some(spec) => Ok(*spec),
            None if self.other_door.contains(&ftype) => Err(Reject::WrongDoor),
            None => Err(Reject::BadFormat),
        }
    }
}

/// A frame that passed the checks: its type and its parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The type byte.
    pub ftype: u8,
    /// The parts, in order.
    pub parts: Vec<Vec<u8>>,
}

impl Frame {
    /// A frame of a type with parts. Whether a reader accepts it is its table's to say.
    #[must_use]
    pub fn new(ftype: u8, parts: Vec<Vec<u8>>) -> Frame {
        Frame { ftype, parts }
    }

    /// The bytes on the wire.
    ///
    /// # Errors
    /// `bad_format` for an empty part or more than 32 parts, and `too_large` for a part longer
    /// than a length can say.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Reject> {
        let parts: Vec<&[u8]> = self.parts.iter().map(Vec::as_slice).collect();
        pack(self.ftype, &parts)
    }
}

/// The bytes of a frame of this type with these parts.
///
/// # Errors
/// As [`Frame::to_bytes`].
pub fn pack(ftype: u8, parts: &[&[u8]]) -> Result<Vec<u8>, Reject> {
    if parts.len() > MAX_PARTS || parts.iter().any(|p| p.is_empty()) {
        return Err(Reject::BadFormat);
    }
    let count = u8::try_from(parts.len()).map_err(|_| Reject::BadFormat)?;
    // The size is asked for once: a buffer that grew would leave copies of its parts behind, and a
    // part may be a key.
    let size = parts
        .iter()
        .try_fold(2 + 4 * parts.len(), |sum, p| sum.checked_add(p.len()))
        .ok_or(Reject::TooLarge)?;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&[ftype, count]);
    for part in parts {
        let len = u32::try_from(part.len()).map_err(|_| Reject::TooLarge)?;
        out.extend_from_slice(&len.to_be_bytes());
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// What the header of a frame says, once it has passed the checks.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Header {
    ftype: u8,
    lengths: Vec<usize>,
}

/// Checks the two start bytes. Returns the spec and the count of lengths to read.
fn check_start(table: &Table, start: [u8; 2]) -> Result<(Spec, usize), Reject> {
    let [ftype, count] = start;
    let spec = table.find(ftype)?;
    let count = usize::from(count);
    if count < spec.min_parts || count > spec.max_parts {
        return Err(Reject::BadFormat);
    }
    Ok((spec, count))
}

/// Checks the lengths against the spec.
fn check_lengths(spec: &Spec, ftype: u8, raw: &[u8]) -> Result<Header, Reject> {
    let mut lengths = Vec::with_capacity(spec.max_parts.min(MAX_PARTS));
    let mut total = 0usize;
    for four in raw.as_chunks::<4>().0 {
        let len = usize::try_from(u32::from_be_bytes(*four)).map_err(|_| Reject::TooLarge)?;
        if len == 0 {
            return Err(Reject::BadFormat);
        }
        total = total.saturating_add(len);
        lengths.push(len);
    }
    if total > spec.max_total {
        return Err(Reject::TooLarge);
    }
    Ok(Header { ftype, lengths })
}

/// Reads exactly one frame from bytes that hold nothing else: a short body or a trailing byte is
/// refused.
///
/// # Errors
/// The checks of the header, and `bad_format` for bytes that are too few or too many.
pub fn parse(bytes: &[u8], table: &Table) -> Result<Frame, Reject> {
    let (start, rest) = bytes.split_first_chunk::<2>().ok_or(Reject::BadFormat)?;
    let (spec, count) = check_start(table, *start)?;
    let raw = rest
        .get(..count.saturating_mul(4))
        .ok_or(Reject::BadFormat)?;
    let header = check_lengths(&spec, spec.ftype, raw)?;
    let mut body = rest.get(raw.len()..).ok_or(Reject::BadFormat)?;
    let mut parts = Vec::with_capacity(header.lengths.len());
    for len in header.lengths {
        let (part, tail) = body.split_at_checked(len).ok_or(Reject::BadFormat)?;
        parts.push(part.to_vec());
        body = tail;
    }
    if !body.is_empty() {
        return Err(Reject::BadFormat);
    }
    Ok(Frame {
        ftype: header.ftype,
        parts,
    })
}

/// Why a frame could not be read from a stream.
#[derive(Debug)]
pub enum ReadError {
    /// The stream ended cleanly before a new frame.
    Closed,
    /// The frame was refused. The connection is of no more use.
    Refused(Reject),
    /// The stream failed, or ended in the middle of a frame.
    Io(io::Error),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Closed => f.write_str("closed"),
            ReadError::Refused(why) => write!(f, "{why}"),
            ReadError::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> ReadError {
        ReadError::Io(error)
    }
}

/// A frame whose header has been read and checked, and whose body has not. The caller can set the
/// time limit of the body before it reads it.
#[derive(Debug)]
pub struct Pending {
    header: Header,
}

impl Pending {
    /// The type byte.
    #[must_use]
    pub fn ftype(&self) -> u8 {
        self.header.ftype
    }

    /// The bytes that the body has.
    #[must_use]
    pub fn body_len(&self) -> usize {
        self.header.lengths.iter().sum()
    }

    /// Reads the body.
    ///
    /// # Errors
    /// [`ReadError::Io`] if the stream fails or ends early.
    pub fn read_body(self, stream: &mut impl Read) -> Result<Frame, ReadError> {
        let mut parts = Vec::with_capacity(self.header.lengths.len());
        for len in self.header.lengths {
            let mut part = vec![0u8; len];
            stream.read_exact(&mut part)?;
            parts.push(part);
        }
        Ok(Frame {
            ftype: self.header.ftype,
            parts,
        })
    }
}

/// Reads the header of the next frame and checks it.
///
/// # Errors
/// [`ReadError::Closed`] when the stream ends before a frame starts.
pub fn read_header(stream: &mut impl Read, table: &Table) -> Result<Pending, ReadError> {
    let mut start = [0u8; 2];
    let mut got = 0;
    while got < start.len() {
        let Some(space) = start.get_mut(got..) else {
            break;
        };
        match stream.read(space) {
            Ok(0) if got == 0 => return Err(ReadError::Closed),
            Ok(0) => return Err(ReadError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => got += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(ReadError::Io(error)),
        }
    }
    let (spec, count) = check_start(table, start).map_err(ReadError::Refused)?;
    let mut raw = vec![0u8; count.saturating_mul(4)];
    stream.read_exact(&mut raw)?;
    let header = check_lengths(&spec, spec.ftype, &raw).map_err(ReadError::Refused)?;
    Ok(Pending { header })
}

/// Reads the next frame.
///
/// # Errors
/// As [`read_header`] and [`Pending::read_body`].
pub fn read_frame(stream: &mut impl Read, table: &Table) -> Result<Frame, ReadError> {
    read_header(stream, table)?.read_body(stream)
}

#[cfg(test)]
mod tests {
    use super::{Frame, ReadError, Reject, Spec, Table, pack, parse, read_frame};

    const TABLE: Table = Table {
        specs: &[Spec::new(0x01, 1, 2, 10), Spec::new(0x04, 0, 0, 0)],
        other_door: &[0x11],
    };

    #[test]
    fn a_frame_round_trips() {
        let frame = Frame::new(0x01, vec![b"abc".to_vec(), b"de".to_vec()]);
        let bytes = frame.to_bytes().expect("packed");
        assert_eq!(
            bytes,
            [1, 2, 0, 0, 0, 3, 0, 0, 0, 2, b'a', b'b', b'c', b'd', b'e']
        );
        assert_eq!(parse(&bytes, &TABLE), Ok(frame.clone()));
        let mut stream = std::io::Cursor::new([bytes.clone(), bytes].concat());
        assert_eq!(read_frame(&mut stream, &TABLE).expect("one"), frame);
        assert_eq!(read_frame(&mut stream, &TABLE).expect("two"), frame);
        assert!(matches!(
            read_frame(&mut stream, &TABLE),
            Err(ReadError::Closed)
        ));
    }

    #[test]
    fn each_check_has_its_code() {
        let cases: [(&[u8], Reject); 9] = [
            (&[0x01], Reject::BadFormat),
            (&[0x02, 1, 0, 0, 0, 1, 0], Reject::BadFormat),
            (&[0x11, 1, 0, 0, 0, 1, 0], Reject::WrongDoor),
            (&[0x01, 0], Reject::BadFormat),
            (&[0x01, 3], Reject::BadFormat),
            (&[0x01, 1, 0, 0, 0, 0], Reject::BadFormat),
            (&[0x01, 1, 0, 0, 0, 11], Reject::TooLarge),
            (&[0x01, 1, 0, 0, 0, 2, b'a'], Reject::BadFormat),
            (&[0x01, 1, 0, 0, 0, 1, b'a', b'b'], Reject::BadFormat),
        ];
        for (bytes, want) in cases {
            assert_eq!(parse(bytes, &TABLE), Err(want), "{bytes:?}");
        }
        assert_eq!(parse(&[0x04, 0], &TABLE), Ok(Frame::new(0x04, Vec::new())));
        assert_eq!(pack(1, &[b""]), Err(Reject::BadFormat));
    }

    /// A header that asks for more than the limit is refused before any body is read, so a huge
    /// length cannot make the reader allocate.
    #[test]
    fn a_huge_length_is_refused_before_the_body() {
        let bytes = [0x01, 1, 0xff, 0xff, 0xff, 0xff];
        let mut stream = std::io::Cursor::new(bytes);
        assert!(matches!(
            read_frame(&mut stream, &TABLE),
            Err(ReadError::Refused(Reject::TooLarge))
        ));
    }
}
