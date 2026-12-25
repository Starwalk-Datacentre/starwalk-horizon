//! The frame of C5 section 4, and the local frames of C10 section 3: a type byte, a count byte,
//! one `uint32` length for each part, then the parts. The reader checks the whole header before
//! it reads any body, and in this order: the type, the sender or the door, the number of parts,
//! that the header is all there, that no part is empty, the limit, and that the bytes that follow
//! are exactly the parts.

use crate::text::{Code, Refuse};
use crate::wire::Reader;

/// Who may send a frame (C5 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// The node.
    Node,
    /// Horizon.
    Horizon,
    /// Either of them.
    Either,
}

/// One row of the table of C5 4.
#[derive(Debug, Clone, Copy)]
pub struct WireType {
    /// The type byte.
    pub code: u8,
    /// The name.
    pub name: &'static str,
    /// Who sends it.
    pub from: Sender,
    /// The fewest and the most parts.
    pub parts: (u8, u8),
    /// The limit for all parts together.
    pub limit: usize,
}

const fn wire(
    code: u8,
    name: &'static str,
    from: Sender,
    parts: (u8, u8),
    limit: usize,
) -> WireType {
    WireType {
        code,
        name,
        from,
        parts,
        limit,
    }
}

/// The table of C5 4 in version 1 of the protocol.
pub static WIRE: [WireType; 14] = [
    wire(0x01, "HELLO", Sender::Node, (1, 1), 4096),
    wire(0x02, "WELCOME", Sender::Horizon, (1, 1), 4096),
    wire(0x03, "BYE", Sender::Either, (1, 1), 1024),
    wire(0x04, "PING", Sender::Either, (0, 0), 0),
    wire(0x05, "PONG", Sender::Either, (0, 0), 0),
    wire(0x10, "WORK", Sender::Horizon, (3, 10), 262_144),
    wire(0x11, "READ", Sender::Horizon, (1, 1), 4096),
    wire(0x12, "WORKACK", Sender::Node, (1, 1), 1024),
    wire(0x20, "REPORT", Sender::Node, (2, 2), 524_288),
    wire(0x21, "RECEIPT", Sender::Node, (2, 2), 20480),
    wire(0x22, "STORED", Sender::Horizon, (1, 1), 1024),
    wire(0x23, "LOGS", Sender::Node, (3, 3), 278_528),
    wire(0x30, "RENEW", Sender::Node, (2, 2), 8192),
    wire(0x31, "CERT", Sender::Horizon, (1, 1), 8192),
];

/// The table of C5 4 as it is today, for version 2 of the protocol. [`WIRE`] is what 0.1.0 has.
pub static WIRE_2: [WireType; 16] = [
    wire(0x01, "HELLO", Sender::Node, (1, 1), 4096),
    wire(0x02, "WELCOME", Sender::Horizon, (1, 1), 4096),
    wire(0x03, "BYE", Sender::Either, (1, 1), 1024),
    wire(0x04, "PING", Sender::Either, (0, 0), 0),
    wire(0x05, "PONG", Sender::Either, (0, 0), 0),
    wire(0x10, "WORK", Sender::Horizon, (3, 12), 786_432),
    wire(0x11, "READ", Sender::Horizon, (1, 1), 4096),
    wire(0x12, "WORKACK", Sender::Node, (1, 1), 1024),
    wire(0x13, "CLICK", Sender::Horizon, (1, 1), 512),
    wire(0x20, "REPORT", Sender::Node, (2, 2), 1_114_112),
    wire(0x21, "RECEIPT", Sender::Node, (2, 2), 73_728),
    wire(0x22, "STORED", Sender::Horizon, (1, 1), 1024),
    wire(0x23, "LOGS", Sender::Node, (3, 3), 278_528),
    wire(0x24, "FACTS", Sender::Node, (2, 2), 278_528),
    wire(0x30, "RENEW", Sender::Node, (2, 2), 8192),
    wire(0x31, "CERT", Sender::Horizon, (1, 1), 8192),
];

/// One row of a table of local frames (C10 4.2, 8).
#[derive(Debug, Clone, Copy)]
pub struct LocalType {
    /// The type byte.
    pub code: u8,
    /// The verb, or `OK` and `ERROR`.
    pub name: &'static str,
    /// The fewest and the most parts.
    pub parts: (u8, u8),
    /// The limit for all parts together.
    pub limit: usize,
}

const fn local(code: u8, name: &'static str, parts: (u8, u8), limit: usize) -> LocalType {
    LocalType {
        code,
        name,
        parts,
        limit,
    }
}

/// The agent door of the helper: the verbs 0x01 to 0x05.
pub static AGENT_DOOR: [LocalType; 5] = [
    local(0x01, "decide", (3, 10), 262_144),
    local(0x02, "find", (1, 1), 2048),
    local(0x03, "receipts", (1, 1), 2048),
    local(0x04, "report", (1, 1), 2048),
    local(0x05, "logs", (1, 1), 2048),
];

/// The root door of the helper: the verbs 0x11 to 0x15.
pub static ROOT_DOOR: [LocalType; 5] = [
    local(0x11, "enrol-begin", (1, 1), 2048),
    local(0x12, "enrol-finish", (5, 6), 98_304),
    local(0x13, "install-bundle", (3, 5), 81_920),
    local(0x14, "reload", (1, 1), 2048),
    local(0x15, "key", (1, 1), 2048),
];

/// The answers of the helper and of the issuer: `OK` and `ERROR`.
pub static ANSWER: [LocalType; 2] = [
    local(0x80, "OK", (1, 32), 528_384),
    local(0x81, "ERROR", (1, 1), 1024),
];

/// The agent's verbs in version 2 (C10 4.2 and 4.5).
pub static AGENT_DOOR_2: [LocalType; 8] = [
    local(0x01, "decide", (3, 12), 786_432),
    local(0x02, "find", (1, 1), 4096),
    local(0x03, "receipts", (1, 1), 4096),
    local(0x04, "report", (1, 1), 4096),
    local(0x05, "logs", (1, 1), 4096),
    local(0x06, "click", (2, 2), 4096),
    local(0x07, "facts", (2, 2), 8192),
    local(0x08, "look", (1, 1), 4096),
];

/// Root's verbs in version 2.
pub static ROOT_DOOR_2: [LocalType; 9] = [
    local(0x11, "enrol-begin", (1, 1), 4096),
    local(0x12, "enrol-finish", (5, 6), 163_840),
    local(0x13, "install-bundle", (3, 5), 147_456),
    local(0x14, "reload", (1, 1), 4096),
    local(0x15, "key", (1, 1), 4096),
    local(0x16, "apps", (1, 1), 4096),
    local(0x17, "act", (1, 1), 4096),
    local(0x18, "export", (1, 1), 4096),
    local(0x19, "rules", (1, 1), 4096),
];

/// The answers in version 2, with the largest of their limits, which is that of a report.
pub static ANSWER_2: [LocalType; 2] = [
    local(0x80, "OK", (1, 32), 1_118_208),
    local(0x81, "ERROR", (1, 1), 1024),
];

/// The requests to the issuer (C10 8).
pub static ISSUER: [LocalType; 6] = [
    local(0x01, "init", (1, 1), 2048),
    local(0x02, "issue-person", (1, 1), 2048),
    local(0x03, "issue-node", (1, 1), 2048),
    local(0x04, "revoke", (1, 1), 2048),
    local(0x05, "server-certs", (1, 1), 2048),
    local(0x06, "export-keys", (1, 1), 2048),
];

/// A frame: the type byte and the parts.
pub type Frame = (u8, Vec<Vec<u8>>);

/// Writes a frame. `None` if there are more than 255 parts or a part does not fit a `uint32`.
#[must_use]
pub fn pack(ftype: u8, parts: &[&[u8]]) -> Option<Vec<u8>> {
    let mut out = vec![ftype, u8::try_from(parts.len()).ok()?];
    for part in parts {
        out.extend_from_slice(&u32::try_from(part.len()).ok()?.to_be_bytes());
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    Some(out)
}

/// Reads the header and then the parts, once the type has been looked up: `parts` and `limit`
/// are the rules of that type.
fn read_parts(
    r: &mut Reader<'_>,
    count: u8,
    parts: (u8, u8),
    limit: usize,
) -> Result<Vec<Vec<u8>>, Refuse> {
    if !(parts.0..=parts.1).contains(&count) {
        return Err(Refuse::bad("the number of parts is wrong for the type"));
    }
    let mut lengths = Vec::new();
    for _ in 0..count {
        let n = r
            .u32()
            .ok_or(Refuse::bad("the header ends before the lengths do"))?;
        lengths.push(usize::try_from(n).map_err(|_| Refuse::large("a length too big"))?);
    }
    if lengths.contains(&0) {
        return Err(Refuse::bad("a part of length zero"));
    }
    let total = lengths
        .iter()
        .try_fold(0usize, |sum, n| sum.checked_add(*n))
        .ok_or(Refuse::large("the lengths add up to too much"))?;
    if total > limit {
        return Err(Refuse::large("the parts are over the limit of the type"));
    }
    if r.left() != total {
        return Err(Refuse::bad("the bytes after the header are not the parts"));
    }
    let mut out = Vec::new();
    for n in lengths {
        out.push(
            r.take(n)
                .ok_or(Refuse::bad("a part runs past the end"))?
                .to_vec(),
        );
    }
    Ok(out)
}

/// Reads a frame of C5 4 in version 1 of the protocol, sent by `sender` (`Node` or `Horizon`).
///
/// # Errors
///
/// `bad_format`, or `too_large` for a total over the limit of the type.
pub fn unpack_wire(data: &[u8], sender: Sender) -> Result<Frame, Refuse> {
    unpack_from(data, &WIRE, sender)
}

/// The same in version 2.
///
/// # Errors
///
/// As [`unpack_wire`].
pub fn unpack_wire_2(data: &[u8], sender: Sender) -> Result<Frame, Refuse> {
    unpack_from(data, &WIRE_2, sender)
}

fn unpack_from(data: &[u8], table: &[WireType], sender: Sender) -> Result<Frame, Refuse> {
    let mut r = Reader::new(data);
    let (Some(ftype), Some(count)) = (r.u8(), r.u8()) else {
        return Err(Refuse::bad("less than two bytes"));
    };
    let row = table
        .iter()
        .find(|t| t.code == ftype)
        .ok_or(Refuse::bad("a type that does not exist"))?;
    if row.from != Sender::Either && row.from != sender {
        return Err(Refuse::bad("a type that this side does not send"));
    }
    Ok((ftype, read_parts(&mut r, count, row.parts, row.limit)?))
}

/// Reads a local frame of C10 3.2 against `table`. A type that belongs to `other_door` is
/// `wrong_door`, and any other type that is not in `table` is `bad_format`.
///
/// # Errors
///
/// `bad_format`, `wrong_door` or `too_large`.
pub fn unpack_local(
    data: &[u8],
    table: &[LocalType],
    other_door: Option<&[LocalType]>,
) -> Result<Frame, Refuse> {
    let mut r = Reader::new(data);
    let (Some(ftype), Some(count)) = (r.u8(), r.u8()) else {
        return Err(Refuse::bad("less than two bytes"));
    };
    let Some(row) = table.iter().find(|t| t.code == ftype) else {
        return Err(
            if other_door.is_some_and(|o| o.iter().any(|t| t.code == ftype)) {
                Refuse::new(Code::WrongDoor, "a verb of the other door")
            } else {
                Refuse::bad("a type that does not exist")
            },
        );
    };
    Ok((ftype, read_parts(&mut r, count, row.parts, row.limit)?))
}

/// Writes a frame that has been read, for the check that it comes back byte for byte.
#[must_use]
pub fn repack(frame: &Frame) -> Option<Vec<u8>> {
    let parts: Vec<&[u8]> = frame.1.iter().map(Vec::as_slice).collect();
    pack(frame.0, &parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(r: Result<Frame, Refuse>) -> Code {
        r.unwrap_err().code
    }

    #[test]
    fn a_hello_frame_has_the_layout_of_c5() {
        let frame = pack(0x01, &[b"doc"]).unwrap();
        assert_eq!(frame, [1, 1, 0, 0, 0, 3, b'd', b'o', b'c']);
        assert_eq!(
            unpack_wire(&frame, Sender::Node).unwrap(),
            (1, vec![b"doc".to_vec()])
        );
        assert_eq!(
            repack(&unpack_wire(&frame, Sender::Node).unwrap()).unwrap(),
            frame
        );
    }

    #[test]
    fn the_refusals_of_c5_section_4() {
        let hello = pack(0x01, &[b"doc"]).unwrap();
        // wrong sender, trailing byte, short body, two parts, an empty part, an unknown type
        assert_eq!(code(unpack_wire(&hello, Sender::Horizon)), Code::BadFormat);
        let mut long = hello.clone();
        long.push(b'x');
        assert_eq!(code(unpack_wire(&long, Sender::Node)), Code::BadFormat);
        assert_eq!(
            code(unpack_wire(&hello[..hello.len() - 1], Sender::Node)),
            Code::BadFormat
        );
        let two = pack(0x01, &[b"a", b"b"]).unwrap();
        assert_eq!(code(unpack_wire(&two, Sender::Node)), Code::BadFormat);
        assert_eq!(
            code(unpack_wire(&[1, 1, 0, 0, 0, 0], Sender::Node)),
            Code::BadFormat
        );
        assert_eq!(code(unpack_wire(&[9, 0], Sender::Node)), Code::BadFormat);
        assert_eq!(code(unpack_wire(&[1], Sender::Node)), Code::BadFormat);
        assert_eq!(code(unpack_wire(&[], Sender::Node)), Code::BadFormat);
        // the limit: 4096 is fine for a HELLO, 4097 is too large, and the body need not be there
        let at_limit = pack(0x01, &[&[b'x'; 4096]]).unwrap();
        assert!(unpack_wire(&at_limit, Sender::Node).is_ok());
        let over = pack(0x01, &[&[b'x'; 4097]]).unwrap();
        assert_eq!(code(unpack_wire(&over, Sender::Node)), Code::TooLarge);
        assert_eq!(code(unpack_wire(&over[..6], Sender::Node)), Code::TooLarge);
        // PING has no parts
        assert!(unpack_wire(&[4, 0], Sender::Node).is_ok());
        assert_eq!(
            code(unpack_wire(&[4, 1, 0, 0, 0, 1, 0], Sender::Node)),
            Code::BadFormat
        );
        // a header that is not all there
        assert_eq!(
            code(unpack_wire(&[0x10, 3, 0, 0, 0, 1], Sender::Horizon)),
            Code::BadFormat
        );
    }

    #[test]
    fn a_click_is_a_frame_of_version_2_only() {
        let click = pack(0x13, &[b"doc"]).unwrap();
        assert!(unpack_wire_2(&click, Sender::Horizon).is_ok());
        assert_eq!(code(unpack_wire_2(&click, Sender::Node)), Code::BadFormat);
        assert_eq!(code(unpack_wire(&click, Sender::Horizon)), Code::BadFormat);
        // more work fits in a frame of version 2
        let work = pack(0x10, &[&[b'x'; 262_144], b"y", b"z"]).unwrap();
        assert_eq!(code(unpack_wire(&work, Sender::Horizon)), Code::TooLarge);
        assert!(unpack_wire_2(&work, Sender::Horizon).is_ok());
    }

    #[test]
    fn the_local_tables_know_their_doors() {
        let report = pack(0x04, &[b"doc"]).unwrap();
        assert_eq!(
            unpack_local(&report, &AGENT_DOOR, Some(&ROOT_DOOR))
                .unwrap()
                .0,
            4
        );
        assert_eq!(
            code(unpack_local(&report, &ROOT_DOOR, Some(&AGENT_DOOR))),
            Code::WrongDoor
        );
        assert_eq!(
            code(unpack_local(&report, &ROOT_DOOR, None)),
            Code::BadFormat
        );
        let unknown = pack(0x09, &[b"x"]).unwrap();
        assert_eq!(
            code(unpack_local(&unknown, &AGENT_DOOR, Some(&ROOT_DOOR))),
            Code::BadFormat
        );
        // 32 parts in an answer is the most, 33 is too many
        let parts: Vec<&[u8]> = vec![b"x"; 32];
        assert!(unpack_local(&pack(0x80, &parts).unwrap(), &ANSWER, None).is_ok());
        let parts: Vec<&[u8]> = vec![b"x"; 33];
        assert_eq!(
            code(unpack_local(&pack(0x80, &parts).unwrap(), &ANSWER, None)),
            Code::BadFormat
        );
        // a find call is at most 2048 bytes
        assert!(unpack_local(&pack(0x02, &[&[b'x'; 2048]]).unwrap(), &AGENT_DOOR, None).is_ok());
        assert_eq!(
            code(unpack_local(
                &pack(0x02, &[&[b'x'; 2049]]).unwrap(),
                &AGENT_DOOR,
                None
            )),
            Code::TooLarge
        );
    }

    #[test]
    fn packing_refuses_what_does_not_fit() {
        let many: Vec<&[u8]> = vec![b"x"; 256];
        assert_eq!(pack(1, &many), None);
    }
}
