//! The entry points of the fuzz targets `frame_parse` and `lframe_parse`, and of the tests that
//! share them. Not part of the reader.
//!
//! Each runs arbitrary bytes through every table and checks what must always hold: an accepted
//! frame packs again to the same bytes, its parts are inside the limits of its type, and the
//! stream reader and the whole buffer reader agree.

use std::io::Cursor;

use crate::{
    AGENT_DOOR, ANSWER_ANY, ISSUER_DOOR, LOOKUP_ANSWER, LOOKUP_DOOR, ROOT_DOOR, ReadError, Table,
    answers, from_horizon, from_node, issuer_answers, parse, read_frame, v2, window,
};

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// An accepted frame did not pack to the bytes it came from.
    Repack,
    /// An accepted frame is outside the limits of its type.
    Limits,
    /// The stream reader disagreed with the buffer reader.
    Stream,
}

fn check(data: &[u8], table: &Table) -> Result<(), Fault> {
    let whole = parse(data, table);
    let mut stream = Cursor::new(data);
    match read_frame(&mut stream, table) {
        Ok(first) => {
            let bytes = first.to_bytes().map_err(|_| Fault::Repack)?;
            let used = usize::try_from(stream.position()).map_err(|_| Fault::Stream)?;
            if data.get(..used) != Some(bytes.as_slice()) {
                return Err(Fault::Repack);
            }
            let spec = table.spec(first.ftype).ok_or(Fault::Limits)?;
            let total: usize = first.parts.iter().map(Vec::len).sum();
            if first.parts.len() < spec.min_parts
                || first.parts.len() > spec.max_parts
                || total > spec.max_total
                || first.parts.iter().any(Vec::is_empty)
            {
                return Err(Fault::Limits);
            }
            // The whole buffer is that frame only if the stream used all of it.
            if (used == data.len()) != whole.as_ref().is_ok() {
                return Err(Fault::Stream);
            }
        }
        Err(ReadError::Refused(why)) => {
            if whole != Err(why) {
                return Err(Fault::Stream);
            }
        }
        Err(ReadError::Closed | ReadError::Io(_)) => {
            if whole.is_ok() {
                return Err(Fault::Stream);
            }
        }
    }
    Ok(())
}

/// The fuzz target `frame_parse`: the agent protocol, from each side, in both versions.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn frame_parse(data: &[u8]) -> Result<(), Fault> {
    check(data, &from_node())?;
    check(data, &from_horizon())?;
    check(data, &v2::from_node())?;
    check(data, &v2::from_horizon())
}

/// The fuzz target `lframe_parse`: every table of the local sockets.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn lframe_parse(data: &[u8]) -> Result<(), Fault> {
    for table in [
        AGENT_DOOR,
        ROOT_DOOR,
        ISSUER_DOOR,
        LOOKUP_DOOR,
        LOOKUP_ANSWER,
        ANSWER_ANY,
        v2::AGENT_DOOR,
        v2::ROOT_DOOR,
        v2::ANSWER_ANY,
    ] {
        check(data, &table)?;
    }
    for verb in 0..=0x19u8 {
        for table in [answers(verb), issuer_answers(verb), v2::answers(verb)]
            .into_iter()
            .flatten()
        {
            check(data, &table)?;
        }
    }
    Ok(())
}

/// The fuzz target `window_frames`: what StarWalk's window and `sw` take from each other (C10 3.4).
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn window_frames(data: &[u8]) -> Result<(), Fault> {
    check(data, &window::TO_SW)?;
    check(data, &window::TO_WINDOW)?;
    if let Ok(frame) = parse(data, &window::TO_SW)
        && let Ok(said) = window::FromWindow::read(frame)
        && said.to_bytes().as_deref() != Ok(data)
    {
        return Err(Fault::Repack);
    }
    if let Ok(frame) = parse(data, &window::TO_WINDOW)
        && let Ok(page) = window::Page::read(frame)
        && page.to_bytes().as_deref() != Ok(data)
    {
        return Err(Fault::Repack);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{frame_parse, lframe_parse, window_frames};

    #[test]
    fn a_few_inputs_hold_the_invariants() {
        let inputs: [&[u8]; 7] = [
            b"",
            &[0x01, 1, 0, 0, 0, 2, b'a', b'b'],
            &[0x04, 0, 0x04, 0],
            &[0x80, 1, 0, 0, 0, 1, b'x', 0],
            &[0x12, 6, 0, 0, 0, 1],
            &[0x02, 2, 0, 0, 0, 1, 0, 0, 0, 1, b'1', b'x'],
            &[0xff; 40],
        ];
        for input in inputs {
            assert_eq!(frame_parse(input), Ok(()), "{input:?}");
            assert_eq!(lframe_parse(input), Ok(()), "{input:?}");
            assert_eq!(window_frames(input), Ok(()), "{input:?}");
        }
    }
}
