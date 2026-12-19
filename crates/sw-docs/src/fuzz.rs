//! The entry points of the fuzz targets of this crate, and of the ordinary tests that share them.
//!
//! Not part of the documents. Each entry runs arbitrary bytes through one reader and checks what
//! must always hold:
//!
//! * the reader returns only `too_large`, `bad_format` or `bad_version`, and `too_large` for
//!   anything over the size limit of the format;
//! * whatever the reader accepts, the writer gives back byte for byte;
//! * reading the written bytes gives the same value.
//!
//! Each document is tried twice: with the bytes as they are, and with the bytes after the first
//! two lines of the format, so that the fuzzer reaches the rules behind the header.

use sw_text::Refusal;

use crate::hcall::{self, Direction, Hcall, Verb};
use crate::icall::{self, Icall, Op};
use crate::intent::{self, Intent};
use crate::internal::{self, IssuerState, NodeKey, NodeRecord, NodeSerials};
use crate::nodestate::{self, NodeState};
use crate::owner::{self, OwnerFile};
use crate::policy::{self, Policy};

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The reader returned a code that it never returns, or the wrong one for the size.
    Code,
    /// The writer refused a value that the reader had accepted.
    WriteFailed,
    /// The writer's bytes differ from the bytes that were read.
    WriteDiffers,
    /// The reader refused the writer's bytes, or gave another value for them.
    ReparseDiffers,
    /// A rule that must hold for every value that was read did not hold.
    Rule,
}

/// Reads `data`, and checks the invariants for the reader and the writer of one document.
pub(crate) fn check<T: PartialEq>(
    data: &[u8],
    max_bytes: usize,
    parse: impl Fn(&[u8]) -> Result<T, Refusal>,
    write: impl Fn(&T) -> Result<Vec<u8>, Refusal>,
) -> Result<(), Fault> {
    let value = match parse(data) {
        Ok(value) => value,
        Err(Refusal::TooLarge) => return Ok(()),
        Err(Refusal::BadFormat | Refusal::BadVersion) if data.len() <= max_bytes => {
            return Ok(());
        }
        Err(_) => return Err(Fault::Code),
    };
    let written = write(&value).map_err(|_| Fault::WriteFailed)?;
    if written != data {
        return Err(Fault::WriteDiffers);
    }
    match parse(&written) {
        Ok(again) if again == value => Ok(()),
        _ => Err(Fault::ReparseDiffers),
    }
}

/// Runs `check` on `data` as it is, and on `data` after `header`.
pub(crate) fn both<T: PartialEq>(
    data: &[u8],
    header: &str,
    max_bytes: usize,
    parse: impl Fn(&[u8]) -> Result<T, Refusal>,
    write: impl Fn(&T) -> Result<Vec<u8>, Refusal>,
) -> Result<(), Fault> {
    check(data, max_bytes, &parse, &write)?;
    let mut prefixed = header.as_bytes().to_vec();
    prefixed.extend_from_slice(data);
    check(&prefixed, max_bytes, &parse, &write)
}

/// The fuzz target `intent_parse`: arbitrary bytes into the intent parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn intent_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-intent\nversion = 1\n",
        intent::SCHEMA.max_bytes,
        Intent::parse,
        Intent::to_bytes,
    )
}

/// The fuzz target `policy_parse`: arbitrary bytes into the policy parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn policy_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-policy\nversion = 1\n",
        policy::SCHEMA.max_bytes,
        Policy::parse,
        Policy::to_bytes,
    )
}

/// The fuzz target `owner_parse`: arbitrary bytes into the owner file parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn owner_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-owner\nversion = 1\n",
        owner::SCHEMA.max_bytes,
        OwnerFile::parse,
        OwnerFile::to_bytes,
    )
}

/// The fuzz target `hcall_parse`: arbitrary bytes into the helper call parser, then the rules of
/// every verb.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn hcall_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-hcall\nversion = 1\n",
        hcall::SCHEMA.max_bytes,
        Hcall::parse,
        Hcall::to_bytes,
    )?;
    // Each verb, in each direction, says yes or `bad_format`, and nothing else.
    for text in [
        data.to_vec(),
        [b"format = starwalk-hcall\nversion = 1\n", data].concat(),
    ] {
        if let Ok(call) = Hcall::parse(&text) {
            for verb in Verb::ALL {
                for direction in [Direction::Request, Direction::Answer] {
                    match call.check(verb, direction) {
                        Ok(()) | Err(Refusal::BadFormat) => {}
                        Err(_) => return Err(Fault::Rule),
                    }
                }
            }
        }
    }
    Ok(())
}

/// The fuzz target `icall_parse`: arbitrary bytes into the issuer call parser, then the rules of
/// every operation.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn icall_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-icall\nversion = 1\n",
        icall::SCHEMA.max_bytes,
        Icall::parse,
        Icall::to_bytes,
    )?;
    for text in [
        data.to_vec(),
        [b"format = starwalk-icall\nversion = 1\n", data].concat(),
    ] {
        if let Ok(call) = Icall::parse(&text) {
            for op in Op::ALL {
                for direction in [icall::Direction::Request, icall::Direction::Answer] {
                    match call.check(op, direction) {
                        Ok(()) | Err(Refusal::BadFormat) => {}
                        Err(_) => return Err(Fault::Rule),
                    }
                }
            }
        }
    }
    Ok(())
}

/// The fuzz target `nodestate_parse`: arbitrary bytes into the state parser and its rules.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn nodestate_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-nodestate\nversion = 1\n",
        nodestate::SCHEMA.max_bytes,
        NodeState::parse,
        NodeState::to_bytes,
    )
}

/// The fuzz target `internal_docs`: arbitrary bytes into the parsers of `starwalk-nodekey`,
/// `starwalk-noderecord`, `starwalk-issuerstate` and `starwalk-nodeserials`.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn internal_docs(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-nodekey\nversion = 1\n",
        internal::NODEKEY_SCHEMA.max_bytes,
        NodeKey::parse,
        |key: &NodeKey| key.to_bytes().map(|secret| secret.expose().to_vec()),
    )?;
    both(
        data,
        "format = starwalk-noderecord\nversion = 1\n",
        internal::NODERECORD_SCHEMA.max_bytes,
        NodeRecord::parse,
        NodeRecord::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-issuerstate\nversion = 1\n",
        internal::ISSUERSTATE_SCHEMA.max_bytes,
        IssuerState::parse,
        IssuerState::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-nodeserials\nversion = 1\n",
        internal::NODESERIALS_SCHEMA.max_bytes,
        NodeSerials::parse,
        NodeSerials::to_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::intent_parse;

    #[test]
    fn a_few_intents_hold_the_invariants() {
        let remove = "id = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nnode = app-1\napp = shop\nenvironment = production\ngeneration = 42\ncreated = 1797603410\nexpires = 1797607010\nproposer = admin-dev\naction = remove\nreason = Retire the shop\n";
        let inputs = [
            String::new(),
            "format = starwalk-intent\n".to_owned(),
            format!("format = starwalk-intent\nversion = 1\n{remove}"),
            format!("format = starwalk-intent\nversion = 2\n{remove}"),
            format!(
                "format = starwalk-intent\nversion = 1\n{}",
                remove.replace("remove", "deploy")
            ),
            remove.to_owned(),
            "\u{0}\u{1}\u{ff}".to_owned(),
        ];
        for input in &inputs {
            assert_eq!(intent_parse(input.as_bytes()), Ok(()), "{input:?}");
        }
    }
}
