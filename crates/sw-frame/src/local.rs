//! The frames of the local sockets (contract C10 3, 4.2, 4.5 and 8).
//!
//! A request's type is its verb, 0x01 to 0x7F. An answer is `OK` or `ERROR`. The part counts
//! include the call document, which is the first part of every request and of every `OK` answer.

use crate::{Spec, Table};

/// The type of an `OK` answer.
pub const OK_TYPE: u8 = 0x80;

/// The type of an `ERROR` answer, whose one part is a `starwalk-error`.
pub const ERROR_TYPE: u8 = 0x81;

/// The most bytes in an `ERROR` answer. C10 4.5 gives no limit for it, and a `starwalk-error`
/// needs far less: see `tests/vectors/README.md`.
const ERROR_MAX: usize = 1024;

pub(crate) const ERROR: Spec = Spec::new(ERROR_TYPE, 1, 1, ERROR_MAX);

/// The agent's verbs: `decide`, `find`, `receipts`, `report` and `logs`.
const AGENT: [Spec; 5] = [
    Spec::new(0x01, 3, 10, 262_144),
    Spec::new(0x02, 1, 1, 2048),
    Spec::new(0x03, 1, 1, 2048),
    Spec::new(0x04, 1, 1, 2048),
    Spec::new(0x05, 1, 1, 2048),
];

/// Root's verbs: `enrol-begin`, `enrol-finish`, `install-bundle`, `reload` and `key`.
const ROOT: [Spec; 5] = [
    Spec::new(0x11, 1, 1, 2048),
    Spec::new(0x12, 5, 6, 98_304),
    Spec::new(0x13, 3, 5, 81_920),
    Spec::new(0x14, 1, 1, 2048),
    Spec::new(0x15, 1, 1, 2048),
];

const AGENT_TYPES: [u8; 5] = [0x01, 0x02, 0x03, 0x04, 0x05];
const ROOT_TYPES: [u8; 5] = [0x11, 0x12, 0x13, 0x14, 0x15];

/// What the helper accepts on `priv.sock`. A root verb there is `wrong_door`.
pub const AGENT_DOOR: Table = Table {
    specs: &AGENT,
    other_door: &ROOT_TYPES,
};

/// What the helper accepts on `root.sock`. An agent verb there is `wrong_door`.
pub const ROOT_DOOR: Table = Table {
    specs: &ROOT,
    other_door: &AGENT_TYPES,
};

/// The issuer's operations: `init` to `export-keys`, each a call alone.
const ISSUER: [Spec; 6] = [
    Spec::new(0x01, 1, 1, 2048),
    Spec::new(0x02, 1, 1, 2048),
    Spec::new(0x03, 1, 1, 2048),
    Spec::new(0x04, 1, 1, 2048),
    Spec::new(0x05, 1, 1, 2048),
    Spec::new(0x06, 1, 1, 2048),
];

/// What the issuer accepts on its sockets. Who may ask for what is its own check (C10 8).
pub const ISSUER_DOOR: Table = Table {
    specs: &ISSUER,
    other_door: &[],
};

/// The one question of the lookup (C10 5.1.1), which is a document of its own and no call.
const LOOKUP: [Spec; 1] = [Spec::new(0x01, 1, 1, 1024)];

/// What the lookup accepts on its socket.
pub const LOOKUP_DOOR: Table = Table {
    specs: &LOOKUP,
    other_door: &[],
};

macro_rules! answer_table {
    ($name:ident, $min:expr, $max:expr, $total:expr) => {
        const $name: [Spec; 2] = [Spec::new(OK_TYPE, $min, $max, $total), ERROR];
    };
}

answer_table!(DECIDE_OK, 1, 3, 24_576);
answer_table!(FIND_OK, 3, 3, 24_576);
answer_table!(RECEIPTS_OK, 1, 31, 327_680);
answer_table!(REPORT_OK, 3, 3, 528_384);
answer_table!(LOGS_OK, 4, 4, 282_624);
answer_table!(ENROL_BEGIN_OK, 3, 3, 8192);
answer_table!(CALL_OK, 1, 1, 8192);
answer_table!(INSTALL_OK, 3, 3, 24_576);
answer_table!(RELOAD_OK, 1, 3, 24_576);
answer_table!(KEY_OK, 2, 2, 8192);
answer_table!(ANY_OK, 1, 32, 528_384);
answer_table!(LOOKUP_OK, 1, 1, 1_048_576);

/// What the lookup answers.
pub const LOOKUP_ANSWER: Table = Table {
    specs: &LOOKUP_OK,
    other_door: &[],
};

/// An answer whose verb is not known to the reader: the largest of the limits.
pub const ANSWER_ANY: Table = Table {
    specs: &ANY_OK,
    other_door: &[],
};

/// What a client accepts as the answer to a verb of the helper, or `None` for a byte that is no
/// verb. An answer of `decide` or `reload` has one part or three.
#[must_use]
pub const fn answers(verb: u8) -> Option<Table> {
    let specs: &'static [Spec] = match verb {
        0x01 => &DECIDE_OK,
        0x02 => &FIND_OK,
        0x03 => &RECEIPTS_OK,
        0x04 => &REPORT_OK,
        0x05 => &LOGS_OK,
        0x11 => &ENROL_BEGIN_OK,
        0x12 => &CALL_OK,
        0x13 => &INSTALL_OK,
        0x14 => &RELOAD_OK,
        0x15 => &KEY_OK,
        _ => return None,
    };
    Some(Table {
        specs,
        other_door: &[],
    })
}

answer_table!(ISSUED_ONE, 1, 1, 16_384);
answer_table!(ISSUED_TWO, 2, 2, 16_384);
answer_table!(ISSUED_THREE, 3, 3, 16_384);

/// What a client accepts as the answer to an operation of the issuer, or `None` for a byte that is
/// no operation.
#[must_use]
pub const fn issuer_answers(operation: u8) -> Option<Table> {
    let specs: &'static [Spec] = match operation {
        0x01 | 0x04 | 0x05 => &ISSUED_ONE,
        0x02 | 0x03 => &ISSUED_TWO,
        0x06 => &ISSUED_THREE,
        _ => return None,
    };
    Some(Table {
        specs,
        other_door: &[],
    })
}

#[cfg(test)]
mod tests {
    use super::{AGENT_DOOR, ERROR_TYPE, ISSUER_DOOR, OK_TYPE, ROOT_DOOR, answers};
    use crate::{Frame, Reject, Table, parse, v2};

    fn example(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../docs/contracts/examples/internal/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).unwrap()
    }

    /// The frames of the worked example of C10 10, and each verb on the wrong door.
    #[test]
    fn the_internal_examples() {
        let report = example("frame-report.bin");
        let frame = parse(&report, &AGENT_DOOR).unwrap();
        assert_eq!((frame.ftype, frame.parts.len()), (0x04, 1));
        assert_eq!(parse(&report, &ROOT_DOOR), Err(Reject::WrongDoor));
        let answer = answers(0x04).unwrap();
        assert_eq!(
            parse(&example("frame-ok.bin"), &answer)
                .unwrap()
                .parts
                .len(),
            3
        );
        let busy = parse(&example("frame-busy.bin"), &answer).unwrap();
        assert_eq!(busy.ftype, ERROR_TYPE);
        let accepted = parse(&example("frame-accepted.bin"), &answers(0x01).unwrap()).unwrap();
        assert_eq!((accepted.ftype, accepted.parts.len()), (OK_TYPE, 1));
    }

    fn at(ftype: u8, count: usize, total: usize) -> Vec<u8> {
        let mut parts = vec![vec![b'x'; total - (count - 1)]];
        parts.extend(std::iter::repeat_n(vec![b'y'; 1], count - 1));
        Frame::new(ftype, parts).to_bytes().unwrap()
    }

    /// Every verb at its limits, one over, and one part too few or too many.
    fn limits(table: Table) {
        for spec in table.specs {
            for count in [spec.min_parts, spec.max_parts] {
                let bytes = at(spec.ftype, count, spec.max_total);
                assert!(parse(&bytes, &table).is_ok(), "{:#x}", spec.ftype);
                let over = at(spec.ftype, count, spec.max_total + 1);
                assert_eq!(parse(&over, &table), Err(Reject::TooLarge));
            }
            if spec.min_parts > 1 {
                let few = at(spec.ftype, spec.min_parts - 1, 8);
                assert_eq!(parse(&few, &table), Err(Reject::BadFormat));
            }
            if spec.max_parts < crate::MAX_PARTS {
                let many = at(spec.ftype, spec.max_parts + 1, 40);
                assert_eq!(parse(&many, &table), Err(Reject::BadFormat));
            }
        }
    }

    #[test]
    fn every_verb_keeps_its_limits() {
        limits(AGENT_DOOR);
        limits(ROOT_DOOR);
        limits(ISSUER_DOOR);
        for verb in [0x01, 0x02, 0x03, 0x04, 0x05, 0x11, 0x12, 0x13, 0x14, 0x15] {
            limits(answers(verb).unwrap());
        }
        assert!(answers(0x06).is_none());
        limits(v2::AGENT_DOOR);
        limits(v2::ROOT_DOOR);
        limits(v2::ANSWER_ANY);
        for verb in (0x01..=0x08).chain(0x11..=0x19) {
            limits(v2::answers(verb).unwrap());
        }
        for verb in [0x00, 0x09, 0x10, 0x1a, 0x21, 0x80] {
            assert!(v2::answers(verb).is_none(), "{verb:#x}");
        }
    }

    /// Each table names every verb of the other door, and no verb twice.
    #[test]
    fn a_verb_belongs_to_one_door() {
        for (one, other) in [
            (v2::AGENT_DOOR, v2::ROOT_DOOR),
            (v2::ROOT_DOOR, v2::AGENT_DOOR),
        ] {
            let types: Vec<u8> = other.specs.iter().map(|s| s.ftype).collect();
            assert_eq!(one.other_door, types);
            for ftype in types {
                assert_eq!(parse(&at(ftype, 1, 4), &one), Err(Reject::WrongDoor));
            }
        }
    }
}
