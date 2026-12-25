//! The frames of version 2: those of the helper's sockets (contract C10 4.2 and 4.5), and those of the agent
//! protocol (contract C5 4). Both have more types than in 0.1.0, and larger limits. The agent and the helper come
//! from one release, so no program reads both tables of a socket. Horizon reads both of the agent protocol.

use crate::local::{ERROR, OK_TYPE};
use crate::{Kind, Spec, Table};

const FROM_NODE: [Spec; 10] = [
    Kind::Hello.spec_2(),
    Kind::Bye.spec_2(),
    Kind::Ping.spec_2(),
    Kind::Pong.spec_2(),
    Kind::WorkAck.spec_2(),
    Kind::Report.spec_2(),
    Kind::Receipt.spec_2(),
    Kind::Logs.spec_2(),
    Kind::Facts.spec_2(),
    Kind::Renew.spec_2(),
];

const FROM_HORIZON: [Spec; 9] = [
    Kind::Welcome.spec_2(),
    Kind::Bye.spec_2(),
    Kind::Ping.spec_2(),
    Kind::Pong.spec_2(),
    Kind::Work.spec_2(),
    Kind::Read.spec_2(),
    Kind::Click.spec_2(),
    Kind::Stored.spec_2(),
    Kind::Cert.spec_2(),
];

/// What Horizon accepts from a server that speaks version 2. Everything that one of version 1 sends is inside it.
#[must_use]
pub const fn from_node() -> Table {
    Table {
        specs: &FROM_NODE,
        other_door: &[],
    }
}

/// What a server of version 2 accepts from Horizon.
#[must_use]
pub const fn from_horizon() -> Table {
    Table {
        specs: &FROM_HORIZON,
        other_door: &[],
    }
}

/// The agent's verbs, `decide` to `look`.
const AGENT: [Spec; 8] = [
    Spec::new(0x01, 3, 12, 786_432),
    Spec::new(0x02, 1, 1, 4096),
    Spec::new(0x03, 1, 1, 4096),
    Spec::new(0x04, 1, 1, 4096),
    Spec::new(0x05, 1, 1, 4096),
    Spec::new(0x06, 2, 2, 4096),
    Spec::new(0x07, 2, 2, 8192),
    Spec::new(0x08, 1, 1, 4096),
];

/// Root's verbs, `enrol-begin` to `rules`.
const ROOT: [Spec; 9] = [
    Spec::new(0x11, 1, 1, 4096),
    Spec::new(0x12, 5, 6, 163_840),
    Spec::new(0x13, 3, 5, 147_456),
    Spec::new(0x14, 1, 1, 4096),
    Spec::new(0x15, 1, 1, 4096),
    Spec::new(0x16, 1, 1, 4096),
    Spec::new(0x17, 1, 1, 4096),
    Spec::new(0x18, 1, 1, 4096),
    Spec::new(0x19, 1, 1, 4096),
];

const AGENT_TYPES: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
const ROOT_TYPES: [u8; 9] = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19];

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

macro_rules! answer_table {
    ($name:ident, $min:expr, $max:expr, $total:expr) => {
        const $name: [Spec; 2] = [Spec::new(OK_TYPE, $min, $max, $total), ERROR];
    };
}

/// The most bytes in an answer with one receipt.
const RECEIPT: usize = 77_824;

answer_table!(DECIDED, 1, 3, RECEIPT);
answer_table!(ONE_RECEIPT, 3, 3, RECEIPT);
answer_table!(RECEIPTS, 1, 31, 1_048_576);
answer_table!(REPORT, 3, 3, 1_118_208);
answer_table!(LOGS, 4, 4, 282_624);
answer_table!(FACTS, 3, 3, 282_624);
answer_table!(ENROL_BEGIN, 3, 3, 8192);
answer_table!(CALL, 1, 1, 8192);
answer_table!(KEY, 2, 2, 8192);
answer_table!(TEXT, 2, 2, 1_048_576);
answer_table!(ANY, 1, 32, 1_118_208);

/// An answer whose verb is not known to the reader: the largest of the limits.
pub const ANSWER_ANY: Table = Table {
    specs: &ANY,
    other_door: &[],
};

/// What a client accepts as the answer to a verb of the helper, or `None` for a byte that is no verb. An answer of
/// `decide`, `click` or `reload` has one part or three.
#[must_use]
pub const fn answers(verb: u8) -> Option<Table> {
    let specs: &'static [Spec] = match verb {
        0x01 | 0x06 | 0x14 => &DECIDED,
        0x02 | 0x13 | 0x17 | 0x19 => &ONE_RECEIPT,
        0x03 => &RECEIPTS,
        0x04 => &REPORT,
        0x05 => &LOGS,
        0x07 => &FACTS,
        0x08 | 0x12 => &CALL,
        0x11 => &ENROL_BEGIN,
        0x15 => &KEY,
        0x16 | 0x18 => &TEXT,
        _ => return None,
    };
    Some(Table {
        specs,
        other_door: &[],
    })
}
