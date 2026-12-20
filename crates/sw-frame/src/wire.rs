//! The frames of the agent protocol (contract C5 4).

use crate::{Spec, Table};

/// The types of the agent protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The node's first frame.
    Hello,
    /// Horizon's answer to it.
    Welcome,
    /// Either side, before closing.
    Bye,
    /// Either side, when quiet.
    Ping,
    /// The answer to `PING`.
    Pong,
    /// An item and its signature files, from Horizon.
    Work,
    /// A request for a report or logs, from Horizon.
    Read,
    /// The agent's answer to `WORK`.
    WorkAck,
    /// A report and its signature.
    Report,
    /// A receipt and its signature.
    Receipt,
    /// Horizon's position in the node's receipts.
    Stored,
    /// A logs header, its signature and the body.
    Logs,
    /// A certificate request and its signature.
    Renew,
    /// A certificate, from Horizon.
    Cert,
}

impl Kind {
    /// Every type, in the order of the table of C5 4.
    pub const ALL: [Kind; 14] = [
        Kind::Hello,
        Kind::Welcome,
        Kind::Bye,
        Kind::Ping,
        Kind::Pong,
        Kind::Work,
        Kind::Read,
        Kind::WorkAck,
        Kind::Report,
        Kind::Receipt,
        Kind::Stored,
        Kind::Logs,
        Kind::Renew,
        Kind::Cert,
    ];

    /// The type byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Kind::Hello => 0x01,
            Kind::Welcome => 0x02,
            Kind::Bye => 0x03,
            Kind::Ping => 0x04,
            Kind::Pong => 0x05,
            Kind::Work => 0x10,
            Kind::Read => 0x11,
            Kind::WorkAck => 0x12,
            Kind::Report => 0x20,
            Kind::Receipt => 0x21,
            Kind::Stored => 0x22,
            Kind::Logs => 0x23,
            Kind::Renew => 0x30,
            Kind::Cert => 0x31,
        }
    }

    /// The type of a byte.
    #[must_use]
    pub fn of(byte: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.byte() == byte)
    }

    /// The part counts and the limit on all the parts together.
    #[must_use]
    pub const fn spec(self) -> Spec {
        let (min, max, total) = match self {
            Kind::Hello | Kind::Welcome | Kind::Read => (1, 1, 4096),
            Kind::Bye | Kind::WorkAck | Kind::Stored => (1, 1, 1024),
            Kind::Ping | Kind::Pong => (0, 0, 0),
            Kind::Work => (3, 10, 262_144),
            Kind::Report => (2, 2, 524_288),
            Kind::Receipt => (2, 2, 20_480),
            Kind::Logs => (3, 3, 278_528),
            Kind::Renew => (2, 2, 8192),
            Kind::Cert => (1, 1, 8192),
        };
        Spec::new(self.byte(), min, max, total)
    }
}

const FROM_NODE: [Spec; 9] = [
    Kind::Hello.spec(),
    Kind::Bye.spec(),
    Kind::Ping.spec(),
    Kind::Pong.spec(),
    Kind::WorkAck.spec(),
    Kind::Report.spec(),
    Kind::Receipt.spec(),
    Kind::Logs.spec(),
    Kind::Renew.spec(),
];

const FROM_HORIZON: [Spec; 8] = [
    Kind::Welcome.spec(),
    Kind::Bye.spec(),
    Kind::Ping.spec(),
    Kind::Pong.spec(),
    Kind::Work.spec(),
    Kind::Read.spec(),
    Kind::Stored.spec(),
    Kind::Cert.spec(),
];

/// What Horizon accepts from a node.
#[must_use]
pub const fn from_node() -> Table {
    Table {
        specs: &FROM_NODE,
        other_door: &[],
    }
}

/// What a node accepts from Horizon.
#[must_use]
pub const fn from_horizon() -> Table {
    Table {
        specs: &FROM_HORIZON,
        other_door: &[],
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, from_horizon, from_node};
    use crate::{Frame, Reject, parse};

    /// Each type at its limit and one over, part counts at each end, a zero length part, a
    /// trailing byte and a short body.
    #[test]
    fn frame_limits() {
        for kind in Kind::ALL {
            let spec = kind.spec();
            for table in [from_node(), from_horizon()] {
                if table.spec(spec.ftype).is_none() {
                    let bytes = Frame::new(spec.ftype, Vec::new()).to_bytes().unwrap();
                    assert_eq!(parse(&bytes, &table), Err(Reject::BadFormat), "{kind:?}");
                    continue;
                }
                if spec.max_parts == 0 {
                    assert!(parse(&[spec.ftype, 0], &table).is_ok(), "{kind:?}");
                    assert_eq!(parse(&[spec.ftype, 1], &table), Err(Reject::BadFormat));
                    continue;
                }
                // The first part takes what the others, one byte each, leave of the limit.
                let at = |count: usize, total: usize| {
                    let mut parts = vec![vec![b'x'; total - (count - 1)]];
                    parts.extend(std::iter::repeat_n(vec![b'y'; 1], count - 1));
                    Frame::new(spec.ftype, parts).to_bytes().unwrap()
                };
                for count in [spec.min_parts, spec.max_parts] {
                    assert!(
                        parse(&at(count, spec.max_total), &table).is_ok(),
                        "{kind:?}"
                    );
                    assert_eq!(
                        parse(&at(count, spec.max_total + 1), &table),
                        Err(Reject::TooLarge),
                        "{kind:?}"
                    );
                }
                for count in [spec.min_parts - 1, spec.max_parts + 1] {
                    let parts = vec![vec![b'x'; 1]; count];
                    let bytes = Frame::new(spec.ftype, parts).to_bytes().unwrap();
                    assert_eq!(parse(&bytes, &table), Err(Reject::BadFormat), "{kind:?}");
                }
                let good = at(spec.max_parts, spec.max_parts.max(1));
                let mut empty = good.clone();
                empty[5] = 0;
                assert_eq!(parse(&empty, &table), Err(Reject::BadFormat), "{kind:?}");
                let mut long = good.clone();
                long.push(0);
                assert_eq!(parse(&long, &table), Err(Reject::BadFormat), "{kind:?}");
                assert_eq!(
                    parse(&good[..good.len() - 1], &table),
                    Err(Reject::BadFormat),
                    "{kind:?}"
                );
            }
        }
    }

    /// The two frames of the worked example of C5 12.
    #[test]
    fn wire_examples() {
        for (name, table, kind, parts) in [
            ("frame-hello.bin", from_node(), Kind::Hello, 1),
            ("frame-work.bin", from_horizon(), Kind::Work, 4),
        ] {
            let path = format!(
                "{}/../../docs/contracts/examples/wire/{name}",
                env!("CARGO_MANIFEST_DIR")
            );
            let bytes = std::fs::read(path).unwrap();
            let frame = parse(&bytes, &table).unwrap();
            assert_eq!((frame.ftype, frame.parts.len()), (kind.byte(), parts));
            assert_eq!(frame.to_bytes(), Ok(bytes.clone()));
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert_eq!(parse(&trailing, &table), Err(Reject::BadFormat));
            assert_eq!(
                parse(&bytes[..bytes.len() - 1], &table),
                Err(Reject::BadFormat)
            );
        }
    }
}
