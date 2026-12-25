//! The frames of the agent protocol (contract C5 4), for its two versions. Version 1 is what a server of 0.1.0
//! speaks. Version 2 has two more types and larger limits, and its tables are [`crate::v2::from_node`] and
//! [`crate::v2::from_horizon`].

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
    /// The agent's answer to `WORK`, and to `CLICK`.
    WorkAck,
    /// A click, from Horizon. Version 2 only.
    Click,
    /// A report and its signature.
    Report,
    /// A receipt and its signature.
    Receipt,
    /// Horizon's position in the node's receipts.
    Stored,
    /// A logs header, its signature and the body.
    Logs,
    /// Facts that a `READ` asked for, and their signature. Version 2 only.
    Facts,
    /// A certificate request and its signature.
    Renew,
    /// A certificate, from Horizon.
    Cert,
}

impl Kind {
    /// Every type, in the order of the table of C5 4.
    pub const ALL: [Kind; 16] = [
        Kind::Hello,
        Kind::Welcome,
        Kind::Bye,
        Kind::Ping,
        Kind::Pong,
        Kind::Work,
        Kind::Read,
        Kind::WorkAck,
        Kind::Click,
        Kind::Report,
        Kind::Receipt,
        Kind::Stored,
        Kind::Logs,
        Kind::Facts,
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
            Kind::Click => 0x13,
            Kind::Report => 0x20,
            Kind::Receipt => 0x21,
            Kind::Stored => 0x22,
            Kind::Logs => 0x23,
            Kind::Facts => 0x24,
            Kind::Renew => 0x30,
            Kind::Cert => 0x31,
        }
    }

    /// The type of a byte.
    #[must_use]
    pub fn of(byte: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.byte() == byte)
    }

    /// The part counts and the limit on all the parts together, in version 1. `CLICK` and `FACTS` are in no table
    /// of version 1.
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
            Kind::Click => (1, 1, 512),
            Kind::Facts => (2, 2, 278_528),
            Kind::Renew => (2, 2, 8192),
            Kind::Cert => (1, 1, 8192),
        };
        Spec::new(self.byte(), min, max, total)
    }

    /// The same in version 2.
    #[must_use]
    pub const fn spec_2(self) -> Spec {
        let (min, max, total) = match self {
            Kind::Work => (3, 12, 786_432),
            Kind::Report => (2, 2, 1_114_112),
            Kind::Receipt => (2, 2, 73_728),
            _ => return self.spec(),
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
    use crate::Table;
    use crate::{Frame, Reject, parse, v2};

    /// Each type at its limit and one over, part counts at each end, a zero length part, a
    /// trailing byte and a short body.
    #[test]
    fn frame_limits() {
        let old = |kind: Kind| (kind, kind.spec(), [from_node(), from_horizon()]);
        let new = |kind: Kind| (kind, kind.spec_2(), [v2::from_node(), v2::from_horizon()]);
        for (kind, spec, tables) in Kind::ALL.map(old).into_iter().chain(Kind::ALL.map(new)) {
            for table in tables {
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

    /// Which side sends what in version 2, and that version 1 knows nothing of the two new types.
    #[test]
    fn the_tables_of_version_2() {
        for kind in Kind::ALL {
            let has = |table: Table| table.spec(kind.byte()).is_some();
            let new = matches!(kind, Kind::Click | Kind::Facts);
            assert_eq!(
                (has(v2::from_node()), has(v2::from_horizon())),
                match kind {
                    Kind::Click => (false, true),
                    Kind::Facts => (true, false),
                    _ => (has(from_node()), has(from_horizon())),
                },
                "{kind:?}"
            );
            assert!(has(v2::from_node()) || has(v2::from_horizon()), "{kind:?}");
            assert!(
                !new || !(has(from_node()) || has(from_horizon())),
                "{kind:?}"
            );
        }
    }

    /// The frames of the worked example of C5 12.
    #[test]
    fn wire_examples() {
        for (name, table, kind, parts) in [
            ("frame-hello.bin", from_node(), Kind::Hello, 1),
            ("frame-work.bin", from_horizon(), Kind::Work, 4),
            ("frame-hello-2.bin", v2::from_node(), Kind::Hello, 1),
            ("frame-click.bin", v2::from_horizon(), Kind::Click, 1),
            ("frame-workack.bin", v2::from_node(), Kind::WorkAck, 1),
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
