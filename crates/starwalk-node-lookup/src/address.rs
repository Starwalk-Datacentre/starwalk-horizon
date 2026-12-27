//! Which addresses may be asked (C10 5.1): those of the internet, and those of a private network only when the
//! policy's own registry has one there.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Where an address leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The internet.
    Outside,
    /// A private network.
    Private,
    /// This server itself.
    Here,
    /// Nowhere that a registry can be: the next cable, a group, or an address that is kept for something else. The
    /// address where a cloud tells a server its secrets is one of these.
    Nowhere,
}

fn place_4(ip: Ipv4Addr) -> Place {
    match ip.octets() {
        [127, ..] => Place::Here,
        [10, ..] | [172, 16..=31, ..] | [192, 168, ..] | [100, 64..=127, ..] => Place::Private,
        [0 | 224.., ..]
        | [169, 254, ..]
        | [192, 0, 0 | 2, _]
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _] => Place::Nowhere,
        _ => Place::Outside,
    }
}

fn place_6(ip: Ipv6Addr) -> Place {
    let within = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        place_4(Ipv4Addr::new(a, b, c, d))
    };
    match ip.segments() {
        [0, 0, 0, 0, 0, 0, 0, 1] => Place::Here,
        // An IPv4 address in another coat: written into IPv6, translated by the network, or in a tunnel.
        [0, 0, 0, 0, 0, 0xffff, high, low]
        | [0x64, 0xff9b, 0, 0, 0, 0, high, low]
        | [0x2002, high, low, ..] => within(high, low),
        [0xfc00..=0xfdff, ..] => Place::Private,
        [0x2001, 0..=0x1ff | 0xdb8, ..] => Place::Nowhere,
        // What the internet uses today.
        [0x2000..=0x3fff, ..] => Place::Outside,
        _ => Place::Nowhere,
    }
}

/// Where an address leads.
#[must_use]
pub fn place(ip: IpAddr) -> Place {
    match ip {
        IpAddr::V4(ip) => place_4(ip),
        IpAddr::V6(ip) => place_6(ip),
    }
}

/// Whether an address may be asked. `private` is the word of the helper that the policy's registry has a private
/// address, and `own` says that the name was that registry's own, and not one that it sent us to.
#[must_use]
pub fn allowed(ip: IpAddr, private: bool, own: bool) -> bool {
    match place(ip) {
        Place::Outside => true,
        Place::Private => private,
        Place::Here => private && own,
        Place::Nowhere => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Place, allowed, place};

    #[test]
    fn where_addresses_lead() {
        for (text, want) in [
            ("1.1.1.1", Place::Outside),
            ("172.15.0.1", Place::Outside),
            ("172.32.0.1", Place::Outside),
            ("100.63.0.1", Place::Outside),
            ("192.169.0.1", Place::Outside),
            ("223.255.255.254", Place::Outside),
            ("10.0.0.7", Place::Private),
            ("172.16.0.1", Place::Private),
            ("172.31.255.255", Place::Private),
            ("192.168.1.25", Place::Private),
            ("100.64.0.1", Place::Private),
            ("127.0.0.1", Place::Here),
            ("127.9.9.9", Place::Here),
            ("0.0.0.0", Place::Nowhere),
            ("169.254.169.254", Place::Nowhere),
            ("192.0.0.8", Place::Nowhere),
            ("192.0.2.1", Place::Nowhere),
            ("198.18.0.1", Place::Nowhere),
            ("203.0.113.7", Place::Nowhere),
            ("224.0.0.1", Place::Nowhere),
            ("255.255.255.255", Place::Nowhere),
            ("2606:4700::1111", Place::Outside),
            ("2a00:1450::1", Place::Outside),
            ("::1", Place::Here),
            ("::", Place::Nowhere),
            ("fd00:ec2::254", Place::Private),
            ("fc00::1", Place::Private),
            ("fe80::1", Place::Nowhere),
            ("fec0::1", Place::Nowhere),
            ("ff02::1", Place::Nowhere),
            ("2001:db8::1", Place::Nowhere),
            ("2001::1", Place::Nowhere),
            ("::ffff:127.0.0.1", Place::Here),
            ("::ffff:10.0.0.7", Place::Private),
            ("::ffff:169.254.169.254", Place::Nowhere),
            ("::ffff:1.1.1.1", Place::Outside),
            ("::10.0.0.7", Place::Nowhere),
            ("64:ff9b::a9fe:a9fe", Place::Nowhere),
            ("64:ff9b::a00:7", Place::Private),
            ("64:ff9b::101:101", Place::Outside),
            ("64:ff9b:1::a00:7", Place::Nowhere),
            ("2002:7f00:1::", Place::Here),
        ] {
            assert_eq!(place(text.parse().unwrap()), want, "{text}");
        }
    }

    #[test]
    fn who_may_be_asked() {
        let may = |text: &str, private, own| allowed(text.parse().unwrap(), private, own);
        assert!(may("1.1.1.1", false, false));
        assert!(!may("10.0.0.7", false, true));
        assert!(may("10.0.0.7", true, false));
        // This server itself, only under the registry's own name.
        assert!(!may("127.0.0.1", false, true));
        assert!(may("127.0.0.1", true, true));
        assert!(!may("127.0.0.1", true, false));
        assert!(!may("169.254.169.254", true, true));
    }
}
