//! The address that Horizon is reached at, which the name constraints of the access CA fix (contract C7
//! 3.1). A `host` of C1: a lowercase DNS name, or an IPv4 address with no leading zeros. No IPv6 in
//! version 1.

use std::net::Ipv4Addr;

use crate::Error;

/// A DNS name or an IPv4 address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// An IPv4 address.
    Ip(Ipv4Addr),
    /// A lowercase DNS name.
    Dns(String),
}

impl Address {
    /// Reads a `host` of C1.
    ///
    /// # Errors
    /// [`Error::Address`] when the text is not a host.
    pub fn parse(text: &str) -> Result<Address, Error> {
        sw_text::Type::HOST
            .check(text)
            .map_err(|_| Error::Address("not a host"))?;
        match text.parse::<Ipv4Addr>() {
            Ok(ip) => Ok(Address::Ip(ip)),
            Err(_) => Ok(Address::Dns(text.to_owned())),
        }
    }

    /// The text, as C1 writes a `host`.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Address::Ip(ip) => ip.to_string(),
            Address::Dns(name) => name.clone(),
        }
    }

    /// The alternative name of a person's certificate (C7 section 4): `<name>.<address>`, or
    /// `<name>.invalid` when the address is an IP. It exists only so that a verifier that reads the common
    /// name as a host name finds one that the CA permits.
    ///
    /// # Errors
    /// [`Error::Address`] when the name would be longer than the 253 characters of a DNS name.
    pub(crate) fn person_san(&self, name: &str) -> Result<String, Error> {
        let san = match self {
            Address::Ip(_) => format!("{name}.invalid"),
            Address::Dns(dns) => format!("{name}.{dns}"),
        };
        if san.len() > 253 {
            return Err(Error::Address(
                "name and address make more than 253 characters",
            ));
        }
        Ok(san)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_read_as_c1_says() {
        assert_eq!(
            Address::parse("10.0.0.5").unwrap(),
            Address::Ip(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(
            Address::parse("horizon.example.com").unwrap(),
            Address::Dns("horizon.example.com".into())
        );
        for bad in [
            "",
            "10.0.0.05",
            "Horizon.example.com",
            "::1",
            "10.0.0",
            "a_b.example.com",
            "horizon.example.123",
        ] {
            assert!(Address::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_person_name_fits_or_is_refused() {
        let dns = Address::Dns("h.example.com".into());
        assert_eq!(
            dns.person_san("admin-ops").unwrap(),
            "admin-ops.h.example.com"
        );
        assert_eq!(
            Address::Ip(Ipv4Addr::new(10, 0, 0, 5))
                .person_san("admin-ops")
                .unwrap(),
            "admin-ops.invalid"
        );
        let long = Address::Dns(format!("{}.example.com", "a".repeat(63)));
        assert!(long.person_san(&"b".repeat(40)).is_ok());
        let longer = Address::Dns(
            [
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(50),
            ]
            .join("."),
        );
        assert!(longer.person_san(&"n".repeat(40)).is_err());
    }
}
