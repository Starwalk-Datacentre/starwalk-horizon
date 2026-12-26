//! The two certificate authorities and the four kinds of certificate they sign (contract C7 sections 3
//! and 4). Built with rcgen on the AWS-LC backend, and nothing else. The one thing rcgen cannot write is the
//! name constraints extension (it has no URI entry), so that value is DER written here.

use std::net::IpAddr;

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PKCS_ED25519, PublicKeyData, SanType, SerialNumber, SignatureAlgorithm,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::Error;
use crate::address::Address;
use crate::der::tlv;
use crate::pem;
use crate::read::inspect;
use crate::serial::Serial;

/// `notBefore` is the time of issue less this, for clocks that are a little behind (C7 section 4).
pub(crate) const BEFORE: i64 = 300;
const ROOT_DAYS: i64 = 3652;
const PERSON_DAYS: i64 = 365;
const LISTENER_DAYS: i64 = 90;
const NODE_DAYS: i64 = 90;
/// The second name of a people listener on an IP address (C7 section 4). With no dNSName, OpenSSL 3 and
/// GnuTLS read the common name `10.0.0.5` as a host name, which the access CA does not permit. `.invalid`
/// never resolves.
const LISTENER_SECOND_NAME: &str = "listener.horizon.invalid";
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];

/// Which of the two authorities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// P-256, name constrained to Horizon's address. Signs people and the people listener.
    Access,
    /// Ed25519. Signs nodes and the agent listener.
    Agent,
}

/// A certificate that an authority made.
pub struct Issued {
    /// The certificate, DER.
    pub cert_der: Vec<u8>,
    /// Its serial.
    pub serial: Serial,
    /// The private key as PKCS#8, when the authority made the key too (a person, a listener). A node's key
    /// is made on the node, so there is none. Wiped when dropped.
    pub key_pkcs8: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for Issued {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Issued")
            .field("cert_der", &format_args!("<{} bytes>", self.cert_der.len()))
            .field("serial", &self.serial)
            .field("key_pkcs8", &self.key_pkcs8.as_ref().map(|_| "<hidden>"))
            .finish()
    }
}

/// An authority: its certificate, and the key that signs for it. The key is in memory only; sealing is root's
/// work, and loading is the issuer's (C7 3.2).
pub struct Authority {
    kind: Kind,
    address: Option<Address>,
    cert_der: Vec<u8>,
    not_before: i64,
    not_after: i64,
    params: CertificateParams,
    /// Wiped when the authority is dropped.
    key: Zeroizing<KeyPair>,
}

impl core::fmt::Debug for Authority {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Authority")
            .field("kind", &self.kind)
            .field("cert_der", &format_args!("<{} bytes>", self.cert_der.len()))
            .field("key", &"<hidden>")
            .finish()
    }
}

fn dn(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

fn ts(secs: i64) -> Result<OffsetDateTime, Error> {
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| Error::Build("a time outside the range"))
}

fn built<T>(result: Result<T, rcgen::Error>, what: &'static str) -> Result<T, Error> {
    result.map_err(|_| Error::Build(what))
}

/// The organisation's name cut to 50 characters, then the suffix (C7 section 3).
fn ca_name(org: &str, suffix: &str) -> String {
    let cut: String = org.chars().take(50).collect();
    format!("{cut} {suffix}")
}

fn ia5(text: &str) -> Result<Ia5String, Error> {
    built(Ia5String::try_from(text), "a name that is not IA5")
}

/// The name constraints of the access CA, as DER (C7 3.1). A constraint limits only the names of its own
/// kind, so the address is permitted, and for every other kind of name one value that can never exist.
#[must_use]
pub fn access_name_constraints_der(address: &Address) -> Vec<u8> {
    let subtree = |general_name: Vec<u8>| tlv(0x30, &general_name);
    let v4: Vec<u8> = match address {
        Address::Ip(ip) => [ip.octets(), [0xff; 4]].concat(),
        Address::Dns(_) => [[0u8; 4], [0xff; 4]].concat(),
    };
    let v6: Vec<u8> = [[0u8; 16], [0xff; 16]].concat();
    let dns: Vec<u8> = match address {
        Address::Ip(_) => b"invalid".to_vec(),
        Address::Dns(name) => name.as_bytes().to_vec(),
    };
    let invalid = b"invalid";
    let permitted = [
        subtree(tlv(0x87, &v4)),     // iPAddress, IPv4
        subtree(tlv(0x87, &v6)),     // iPAddress, IPv6
        subtree(tlv(0x82, &dns)),    // dNSName
        subtree(tlv(0x81, invalid)), // rfc822Name
        subtree(tlv(0x86, invalid)), // uniformResourceIdentifier
    ]
    .concat();
    // NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees }
    tlv(0x30, &tlv(0xa0, &permitted))
}

fn name_constraints_extension(address: &Address) -> CustomExtension {
    let mut ext =
        CustomExtension::from_oid_content(&[2, 5, 29, 30], access_name_constraints_der(address));
    ext.set_criticality(true);
    ext
}

fn root_params(
    kind: Kind,
    org: &str,
    address: Option<&Address>,
    now: i64,
) -> Result<CertificateParams, Error> {
    let mut p = CertificateParams::default();
    p.distinguished_name = dn(&ca_name(
        org,
        if kind == Kind::Access {
            "access CA"
        } else {
            "agent CA"
        },
    ));
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    p.not_before = ts(now - BEFORE)?;
    p.not_after = p.not_before + Duration::days(ROOT_DAYS);
    if kind == Kind::Access {
        let address = address.ok_or(Error::Address("the access CA needs an address"))?;
        p.custom_extensions = vec![name_constraints_extension(address)];
    }
    Ok(p)
}

/// A node's public key as the issuer receives it: 32 bytes, and no ASN.1 from the node (C5 9).
struct RawEd25519([u8; 32]);

impl PublicKeyData for RawEd25519 {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

/// Whether `key_pkcs8` is a private key of the kind that this authority uses: P-256 for the access CA and
/// Ed25519 for the agent CA. The issuer asks it of the keys that it is handed, before it trusts them to be keys.
///
/// # Errors
/// [`Error::Build`] for bytes that are not a PKCS#8 key, and [`Error::Key`] for a key of the other kind.
pub fn check_key(kind: Kind, key_pkcs8: &[u8]) -> Result<(), Error> {
    let key = Zeroizing::new(built(
        KeyPair::try_from(key_pkcs8),
        "a key that is not PKCS#8",
    )?);
    let expected = if kind == Kind::Access {
        &PKCS_ECDSA_P256_SHA256
    } else {
        &PKCS_ED25519
    };
    if key.algorithm() == expected {
        Ok(())
    } else {
        Err(Error::Key(
            "the key is of the wrong kind for this authority",
        ))
    }
}

impl Authority {
    /// Makes the access CA for an organisation and an address.
    ///
    /// # Errors
    /// [`Error::Build`] if the library refuses.
    pub fn create_access(org: &str, address: &Address, now: i64) -> Result<Authority, Error> {
        Authority::create(Kind::Access, org, Some(address), now)
    }

    /// Makes the agent CA for an organisation.
    ///
    /// # Errors
    /// [`Error::Build`] if the library refuses.
    pub fn create_agent(org: &str, now: i64) -> Result<Authority, Error> {
        Authority::create(Kind::Agent, org, None, now)
    }

    fn create(
        kind: Kind,
        org: &str,
        address: Option<&Address>,
        now: i64,
    ) -> Result<Authority, Error> {
        let alg = if kind == Kind::Access {
            &PKCS_ECDSA_P256_SHA256
        } else {
            &PKCS_ED25519
        };
        let key = Zeroizing::new(built(KeyPair::generate_for(alg), "key generation")?);
        let mut params = root_params(kind, org, address, now)?;
        params.serial_number = Some(SerialNumber::from_slice(Serial::random()?.as_bytes()));
        let cert = built(params.self_signed(&*key), "the root certificate")?;
        let (not_before, not_after) = (
            params.not_before.unix_timestamp(),
            params.not_after.unix_timestamp(),
        );
        Ok(Authority {
            kind,
            address: address.cloned(),
            cert_der: cert.der().to_vec(),
            not_before,
            not_after,
            params,
            key,
        })
    }

    /// Loads an authority from its certificate and its key, as the issuer does at start. The certificate
    /// must be the one this crate makes for this organisation, this address and this key: a key that does not
    /// match it, a name that is not `<organisation> access CA` (or agent CA), or an access CA whose name
    /// constraints are not the ones for the address is refused.
    ///
    /// # Errors
    /// [`Error`] for any of those.
    pub fn load(
        kind: Kind,
        org: &str,
        address: Option<&Address>,
        cert_der: &[u8],
        key_pkcs8: &[u8],
    ) -> Result<Authority, Error> {
        let seen = inspect(cert_der)?;
        let suffix = if kind == Kind::Access {
            "access CA"
        } else {
            "agent CA"
        };
        if seen.subject_cn != ca_name(org, suffix) || seen.subject != seen.issuer {
            return Err(Error::Key(
                "the certificate is not this organisation's authority",
            ));
        }
        let key = Zeroizing::new(built(
            KeyPair::try_from(key_pkcs8),
            "a key that is not PKCS#8",
        )?);
        let expected_alg = if kind == Kind::Access {
            &PKCS_ECDSA_P256_SHA256
        } else {
            &PKCS_ED25519
        };
        if key.algorithm() != expected_alg {
            return Err(Error::Key(
                "the key is of the wrong kind for this authority",
            ));
        }
        if key.subject_public_key_info() != seen.spki {
            return Err(Error::Key("the key does not belong to the certificate"));
        }
        if kind == Kind::Access {
            let address = address.ok_or(Error::Address("the access CA needs an address"))?;
            let right = access_name_constraints_der(address);
            let found = seen
                .extensions
                .iter()
                .find(|e| e.oid == OID_NAME_CONSTRAINTS);
            if !found.is_some_and(|e| e.critical && e.value == right) {
                return Err(Error::Key(
                    "the name constraints are not the ones for this address",
                ));
            }
        }
        // What the library needs of the issuer is its name and key identifier, which the same inputs give.
        let params = root_params(kind, org, address, seen.not_before + BEFORE)?;
        Ok(Authority {
            kind,
            address: address.cloned(),
            cert_der: cert_der.to_vec(),
            not_before: seen.not_before,
            not_after: seen.not_after,
            params,
            key,
        })
    }

    /// Which authority this is.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The authority's certificate, DER.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// The authority's certificate as PEM.
    #[must_use]
    pub fn cert_pem(&self) -> String {
        pem::encode("CERTIFICATE", &self.cert_der)
    }

    /// The authority's key as PKCS#8, for `export-keys` and for nothing else. Wiped when dropped.
    #[must_use]
    pub fn key_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.serialize_der())
    }

    fn issuer(&self) -> Issuer<'_, &KeyPair> {
        Issuer::from_params(&self.params, &*self.key)
    }

    fn require(&self, kind: Kind) -> Result<(), Error> {
        if self.kind == kind {
            Ok(())
        } else {
            Err(Error::Build(
                "this authority does not sign that kind of certificate",
            ))
        }
    }

    fn leaf(
        &self,
        cn: &str,
        sans: Vec<SanType>,
        usage: ExtendedKeyUsagePurpose,
        days: i64,
        public: &impl PublicKeyData,
        now: i64,
    ) -> Result<(Vec<u8>, Serial), Error> {
        let not_before = (now - BEFORE).max(self.not_before);
        let not_after = now + days * 86_400;
        if now < self.not_before || not_after > self.not_after {
            return Err(Error::Build(
                "the authority's validity does not cover the certificate",
            ));
        }
        let serial = Serial::random()?;
        let mut p = CertificateParams::default();
        p.distinguished_name = dn(cn);
        p.subject_alt_names = sans;
        p.is_ca = IsCa::ExplicitNoCa; // basicConstraints, critical, CA:FALSE
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![usage];
        p.use_authority_key_identifier_extension = true;
        p.not_before = ts(not_before)?;
        p.not_after = ts(not_after)?;
        p.serial_number = Some(SerialNumber::from_slice(serial.as_bytes()));
        let cert = built(p.signed_by(public, &self.issuer()), "the certificate")?;
        Ok((cert.der().to_vec(), serial))
    }

    fn with_new_key(
        &self,
        alg: &'static SignatureAlgorithm,
        cn: &str,
        sans: Vec<SanType>,
        usage: ExtendedKeyUsagePurpose,
        days: i64,
        now: i64,
    ) -> Result<Issued, Error> {
        let key = Zeroizing::new(built(KeyPair::generate_for(alg), "key generation")?);
        let (cert_der, serial) = self.leaf(cn, sans, usage, days, &*key, now)?;
        Ok(Issued {
            cert_der,
            serial,
            key_pkcs8: Some(Zeroizing::new(key.serialize_der())),
        })
    }

    /// A person's certificate: P-256 made here, 365 days, one `dNSName`, `clientAuth` only.
    ///
    /// # Errors
    /// [`Error::Name`] for a name that is not a `name` of C1, [`Error::Build`] otherwise.
    pub fn person(&self, name: &str, now: i64) -> Result<Issued, Error> {
        self.require(Kind::Access)?;
        sw_text::Type::NAME
            .check(name)
            .map_err(|_| Error::Name("not a name"))?;
        let address = self.address.as_ref().ok_or(Error::Address("no address"))?;
        let san = SanType::DnsName(ia5(&address.person_san(name)?)?);
        self.with_new_key(
            &PKCS_ECDSA_P256_SHA256,
            name,
            vec![san],
            ExtendedKeyUsagePurpose::ClientAuth,
            PERSON_DAYS,
            now,
        )
    }

    /// The people listener's certificate: P-256 made here, 90 days, `serverAuth`, the address as the name,
    /// and on an IP address [`LISTENER_SECOND_NAME`] as well.
    ///
    /// # Errors
    /// [`Error::Build`].
    pub fn people_listener(&self, now: i64) -> Result<Issued, Error> {
        self.require(Kind::Access)?;
        let address = self.address.as_ref().ok_or(Error::Address("no address"))?;
        let mut sans = vec![server_san(address)?];
        if matches!(address, Address::Ip(_)) {
            sans.push(SanType::DnsName(ia5(LISTENER_SECOND_NAME)?));
        }
        self.with_new_key(
            &PKCS_ECDSA_P256_SHA256,
            &address.text(),
            sans,
            ExtendedKeyUsagePurpose::ServerAuth,
            LISTENER_DAYS,
            now,
        )
    }

    /// A node's certificate: built from the 32 bytes of the node's own public key and nothing else
    /// (C5 9). Ed25519, 90 days, `clientAuth`, `CN=node-<name>`, no alternative names.
    ///
    /// # Errors
    /// [`Error::Name`] for a name that is not a `name` of C1, [`Error::Build`] otherwise.
    pub fn node(&self, name: &str, public: &[u8; 32], now: i64) -> Result<Issued, Error> {
        self.require(Kind::Agent)?;
        sw_text::Type::NAME
            .check(name)
            .map_err(|_| Error::Name("not a name"))?;
        let (cert_der, serial) = self.leaf(
            &format!("node-{name}"),
            vec![],
            ExtendedKeyUsagePurpose::ClientAuth,
            NODE_DAYS,
            &RawEd25519(*public),
            now,
        )?;
        Ok(Issued {
            cert_der,
            serial,
            key_pkcs8: None,
        })
    }

    /// The agent listener's certificate: Ed25519 made here, 90 days, `serverAuth`, the address as the name.
    ///
    /// # Errors
    /// [`Error::Build`].
    pub fn agent_listener(&self, address: &Address, now: i64) -> Result<Issued, Error> {
        self.require(Kind::Agent)?;
        self.with_new_key(
            &PKCS_ED25519,
            &address.text(),
            vec![server_san(address)?],
            ExtendedKeyUsagePurpose::ServerAuth,
            LISTENER_DAYS,
            now,
        )
    }

    /// A certificate for any name and any purpose, for the tests that must be refused: a name outside the
    /// constraints, the wrong usage. Not in a release, and not for a program that signs for real.
    ///
    /// # Errors
    /// [`Error::Build`].
    #[cfg(feature = "testing")]
    pub fn sign_anything(
        &self,
        cn: &str,
        names: Vec<TestName>,
        usage: ExtendedKeyUsagePurpose,
        days: i64,
        now: i64,
    ) -> Result<Issued, Error> {
        let mut sans = Vec::new();
        for name in names {
            sans.push(match name {
                TestName::Dns(n) => SanType::DnsName(ia5(&n)?),
                TestName::Ip(ip) => SanType::IpAddress(ip),
                TestName::Email(n) => SanType::Rfc822Name(ia5(&n)?),
                TestName::Uri(n) => SanType::URI(ia5(&n)?),
            });
        }
        let alg = if self.kind == Kind::Access {
            &PKCS_ECDSA_P256_SHA256
        } else {
            &PKCS_ED25519
        };
        self.with_new_key(alg, cn, sans, usage, days, now)
    }
}

/// One alternative name for [`Authority::sign_anything`].
#[cfg(feature = "testing")]
#[derive(Clone, Debug)]
pub enum TestName {
    /// A `dNSName`.
    Dns(String),
    /// An `iPAddress`.
    Ip(IpAddr),
    /// An `rfc822Name`.
    Email(String),
    /// A `uniformResourceIdentifier`.
    Uri(String),
}

fn server_san(address: &Address) -> Result<SanType, Error> {
    Ok(match address {
        Address::Ip(ip) => SanType::IpAddress(IpAddr::V4(*ip)),
        Address::Dns(name) => SanType::DnsName(ia5(name)?),
    })
}
