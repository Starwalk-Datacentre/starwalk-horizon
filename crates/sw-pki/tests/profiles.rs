//! `profiles` (contract C7 14): every certificate kind has exactly the fields of section 4 and no others. A
//! person certificate does not verify as a server, a node certificate does not verify under the access CA, and a
//! certificate for any name but the address is refused under the access CA's constraints, for every kind of
//! name in 3.1. The verifier is rustls-webpki, the one that Horizon's listeners and the node agent use. With a real
//! OpenSSL the eight `openssl verify` lines of C7 4.1 run too (set `SW_OPENSSL` to its path, or have it on `PATH`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use rcgen::ExtendedKeyUsagePurpose;
use rustls_pki_types::{CertificateDer, UnixTime};
use sw_pki::{
    Address, Authority, Issued, Kind, TestName, access_name_constraints_der, extensions, inspect,
    pem_encode, read_client,
};
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};

const NOW: i64 = 1_797_602_700; // 18 Dec 2026, 14:05 UTC
const BC: &[u8] = &[0x55, 0x1d, 0x13];
const KU: &[u8] = &[0x55, 0x1d, 0x0f];
const EKU: &[u8] = &[0x55, 0x1d, 0x25];
const SAN: &[u8] = &[0x55, 0x1d, 0x11];
const SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const AKI: &[u8] = &[0x55, 0x1d, 0x23];
const NC: &[u8] = &[0x55, 0x1d, 0x1e];
const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn addresses() -> Vec<Address> {
    vec![
        Address::parse("10.0.0.5").unwrap(),
        Address::parse("horizon.example.com").unwrap(),
    ]
}

fn oids(der: &[u8]) -> Vec<(Vec<u8>, bool)> {
    let mut found: Vec<_> = extensions(der)
        .unwrap()
        .into_iter()
        .map(|e| (e.oid, e.critical))
        .collect();
    found.sort();
    found
}

fn expect(items: &[(&[u8], bool)]) -> Vec<(Vec<u8>, bool)> {
    let mut want: Vec<_> = items.iter().map(|(o, c)| (o.to_vec(), *c)).collect();
    want.sort();
    want
}

fn value_of(der: &[u8], oid: &[u8]) -> Vec<u8> {
    extensions(der)
        .unwrap()
        .into_iter()
        .find(|e| e.oid == oid)
        .unwrap()
        .value
}

fn san_entries(der: &[u8]) -> Vec<(u8, Vec<u8>)> {
    // GeneralNames: SEQUENCE of [n] elements, read by hand.
    let value = value_of(der, SAN);
    let mut out = Vec::new();
    let mut rest = &value[2..];
    assert_eq!(value[0], 0x30);
    while !rest.is_empty() {
        let (tag, len) = (rest[0], usize::from(rest[1]));
        out.push((tag, rest[2..2 + len].to_vec()));
        rest = &rest[2 + len..];
    }
    out
}

fn verify(cert: &[u8], root: &[u8], usage: KeyUsage, now: i64) -> bool {
    let der = CertificateDer::from(cert);
    let Ok(ee) = EndEntityCert::try_from(&der) else {
        return false;
    };
    let root = CertificateDer::from(root);
    let anchor = anchor_from_trusted_cert(&root).unwrap();
    let time = UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(now).unwrap()));
    ee.verify_for_usage(
        ALL_VERIFICATION_ALGS,
        &[anchor],
        &[],
        time,
        usage,
        None,
        None,
    )
    .is_ok()
}

struct World {
    access: Authority,
    agent: Authority,
    address: Address,
}

fn world(address: &Address) -> World {
    World {
        access: Authority::create_access("example-org", address, NOW).unwrap(),
        agent: Authority::create_agent("example-org", NOW).unwrap(),
        address: address.clone(),
    }
}

fn root_fields(w: &World) {
    // access CA, C7 3 and 3.1
    let access = extensions(w.access.cert_der()).unwrap();
    assert_eq!(
        oids(w.access.cert_der()),
        expect(&[
            (BC, true),
            (KU, true),
            (EKU, false),
            (SKI, false),
            (NC, true)
        ])
    );
    assert_eq!(
        value_of(w.access.cert_der(), BC),
        [0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00],
        "CA:TRUE, pathlen 0"
    );
    assert_eq!(
        value_of(w.access.cert_der(), KU),
        [0x03, 0x02, 0x01, 0x06],
        "keyCertSign and cRLSign"
    );
    assert_eq!(
        value_of(w.access.cert_der(), NC),
        access_name_constraints_der(&w.address)
    );
    assert!(access.iter().any(|e| e.oid == NC && e.critical));
    // agent CA: the same without the constraints
    assert_eq!(
        oids(w.agent.cert_der()),
        expect(&[(BC, true), (KU, true), (EKU, false), (SKI, false)])
    );
    for (ca, suffix, days) in [(&w.access, "access CA", 3652), (&w.agent, "agent CA", 3652)] {
        let seen = inspect(ca.cert_der()).unwrap();
        assert_eq!(seen.subject_cn, format!("example-org {suffix}"));
        assert_eq!(seen.subject, seen.issuer, "self signed");
        assert_eq!(seen.not_before, NOW - 300);
        assert_eq!(seen.not_after, NOW - 300 + days * 86_400);
        assert_eq!(
            value_of(ca.cert_der(), EKU),
            [
                &[0x30, 0x14, 0x06, 0x08][..],
                CLIENT_AUTH,
                &[0x06, 0x08],
                SERVER_AUTH
            ]
            .concat()
        );
    }
}

fn leaf_fields(w: &World) {
    let person = w.access.person("admin-ops", NOW).unwrap();
    let people = w.access.people_listener(NOW).unwrap();
    let node = w.agent.node("web-1", &[7u8; 32], NOW).unwrap();
    let agent = w.agent.agent_listener(&w.address, NOW).unwrap();
    let with_san = expect(&[
        (BC, true),
        (KU, true),
        (EKU, false),
        (SAN, false),
        (SKI, false),
        (AKI, false),
    ]);
    assert_eq!(oids(&person.cert_der), with_san);
    assert_eq!(oids(&people.cert_der), with_san);
    assert_eq!(oids(&agent.cert_der), with_san);
    assert_eq!(
        oids(&node.cert_der),
        expect(&[
            (BC, true),
            (KU, true),
            (EKU, false),
            (SKI, false),
            (AKI, false)
        ]),
        "a node has no names"
    );
    for issued in [&person, &people, &node, &agent] {
        assert_eq!(value_of(&issued.cert_der, BC), [0x30, 0x00], "CA:FALSE");
        assert_eq!(
            value_of(&issued.cert_der, KU),
            [0x03, 0x02, 0x07, 0x80],
            "digitalSignature"
        );
    }
    let eku = |usage: &[u8]| [&[0x30, 0x0a, 0x06, 0x08][..], usage].concat();
    assert_eq!(value_of(&person.cert_der, EKU), eku(CLIENT_AUTH));
    assert_eq!(value_of(&node.cert_der, EKU), eku(CLIENT_AUTH));
    assert_eq!(value_of(&people.cert_der, EKU), eku(SERVER_AUTH));
    assert_eq!(value_of(&agent.cert_der, EKU), eku(SERVER_AUTH));
    // names and lives
    let (kind_dns, kind_ip) = (0x82u8, 0x87u8);
    let own = match &w.address {
        Address::Ip(ip) => (kind_ip, ip.octets().to_vec()),
        Address::Dns(name) => (kind_dns, name.clone().into_bytes()),
    };
    // A people listener on an IP address has a dNSName too (C7 section 4).
    let mut people_names = vec![own.clone()];
    if matches!(w.address, Address::Ip(_)) {
        people_names.push((kind_dns, b"listener.horizon.invalid".to_vec()));
    }
    assert_eq!(san_entries(&people.cert_der), people_names);
    assert_eq!(san_entries(&agent.cert_der), vec![own]);
    let person_name = match &w.address {
        Address::Ip(_) => "admin-ops.invalid".to_owned(),
        Address::Dns(name) => format!("admin-ops.{name}"),
    };
    assert_eq!(
        san_entries(&person.cert_der),
        vec![(kind_dns, person_name.into_bytes())]
    );
    for (issued, cn, days) in [
        (&person, "admin-ops", 365),
        (&people, w.address.text().as_str(), 90),
        (&node, "node-web-1", 90),
        (&agent, w.address.text().as_str(), 90),
    ] {
        let seen = inspect(&issued.cert_der).unwrap();
        assert_eq!(seen.subject_cn, cn);
        assert_eq!(seen.not_before, NOW - 300);
        assert_eq!(seen.not_after, NOW + days * 86_400);
        assert_eq!(seen.serial, issued.serial);
    }
    assert!(person.key_pkcs8.is_some() && people.key_pkcs8.is_some() && agent.key_pkcs8.is_some());
    assert!(node.key_pkcs8.is_none(), "a node's key is made on the node");
}

fn verification(w: &World) {
    let person = w.access.person("admin-ops", NOW).unwrap();
    let people = w.access.people_listener(NOW).unwrap();
    let node = w.agent.node("web-1", &[7u8; 32], NOW).unwrap();
    let agent = w.agent.agent_listener(&w.address, NOW).unwrap();
    let (access_root, agent_root) = (w.access.cert_der(), w.agent.cert_der());
    // the four that pass
    assert!(verify(
        &person.cert_der,
        access_root,
        KeyUsage::client_auth(),
        NOW
    ));
    assert!(verify(
        &people.cert_der,
        access_root,
        KeyUsage::server_auth(),
        NOW
    ));
    assert!(verify(
        &node.cert_der,
        agent_root,
        KeyUsage::client_auth(),
        NOW
    ));
    assert!(verify(
        &agent.cert_der,
        agent_root,
        KeyUsage::server_auth(),
        NOW
    ));
    // a person is not a server, and a listener is not a client
    assert!(!verify(
        &person.cert_der,
        access_root,
        KeyUsage::server_auth(),
        NOW
    ));
    assert!(!verify(
        &people.cert_der,
        access_root,
        KeyUsage::client_auth(),
        NOW
    ));
    // the wrong tree
    assert!(!verify(
        &person.cert_der,
        agent_root,
        KeyUsage::client_auth(),
        NOW
    ));
    assert!(!verify(
        &node.cert_der,
        access_root,
        KeyUsage::client_auth(),
        NOW
    ));
    assert!(!verify(
        &agent.cert_der,
        access_root,
        KeyUsage::server_auth(),
        NOW
    ));
    // not yet valid, expired
    assert!(!verify(
        &person.cert_der,
        access_root,
        KeyUsage::client_auth(),
        NOW - 3600
    ));
    assert!(!verify(
        &person.cert_der,
        access_root,
        KeyUsage::client_auth(),
        NOW + 366 * 86_400
    ));
    assert!(!verify(
        &node.cert_der,
        agent_root,
        KeyUsage::client_auth(),
        NOW + 91 * 86_400
    ));
}

fn constraints(w: &World) {
    let other_ip: IpAddr = "10.0.0.6".parse().unwrap();
    let evil: Vec<(&str, Vec<TestName>)> = vec![
        ("another IPv4 address", vec![TestName::Ip(other_ip)]),
        (
            "another DNS name",
            vec![TestName::Dns("evil.example.com".into())],
        ),
        (
            "a DNS name that only ends like ours",
            vec![TestName::Dns("xhorizon.example.com".into())],
        ),
        (
            "an IPv6 address",
            vec![TestName::Ip("::1".parse().unwrap())],
        ),
        (
            "an email",
            vec![TestName::Email("a@evil.example.com".into())],
        ),
        (
            "a URI",
            vec![TestName::Uri("https://evil.example.com/".into())],
        ),
        (
            "the right name and a wrong one together",
            vec![
                TestName::Dns("admin-ops.invalid".into()),
                TestName::Dns("evil.example.com".into()),
            ],
        ),
    ];
    for (what, names) in evil {
        let made = w
            .access
            .sign_anything(
                "admin-ops",
                names,
                ExtendedKeyUsagePurpose::ClientAuth,
                365,
                NOW,
            )
            .unwrap();
        assert!(
            !verify(
                &made.cert_der,
                w.access.cert_der(),
                KeyUsage::client_auth(),
                NOW
            ),
            "{what} was accepted"
        );
        let as_server = w
            .access
            .sign_anything(
                "evil",
                vec![TestName::Dns("evil.example.com".into())],
                ExtendedKeyUsagePurpose::ServerAuth,
                90,
                NOW,
            )
            .unwrap();
        assert!(
            !verify(
                &as_server.cert_der,
                w.access.cert_der(),
                KeyUsage::server_auth(),
                NOW
            ),
            "{what} as a server was accepted"
        );
    }
    // the name of the address itself is fine, as a server and as a person's own name
    let ok = w.access.people_listener(NOW).unwrap();
    assert!(verify(
        &ok.cert_der,
        w.access.cert_der(),
        KeyUsage::server_auth(),
        NOW
    ));
}

fn real_openssl() -> Option<String> {
    let candidates = [std::env::var("SW_OPENSSL").ok(), Some("openssl".to_owned())];
    for path in candidates.into_iter().flatten() {
        let out = Command::new(&path).arg("version").output().ok()?;
        if String::from_utf8_lossy(&out.stdout).starts_with("OpenSSL") {
            return Some(path);
        }
    }
    None
}

fn with_openssl(w: &World) {
    let Some(openssl) = real_openssl() else {
        eprintln!(
            "profiles: no OpenSSL (LibreSSL does not enforce the name constraints), so the openssl verify lines are skipped"
        );
        return;
    };
    let dir = std::env::temp_dir().join(format!("sw-pki-profiles-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, issued: &Issued| {
        let path = dir.join(name);
        std::fs::write(&path, pem_encode("CERTIFICATE", &issued.cert_der)).unwrap();
        path
    };
    let roots = |name: &str, ca: &Authority| {
        let path = dir.join(name);
        std::fs::write(&path, ca.cert_pem()).unwrap();
        path
    };
    let (access_ca, agent_ca) = (
        roots("access-ca.pem", &w.access),
        roots("agent-ca.pem", &w.agent),
    );
    let person = write("person.pem", &w.access.person("admin-ops", NOW).unwrap());
    let people = write("people.pem", &w.access.people_listener(NOW).unwrap());
    let node = write("node.pem", &w.agent.node("web-1", &[7u8; 32], NOW).unwrap());
    let agent = write(
        "agent.pem",
        &w.agent.agent_listener(&w.address, NOW).unwrap(),
    );
    let check = |ca: &std::path::Path, purpose: &str, cert: &std::path::Path| {
        Command::new(&openssl)
            .args([
                "verify",
                "-attime",
                &(NOW + 60).to_string(),
                "-CAfile",
                ca.to_str().unwrap(),
                "-purpose",
                purpose,
                cert.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    };
    // C7 4.1: the first four pass, the last four fail
    assert!(check(&access_ca, "sslclient", &person));
    assert!(check(&access_ca, "sslserver", &people));
    assert!(check(&agent_ca, "sslclient", &node));
    assert!(check(&agent_ca, "sslserver", &agent));
    assert!(
        !check(&access_ca, "sslserver", &person),
        "a person is not a server"
    );
    assert!(!check(&agent_ca, "sslclient", &person), "the wrong tree");
    assert!(!check(&access_ca, "sslclient", &node), "the wrong tree");
    assert!(!check(&access_ca, "sslserver", &agent), "the wrong tree");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn profiles() {
    for address in addresses() {
        let w = world(&address);
        root_fields(&w);
        leaf_fields(&w);
        verification(&w);
        constraints(&w);
        with_openssl(&w);
    }
}

#[test]
fn serials_are_read_back_in_one_form() {
    let w = world(&Address::parse("10.0.0.5").unwrap());
    let (mut padded, mut short) = (0, 0);
    for _ in 0..600 {
        let made = w.access.person("admin-ops", NOW).unwrap();
        let client = read_client(&made.cert_der).unwrap();
        assert_eq!(client.serial, made.serial);
        assert_eq!(client.serial.to_hex().len(), 32);
        let content = inspect(&made.cert_der).unwrap();
        assert_eq!(content.serial, made.serial);
        // count the DER forms that occurred: a leading pad byte, and a dropped zero byte
        match made.serial.as_bytes()[0] {
            0x80..=0xff => padded += 1,
            0x00 => short += 1,
            _ => {}
        }
    }
    assert!(
        padded > 100,
        "serials with the top bit set were made: {padded}"
    );
    let _ = short;
}

#[test]
fn an_authority_loads_only_what_it_made() {
    let address = Address::parse("10.0.0.5").unwrap();
    let access = Authority::create_access("example-org", &address, NOW).unwrap();
    let agent = Authority::create_agent("example-org", NOW).unwrap();
    // round trip: a loaded authority signs certificates that verify under the same root
    let loaded = Authority::load(
        Kind::Access,
        "example-org",
        Some(&address),
        access.cert_der(),
        access.key_pkcs8().as_slice(),
    )
    .unwrap();
    let person = loaded.person("admin-ops", NOW + 60).unwrap();
    assert!(verify(
        &person.cert_der,
        access.cert_der(),
        KeyUsage::client_auth(),
        NOW + 120
    ));
    let loaded_agent = Authority::load(
        Kind::Agent,
        "example-org",
        None,
        agent.cert_der(),
        agent.key_pkcs8().as_slice(),
    )
    .unwrap();
    let node = loaded_agent.node("web-1", &[9u8; 32], NOW + 60).unwrap();
    assert!(verify(
        &node.cert_der,
        agent.cert_der(),
        KeyUsage::client_auth(),
        NOW + 120
    ));
    // refusals: another organisation, another address, another key, the other kind, a key that is not the CA's
    let key = access.key_pkcs8();
    let other_key = Authority::create_access("example-org", &address, NOW)
        .unwrap()
        .key_pkcs8();
    let other_address = Address::parse("10.0.0.6").unwrap();
    assert!(
        Authority::load(
            Kind::Access,
            "other-org",
            Some(&address),
            access.cert_der(),
            key.as_slice()
        )
        .is_err()
    );
    assert!(
        Authority::load(
            Kind::Access,
            "example-org",
            Some(&other_address),
            access.cert_der(),
            key.as_slice()
        )
        .is_err()
    );
    assert!(
        Authority::load(
            Kind::Access,
            "example-org",
            Some(&address),
            access.cert_der(),
            other_key.as_slice()
        )
        .is_err()
    );
    assert!(
        Authority::load(
            Kind::Agent,
            "example-org",
            None,
            access.cert_der(),
            key.as_slice()
        )
        .is_err()
    );
    assert!(
        Authority::load(
            Kind::Access,
            "example-org",
            Some(&address),
            agent.cert_der(),
            agent.key_pkcs8().as_slice()
        )
        .is_err()
    );
    assert!(
        Authority::load(
            Kind::Access,
            "example-org",
            Some(&address),
            access.cert_der(),
            &[1, 2, 3]
        )
        .is_err()
    );
    // an authority signs only its own kinds
    assert!(access.node("web-1", &[7u8; 32], NOW).is_err());
    assert!(agent.person("admin-ops", NOW).is_err());
    // names are `name`s of C1
    assert!(access.person("Admin Ops", NOW).is_err());
    assert!(agent.node("web_1", &[7u8; 32], NOW).is_err());
}

#[test]
fn the_validity_of_the_authority_bounds_what_it_signs() {
    let address = Address::parse("10.0.0.5").unwrap();
    let access = Authority::create_access("example-org", &address, NOW).unwrap();
    let late = NOW + 3652 * 86_400 - 86_400; // a day before the root ends: a person's 365 days would outlast it
    assert!(access.person("admin-ops", late).is_err());
    assert!(
        access.person("admin-ops", NOW - 7200).is_err(),
        "before the root begins"
    );
    assert!(access.person("admin-ops", NOW + 86_400).is_ok());
}
