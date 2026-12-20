//! The reader's refusals of contract C7 section 5, all in the test `package_refusals`, and the round trip.
//! Self contained: the key is made here, and the "certificates" are small DER sequences, because the reader
//! treats a certificate as opaque. The test of a real package with real certificates is in `package.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use std::time::Instant;
use sw_pkcs12::{
    Error, MAX_ITERATIONS, Material, Params, assemble, assemble_raw, bmp_password, contents, read,
    read_with, write, write_with,
};

const PASS: &str = "cobalt-meadow-lantern-orbit-velvet";
const LEAF: &[u8] = &[0x30, 0x03, 0x04, 0x01, 0x01];
const CA: &[u8] = &[0x30, 0x03, 0x04, 0x01, 0x02];
const FAST: Params = Params {
    iterations: 100,
    salt_len: 16,
};

fn key() -> Vec<u8> {
    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap()
        .as_ref()
        .to_vec()
}

fn material(k: &[u8]) -> Material<'_> {
    Material {
        key_pkcs8: k,
        leaf_cert: LEAF,
        ca_cert: CA,
        friendly_name: "StarWalk example-org admin-ops",
    }
}

fn fast_file() -> Vec<u8> {
    write_with(&bmp_password(PASS).unwrap(), &material(&key()), FAST).unwrap()
}

// A few bytes of DER, for the shapes that the writer never makes.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match u8::try_from(content.len()) {
        Ok(n) if n < 0x80 => out.push(n),
        _ => {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(content.len()).unwrap().to_be_bytes());
        }
    }
    out.extend_from_slice(content);
    out
}

/// The next element of some DER: its tag, its content and what follows.
fn split(bytes: &[u8]) -> (u8, &[u8], &[u8]) {
    let (tag, rest) = (bytes[0], &bytes[1..]);
    let (len, rest) = if rest[0] < 0x80 {
        (usize::from(rest[0]), &rest[1..])
    } else {
        let n = usize::from(rest[0] & 0x7f);
        let len = rest[1..=n]
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        (len, &rest[1 + n..])
    };
    (tag, &rest[..len], &rest[len..])
}

const DATA_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];

/// A ContentInfo of type data holding `inner`.
fn data_content(inner: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[tlv(0x06, &DATA_OID), tlv(0xa0, &tlv(0x04, inner))].concat(),
    )
}

/// A SafeBag of type certBag holding an X.509 certificate.
fn certificate_bag(cert: &[u8]) -> Vec<u8> {
    const CERT_BAG: [u8; 11] = [
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
    ];
    const X509: [u8; 10] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
    let value = tlv(
        0x30,
        &[tlv(0x06, &X509), tlv(0xa0, &tlv(0x04, cert))].concat(),
    );
    tlv(0x30, &[tlv(0x06, &CERT_BAG), tlv(0xa0, &value)].concat())
}

#[test]
fn round_trip_at_the_profile() {
    let k = key();
    let file = write(PASS, &material(&k)).unwrap();
    let opened = read(&file, PASS).unwrap();
    assert_eq!(opened.key_pkcs8.as_slice(), k.as_slice());
    assert_eq!(opened.leaf_cert, LEAF);
    assert_eq!(opened.ca_certs, vec![CA.to_vec()]);
    assert_eq!(
        opened.friendly_name.as_deref(),
        Some("StarWalk example-org admin-ops")
    );
}

#[test]
fn two_writes_differ_but_both_read() {
    let k = key();
    let pw = bmp_password(PASS).unwrap();
    let (f1, f2) = (
        write_with(&pw, &material(&k), FAST).unwrap(),
        write_with(&pw, &material(&k), FAST).unwrap(),
    );
    assert_ne!(f1, f2, "salts are random");
    assert!(read(&f1, PASS).is_ok() && read(&f2, PASS).is_ok());
}

fn a_wrong_passphrase() {
    assert_eq!(
        read(&fast_file(), "cobalt-meadow-lantern-orbit-velvex").unwrap_err(),
        Error::Mac
    );
}

fn a_changed_byte() {
    let file = fast_file();
    // the file ends with: MAC digest (20 bytes), salt (2 + 16 bytes), iterations (3 bytes)
    let mut f = file.clone();
    let at = f.len() - (3 + 18) - 1;
    f[at] ^= 0x01;
    assert_eq!(read(&f, PASS).unwrap_err(), Error::Mac);
    let mut f = file;
    let mid = f.len() / 2;
    f[mid] ^= 0x80;
    assert_eq!(read(&f, PASS).unwrap_err(), Error::Mac);
}

fn every_truncation() {
    let file = fast_file();
    for n in 0..file.len() {
        assert!(
            read(&file[..n], PASS).is_err(),
            "prefix of {n} bytes was accepted"
        );
    }
}

fn bytes_left_over() {
    let mut f = fast_file();
    f.push(0);
    assert_eq!(read(&f, PASS).unwrap_err(), Error::Der("trailing bytes"));
}

fn a_file_over_the_size_cap() {
    assert_eq!(
        read(&vec![0x30; 70_000], PASS).unwrap_err(),
        Error::TooLarge
    );
}

fn huge_length_fields() {
    let file = fast_file();
    for bomb in [
        &[0x84u8, 0xff, 0xff, 0xff, 0xff][..],
        &[0x83, 0xff, 0xff, 0xff],
        &[0x82, 0xff, 0xff],
        &[0x80],
    ] {
        let mut f = vec![0x30];
        f.extend_from_slice(bomb);
        f.extend_from_slice(&file[4..]);
        let t = Instant::now();
        assert!(read(&f, PASS).is_err());
        assert!(t.elapsed().as_millis() < 50, "a length field cost work");
    }
}

fn iteration_counts() {
    let k = key();
    let m = material(&k);
    let pw = bmp_password(PASS).unwrap();
    let (certs, keys) = contents(&pw, &m, FAST).unwrap();
    // in the MAC
    let f = assemble(
        &pw,
        &certs,
        &keys,
        Params {
            iterations: MAX_ITERATIONS + 1,
            salt_len: 16,
        },
    )
    .unwrap();
    assert_eq!(read_with(&f, &pw).unwrap_err(), Error::Iterations);
    // in the key bag only: the MAC and the certificates stay at 100
    let (_, keys_high) = contents(
        &pw,
        &m,
        Params {
            iterations: 2_000_000,
            salt_len: 16,
        },
    )
    .unwrap();
    let f = assemble(&pw, &certs, &keys_high, FAST).unwrap();
    assert_eq!(read_with(&f, &pw).unwrap_err(), Error::Iterations);
    // zero is refused by the writer too
    let zero = Params {
        iterations: 0,
        salt_len: 16,
    };
    assert_eq!(
        assemble(&pw, &certs, &keys, zero).unwrap_err(),
        Error::Iterations
    );
}

fn salt_lengths() {
    let k = key();
    let pw = bmp_password(PASS).unwrap();
    for salt_len in [0usize, 7, 65, 200] {
        let p = Params {
            iterations: 100,
            salt_len,
        };
        let f = write_with(&pw, &material(&k), p).unwrap();
        assert_eq!(
            read_with(&f, &pw).unwrap_err(),
            Error::Der("salt length"),
            "a salt of {salt_len} bytes"
        );
    }
    for salt_len in [8usize, 64] {
        let p = Params {
            iterations: 100,
            salt_len,
        };
        let f = write_with(&pw, &material(&k), p).unwrap();
        assert!(read_with(&f, &pw).is_ok(), "a salt of {salt_len} bytes");
    }
}

fn counts() {
    let pw = bmp_password(PASS).unwrap();
    let empty = data_content(&[0x30, 0x00]);
    // four contents are the most
    let four = vec![empty.clone(); 4];
    let f = assemble_raw(&pw, &four, FAST).unwrap();
    assert_eq!(
        read_with(&f, &pw).unwrap_err(),
        Error::Layout("no private key")
    );
    let five = vec![empty; 5];
    let f = assemble_raw(&pw, &five, FAST).unwrap();
    assert_eq!(
        read_with(&f, &pw).unwrap_err(),
        Error::Layout("too many contents")
    );
    // eight bags are the most. Nine certificate bags: the count is checked as each bag is reached.
    let nine = tlv(0x30, &vec![certificate_bag(LEAF); 9].concat());
    let f = assemble_raw(&pw, &[data_content(&nine)], FAST).unwrap();
    assert_eq!(
        read_with(&f, &pw).unwrap_err(),
        Error::Layout("too many bags")
    );
}

fn no_mac() {
    // A valid file is a SEQUENCE of the version, the authenticated safe and the MAC. Cut the MAC off.
    let file = fast_file();
    let (_, pfx, rest) = split(&file);
    assert!(rest.is_empty());
    let (_, version, after) = split(pfx);
    let (_, _, mac) = split(after);
    assert!(!mac.is_empty());
    let cut = &pfx[..pfx.len() - mac.len()];
    assert_eq!(&cut[..3], &tlv(0x02, version)[..3]);
    let without = tlv(0x30, cut);
    assert!(
        read(&without, PASS).is_err(),
        "a package with no MAC was read"
    );
}

fn other_algorithms() {
    let k = key();
    let pw = bmp_password(PASS).unwrap();
    let (certs, keys) = contents(&pw, &material(&k), FAST).unwrap();
    // the key bag's algorithm 1.2.840.113549.1.12.1.3 becomes ...12.1.6 (RC2 40)
    let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];
    let at = keys.windows(oid.len()).position(|w| w == oid).unwrap();
    let mut changed = keys.clone();
    changed[at + 9] = 0x06;
    let f = assemble(&pw, &certs, &changed, FAST).unwrap();
    assert_eq!(
        read_with(&f, &pw).unwrap_err(),
        Error::Unsupported("encryption algorithm")
    );
    // a bag type that is neither key nor certificate: ...12.10.1.2 becomes ...12.10.1.5
    let bag = [
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
    ];
    let at = keys.windows(bag.len()).position(|w| w == bag).unwrap();
    let mut changed = keys;
    changed[at + 10] = 0x05;
    let f = assemble(&pw, &certs, &changed, FAST).unwrap();
    assert_eq!(
        read_with(&f, &pw).unwrap_err(),
        Error::Unsupported("bag type")
    );
    // the MAC algorithm, SHA-1 (1.3.14.3.2.26), becomes SHA-256's neighbour
    let sha1 = [0x2b, 0x0e, 0x03, 0x02, 0x1a];
    let mut f = fast_file();
    let at = f.windows(sha1.len()).rposition(|w| w == sha1).unwrap();
    f[at + 4] = 0x1b;
    assert_eq!(
        read(&f, PASS).unwrap_err(),
        Error::Unsupported("MAC algorithm")
    );
}

/// The passphrase hashed in the forms that C7 5 says fail: spike S3 found that every one of them is
/// refused by macOS, OpenSSL and LibreSSL, and ours refuses them too.
fn passphrase_forms() {
    let k = key();
    let good = write_with(&bmp_password(PASS).unwrap(), &material(&k), FAST).unwrap();
    let ascii = PASS.as_bytes();
    let no_terminator: Vec<u8> = ascii.iter().flat_map(|b| [0, *b]).collect();
    let little_endian: Vec<u8> = ascii.iter().flat_map(|b| [*b, 0]).chain([0, 0]).collect();
    for (what, form) in [
        ("raw ASCII", ascii.to_vec()),
        ("no terminator", no_terminator),
        ("UTF-16LE", little_endian),
    ] {
        assert_eq!(read_with(&good, &form).unwrap_err(), Error::Mac, "{what}");
    }
}

fn empty_and_other_passphrases() {
    assert_eq!(bmp_password("").unwrap_err(), Error::Passphrase);
    assert_eq!(
        bmp_password("caf\u{e9}-cobalt").unwrap_err(),
        Error::Passphrase
    );
    assert_eq!(
        bmp_password(&"a".repeat(257)).unwrap_err(),
        Error::Passphrase
    );
    let k = key();
    assert_eq!(write("", &material(&k)).unwrap_err(), Error::Passphrase);
    assert_eq!(read(&fast_file(), "").unwrap_err(), Error::Passphrase);
}

/// Contract C7 14, `package_refusals`: each refusal of section 5, the passphrase forms that must fail,
/// and an empty passphrase.
#[test]
fn package_refusals() {
    a_wrong_passphrase();
    a_changed_byte();
    every_truncation();
    bytes_left_over();
    a_file_over_the_size_cap();
    huge_length_fields();
    iteration_counts();
    salt_lengths();
    counts();
    no_mac();
    other_algorithms();
    passphrase_forms();
    empty_and_other_passphrases();
}
