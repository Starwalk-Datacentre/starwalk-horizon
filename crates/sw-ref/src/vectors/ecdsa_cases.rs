//! Signatures of a hardware key on P-256 (C1 6.4): the innermost blob by itself (`sshsig-ecdsa`)
//! and whole signature files in the group `sshsig`.
//!
//! The numbers below were made once, outside this repository, with the arithmetic of the curve
//! written out and no library, for a TEST KEY whose private half is 32 bytes of 0x44.
//! `ssh-keygen -Y verify` of OpenSSH 10.5 accepted each of them, and does it again in
//! `tests/openssh.rs`.

use super::Set;
use super::sig_cases::{Sigs, Want, flip, keys_file};
use crate::prim::{hex, sha256};
use crate::sshsig::{
    SK_ECDSA, armor, authorized_line, blob_with, read_sk_ecdsa, sk_ecdsa_blob, sk_ecdsa_numbers,
    sk_ecdsa_signature,
};
use crate::text::Code;
use crate::wire::put_string;

/// What was signed, and for which use.
const MESSAGE: &[u8] = b"a message to sign\n";
const NAMESPACE: &[u8] = b"starwalk-intent";

/// The public half of the test key.
const POINT: &str = "045b36890dacbd7c9a96bb74a1ee28b3d2d75b72e09a20ef25cf8e6fd8a9f0350d\
                     0e14bed8d4682a34d83538bdff5b96e89a6666ec0db5745d02fa1210072df75a";

/// The order of the curve.
const ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

/// The signatures: a name that says how long the numbers are when written, `r`, `s`, the flags
/// and the counter.
const SIGNED: [(&str, &str, &str, u8, u32); 7] = [
    (
        "r-33-bytes",
        "ff68b241a23517d7fb91b148f1d94c63e4bc95ff0f551b837790f41f15d40154",
        "7e385542750ab630165e05a42e85b6af9d502f33c09b8656c08a5040d6384123",
        1,
        7,
    ),
    (
        "both-32-bytes",
        "4314cc6ebb8786a229c204740d80d24e53a652670cdf83e7593a6d87f1d55fec",
        "1e8716ab37e8a1e9492fb16a3c877f9d663e2e74ae99c410fb47f97557e1879d",
        1,
        8,
    ),
    (
        "s-33-bytes",
        "27e4ee58ed75ad8aedbc136a224a89e6dcdd3651af190a8056773543818ce34a",
        "8a50cfcb7eacca14be739d3b628c73fefd9e33dc9155c181c1342e7352cb8ff6",
        1,
        9,
    ),
    (
        "both-33-bytes",
        "fdc58c85fa360ed2efd8ed770999815a5a63fa1924214e1e24bb675afadc36de",
        "9ca55dede87f1a91b4569da3540b2d4df434d45a2d8253afc2682e0fdd5c1ed2",
        1,
        10,
    ),
    (
        "r-31-bytes",
        "000977fbed054f4de295b512cd53ddc1478c75dfcb371ca4a6c0ba4ae815963c",
        "5f109dc698138e6f4ce545aa10b5f01c0e4522709cf022729ee92b13f0122b1d",
        1,
        11,
    ),
    (
        "s-31-bytes",
        "4b2764438f9226935a0128198366fffd790f646bc62903db610af184dd4d0201",
        "00380eb219e07fe55f4aa29e58c3d7085cbbb05bac767358102d3f11fdd0854f",
        1,
        12,
    ),
    (
        "flags-5-and-the-largest-counter",
        "4b2764438f9226935a0128198366fffd790f646bc62903db610af184dd4d0201",
        "43e6c9c5baa6393a28d1576bb7614db1068014d49a52d53ba18fafc4d3f3d8ef",
        5,
        u32::MAX,
    ),
];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|i| text.get(2 * i..2 * i + 2))
        .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
        .collect()
}

fn number(text: &str) -> Result<[u8; 32], String> {
    unhex(text)
        .try_into()
        .map_err(|_| format!("not 32 bytes: {text}"))
}

/// `a - b`, for two numbers of 32 bytes of which the first is the larger.
fn minus(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for ((to, x), y) in out.iter_mut().zip(a).zip(b).rev() {
        let d = i16::from(*x) - i16::from(*y) - borrow;
        borrow = i16::from(d < 0);
        *to = u8::try_from(d.rem_euclid(256)).unwrap_or(0);
    }
    out
}

/// The verdict on the innermost blob.
pub(super) fn verdict(blob: &[u8]) -> String {
    match read_sk_ecdsa(blob) {
        Ok(_) => format!("accept sha256:{}", hex(&sha256(blob))),
        Err(e) => format!("refuse {}", e.code.as_str()),
    }
}

/// Adds the cases.
///
/// # Errors
///
/// A case that did not come out as it was meant to.
pub fn add_all(set: &mut Set) -> Result<(), String> {
    shape(set)?;
    whole(&mut Sigs { set })
}

/// The group `sshsig-ecdsa`: only the form of the numbers, the flags and the counter.
fn shape(set: &mut Set) -> Result<(), String> {
    let mut add = |name: &str, blob: Vec<u8>, good: bool| {
        let line = verdict(&blob);
        if line.starts_with("accept") != good {
            return Err(format!("sshsig-ecdsa/{name} came out as: {line}"));
        }
        set.add("sshsig-ecdsa", name, vec![("in", blob)], &line);
        Ok(())
    };
    for (name, r, s, flags, counter) in SIGNED {
        let numbers = sk_ecdsa_numbers(&number(r)?, &number(s)?);
        let blob = sk_ecdsa_signature(&numbers, flags, counter);
        add(&format!("valid-{name}"), blob, true)?;
    }
    // one number at a time, beside a good one
    let good = put_string(&[1]);
    let order = number(ORDER)?;
    let mut below = order;
    below[31] -= 1;
    let mut above = order;
    above[31] += 1;
    let positive = |n: &[u8; 32]| [&[0u8][..], n].concat();
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("1", vec![1], true),
        ("127", vec![0x7f], true),
        ("128", vec![0, 0x80], true),
        ("order-minus-1", positive(&below), true),
        ("order", positive(&order), false),
        ("order-plus-1", positive(&above), false),
        ("largest-of-256-bits", positive(&[0xff; 32]), false),
        ("0-as-nothing", vec![], false),
        ("0-as-a-byte", vec![0], false),
        ("0-as-two-bytes", vec![0, 0], false),
        ("negative", vec![0x80], false),
        ("negative-of-32-bytes", below.to_vec(), false),
        ("1-with-a-zero-in-front", vec![0, 1], false),
        ("128-with-two-zeros-in-front", vec![0, 0, 0x80], false),
        ("33-bytes-without-a-zero", vec![1; 33], false),
        ("34-bytes", [vec![0, 0x80], vec![0; 32]].concat(), false),
        ("300-bytes", vec![1; 300], false),
    ];
    for (name, bytes, ok) in cases {
        let bytes = put_string(&bytes);
        add(
            &format!("r-is-{name}"),
            sk_ecdsa_signature(&[bytes.clone(), good.clone()].concat(), 1, 1),
            ok,
        )?;
        add(
            &format!("s-is-{name}"),
            sk_ecdsa_signature(&[good.clone(), bytes].concat(), 1, 1),
            ok,
        )?;
    }
    // the blob around them
    let numbers = [good.clone(), good.clone()].concat();
    let blob = sk_ecdsa_signature(&numbers, 1, 1);
    for n in 0..blob.len() {
        let cut = blob.get(..n).unwrap_or_default().to_vec();
        if n % 7 == 0 || n + 6 > blob.len() {
            add(&format!("truncated-to-{n}-bytes"), cut, false)?;
        }
    }
    add("one-byte-too-many", [&blob[..], b"\0"].concat(), false)?;
    for (name, numbers) in [
        ("no-numbers", vec![]),
        ("one-number", good.clone()),
        ("three-numbers", [numbers.clone(), good.clone()].concat()),
        ("a-byte-after-the-numbers", [&numbers[..], b"\0"].concat()),
        ("64-bytes-and-no-lengths", vec![1; 64]),
        (
            "a-number-longer-than-the-numbers",
            [&good[..], &[0, 0, 0, 9, 1]].concat(),
        ),
    ] {
        add(name, sk_ecdsa_signature(&numbers, 1, 1), false)?;
    }
    for (name, kind) in [
        (
            "of-the-other-hardware-key",
            &b"sk-ssh-ed25519@openssh.com"[..],
        ),
        ("of-a-software-key-on-p-256", b"ecdsa-sha2-nistp256"),
        ("without-sk", b"ecdsa-sha2-nistp256@openssh.com"),
        ("empty", b""),
    ] {
        let rest = blob.get(4 + SK_ECDSA.len()..).unwrap_or_default();
        add(
            &format!("type-{name}"),
            [put_string(kind), rest.to_vec()].concat(),
            false,
        )?;
    }
    Ok(())
}

/// Whole signature files, in the group `sshsig`, which `ssh-keygen` checks too.
fn whole(s: &mut Sigs<'_>) -> Result<(), String> {
    let point = unhex(POINT);
    let public = sk_ecdsa_blob(&point, b"ssh:");
    let line_of = |blob: &[u8]| authorized_line(blob).ok_or("a key line");
    let keys = keys_file(&[&line_of(&public)?]);
    let file = |public: &[u8], signature: &[u8]| armor(&blob_with(public, NAMESPACE, signature));
    let order = number(ORDER)?;
    for (name, r, second, flags, counter) in SIGNED {
        let (r, second) = (number(r)?, number(second)?);
        let signature = sk_ecdsa_signature(&sk_ecdsa_numbers(&r, &second), flags, counter);
        let sig = file(&public, &signature);
        let case = format!("valid-ecdsa-{name}");
        s.verify_case(&case, MESSAGE, &sig, &keys, NAMESPACE, Want::Accept)?;
    }
    let (_, r, second, flags, counter) = SIGNED[0];
    let (r, second) = (number(r)?, number(second)?);
    let numbers = sk_ecdsa_numbers(&r, &second);
    let signature = sk_ecdsa_signature(&numbers, flags, counter);
    // the second signature that every ECDSA signature has
    let other = sk_ecdsa_signature(
        &sk_ecdsa_numbers(&r, &minus(&order, &second)),
        flags,
        counter,
    );
    let sig = file(&public, &other);
    s.verify_case(
        "valid-ecdsa-the-second-form-of-one-signature",
        MESSAGE,
        &sig,
        &keys,
        NAMESPACE,
        Want::Accept,
    )?;
    let bad = Want::Refuse(Code::BadSignature);
    let good = file(&public, &signature);
    let mut refuse = |name: &str, message: &[u8], sig: &[u8], keys: &[u8], ns: &[u8], want| {
        s.verify_case(&format!("ecdsa-{name}"), message, sig, keys, ns, want)
    };
    refuse(
        "another-message",
        b"a message to sign",
        &good,
        &keys,
        NAMESPACE,
        bad,
    )?;
    refuse(
        "another-namespace",
        MESSAGE,
        &good,
        &keys,
        b"starwalk-policy",
        bad,
    )?;
    let n = signature.len();
    for (name, at) in [
        ("r", 4 + SK_ECDSA.len() + 4 + 4 + 20),
        ("s", n - 5 - 20),
        ("the-flags", n - 5),
        ("the-counter", n - 1),
    ] {
        let sig = file(&public, &flip(&signature, at, 4));
        refuse(
            &format!("bit-flipped-in-{name}"),
            MESSAGE,
            &sig,
            &keys,
            NAMESPACE,
            bad,
        )?;
    }
    let swapped = sk_ecdsa_signature(&sk_ecdsa_numbers(&second, &r), flags, counter);
    refuse(
        "numbers-swapped",
        MESSAGE,
        &file(&public, &swapped),
        &keys,
        NAMESPACE,
        bad,
    )?;
    let over = sk_ecdsa_signature(&sk_ecdsa_numbers(&order, &second), flags, counter);
    refuse(
        "r-is-the-order",
        MESSAGE,
        &file(&public, &over),
        &keys,
        NAMESPACE,
        bad,
    )?;
    let more = [&signature[..], b"\0"].concat();
    refuse(
        "a-byte-after-the-counter",
        MESSAGE,
        &file(&public, &more),
        &keys,
        NAMESPACE,
        bad,
    )?;
    // a key of the right form that is no point of the curve
    let mut off = point.clone();
    if let Some(last) = off.last_mut() {
        *last ^= 1;
    }
    let off = sk_ecdsa_blob(&off, b"ssh:");
    let off_keys = keys_file(&[&line_of(&off)?]);
    refuse(
        "key-off-the-curve",
        MESSAGE,
        &file(&off, &signature),
        &off_keys,
        NAMESPACE,
        bad,
    )?;
    // the application is a part of the key and of what was signed
    let elsewhere = sk_ecdsa_blob(&point, b"ssh:other");
    let other_keys = keys_file(&[&line_of(&elsewhere)?]);
    let unknown = Want::Refuse(Code::UnknownSigner);
    refuse(
        "key-with-another-application",
        MESSAGE,
        &good,
        &other_keys,
        NAMESPACE,
        unknown,
    )?;
    let sig = file(&elsewhere, &signature);
    refuse(
        "signed-for-another-application",
        MESSAGE,
        &sig,
        &other_keys,
        NAMESPACE,
        bad,
    )?;
    // the types of the key and of the signature belong together
    let ed = [
        put_string(b"sk-ssh-ed25519@openssh.com"),
        put_string(&[1; 64]),
        vec![1, 0, 0, 0, 1],
    ]
    .concat();
    refuse(
        "signature-of-the-other-type",
        MESSAGE,
        &file(&public, &ed),
        &keys,
        NAMESPACE,
        bad,
    )
}
