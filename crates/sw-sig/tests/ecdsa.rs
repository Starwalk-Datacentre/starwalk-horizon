#![cfg(test)]
//! The named tests of C1 for `sk-ecdsa-sha2-nistp256@openssh.com`: `ecdsa_key_known_answers` and
//! `ecdsa_refuses_long_numbers_and_trailing_bytes`.
//!
//! The signature file below was made outside this repository, with the arithmetic of the curve
//! written out and no library, for a TEST KEY whose private half is 32 bytes of 0x44.
//! `ssh-keygen -Y verify` of OpenSSH 10.5 accepted it. The shared cases in
//! `tests/vectors/sshsig` hold more of them, and every run compares those with `ssh-keygen`.

use sw_sig::{Namespace, Require, armor, check_ecdsa, verify};
use sw_text::{KeyKind, Point, PublicKey, Refusal};

const KEY: &str = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBFs2iQ2svXyalrt0oe4os9LXW3LgmiDvJc+Ob9ip8DUNDhS+2NRoKjTYNTi9/1uW6JpmZuwNtXRdAvoSEAct91oAAAAEc3NoOg==";
const MESSAGE: &[u8] = b"a message to sign\n";
const FILE: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAH8AAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQ
AAAAhuaXN0cDI1NgAAAEEEWzaJDay9fJqWu3Sh7iiz0tdbcuCaIO8lz45v2KnwNQ0OFL7Y
1GgqNNg1OL3/W5bommZm7A21dF0C+hIQBy33WgAAAARzc2g6AAAAD3N0YXJ3YWxrLWludG
VudAAAAAAAAAAGc2hhNTEyAAAAeAAAACJzay1lY2RzYS1zaGEyLW5pc3RwMjU2QG9wZW5z
c2guY29tAAAASQAAACBLJ2RDj5Imk1oBKBmDZv/9eQ9ka8YpA9thCvGE3U0CAQAAACEAzW
W0CSFtWBI/H9nUR957rkwCmpoA6NjdMoWWBuNtf2UBAAAABw==
-----END SSH SIGNATURE-----
";
const TYPE: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";

fn string(bytes: &[u8]) -> Vec<u8> {
    [&u32::try_from(bytes.len()).unwrap().to_be_bytes(), bytes].concat()
}

/// A signature blob: the two numbers as they are written, the flags 1 and the counter 7.
fn blob(r: &[u8], s: &[u8]) -> Vec<u8> {
    let numbers = [string(r), string(s)].concat();
    let end = [1, 0, 0, 0, 7];
    [string(TYPE), string(&numbers), end.to_vec()].concat()
}

/// The two numbers of the file above, as they are written there.
fn numbers() -> (Vec<u8>, Vec<u8>) {
    let whole = armor::decode(FILE.as_bytes()).unwrap();
    let end = whole.len() - 5;
    let (r, s) = (end - 33 - 4 - 32, end - 33);
    (whole[r..r + 32].to_vec(), whole[s..end].to_vec())
}

/// The file above with another signature blob in it.
fn file(signature: &[u8]) -> Vec<u8> {
    let whole = armor::decode(FILE.as_bytes()).unwrap();
    let (r, s) = numbers();
    let kept = whole.len() - blob(&r, &s).len() - 4;
    armor::encode(&[&whole[..kept], &string(signature)].concat())
}

fn check(file: &[u8], require: Require) -> Result<(KeyKind, Option<u8>, Option<u32>), Refusal> {
    let trusted = [PublicKey::parse(KEY).unwrap().blob().to_vec()];
    verify(file, MESSAGE, Namespace::Intent, &trusted, require)
        .map(|v| (v.kind, v.flags, v.counter))
}

#[test]
fn ecdsa_key_known_answers() {
    // The key: a hardware key, with its point and its application, written back as it was read.
    let key = PublicKey::parse(KEY).unwrap();
    assert_eq!(key.kind(), KeyKind::Hardware);
    assert_eq!(key.application(), Some("ssh:"));
    assert_eq!(key.to_string(), KEY);
    assert_eq!(key.ed25519(), None);
    let Point::P256(point) = *key.point() else {
        panic!("{key}")
    };
    assert_eq!(point[..4], [0x04, 0x5b, 0x36, 0x89]);
    assert_eq!(PublicKey::hardware_p256(point, "ssh:"), Ok(key));

    // The signature: a touch and the counter 7, wherever a hardware key may sign.
    let good = Ok((KeyKind::Hardware, Some(1), Some(7)));
    assert_eq!(check(FILE.as_bytes(), Require::Any), good);
    assert_eq!(check(FILE.as_bytes(), Require::Hardware), good);
    assert_eq!(
        check(FILE.as_bytes(), Require::Software),
        Err(Refusal::UnknownSigner)
    );
    // Put together again it is the same file.
    let (r, s) = numbers();
    assert_eq!(file(&blob(&r, &s)), FILE.as_bytes());
    // Any change to what was signed, the numbers, the flags or the counter is refused.
    let other = verify(
        FILE.as_bytes(),
        b"another message\n",
        Namespace::Intent,
        &[PublicKey::parse(KEY).unwrap().blob()],
        Require::Any,
    );
    assert_eq!(other, Err(Refusal::BadSignature));
    let whole = blob(&r, &s);
    for at in [whole.len() - 1, whole.len() - 5, whole.len() - 6] {
        let mut changed = whole.clone();
        changed[at] ^= 4;
        assert_eq!(
            check(&file(&changed), Require::Any),
            Err(Refusal::BadSignature),
            "{at}"
        );
    }
}

#[test]
fn ecdsa_refuses_long_numbers_and_trailing_bytes() {
    let (r, s) = numbers();
    assert_eq!((r.len(), s.len(), s[0]), (32, 33, 0));
    assert_eq!(check_ecdsa(&blob(&r, &s)), Ok(()));
    let longer = |n: &[u8]| [&[0u8][..], n].concat();
    let mut cases = vec![
        // The same numbers, longer than they need be: a zero, or 300 of them.
        ("r with a zero in front", blob(&longer(&r), &s)),
        ("s with a second zero in front", blob(&r, &longer(&s))),
        (
            "r with 300 zeros in front",
            blob(&[vec![0; 300], r.clone()].concat(), &s),
        ),
        // Without the zero that keeps it positive.
        ("a negative s", blob(&r, &s[1..])),
        ("r of 33 bytes and no zero", blob(&[1; 33], &s)),
        ("no r", blob(&[], &s)),
        ("no s", blob(&r, &[])),
        ("an s of 0", blob(&r, &[0])),
    ];
    // A byte after each part, and one inside the numbers.
    let good = blob(&r, &s);
    cases.push(("a byte after the counter", [good.clone(), vec![0]].concat()));
    let inside = [string(&r), string(&s), vec![0]].concat();
    cases.push((
        "a byte after the numbers",
        [string(TYPE), string(&inside), vec![1, 0, 0, 0, 7]].concat(),
    ));
    let third = [string(&r), string(&s), string(&[1])].concat();
    cases.push((
        "a third number",
        [string(TYPE), string(&third), vec![1, 0, 0, 0, 7]].concat(),
    ));
    for (what, signature) in cases {
        assert_eq!(
            check_ecdsa(&signature),
            Err(Refusal::BadSignature),
            "{what}"
        );
        assert_eq!(
            check(&file(&signature), Require::Any),
            Err(Refusal::BadSignature),
            "{what}, in a file"
        );
    }
    // Cut anywhere.
    for len in 0..good.len() {
        assert_eq!(
            check_ecdsa(&good[..len]),
            Err(Refusal::BadSignature),
            "{len}"
        );
    }
}
