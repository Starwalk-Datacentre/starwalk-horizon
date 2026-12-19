#![cfg(test)]
//! `sshsig_vectors` (C1 section 10): the signatures in `docs/contracts/examples`, signatures made
//! by OpenSSH, and these refusals: wrong namespace, one flipped bit in the message, one flipped
//! bit in the signature, a signature whose second half is not below the group order, a truncated
//! blob, trailing bytes, an unknown key, and a software key where a hardware key is required.
//!
//! The signer here is written for the test, on aws-lc-rs and fixed TEST seeds, and does not use
//! the verifier's code. For a hardware key it builds the signed data exactly as C1 6.4 step 6 says.
//! The seeds are test values made for this file. They sign nothing real.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aws_lc_rs::digest::{SHA256, SHA512, digest};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sw_sig::{
    FLAG_USER_PRESENT, FLAG_USER_VERIFIED, Namespace, Require, Verified, armor, fingerprint,
    verify, verify_all,
};
use sw_text::{KeyKind, Refusal, Value};

// TEST VALUES ONLY.
const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];
const SEED_C: [u8; 32] = [0x33; 32];

/// The order of the group, `2^252 + 27742317777372353535851937790883648493`, little endian. Written
/// out again here from RFC 8032 so that the test does not share it with the verifier.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

// ---- a small signer, written for the test ------------------------------------------------

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(A[usize::try_from((n >> shift) & 63).unwrap()]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn unb64(text: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("not base64: {c}"),
    };
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes().filter(|c| *c != b'=') {
        acc = (acc << 6) | u32::from(value(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    out
}

fn wire(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// The armor of `ssh-keygen -Y sign`: 70 characters to a line.
fn armored(blob: &[u8]) -> Vec<u8> {
    let mut out = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for line in b64(blob).as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END SSH SIGNATURE-----\n");
    out.into_bytes()
}

fn sha(alg: &'static aws_lc_rs::digest::Algorithm, data: &[u8]) -> Vec<u8> {
    digest(alg, data).as_ref().to_vec()
}

struct Key {
    pair: Ed25519KeyPair,
    public: [u8; 32],
}

impl Key {
    fn new(seed: &[u8; 32]) -> Key {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
        let public = pair.public_key().as_ref().try_into().unwrap();
        Key { pair, public }
    }

    fn software_blob(&self) -> Vec<u8> {
        wire(&[b"ssh-ed25519", &self.public])
    }

    fn hardware_blob(&self, application: &str) -> Vec<u8> {
        wire(&[
            b"sk-ssh-ed25519@openssh.com",
            &self.public,
            application.as_bytes(),
        ])
    }
}

/// A signature in pieces, so that a test can change one piece and build the file again.
#[derive(Clone)]
struct Made {
    magic: Vec<u8>,
    version: u32,
    key_blob: Vec<u8>,
    namespace: Vec<u8>,
    reserved: Vec<u8>,
    algorithm: Vec<u8>,
    /// The type string in the signature blob. `None` means the one that fits the key.
    sig_type: Option<Vec<u8>>,
    sig: Vec<u8>,
    /// The flags and the counter of a hardware key. `None` for a software key.
    hardware: Option<(u8, u32)>,
    /// Bytes after the signature blob's last field, and after the blob's last string.
    tail_in_sig: Vec<u8>,
    tail_in_blob: Vec<u8>,
}

/// The signed data D of C1 6.4 step 5.
fn signed_data(namespace: &[u8], message: &[u8]) -> Vec<u8> {
    let mut d = b"SSHSIG".to_vec();
    d.extend_from_slice(&wire(&[namespace, b"", b"sha512", &sha(&SHA512, message)]));
    d
}

impl Made {
    fn software(key: &Key, namespace: &str, message: &[u8]) -> Made {
        let sig = key.pair.sign(&signed_data(namespace.as_bytes(), message));
        Made {
            magic: b"SSHSIG".to_vec(),
            version: 1,
            key_blob: key.software_blob(),
            namespace: namespace.as_bytes().to_vec(),
            reserved: Vec::new(),
            algorithm: b"sha512".to_vec(),
            sig_type: None,
            sig: sig.as_ref().to_vec(),
            hardware: None,
            tail_in_sig: Vec::new(),
            tail_in_blob: Vec::new(),
        }
    }

    /// X = SHA-256(application) || byte(flags) || uint32(counter) || SHA-256(D), as C1 6.4 step 6
    /// says.
    fn hardware(
        key: &Key,
        application: &str,
        namespace: &str,
        message: &[u8],
        flags: u8,
        counter: u32,
    ) -> Made {
        let mut x = sha(&SHA256, application.as_bytes());
        x.push(flags);
        x.extend_from_slice(&counter.to_be_bytes());
        x.extend_from_slice(&sha(&SHA256, &signed_data(namespace.as_bytes(), message)));
        let sig = key.pair.sign(&x);
        Made {
            key_blob: key.hardware_blob(application),
            sig: sig.as_ref().to_vec(),
            hardware: Some((flags, counter)),
            ..Made::software(key, namespace, message)
        }
    }

    fn sig_blob(&self) -> Vec<u8> {
        let default: &[u8] = if self.hardware.is_some() {
            b"sk-ssh-ed25519@openssh.com"
        } else {
            b"ssh-ed25519"
        };
        let kind = self.sig_type.as_deref().unwrap_or(default);
        let mut out = wire(&[kind, &self.sig]);
        if let Some((flags, counter)) = self.hardware {
            out.push(flags);
            out.extend_from_slice(&counter.to_be_bytes());
        }
        out.extend_from_slice(&self.tail_in_sig);
        out
    }

    fn blob(&self) -> Vec<u8> {
        let mut out = self.magic.clone();
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&wire(&[
            &self.key_blob,
            &self.namespace,
            &self.reserved,
            &self.algorithm,
            &self.sig_blob(),
        ]));
        out.extend_from_slice(&self.tail_in_blob);
        out
    }

    fn file(&self) -> Vec<u8> {
        armored(&self.blob())
    }
}

/// 256 bit little endian addition, for making `S + L`.
fn add_le(a: &[u8], b: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out.push(u8::try_from(sum & 0xff).unwrap());
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L must fit in 256 bits");
    out
}

// ---- keeping score -------------------------------------------------------------------------

#[derive(Default)]
struct Report {
    failures: Vec<String>,
    checked: usize,
}

impl Report {
    fn expect(&mut self, what: &str, got: Result<Verified, Refusal>, want: Result<(), Refusal>) {
        self.checked += 1;
        let same = match (&got, &want) {
            (Ok(_), Ok(())) => true,
            (Err(g), Err(w)) => g == w,
            _ => false,
        };
        if !same {
            self.failures
                .push(format!("{what}: got {got:?}, wanted {want:?}"));
        }
    }

    fn is(&mut self, what: &str, ok: bool) {
        self.checked += 1;
        if !ok {
            self.failures.push(what.to_owned());
        }
    }

    fn finish(self, name: &str) {
        assert!(
            self.failures.is_empty(),
            "{name}: {} of {} checks failed:\n{}",
            self.failures.len(),
            self.checked,
            self.failures.join("\n")
        );
    }
}

fn run(
    file: &[u8],
    message: &[u8],
    namespace: Namespace,
    trusted: &[Vec<u8>],
    require: Require,
) -> Result<Verified, Refusal> {
    verify(file, message, namespace, trusted, require)
}

const MESSAGE: &[u8] = b"format = starwalk-intent\nversion = 1\nid = 7k2f9qxm4a8b6c3d5e1g0h2j4n\n";

// ---- the groups of vectors -----------------------------------------------------------------

fn good_signatures(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let sw = a.software_blob();
    let hw = b.hardware_blob("ssh:");

    for ns in Namespace::ALL {
        let file = Made::software(&a, ns.as_str(), MESSAGE).file();
        let got = run(&file, MESSAGE, ns, std::slice::from_ref(&sw), Require::Any);
        r.is(
            &format!("software {ns:?}"),
            got == Ok(Verified {
                index: 0,
                kind: KeyKind::Software,
                flags: None,
                counter: None,
                fingerprint: fingerprint(&sw).unwrap(),
            }),
        );
        let file = Made::hardware(&b, "ssh:", ns.as_str(), MESSAGE, 0x01, 7).file();
        let got = run(&file, MESSAGE, ns, std::slice::from_ref(&hw), Require::Any);
        r.is(
            &format!("hardware {ns:?}"),
            got == Ok(Verified {
                index: 0,
                kind: KeyKind::Hardware,
                flags: Some(1),
                counter: Some(7),
                fingerprint: fingerprint(&hw).unwrap(),
            }),
        );
    }

    // The flags and the counter come back as they were signed. What they mean is for the caller.
    for (flags, counter) in [
        (0x00, 0),
        (0x01, 1),
        (0x04, 2),
        (0x05, 3),
        (0xff, u32::MAX),
        (0x80, 0x0100_0000),
    ] {
        let file = Made::hardware(&b, "ssh:", "starwalk-intent", MESSAGE, flags, counter).file();
        match run(
            &file,
            MESSAGE,
            Namespace::Intent,
            std::slice::from_ref(&hw),
            Require::Hardware,
        ) {
            Ok(v) => {
                r.is(
                    &format!("flags {flags:#x}"),
                    v.flags == Some(flags) && v.counter == Some(counter),
                );
                r.is(
                    &format!("presence {flags:#x}"),
                    v.user_present() == (flags & FLAG_USER_PRESENT != 0),
                );
                r.is(
                    &format!("verified {flags:#x}"),
                    v.user_verified() == (flags & FLAG_USER_VERIFIED != 0),
                );
            }
            Err(e) => r.is(&format!("flags {flags:#x} refused as {e}"), false),
        }
    }

    // The place in the list is the place of the key that signed, and the first of equal keys.
    let c = Key::new(&SEED_C);
    let trusted = vec![c.software_blob(), hw.clone(), sw.clone(), sw.clone()];
    let file = Made::software(&a, "starwalk-report", MESSAGE).file();
    r.is(
        "index in a list",
        run(&file, MESSAGE, Namespace::Report, &trusted, Require::Any).map(|v| v.index) == Ok(2),
    );

    // Any size of message, and any list type that holds bytes.
    for len in [0usize, 1, 127, 128, 129, 100_000] {
        let message = vec![0xa5u8; len];
        let file = Made::software(&a, "starwalk-policy", &message).file();
        r.expect(
            &format!("message of {len} bytes"),
            verify(
                &file,
                &message,
                Namespace::Policy,
                &[sw.as_slice()],
                Require::Any,
            ),
            Ok(()),
        );
    }
    let arrays: [[u8; 51]; 1] = [sw.clone().try_into().unwrap()];
    let file = Made::software(&a, "starwalk-csr", MESSAGE).file();
    r.expect(
        "list of arrays",
        verify(&file, MESSAGE, Namespace::Csr, &arrays, Require::Software),
        Ok(()),
    );
}

fn wrong_namespace(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let (sw, hw) = (a.software_blob(), b.hardware_blob("ssh:"));
    for signed_for in Namespace::ALL {
        let soft = Made::software(&a, signed_for.as_str(), MESSAGE).file();
        let hard = Made::hardware(&b, "ssh:", signed_for.as_str(), MESSAGE, 1, 1).file();
        for expected in Namespace::ALL {
            let want = if signed_for == expected {
                Ok(())
            } else {
                Err(Refusal::BadSignature)
            };
            r.expect(
                &format!("software signed for {signed_for:?}, expected {expected:?}"),
                run(
                    &soft,
                    MESSAGE,
                    expected,
                    std::slice::from_ref(&sw),
                    Require::Any,
                ),
                want,
            );
            r.expect(
                &format!("hardware signed for {signed_for:?}, expected {expected:?}"),
                run(
                    &hard,
                    MESSAGE,
                    expected,
                    std::slice::from_ref(&hw),
                    Require::Any,
                ),
                want,
            );
        }
    }
    // Labels that only look like ours, signed correctly for what they say.
    for label in [
        "",
        "starwalk-intent ",
        " starwalk-intent",
        "STARWALK-INTENT",
        "starwalk-intents",
        "starwalk-inten",
        "starwalk-intent\0",
        "starwalk-intent\n",
        "ssh",
        "file",
        "git",
    ] {
        let file = Made::software(&a, label, MESSAGE).file();
        r.expect(
            &format!("label {label:?}"),
            run(
                &file,
                MESSAGE,
                Namespace::Intent,
                std::slice::from_ref(&sw),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
        let file = Made::hardware(&b, "ssh:", label, MESSAGE, 1, 1).file();
        r.expect(
            &format!("hardware label {label:?}"),
            run(
                &file,
                MESSAGE,
                Namespace::Intent,
                std::slice::from_ref(&hw),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
    }
}

fn flipped_message_bit(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let (sw, hw) = (a.software_blob(), b.hardware_blob("ssh:"));
    let message = b"one message of forty bytes, for the flips".to_vec();
    let soft = Made::software(&a, "starwalk-intent", &message).file();
    let hard = Made::hardware(&b, "ssh:", "starwalk-intent", &message, 1, 9).file();
    r.expect(
        "untouched software",
        run(
            &soft,
            &message,
            Namespace::Intent,
            std::slice::from_ref(&sw),
            Require::Any,
        ),
        Ok(()),
    );
    r.expect(
        "untouched hardware",
        run(
            &hard,
            &message,
            Namespace::Intent,
            std::slice::from_ref(&hw),
            Require::Any,
        ),
        Ok(()),
    );
    for bit in 0..message.len() * 8 {
        let mut flipped = message.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        r.expect(
            &format!("software, message bit {bit}"),
            run(
                &soft,
                &flipped,
                Namespace::Intent,
                std::slice::from_ref(&sw),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
        r.expect(
            &format!("hardware, message bit {bit}"),
            run(
                &hard,
                &flipped,
                Namespace::Intent,
                std::slice::from_ref(&hw),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
    }
    // Shorter, longer, empty.
    for changed in [
        &message[..message.len() - 1],
        &[&message[..], b"\n"].concat()[..],
        b"",
    ] {
        r.expect(
            "changed length, software",
            run(
                &soft,
                changed,
                Namespace::Intent,
                std::slice::from_ref(&sw),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
        r.expect(
            "changed length, hardware",
            run(
                &hard,
                changed,
                Namespace::Intent,
                std::slice::from_ref(&hw),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
    }
}

fn flipped_signature_bit(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let (sw, hw) = (a.software_blob(), b.hardware_blob("ssh:"));
    let soft = Made::software(&a, "starwalk-intent", MESSAGE);
    let hard = Made::hardware(&b, "ssh:", "starwalk-intent", MESSAGE, 1, 9);

    // Every bit of the 64 signature bytes, in the decoded blob.
    for bit in 0..512 {
        for (made, trusted, what) in [(&soft, &sw, "software"), (&hard, &hw, "hardware")] {
            let mut m = made.clone();
            m.sig[bit / 8] ^= 1 << (bit % 8);
            r.expect(
                &format!("{what}, signature bit {bit}"),
                run(
                    &m.file(),
                    MESSAGE,
                    Namespace::Intent,
                    std::slice::from_ref(trusted),
                    Require::Any,
                ),
                Err(Refusal::BadSignature),
            );
        }
    }
    // The flags and the counter of a hardware key are signed too.
    for bit in 0..8 {
        let mut m = hard.clone();
        m.hardware = m.hardware.map(|(f, c)| (f ^ (1 << bit), c));
        r.expect(
            &format!("flags bit {bit}"),
            run(
                &m.file(),
                MESSAGE,
                Namespace::Intent,
                std::slice::from_ref(&hw),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
    }
    for bit in 0..32 {
        let mut m = hard.clone();
        m.hardware = m.hardware.map(|(f, c)| (f, c ^ (1 << bit)));
        r.expect(
            &format!("counter bit {bit}"),
            run(
                &m.file(),
                MESSAGE,
                Namespace::Intent,
                std::slice::from_ref(&hw),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
    }
    // Every bit of the signature file as it is written. Nothing may verify. A bit in the key part
    // changes the key, and the rest is `bad_signature`.
    for (made, trusted, what) in [(&soft, &sw, "software"), (&hard, &hw, "hardware")] {
        let file = made.file();
        for bit in 0..file.len() * 8 {
            let mut flipped = file.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            match run(
                &flipped,
                MESSAGE,
                Namespace::Intent,
                std::slice::from_ref(trusted),
                Require::Any,
            ) {
                Err(Refusal::BadSignature | Refusal::UnknownSigner) => r.checked += 1,
                other => r.is(&format!("{what}, file bit {bit}: {other:?}"), false),
            }
        }
    }
}

fn second_half_not_below_the_group_order(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let (sw, hw) = (a.software_blob(), b.hardware_blob("ssh:"));
    let mut library_accepts = 0;
    for (made, trusted, what) in [
        (
            Made::software(&a, "starwalk-intent", MESSAGE),
            &sw,
            "software",
        ),
        (
            Made::hardware(&b, "ssh:", "starwalk-intent", MESSAGE, 1, 9),
            &hw,
            "hardware",
        ),
    ] {
        r.expect(
            &format!("{what}: the honest signature"),
            run(
                &made.file(),
                MESSAGE,
                Namespace::Intent,
                std::slice::from_ref(trusted),
                Require::Any,
            ),
            Ok(()),
        );
        let (rr, s) = made.sig.split_at(32);
        assert!(s.len() == 32);
        let s_plus_l = add_le(s, &L);
        let s_plus_2l = add_le(&s_plus_l, &L);
        let mut at_l = L.to_vec();
        let mut above_l = L.to_vec();
        above_l[0] += 1;
        at_l[31] = 0x10;
        let mut high_bits = s.to_vec();
        high_bits[31] |= 0xe0;
        for (label, second) in [
            ("S + L", s_plus_l),
            ("S + 2L", s_plus_2l),
            ("S = L", at_l),
            ("S = L + 1", above_l),
            ("S with the top three bits set", high_bits),
            ("S = 2^256 - 1", vec![0xff; 32]),
        ] {
            let mut m = made.clone();
            m.sig = [rr, &second[..]].concat();
            r.expect(
                &format!("{what}, {label}"),
                run(
                    &m.file(),
                    MESSAGE,
                    Namespace::Intent,
                    std::slice::from_ref(trusted),
                    Require::Any,
                ),
                Err(Refusal::BadSignature),
            );
            if label == "S + L" {
                // Does the library alone take the malleated signature? It is why the check is ours.
                let (data, key) = match made.hardware {
                    None => (signed_data(b"starwalk-intent", MESSAGE), a.public),
                    Some((flags, counter)) => {
                        let mut x = sha(&SHA256, b"ssh:");
                        x.push(flags);
                        x.extend_from_slice(&counter.to_be_bytes());
                        x.extend_from_slice(&sha(
                            &SHA256,
                            &signed_data(b"starwalk-intent", MESSAGE),
                        ));
                        (x, b.public)
                    }
                };
                if UnparsedPublicKey::new(&ED25519, key)
                    .verify(&data, &m.sig)
                    .is_ok()
                {
                    library_accepts += 1;
                }
            }
        }
    }
    let _ = writeln!(
        std::io::stderr(),
        "sshsig_vectors: aws-lc-rs alone accepts the S + L signature in {library_accepts} of 2 cases"
    );
}

fn truncated_and_trailing(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let (sw, hw) = (a.software_blob(), b.hardware_blob("ssh:"));
    for (made, trusted, what) in [
        (
            Made::software(&a, "starwalk-intent", MESSAGE),
            &sw,
            "software",
        ),
        (
            Made::hardware(&b, "ssh:", "starwalk-intent", MESSAGE, 1, 9),
            &hw,
            "hardware",
        ),
    ] {
        let blob = made.blob();
        // Every prefix of the blob, written as a proper file.
        for len in 0..blob.len() {
            r.expect(
                &format!("{what}, blob cut to {len} of {}", blob.len()),
                run(
                    &armored(&blob[..len]),
                    MESSAGE,
                    Namespace::Intent,
                    std::slice::from_ref(trusted),
                    Require::Any,
                ),
                Err(Refusal::BadSignature),
            );
        }
        // Every prefix of the file.
        let file = made.file();
        for len in 0..file.len() {
            r.expect(
                &format!("{what}, file cut to {len}"),
                run(
                    &file[..len],
                    MESSAGE,
                    Namespace::Intent,
                    std::slice::from_ref(trusted),
                    Require::Any,
                ),
                Err(Refusal::BadSignature),
            );
        }
        // Bytes after the blob, after the signature inside it, and after the file.
        for tail in [&[0u8][..], &[0, 0, 0, 0][..], b"SSHSIG", &[0xff; 40][..]] {
            let mut m = made.clone();
            m.tail_in_blob = tail.to_vec();
            r.expect(
                &format!("{what}, {} bytes after the blob", tail.len()),
                run(
                    &m.file(),
                    MESSAGE,
                    Namespace::Intent,
                    std::slice::from_ref(trusted),
                    Require::Any,
                ),
                Err(Refusal::BadSignature),
            );
            let mut m = made.clone();
            m.tail_in_sig = tail.to_vec();
            r.expect(
                &format!("{what}, {} bytes after the signature", tail.len()),
                run(
                    &m.file(),
                    MESSAGE,
                    Namespace::Intent,
                    std::slice::from_ref(trusted),
                    Require::Any,
                ),
                Err(Refusal::BadSignature),
            );
            let mut file = made.file();
            file.extend_from_slice(tail);
            r.expect(
                &format!("{what}, {} bytes after the file", tail.len()),
                run(
                    &file,
                    MESSAGE,
                    Namespace::Intent,
                    std::slice::from_ref(trusted),
                    Require::Any,
                ),
                Err(Refusal::BadSignature),
            );
        }
        // A string whose length runs past the end.
        let mut longer = made.clone();
        longer.key_blob.extend_from_slice(&[0; 3]);
        let mut blob = longer.blob();
        // Make the first length claim one byte more than is there for the whole blob.
        blob.truncate(blob.len() - 1);
        r.expect(
            &format!("{what}, a length past the end"),
            run(
                &armored(&blob),
                MESSAGE,
                Namespace::Intent,
                std::slice::from_ref(trusted),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
    }
}

fn other_blob_defects(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let (sw, hw) = (a.software_blob(), b.hardware_blob("ssh:"));
    let soft = Made::software(&a, "starwalk-intent", MESSAGE);
    let hard = Made::hardware(&b, "ssh:", "starwalk-intent", MESSAGE, 1, 9);
    for (made, trusted, what) in [(&soft, &sw, "software"), (&hard, &hw, "hardware")] {
        let mut cases: Vec<(String, Made)> = Vec::new();
        let mut with = |label: &str, change: &dyn Fn(&mut Made)| {
            let mut m = made.clone();
            change(&mut m);
            cases.push((label.to_owned(), m));
        };
        with("wrong magic", &|m| m.magic = b"SSHSIH".to_vec());
        with("lower case magic", &|m| m.magic = b"sshsig".to_vec());
        with("short magic", &|m| m.magic = b"SSHSI".to_vec());
        with("version 0", &|m| m.version = 0);
        with("version 2", &|m| m.version = 2);
        with("version 256", &|m| m.version = 256);
        with("reserved not empty", &|m| m.reserved = b"x".to_vec());
        with("hash sha256", &|m| m.algorithm = b"sha256".to_vec());
        with("hash SHA512", &|m| m.algorithm = b"SHA512".to_vec());
        with("hash with a space", &|m| m.algorithm = b"sha512 ".to_vec());
        with("hash empty", &|m| m.algorithm = Vec::new());
        with("signature 63 bytes", &|m| m.sig.truncate(63));
        with("signature 65 bytes", &|m| m.sig.push(0));
        with("signature empty", &|m| m.sig = Vec::new());
        with("signature type of the other kind", &|m| {
            m.sig_type = Some(if m.hardware.is_some() {
                b"ssh-ed25519".to_vec()
            } else {
                b"sk-ssh-ed25519@openssh.com".to_vec()
            });
        });
        with("signature type unknown", &|m| {
            m.sig_type = Some(b"ssh-rsa".to_vec())
        });
        with("signature type empty", &|m| m.sig_type = Some(Vec::new()));
        for (label, m) in cases {
            r.expect(
                &format!("{what}, {label}"),
                run(
                    &m.file(),
                    MESSAGE,
                    Namespace::Intent,
                    std::slice::from_ref(trusted),
                    Require::Any,
                ),
                Err(Refusal::BadSignature),
            );
        }
    }
    // A hardware signature whose blob stops after the signature string has no flags and counter.
    let mut no_flags = hard.clone();
    no_flags.hardware = None;
    no_flags.sig_type = Some(b"sk-ssh-ed25519@openssh.com".to_vec());
    r.expect(
        "hardware without flags and counter",
        run(
            &no_flags.file(),
            MESSAGE,
            Namespace::Intent,
            std::slice::from_ref(&hw),
            Require::Any,
        ),
        Err(Refusal::BadSignature),
    );
    // A software signature that carries a flags byte and a counter.
    let mut with_flags = soft.clone();
    with_flags.tail_in_sig = vec![1, 0, 0, 0, 5];
    r.expect(
        "software with flags and counter",
        run(
            &with_flags.file(),
            MESSAGE,
            Namespace::Intent,
            std::slice::from_ref(&sw),
            Require::Any,
        ),
        Err(Refusal::BadSignature),
    );
}

fn unknown_keys_and_key_kinds(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let c = Key::new(&SEED_C);
    let (sw, hw) = (a.software_blob(), b.hardware_blob("ssh:"));
    let soft = Made::software(&a, "starwalk-intent", MESSAGE).file();
    let hard = Made::hardware(&b, "ssh:", "starwalk-intent", MESSAGE, 1, 9).file();

    // An unknown key: not in the list, the list empty, one bit of the key different, the same key
    // with another application string, a software key under the hardware key's bytes.
    let mut one_bit = sw.clone();
    let last = one_bit.len() - 1;
    one_bit[last] ^= 1;
    for (label, trusted) in [
        ("another key", vec![c.software_blob()]),
        ("empty list", vec![]),
        ("one bit different", vec![one_bit.clone()]),
        (
            "a hardware key of the same bytes",
            vec![a.hardware_blob("ssh:")],
        ),
        ("a blob that is not a key", vec![b"not a key".to_vec()]),
        ("an empty blob", vec![Vec::new()]),
    ] {
        r.expect(
            &format!("software signature, {label}"),
            run(&soft, MESSAGE, Namespace::Intent, &trusted, Require::Any),
            Err(Refusal::UnknownSigner),
        );
    }
    for (label, trusted) in [
        ("another application", vec![b.hardware_blob("ssh:other")]),
        ("a software key of the same bytes", vec![b.software_blob()]),
        ("another key", vec![c.hardware_blob("ssh:")]),
    ] {
        r.expect(
            &format!("hardware signature, {label}"),
            run(&hard, MESSAGE, Namespace::Intent, &trusted, Require::Any),
            Err(Refusal::UnknownSigner),
        );
    }
    // A trusted blob that equals the key in the signature but is not a key can verify nothing.
    let junk = Made {
        key_blob: b"junk".to_vec(),
        ..Made::software(&a, "starwalk-intent", MESSAGE)
    };
    r.expect(
        "trusted junk equal to the claimed junk",
        run(
            &junk.file(),
            MESSAGE,
            Namespace::Intent,
            &[b"junk".to_vec()],
            Require::Any,
        ),
        Err(Refusal::UnknownSigner),
    );

    // A software key where a hardware key is required, and the other way round.
    let both = vec![sw.clone(), hw.clone()];
    r.expect(
        "software signature, any",
        run(&soft, MESSAGE, Namespace::Intent, &both, Require::Any),
        Ok(()),
    );
    r.expect(
        "software signature, hardware required",
        run(&soft, MESSAGE, Namespace::Intent, &both, Require::Hardware),
        Err(Refusal::UnknownSigner),
    );
    r.expect(
        "software signature, software required",
        run(&soft, MESSAGE, Namespace::Intent, &both, Require::Software),
        Ok(()),
    );
    r.expect(
        "hardware signature, any",
        run(&hard, MESSAGE, Namespace::Intent, &both, Require::Any),
        Ok(()),
    );
    r.expect(
        "hardware signature, hardware required",
        run(&hard, MESSAGE, Namespace::Intent, &both, Require::Hardware),
        Ok(()),
    );
    r.expect(
        "hardware signature, software required",
        run(&hard, MESSAGE, Namespace::Intent, &both, Require::Software),
        Err(Refusal::UnknownSigner),
    );
}

fn the_order_of_the_steps(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let c = Key::new(&SEED_C);
    let sw = a.software_blob();
    let other = vec![c.software_blob()];
    let good = Made::software(&a, "starwalk-intent", MESSAGE);

    // Step 1 (size) before everything.
    let mut big = good.file();
    big.resize(4097, b'\n');
    r.expect(
        "size before armor",
        run(&big, MESSAGE, Namespace::Intent, &other, Require::Any),
        Err(Refusal::TooLarge),
    );
    r.expect(
        "4096 bytes of junk pass the size check",
        run(
            &vec![b'A'; 4096],
            MESSAGE,
            Namespace::Intent,
            &other,
            Require::Any,
        ),
        Err(Refusal::BadSignature),
    );
    r.expect(
        "4097 bytes of junk",
        run(
            &vec![b'A'; 4097],
            MESSAGE,
            Namespace::Intent,
            &other,
            Require::Any,
        ),
        Err(Refusal::TooLarge),
    );

    // Step 2 (structure) before step 4 (key): a cut blob under an unknown key is a bad signature.
    let cut = armored(&good.blob()[..good.blob().len() - 3]);
    r.expect(
        "structure before key",
        run(&cut, MESSAGE, Namespace::Intent, &other, Require::Any),
        Err(Refusal::BadSignature),
    );

    // Step 3 (namespace, reserved, hash) before step 4 (key).
    let wrong_ns = Made::software(&a, "starwalk-policy", MESSAGE).file();
    r.expect(
        "namespace before key",
        run(&wrong_ns, MESSAGE, Namespace::Intent, &other, Require::Any),
        Err(Refusal::BadSignature),
    );
    let mut reserved = good.clone();
    reserved.reserved = b"x".to_vec();
    r.expect(
        "reserved before key",
        run(
            &reserved.file(),
            MESSAGE,
            Namespace::Intent,
            &other,
            Require::Any,
        ),
        Err(Refusal::BadSignature),
    );
    let mut sha256 = good.clone();
    sha256.algorithm = b"sha256".to_vec();
    r.expect(
        "hash before key",
        run(
            &sha256.file(),
            MESSAGE,
            Namespace::Intent,
            &other,
            Require::Any,
        ),
        Err(Refusal::BadSignature),
    );

    // Step 4 (key) before step 6 (the shape of the signature and the math).
    let mut short = good.clone();
    short.sig.truncate(10);
    r.expect(
        "key before signature shape",
        run(
            &short.file(),
            MESSAGE,
            Namespace::Intent,
            &other,
            Require::Any,
        ),
        Err(Refusal::UnknownSigner),
    );
    r.expect(
        "key before math",
        run(
            &good.file(),
            b"another message",
            Namespace::Intent,
            &other,
            Require::Any,
        ),
        Err(Refusal::UnknownSigner),
    );
    r.expect(
        "key before kind",
        run(
            &good.file(),
            MESSAGE,
            Namespace::Intent,
            std::slice::from_ref(&sw),
            Require::Hardware,
        ),
        Err(Refusal::UnknownSigner),
    );
    // With the key found, the shape and the math are `bad_signature`.
    r.expect(
        "shape with the key found",
        run(
            &short.file(),
            MESSAGE,
            Namespace::Intent,
            std::slice::from_ref(&sw),
            Require::Any,
        ),
        Err(Refusal::BadSignature),
    );
    r.expect(
        "math with the key found",
        run(
            &good.file(),
            b"another message",
            Namespace::Intent,
            &[sw],
            Require::Any,
        ),
        Err(Refusal::BadSignature),
    );
}

fn many_signatures(r: &mut Report) {
    let a = Key::new(&SEED_A);
    let b = Key::new(&SEED_B);
    let trusted = vec![a.software_blob(), b.hardware_blob("ssh:")];
    let good_a = Made::software(&a, "starwalk-intent", MESSAGE).file();
    let good_b = Made::hardware(&b, "ssh:", "starwalk-intent", MESSAGE, 1, 3).file();
    let bad = Made::software(&a, "starwalk-policy", MESSAGE).file();

    let eight: Vec<&[u8]> = [
        &good_a, &good_b, &bad, &good_a, &good_b, &good_a, &good_b, &bad,
    ]
    .iter()
    .map(|f| f.as_slice())
    .collect();
    match verify_all(&eight, MESSAGE, Namespace::Intent, &trusted, Require::Any) {
        Ok(results) => {
            r.is("eight files give eight results", results.len() == 8);
            let oks: Vec<bool> = results.iter().map(|x| x.is_ok()).collect();
            r.is(
                "each result is its own",
                oks == [true, true, false, true, true, true, true, false],
            );
            r.is(
                "the bad one is bad_signature",
                results[2].as_ref().err() == Some(&Refusal::BadSignature),
            );
        }
        Err(e) => r.is(&format!("eight files refused as {e}"), false),
    }
    let nine: Vec<&[u8]> = (0..9).map(|_| good_a.as_slice()).collect();
    r.is(
        "nine files are too large",
        verify_all(&nine, MESSAGE, Namespace::Intent, &trusted, Require::Any).err()
            == Some(Refusal::TooLarge),
    );
    let none: Vec<&[u8]> = Vec::new();
    r.is(
        "no files give no results",
        verify_all(&none, MESSAGE, Namespace::Intent, &trusted, Require::Any).map(|v| v.len())
            == Ok(0),
    );
    let oversize = vec![b'A'; 4097];
    let with_big: Vec<&[u8]> = vec![good_a.as_slice(), oversize.as_slice()];
    r.is(
        "one file over 4096 bytes refuses the set",
        verify_all(
            &with_big,
            MESSAGE,
            Namespace::Intent,
            &trusted,
            Require::Any,
        )
        .err()
            == Some(Refusal::TooLarge),
    );
    let at_limit = vec![b'A'; 4096];
    let with_limit: Vec<&[u8]> = vec![at_limit.as_slice()];
    r.is(
        "a file of 4096 bytes is looked at",
        verify_all(
            &with_limit,
            MESSAGE,
            Namespace::Intent,
            &trusted,
            Require::Any,
        )
        .map(|v| v.into_iter().next())
            == Ok(Some(Err(Refusal::BadSignature))),
    );
}

// ---- the worked examples, read as data ---------------------------------------------------

fn examples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples")
}

fn find_signature_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            find_signature_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "sig") {
            out.push(path);
        }
    }
}

/// The document that a signature file signs: `X.sig` signs `X`, and `X.who.sig` signs `X`.
fn document_of(sig: &Path) -> PathBuf {
    let mut name = sig
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .trim_end_matches(".sig")
        .to_owned();
    loop {
        let candidate = sig.with_file_name(&name);
        if candidate.is_file() {
            return candidate;
        }
        match name.rfind('.') {
            Some(dot) => name.truncate(dot),
            None => panic!("no document for {}", sig.display()),
        }
    }
}

/// `(identity, namespaces, key blob)` of each line of an `allowed_signers` file.
fn allowed_signers(path: &Path) -> Vec<(String, Vec<String>, Vec<u8>)> {
    let text = fs::read_to_string(path).unwrap();
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.split_whitespace();
        let identity = parts.next().unwrap().to_owned();
        let options = parts.next().unwrap();
        let _key_type = parts.next().unwrap();
        let blob = unb64(parts.next().unwrap());
        let namespaces = options
            .strip_prefix("namespaces=\"")
            .and_then(|o| o.strip_suffix('"'))
            .unwrap()
            .split(',')
            .map(str::to_owned)
            .collect();
        out.push((identity, namespaces, blob));
    }
    out
}

fn namespace_named(label: &str) -> Option<Namespace> {
    Namespace::ALL.into_iter().find(|n| n.as_str() == label)
}

fn worked_examples(r: &mut Report) {
    let mut files = Vec::new();
    find_signature_files(&examples_dir(), &mut files);
    r.is(
        &format!("found {} signature files under examples", files.len()),
        files.len() >= 10,
    );

    // The counters and the flags that the contracts state for their examples (C2 8, C4 11).
    let stated: [(&str, u32); 3] = [
        ("intent.admin-lead.sig", 12),
        ("intent.admin-dev.sig", 3),
        ("policy.sig", 5),
    ];
    let receipt1 = fs::read_to_string(examples_dir().join("wire/receipt1")).unwrap();
    let receipt2 = fs::read_to_string(examples_dir().join("wire/receipt2")).unwrap();

    for sig_path in &files {
        let shown = sig_path
            .strip_prefix(examples_dir())
            .unwrap()
            .display()
            .to_string();
        let sig = fs::read(sig_path).unwrap();
        let doc_path = document_of(sig_path);
        let doc = fs::read(&doc_path).unwrap();
        let dir = sig_path.parent().unwrap();

        // The keys and namespaces that the example document uses: the allowed_signers files beside it.
        let mut verified: Vec<(String, Namespace, Verified, Vec<u8>)> = Vec::new();
        let mut signers: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        signers.sort();
        for signers_file in signers.iter().filter(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("allowed_signers")
        }) {
            for (identity, namespaces, blob) in allowed_signers(signers_file) {
                for label in namespaces {
                    let Some(ns) = namespace_named(&label) else {
                        continue;
                    };
                    if let Ok(v) = verify(&sig, &doc, ns, std::slice::from_ref(&blob), Require::Any)
                    {
                        verified.push((identity.clone(), ns, v, blob.clone()));
                    }
                }
            }
        }
        r.is(
            &format!("{shown}: verifies with the keys and the namespace of its example"),
            verified.len() == 1,
        );
        let Some((_identity, ns, v, blob)) = verified.into_iter().next() else {
            continue;
        };

        // The wrong namespace, a changed document and no trusted key all refuse.
        for other in Namespace::ALL.into_iter().filter(|n| *n != ns) {
            r.expect(
                &format!("{shown}: as {other:?}"),
                verify(&sig, &doc, other, std::slice::from_ref(&blob), Require::Any),
                Err(Refusal::BadSignature),
            );
        }
        let mut changed = doc.clone();
        changed[0] ^= 1;
        r.expect(
            &format!("{shown}: first bit of the document"),
            verify(
                &sig,
                &changed,
                ns,
                std::slice::from_ref(&blob),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
        let mut changed = doc.clone();
        let end = changed.len() - 1;
        changed[end] ^= 0x80;
        r.expect(
            &format!("{shown}: last bit of the document"),
            verify(
                &sig,
                &changed,
                ns,
                std::slice::from_ref(&blob),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
        let none: [Vec<u8>; 0] = [];
        r.expect(
            &format!("{shown}: no trusted key"),
            verify(&sig, &doc, ns, &none, Require::Any),
            Err(Refusal::UnknownSigner),
        );

        // The kind of key: a hardware key has flags and a counter, a software key has neither.
        match v.kind {
            KeyKind::Hardware => {
                r.is(&format!("{shown}: touch flag"), v.user_present());
                r.expect(
                    &format!("{shown}: as a software key"),
                    verify(
                        &sig,
                        &doc,
                        ns,
                        std::slice::from_ref(&blob),
                        Require::Software,
                    ),
                    Err(Refusal::UnknownSigner),
                );
            }
            KeyKind::Software => {
                r.is(
                    &format!("{shown}: no flags"),
                    v.flags.is_none() && v.counter.is_none(),
                );
                r.expect(
                    &format!("{shown}: as a hardware key"),
                    verify(
                        &sig,
                        &doc,
                        ns,
                        std::slice::from_ref(&blob),
                        Require::Hardware,
                    ),
                    Err(Refusal::UnknownSigner),
                );
            }
        }
        let file_name = sig_path.file_name().unwrap().to_str().unwrap();
        if let Some((_, counter)) = stated.iter().find(|(n, _)| *n == file_name) {
            r.is(
                &format!("{shown}: counter {counter} and the touch flag, as the contract says"),
                v.counter == Some(*counter) && v.flags == Some(1),
            );
        }

        // The fingerprint is the one that the receipt examples carry.
        let fp = Value::Keyfp(v.fingerprint).to_string();
        match file_name {
            "intent.admin-lead.sig" | "intent.admin-dev.sig" => {
                r.is(
                    &format!("{shown}: fingerprint {fp} is in wire/receipt2"),
                    receipt2.contains(&format!("key = {fp}\n")),
                );
            }
            "policy.sig" => r.is(
                &format!("{shown}: fingerprint {fp} is in wire/receipt1"),
                receipt1.contains(&format!("key = {fp}\n")),
            ),
            _ => {}
        }
    }
}

// ---- OpenSSH ------------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sw-sig-test-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ssh_keygen_exists() -> bool {
    Command::new("ssh-keygen")
        .arg("-?")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// Runs `ssh-keygen`, feeds it `stdin`, and says whether it exited with success.
fn ssh_keygen(args: &[&str], stdin: &[u8]) -> (bool, String) {
    let mut child = Command::new("ssh-keygen")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut input = child.stdin.take().unwrap();
        // The program may exit before it reads everything. That is not an error here.
        let _ = input.write_all(stdin);
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn openssh(r: &mut Report) {
    if !ssh_keygen_exists() {
        let _ = writeln!(
            std::io::stderr(),
            "sshsig_vectors: NOTE ssh-keygen was not found, so the OpenSSH checks did not run. Set SW_REQUIRE_OPENSSH to make this a failure."
        );
        r.is(
            "ssh-keygen is required because SW_REQUIRE_OPENSSH is set",
            std::env::var_os("SW_REQUIRE_OPENSSH").is_none(),
        );
        return;
    }
    let dir = TempDir::new();
    let path = |name: &str| dir.0.join(name).to_str().unwrap().to_owned();
    let (key, msg, signers) = (path("key"), path("msg"), path("allowed_signers"));

    // A throwaway software key, made here, with no passphrase.
    let (made, _) = ssh_keygen(
        &["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", &key],
        b"",
    );
    r.is("ssh-keygen made a throwaway key", made);
    let pub_line = fs::read_to_string(format!("{key}.pub")).unwrap();
    let mut tokens = pub_line.split_whitespace();
    let (key_type, key_b64) = (tokens.next().unwrap(), tokens.next().unwrap());
    let blob = unb64(key_b64);
    r.is(
        "the key is an ed25519 software key",
        key_type == "ssh-ed25519",
    );

    // Its fingerprint, as `ssh-keygen -l` prints it.
    let (ok, listing) = ssh_keygen(&["-l", "-f", &format!("{key}.pub")], b"");
    let printed = listing.split_whitespace().nth(1).unwrap_or("").to_owned();
    r.is(
        "fingerprint equals ssh-keygen -l",
        ok && Value::Keyfp(fingerprint(&blob).unwrap()).to_string() == printed,
    );

    let message = b"format = starwalk-report\nversion = 1\nnode = web-1\n".to_vec();
    fs::write(&msg, &message).unwrap();
    for ns in Namespace::ALL {
        // OpenSSH signs, we verify, and OpenSSH verifies.
        let _ = fs::remove_file(format!("{msg}.sig"));
        let (signed, _) = ssh_keygen(&["-Y", "sign", "-f", &key, "-n", ns.as_str(), &msg], b"");
        r.is(&format!("{ns:?}: ssh-keygen signed"), signed);
        let file = fs::read(format!("{msg}.sig")).unwrap();
        let got = verify(
            &file,
            &message,
            ns,
            std::slice::from_ref(&blob),
            Require::Any,
        );
        r.is(
            &format!("{ns:?}: our verifier accepts the OpenSSH signature"),
            got.is_ok_and(|v| v.index == 0 && v.kind == KeyKind::Software && v.flags.is_none()),
        );
        fs::write(
            &signers,
            format!(
                "signer namespaces=\"{}\" {key_type} {key_b64}\n",
                ns.as_str()
            ),
        )
        .unwrap();
        let sig_path = format!("{msg}.sig");
        let (good, _) = ssh_keygen(
            &[
                "-Y",
                "verify",
                "-f",
                &signers,
                "-I",
                "signer",
                "-n",
                ns.as_str(),
                "-s",
                &sig_path,
            ],
            &message,
        );
        r.is(
            &format!("{ns:?}: ssh-keygen accepts its own signature"),
            good,
        );

        // A changed message and another namespace: both programs refuse.
        let mut changed = message.clone();
        changed[0] ^= 1;
        r.expect(
            &format!("{ns:?}: changed message, ours"),
            verify(
                &file,
                &changed,
                ns,
                std::slice::from_ref(&blob),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
        let (bad, _) = ssh_keygen(
            &[
                "-Y",
                "verify",
                "-f",
                &signers,
                "-I",
                "signer",
                "-n",
                ns.as_str(),
                "-s",
                &sig_path,
            ],
            &changed,
        );
        r.is(&format!("{ns:?}: changed message, ssh-keygen"), !bad);
        let other = Namespace::ALL.into_iter().find(|n| *n != ns).unwrap();
        r.expect(
            &format!("{ns:?}: other namespace, ours"),
            verify(
                &file,
                &message,
                other,
                std::slice::from_ref(&blob),
                Require::Any,
            ),
            Err(Refusal::BadSignature),
        );
        let (bad, _) = ssh_keygen(
            &[
                "-Y",
                "verify",
                "-f",
                &signers,
                "-I",
                "signer",
                "-n",
                other.as_str(),
                "-s",
                &sig_path,
            ],
            &message,
        );
        r.is(&format!("{ns:?}: other namespace, ssh-keygen"), !bad);

        // A flipped bit in the signature itself: neither accepts. Every 29th bit of the file.
        for bit in (0..file.len() * 8).step_by(29) {
            let mut flipped = file.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            let ours = verify(
                &flipped,
                &message,
                ns,
                std::slice::from_ref(&blob),
                Require::Any,
            );
            r.is(&format!("{ns:?}: file bit {bit}, ours"), ours.is_err());
            fs::write(format!("{msg}.flip"), &flipped).unwrap();
            let (theirs, _) = ssh_keygen(
                &[
                    "-Y",
                    "verify",
                    "-f",
                    &signers,
                    "-I",
                    "signer",
                    "-n",
                    ns.as_str(),
                    "-s",
                    &format!("{msg}.flip"),
                ],
                &message,
            );
            // OpenSSH reads a little more loosely than we do (it ignores some armor defects), so it
            // may accept a flip in a character that does not change the blob. It never accepts a
            // flip that changes what is signed. Ours is stricter by contract.
            if theirs {
                r.is(&format!("{ns:?}: file bit {bit}: OpenSSH accepted a flip that we refused as {ours:?}"), matches!(ours, Err(Refusal::BadSignature)));
            }
        }
    }

    // Our signer, checked by OpenSSH: the same blob builder that the vectors use.
    let a = Key::new(&SEED_A);
    let a_b64 = b64(&a.software_blob());
    for ns in Namespace::ALL {
        let file = Made::software(&a, ns.as_str(), &message).file();
        fs::write(format!("{msg}.ours"), &file).unwrap();
        fs::write(
            &signers,
            format!("test namespaces=\"{}\" ssh-ed25519 {a_b64}\n", ns.as_str()),
        )
        .unwrap();
        let (ok, _) = ssh_keygen(
            &[
                "-Y",
                "verify",
                "-f",
                &signers,
                "-I",
                "test",
                "-n",
                ns.as_str(),
                "-s",
                &format!("{msg}.ours"),
            ],
            &message,
        );
        r.is(
            &format!("{ns:?}: ssh-keygen accepts a software signature that the test signer made"),
            ok,
        );
    }

    // The hardware signatures: first see whether this ssh-keygen verifies the contract's own
    // hardware example, since a build without security key types cannot.
    let intent = fs::read(examples_dir().join("intent")).unwrap();
    let probe_sig = examples_dir().join("intent.admin-lead.sig");
    let probe_signers = examples_dir().join("allowed_signers_intent");
    let (probe, _) = ssh_keygen(
        &[
            "-Y",
            "verify",
            "-f",
            probe_signers.to_str().unwrap(),
            "-I",
            "admin-lead",
            "-n",
            "starwalk-intent",
            "-s",
            probe_sig.to_str().unwrap(),
        ],
        &intent,
    );
    if !probe {
        let _ = writeln!(
            std::io::stderr(),
            "sshsig_vectors: NOTE this ssh-keygen does not verify hardware key signatures, so the hardware cross-check was skipped."
        );
        return;
    }
    let b = Key::new(&SEED_B);
    let b_b64 = b64(&b.hardware_blob("ssh:"));
    for (flags, counter) in [(0x01u8, 5u32), (0x05, 6), (0x01, 0x0102_0304)] {
        let file = Made::hardware(&b, "ssh:", "starwalk-intent", &message, flags, counter).file();
        fs::write(format!("{msg}.hw"), &file).unwrap();
        fs::write(
            &signers,
            format!("hw namespaces=\"starwalk-intent\" sk-ssh-ed25519@openssh.com {b_b64}\n"),
        )
        .unwrap();
        let (ok, _) = ssh_keygen(
            &[
                "-Y",
                "verify",
                "-f",
                &signers,
                "-I",
                "hw",
                "-n",
                "starwalk-intent",
                "-s",
                &format!("{msg}.hw"),
            ],
            &message,
        );
        r.is(&format!("flags {flags:#x}, counter {counter}: ssh-keygen accepts a hardware signature that the test signer made"), ok);
        // And with the counter changed, which the signature covers: OpenSSH refuses it too.
        let mut moved = Made::hardware(&b, "ssh:", "starwalk-intent", &message, flags, counter);
        moved.hardware = Some((flags, counter ^ 1));
        fs::write(format!("{msg}.hw"), moved.file()).unwrap();
        let (bad, _) = ssh_keygen(
            &[
                "-Y",
                "verify",
                "-f",
                &signers,
                "-I",
                "hw",
                "-n",
                "starwalk-intent",
                "-s",
                &format!("{msg}.hw"),
            ],
            &message,
        );
        r.is(
            &format!("counter {counter} changed: ssh-keygen refuses"),
            !bad,
        );
    }
}

#[test]
fn sshsig_vectors() {
    let mut r = Report::default();
    good_signatures(&mut r);
    wrong_namespace(&mut r);
    flipped_message_bit(&mut r);
    flipped_signature_bit(&mut r);
    second_half_not_below_the_group_order(&mut r);
    truncated_and_trailing(&mut r);
    other_blob_defects(&mut r);
    unknown_keys_and_key_kinds(&mut r);
    the_order_of_the_steps(&mut r);
    many_signatures(&mut r);
    worked_examples(&mut r);
    openssh(&mut r);
    let _ = writeln!(std::io::stderr(), "sshsig_vectors: {} checks", r.checked);
    assert!(r.checked > 5000, "only {} checks ran", r.checked);
    // `armor` is used by the unit tests of the crate. Here it is only checked to agree with the
    // test's own armor.
    let probe = Made::software(&Key::new(&SEED_C), "starwalk-csr", b"x");
    assert_eq!(armor::encode(&probe.blob()), probe.file());
    assert_eq!(armor::decode(&probe.file()).ok(), Some(probe.blob()));
    r.finish("sshsig_vectors");
}
