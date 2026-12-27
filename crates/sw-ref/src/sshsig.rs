//! SSH signatures as C1 section 6 reads them: the armored file, the blob inside it, the data
//! that is signed, and the verification steps of C1 6.4, in the order the contract lists them.
//! Plus a software stand-in for a security key, which makes `sk-ssh-ed25519@openssh.com`
//! signatures that OpenSSH accepts, and a plain software key for `ssh-ed25519`. Signatures of
//! `sk-ecdsa-sha2-nistp256@openssh.com` are read here and never made: the library signs ECDSA
//! with a random number, and the vectors must come out the same every time.
//!
//! The curve arithmetic and the hashes are aws-lc-rs (see `prim`). Everything else is here, in
//! the plainest form.

use crate::b64;
use crate::prim::{
    ed25519_public, ed25519_sign, ed25519_verify, p256_number, p256_verify, sha256, sha512,
};
use crate::text::{Code, Refuse};
use crate::types;
use crate::wire::{Reader, put_string};

/// The first line of a signature file.
pub const BEGIN: &[u8] = b"-----BEGIN SSH SIGNATURE-----\n";
/// The last line of a signature file.
pub const END: &[u8] = b"-----END SSH SIGNATURE-----\n";
/// The most bytes a signature file may have (C1 3.6).
pub const MAX_FILE: usize = 4096;
/// The base64 line length of a signature file (C1 6.2).
pub const LINE: usize = 70;

const ED25519: &[u8] = b"ssh-ed25519";
const SK_ED25519: &[u8] = b"sk-ssh-ed25519@openssh.com";
/// The type of a hardware key on P-256.
pub const SK_ECDSA: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";

fn bad(why: &'static str) -> Refuse {
    Refuse::new(Code::BadSignature, why)
}

/// The signature file for a blob: base64 in lines of 70 characters, the last one shorter.
#[must_use]
pub fn armor(blob: &[u8]) -> Vec<u8> {
    let text = b64::encode(blob);
    let mut out = BEGIN.to_vec();
    for line in text.as_bytes().chunks(LINE) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(END);
    out
}

/// The blob inside a signature file, read strictly: exactly the form `ssh-keygen` writes.
///
/// # Errors
///
/// `bad_signature` for anything else, and `too_large` for a file over 4096 bytes.
pub fn dearmor(file: &[u8]) -> Result<Vec<u8>, Refuse> {
    if file.len() > MAX_FILE {
        return Err(Refuse::large("a signature file over 4096 bytes"));
    }
    let body = file
        .strip_prefix(BEGIN)
        .and_then(|rest| rest.strip_suffix(END))
        .ok_or(bad("the lines around the signature"))?;
    let text = body
        .strip_suffix(b"\n")
        .ok_or(bad("the last line has no LF"))?;
    let lines: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
    let last = lines.len().saturating_sub(1);
    for (i, line) in lines.iter().enumerate() {
        let right = if i == last {
            (1..=LINE).contains(&line.len())
        } else {
            line.len() == LINE
        };
        if !right {
            return Err(bad("a base64 line of the wrong length"));
        }
    }
    b64::decode(&lines.concat()).ok_or(bad("the base64 is not canonical"))
}

/// The five strings of a signature blob (C1 6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// The signer's public key blob.
    pub public_key: Vec<u8>,
    /// The namespace.
    pub namespace: Vec<u8>,
    /// Reserved, which must be empty.
    pub reserved: Vec<u8>,
    /// The hash algorithm, which must be `sha512`.
    pub hash_algorithm: Vec<u8>,
    /// The signature blob.
    pub signature: Vec<u8>,
}

/// Reads a signature blob: `SSHSIG`, the version 1, five strings, and nothing after them.
///
/// # Errors
///
/// `bad_signature`.
pub fn parse_blob(blob: &[u8]) -> Result<Blob, Refuse> {
    let mut r = Reader::new(blob);
    if r.take(6) != Some(b"SSHSIG") {
        return Err(bad("the blob does not start with SSHSIG"));
    }
    if r.u32() != Some(1) {
        return Err(bad("the version of the blob is not 1"));
    }
    let mut string = || {
        r.string()
            .map(<[u8]>::to_vec)
            .ok_or(bad("a string runs past the end"))
    };
    let parsed = Blob {
        public_key: string()?,
        namespace: string()?,
        reserved: string()?,
        hash_algorithm: string()?,
        signature: string()?,
    };
    if !r.is_done() {
        return Err(bad("bytes after the last string"));
    }
    Ok(parsed)
}

/// What is signed (C1 6.4 step 5): `"SSHSIG" || string(N) || string("") || string("sha512") ||
/// string(SHA-512(M))`.
#[must_use]
pub fn signed_data(namespace: &[u8], message: &[u8]) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    data.extend_from_slice(&put_string(namespace));
    data.extend_from_slice(&put_string(b""));
    data.extend_from_slice(&put_string(b"sha512"));
    data.extend_from_slice(&put_string(&sha512(message)));
    data
}

/// The signature blob of a hardware key on P-256, read (C1 6.4 step 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkEcdsa {
    /// The first number, with zeros in front.
    pub r: [u8; 32],
    /// The second number, with zeros in front.
    pub s: [u8; 32],
    /// The flags byte.
    pub flags: u8,
    /// The counter.
    pub counter: u32,
}

/// An `mpint` as SSH writes it (RFC 4251 section 5), for a number of at most 32 bytes: no byte in
/// front that could go, and a zero in front when the first bit would make it negative.
fn write_mpint(n: &[u8; 32]) -> Vec<u8> {
    let zeros = n.iter().take_while(|b| **b == 0).count();
    let mut digits = n.iter().skip(zeros).copied().collect::<Vec<u8>>();
    if digits.first().is_some_and(|b| b & 0x80 != 0) {
        digits.insert(0, 0);
    }
    put_string(&digits)
}

/// Reads one number: its bytes are taken as they are, and then they must be what `write_mpint`
/// makes of them.
fn read_mpint(r: &mut Reader<'_>) -> Result<[u8; 32], Refuse> {
    let bytes = r.string().ok_or(bad("a number runs past the end"))?;
    if bytes.len() > 33 {
        return Err(bad("a number of more than 33 bytes"));
    }
    let mut wide = [0u8; 33];
    for (to, from) in wide.iter_mut().rev().zip(bytes.iter().rev()) {
        *to = *from;
    }
    let [0, n @ ..] = wide else {
        return Err(bad("a number of more than 256 bits, or a negative one"));
    };
    if write_mpint(&n) != put_string(bytes) {
        return Err(bad("a number that is not in its shortest form"));
    }
    if !p256_number(&n) {
        return Err(bad("a number that is 0, or not below the order"));
    }
    Ok(n)
}

/// Reads the signature blob of a hardware key on P-256.
///
/// # Errors
///
/// `bad_signature`.
pub fn read_sk_ecdsa(signature: &[u8]) -> Result<SkEcdsa, Refuse> {
    let mut sig = Reader::new(signature);
    if sig.string() != Some(SK_ECDSA) {
        return Err(bad("the signature is of another type"));
    }
    let mut numbers = Reader::new(sig.string().ok_or(bad("the signature blob is damaged"))?);
    let read = SkEcdsa {
        r: read_mpint(&mut numbers)?,
        s: read_mpint(&mut numbers)?,
        flags: sig.u8().ok_or(bad("no flags byte"))?,
        counter: sig.u32().ok_or(bad("no counter"))?,
    };
    if !numbers.is_done() || !sig.is_done() {
        return Err(bad("bytes after the numbers or the signature"));
    }
    Ok(read)
}

/// What a hardware key signs: the application, the flags, the counter and `data`.
fn hardware_data(application: &[u8], flags: u8, counter: u32, data: &[u8]) -> Vec<u8> {
    let mut x = sha256(application).to_vec();
    x.push(flags);
    x.extend_from_slice(&counter.to_be_bytes());
    x.extend_from_slice(&sha256(data));
    x
}

/// Step 6 for a hardware key on P-256. The key blob is a trusted one.
fn verify_sk_ecdsa(blob: Blob, data: &[u8]) -> Result<Verified, Refuse> {
    let mut key = Reader::new(&blob.public_key);
    let (Some(SK_ECDSA), Some(b"nistp256"), Some(point), Some(application), true) = (
        key.string(),
        key.string(),
        key.string(),
        key.string(),
        key.is_done(),
    ) else {
        return Err(bad("the key blob is damaged"));
    };
    let sig = read_sk_ecdsa(&blob.signature)?;
    let x = hardware_data(application, sig.flags, sig.counter, data);
    if !p256_verify(point, &x, &sig.r, &sig.s) {
        return Err(bad("the signature does not check"));
    }
    Ok(Verified {
        flags: Some(sig.flags),
        counter: Some(sig.counter),
        key: blob.public_key,
    })
}

/// A signature that checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The trusted key's blob that made it.
    pub key: Vec<u8>,
    /// The flags byte, for a hardware key. `0x01` is a touch and `0x04` user verification.
    pub flags: Option<u8>,
    /// The counter, for a hardware key. Recorded and never enforced (C1 6.4).
    pub counter: Option<u32>,
}

/// Verifies a signature file over `message` (C1 6.4). `trusted` are the key blobs the reader
/// already trusts. The key is never taken from the signature.
///
/// # Errors
///
/// `too_large` for a file over 4096 bytes, `unknown_signer` when the key is not trusted, and
/// `bad_signature` for everything else that is wrong.
pub fn verify(
    file: &[u8],
    message: &[u8],
    namespace: &[u8],
    trusted: &[Vec<u8>],
) -> Result<Verified, Refuse> {
    // steps 1 and 2: the file, then the blob
    let blob = parse_blob(&dearmor(file)?)?;
    // step 3
    if blob.namespace != namespace {
        return Err(bad("another namespace"));
    }
    if !blob.reserved.is_empty() {
        return Err(bad("the reserved string is not empty"));
    }
    if blob.hash_algorithm != b"sha512" {
        return Err(bad("the hash is not sha512"));
    }
    // step 4
    if !trusted.contains(&blob.public_key) {
        return Err(Refuse::new(
            Code::UnknownSigner,
            "the key is not among the trusted keys",
        ));
    }
    // steps 5 and 6
    let data = signed_data(namespace, message);
    let mut key = Reader::new(&blob.public_key);
    let mut sig = Reader::new(&blob.signature);
    let key_type = key.string().ok_or(bad("the key blob is damaged"))?;
    if key_type == SK_ECDSA {
        return verify_sk_ecdsa(blob, &data);
    }
    let sig_type = sig.string().ok_or(bad("the signature blob is damaged"))?;
    if key_type != sig_type {
        return Err(bad("the signature is of another type than the key"));
    }
    let public = key.string().ok_or(bad("the key blob is damaged"))?;
    let raw = sig.string().ok_or(bad("the signature blob is damaged"))?;
    let (signed, flags, counter) = match key_type {
        t if t == ED25519 => {
            if !key.is_done() || !sig.is_done() {
                return Err(bad("bytes after the key or the signature"));
            }
            (data, None, None)
        }
        t if t == SK_ED25519 => {
            let application = key.string().ok_or(bad("the key blob is damaged"))?;
            let flags = sig.u8().ok_or(bad("no flags byte"))?;
            let counter = sig.u32().ok_or(bad("no counter"))?;
            if !key.is_done() || !sig.is_done() {
                return Err(bad("bytes after the key or the signature"));
            }
            let x = hardware_data(application, flags, counter, &data);
            (x, Some(flags), Some(counter))
        }
        _ => return Err(bad("a key type this reader does not know")),
    };
    if !ed25519_verify(public, &signed, raw) {
        return Err(bad("the signature does not check"));
    }
    Ok(Verified {
        key: blob.public_key,
        flags,
        counter,
    })
}

/// The public key blob of an `ssh-ed25519` key.
#[must_use]
pub fn ed25519_blob(key: &[u8; 32]) -> Vec<u8> {
    [put_string(ED25519), put_string(key)].concat()
}

/// The public key blob of an `sk-ssh-ed25519@openssh.com` key.
#[must_use]
pub fn sk_blob(key: &[u8; 32], application: &[u8]) -> Vec<u8> {
    [
        put_string(SK_ED25519),
        put_string(key),
        put_string(application),
    ]
    .concat()
}

/// The public key blob of an `sk-ecdsa-sha2-nistp256@openssh.com` key.
#[must_use]
pub fn sk_ecdsa_blob(point: &[u8], application: &[u8]) -> Vec<u8> {
    [
        put_string(SK_ECDSA),
        put_string(b"nistp256"),
        put_string(point),
        put_string(application),
    ]
    .concat()
}

/// The signature blob of such a key around two numbers as they are written, right or wrong.
#[must_use]
pub fn sk_ecdsa_signature(numbers: &[u8], flags: u8, counter: u32) -> Vec<u8> {
    let mut out = put_string(SK_ECDSA);
    out.extend_from_slice(&put_string(numbers));
    out.push(flags);
    out.extend_from_slice(&counter.to_be_bytes());
    out
}

/// The numbers of an ECDSA signature as SSH writes them.
#[must_use]
pub fn sk_ecdsa_numbers(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    [write_mpint(r), write_mpint(s)].concat()
}

/// The OpenSSH text of a public key blob: the type, a space and the base64, with no comment.
#[must_use]
pub fn authorized_line(blob: &[u8]) -> Option<String> {
    let kind = Reader::new(blob).string()?;
    Some(format!(
        "{} {}",
        std::str::from_utf8(kind).ok()?,
        b64::encode(blob)
    ))
}

/// The fingerprint `ssh-keygen -l` prints: `SHA256:` and the unpadded base64 of the SHA-256 of
/// the key blob.
#[must_use]
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", b64::encode_unpadded(&sha256(blob)))
}

/// The key blob of one line of OpenSSH text, or `None` if the line is not a `pubkey`.
#[must_use]
pub fn key_from_line(line: &str) -> Option<Vec<u8>> {
    types::pubkey_blob(line)
}

/// The keys of a file with one public key on each line, as `.keys` files of the test vectors
/// are. Empty lines are skipped and nothing else is. `None` if a line is not a key.
#[must_use]
pub fn keys_from_text(text: &str) -> Option<Vec<Vec<u8>>> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(key_from_line)
        .collect()
}

/// The key of a line of an `allowed_signers` file: its last two words, `type base64`.
#[must_use]
pub fn allowed_signers_key(line: &str) -> Option<String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let [.., kind, key] = words.as_slice() else {
        return None;
    };
    Some(format!("{kind} {key}"))
}

/// The signature blob of C1 6.3 around a key and a signature.
#[must_use]
pub fn blob_with(public_key: &[u8], namespace: &[u8], signature_blob: &[u8]) -> Vec<u8> {
    let mut blob = b"SSHSIG".to_vec();
    blob.extend_from_slice(&1u32.to_be_bytes());
    blob.extend_from_slice(&put_string(public_key));
    blob.extend_from_slice(&put_string(namespace));
    blob.extend_from_slice(&put_string(b""));
    blob.extend_from_slice(&put_string(b"sha512"));
    blob.extend_from_slice(&put_string(signature_blob));
    blob
}

/// A software stand-in for a security key. It signs the way a FIDO2 key does for OpenSSH, with
/// the `flags` and the `counter` a real key would report. Returns the signature file and the
/// public key blob. `seed` is a fixed test value, never a real key.
#[must_use]
pub fn make_sk_signature(
    seed: &[u8; 32],
    message: &[u8],
    namespace: &[u8],
    application: &[u8],
    flags: u8,
    counter: u32,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let key = ed25519_public(seed)?;
    let public = sk_blob(&key, application);
    let data = signed_data(namespace, message);
    let x = hardware_data(application, flags, counter, &data);
    let raw = ed25519_sign(seed, &x)?;
    let mut signature = put_string(SK_ED25519);
    signature.extend_from_slice(&put_string(&raw));
    signature.push(flags);
    signature.extend_from_slice(&counter.to_be_bytes());
    Some((armor(&blob_with(&public, namespace, &signature)), public))
}

/// A plain software signature for an `ssh-ed25519` key. Returns the signature file and the
/// public key blob.
#[must_use]
pub fn make_ed25519_signature(
    seed: &[u8; 32],
    message: &[u8],
    namespace: &[u8],
) -> Option<(Vec<u8>, Vec<u8>)> {
    let key = ed25519_public(seed)?;
    let public = ed25519_blob(&key);
    let raw = ed25519_sign(seed, &signed_data(namespace, message))?;
    let mut signature = put_string(ED25519);
    signature.extend_from_slice(&put_string(&raw));
    Some((armor(&blob_with(&public, namespace, &signature)), public))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED_A: [u8; 32] = [0x11; 32];
    const SEED_B: [u8; 32] = [0x22; 32];
    const NS: &[u8] = b"starwalk-intent";
    const MSG: &[u8] = b"a message to sign\n";

    fn sk(seed: &[u8; 32], flags: u8, counter: u32) -> (Vec<u8>, Vec<u8>) {
        make_sk_signature(seed, MSG, NS, b"ssh:", flags, counter).unwrap()
    }

    fn code(r: Result<Verified, Refuse>) -> Code {
        r.unwrap_err().code
    }

    #[test]
    fn a_hardware_style_signature_verifies_and_reports_flags_and_counter() {
        let (file, public) = sk(&SEED_A, 0x05, 77);
        let got = verify(&file, MSG, NS, std::slice::from_ref(&public)).unwrap();
        assert_eq!(got.flags, Some(0x05));
        assert_eq!(got.counter, Some(77));
        assert_eq!(got.key, public);
        assert!(file.starts_with(BEGIN) && file.ends_with(END));
    }

    #[test]
    fn a_software_signature_verifies() {
        let (file, public) = make_ed25519_signature(&SEED_A, MSG, NS).unwrap();
        let got = verify(&file, MSG, NS, &[public]).unwrap();
        assert_eq!((got.flags, got.counter), (None, None));
    }

    #[test]
    fn the_refusals_of_c1_section_10() {
        let (file, public) = sk(&SEED_A, 1, 1);
        let (_, other) = sk(&SEED_B, 1, 1);
        let trusted = vec![public.clone()];
        // wrong namespace, message changed by one bit, another key
        assert_eq!(
            code(verify(&file, MSG, b"starwalk-policy", &trusted)),
            Code::BadSignature
        );
        assert_eq!(
            code(verify(&file, b"a message to sign!", NS, &trusted)),
            Code::BadSignature
        );
        assert_eq!(code(verify(&file, MSG, NS, &[other])), Code::UnknownSigner);
        assert_eq!(code(verify(&file, MSG, NS, &[])), Code::UnknownSigner);
        // a bit flipped in the message
        let mut flipped = MSG.to_vec();
        flipped[0] ^= 1;
        assert_eq!(
            code(verify(&file, &flipped, NS, &trusted)),
            Code::BadSignature
        );
        // one bit flipped in the signature: the blob is edited and armored again
        let blob = dearmor(&file).unwrap();
        for at in [blob.len() - 1 - 5 - 3, blob.len() - 1 - 5 - 40] {
            let mut edited = blob.clone();
            edited[at] ^= 0x01;
            assert_eq!(
                code(verify(&armor(&edited), MSG, NS, &trusted)),
                Code::BadSignature,
                "{at}"
            );
        }
    }

    #[test]
    fn the_blob_is_read_strictly() {
        let (file, public) = sk(&SEED_A, 1, 1);
        let trusted = vec![public];
        let blob = dearmor(&file).unwrap();
        // truncated at every length, and one byte too many
        for n in 0..blob.len() {
            assert_eq!(
                code(verify(&armor(&blob[..n]), MSG, NS, &trusted)),
                Code::BadSignature,
                "{n}"
            );
        }
        let mut more = blob.clone();
        more.push(0);
        assert_eq!(
            code(verify(&armor(&more), MSG, NS, &trusted)),
            Code::BadSignature
        );
        // the magic, the version
        let mut wrong = blob.clone();
        wrong[0] = b'X';
        assert_eq!(
            code(verify(&armor(&wrong), MSG, NS, &trusted)),
            Code::BadSignature
        );
        let mut wrong = blob.clone();
        wrong[9] = 2;
        assert_eq!(
            code(verify(&armor(&wrong), MSG, NS, &trusted)),
            Code::BadSignature
        );
        // a length that runs past the end
        let mut wrong = blob.clone();
        wrong[10] = 0x7f;
        assert_eq!(
            code(verify(&armor(&wrong), MSG, NS, &trusted)),
            Code::BadSignature
        );
    }

    #[test]
    fn reserved_and_hash_come_before_the_key() {
        let (file, public) = sk(&SEED_A, 1, 1);
        let blob = parse_blob(&dearmor(&file).unwrap()).unwrap();
        let rebuild = |b: &Blob| armor(&blob_with_all(b));
        // a reserved string that is not empty, a hash that is not sha512
        let mut b = blob.clone();
        b.reserved = b"x".to_vec();
        assert_eq!(
            code(verify(&rebuild(&b), MSG, NS, std::slice::from_ref(&public))),
            Code::BadSignature
        );
        let mut b = blob.clone();
        b.hash_algorithm = b"sha256".to_vec();
        assert_eq!(
            code(verify(&rebuild(&b), MSG, NS, std::slice::from_ref(&public))),
            Code::BadSignature
        );
        // and with a key that is not trusted as well, the first fault is the one that counts
        assert_eq!(code(verify(&rebuild(&b), MSG, NS, &[])), Code::BadSignature);
        // the key type of the blob and of the signature must agree
        let mut b = blob;
        b.signature = {
            let mut s = put_string(ED25519);
            s.extend_from_slice(&put_string(&[0u8; 64]));
            s
        };
        assert_eq!(
            code(verify(&rebuild(&b), MSG, NS, &[public])),
            Code::BadSignature
        );
    }

    fn blob_with_all(b: &Blob) -> Vec<u8> {
        let mut out = b"SSHSIG".to_vec();
        out.extend_from_slice(&1u32.to_be_bytes());
        for part in [
            &b.public_key,
            &b.namespace,
            &b.reserved,
            &b.hash_algorithm,
            &b.signature,
        ] {
            out.extend_from_slice(&put_string(part));
        }
        out
    }

    #[test]
    fn a_signature_scalar_not_below_the_order_is_refused() {
        let (file, public) = make_ed25519_signature(&SEED_A, MSG, NS).unwrap();
        let mut blob = parse_blob(&dearmor(&file).unwrap()).unwrap();
        // the signature blob is string(type) string(64 bytes): add the group order to the second half
        let start = blob.signature.len() - 32;
        let order: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for (i, b) in order.iter().enumerate() {
            let at = start + i;
            let sum = u16::from(blob.signature[at]) + u16::from(*b) + carry;
            blob.signature[at] = u8::try_from(sum & 0xff).unwrap();
            carry = sum >> 8;
        }
        assert_eq!(
            code(verify(&armor(&blob_with_all(&blob)), MSG, NS, &[public])),
            Code::BadSignature
        );
    }

    #[test]
    fn the_signature_file_is_read_strictly() {
        let (file, public) = sk(&SEED_A, 1, 1);
        let trusted = vec![public];
        let good = String::from_utf8(file.clone()).unwrap();
        let lines: Vec<&str> = good.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN SSH SIGNATURE-----"));
        assert!(lines[1].len() == 70 && lines[lines.len() - 2].len() <= 70);
        let join = |ls: &[&str]| format!("{}\n", ls.join("\n")).into_bytes();
        let bad_files: Vec<(Vec<u8>, &str)> = vec![
            (good.replace('\n', "\r\n").into_bytes(), "CRLF"),
            (
                good.replace(
                    "-----BEGIN SSH SIGNATURE-----\n",
                    "-----BEGIN SSH SIGNATURE----\n",
                )
                .into_bytes(),
                "begin line",
            ),
            (
                good.replace(
                    "-----END SSH SIGNATURE-----\n",
                    "-----END SSH SIGNATURE-----",
                )
                .into_bytes(),
                "no LF at the end",
            ),
            (format!("\n{good}").into_bytes(), "something before"),
            (format!("{good}\n").into_bytes(), "something after"),
            (good.replacen('\n', "\n\n", 2).into_bytes(), "an empty line"),
            (
                {
                    // a base64 line of 69 characters in the middle
                    let mut ls: Vec<String> = lines.iter().map(|l| (*l).to_string()).collect();
                    let moved = ls[1].pop().unwrap();
                    ls[2].insert(0, moved);
                    join(&ls.iter().map(String::as_str).collect::<Vec<_>>())
                },
                "a short line in the middle",
            ),
            (
                {
                    // no base64 at all
                    join(&[lines[0], lines[lines.len() - 1]])
                },
                "no body",
            ),
            (
                good.replace("U1NIU0lH", "U1NIU0l-").into_bytes(),
                "a character outside the alphabet",
            ),
            (
                {
                    // spaces at the end of the first line
                    good.replacen('\n', " \n", 2).into_bytes()
                },
                "a space",
            ),
        ];
        for (file, why) in &bad_files {
            assert_eq!(
                code(verify(file, MSG, NS, &trusted)),
                Code::BadSignature,
                "{why}"
            );
        }
        // over 4096 bytes is too large, before anything is read
        let mut huge = file.clone();
        huge.resize(MAX_FILE + 1, b'A');
        assert_eq!(code(verify(&huge, MSG, NS, &trusted)), Code::TooLarge);
        huge.truncate(MAX_FILE);
        assert_eq!(code(verify(&huge, MSG, NS, &trusted)), Code::BadSignature);
    }

    #[test]
    fn keys_and_lines() {
        let (_, public) = sk(&SEED_A, 1, 1);
        let line = authorized_line(&public).unwrap();
        assert!(line.starts_with("sk-ssh-ed25519@openssh.com "));
        assert_eq!(key_from_line(&line), Some(public.clone()));
        assert_eq!(
            keys_from_text(&format!("{line}\n\n{line}\n")),
            Some(vec![public.clone(), public.clone()])
        );
        assert_eq!(keys_from_text("nope\n"), None);
        assert_eq!(
            allowed_signers_key(&format!("admin namespaces=\"x\" {line}")),
            Some(line.clone())
        );
        assert_eq!(allowed_signers_key("one"), None);
        let fp = fingerprint(&public);
        assert!(types::check(types::Ty::Keyfp, &fp), "{fp}");
        let (_, soft) = make_ed25519_signature(&SEED_A, MSG, NS).unwrap();
        assert!(authorized_line(&soft).unwrap().starts_with("ssh-ed25519 "));
    }
}
