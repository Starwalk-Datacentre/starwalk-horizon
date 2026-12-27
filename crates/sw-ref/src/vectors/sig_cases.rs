//! The groups about signatures: the signature file (`sshsig-file`), the blob inside it
//! (`sshsig-blob`), the whole verification of C1 6.4 (`sshsig`), a bundle as a node checks it
//! (`bundle`, C4 5 steps 1 to 4) and an intent with its signatures (`intent-signed`, C2 5 steps 1
//! to 4).

use super::Set;
use crate::examples::{Built, Fixed, Keys, Stand};
use crate::policy::{self, Bundle};
use crate::prim::{ed25519_public, hex, sha256};
use crate::sshsig::{
    self, Blob, armor, authorized_line, dearmor, keys_from_text, make_ed25519_signature,
    make_sk_signature, parse_blob, verify,
};
use crate::text::Code;
use crate::wire::put_string;

/// What a case is meant to come out as, and checked when the set is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Want {
    Accept,
    Refuse(Code),
}

fn check(group: &str, case: &str, line: &str, want: Want) -> Result<(), String> {
    let ok = match want {
        Want::Accept => line.starts_with("accept"),
        Want::Refuse(code) => line == format!("refuse {}", code.as_str()),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("{group}/{case} came out as: {line}"))
    }
}

/// The text of a `.keys` file: one public key, in OpenSSH text, on each line.
pub(super) fn keys_file(lines: &[&str]) -> Vec<u8> {
    lines
        .iter()
        .map(|l| format!("{l}\n"))
        .collect::<String>()
        .into_bytes()
}

/// The verdict of a verification: `accept`, with the flags and the counter of a hardware key, or
/// the refusal.
fn verification(file: &[u8], message: &[u8], namespace: &[u8], keys: &[u8]) -> String {
    let Some(trusted) = std::str::from_utf8(keys).ok().and_then(keys_from_text) else {
        return "refuse internal".to_string();
    };
    match verify(file, message, namespace, &trusted) {
        Ok(v) => match (v.flags, v.counter) {
            (Some(flags), Some(counter)) => format!("accept flags={flags} counter={counter}"),
            _ => "accept".to_string(),
        },
        Err(e) => format!("refuse {}", e.code.as_str()),
    }
}

/// The cases of the three groups that read one signature.
pub(super) struct Sigs<'a> {
    pub(super) set: &'a mut Set,
}

impl Sigs<'_> {
    pub(super) fn verify_case(
        &mut self,
        name: &str,
        message: &[u8],
        file: &[u8],
        keys: &[u8],
        namespace: &[u8],
        want: Want,
    ) -> Result<(), String> {
        let line = verification(file, message, namespace, keys);
        check("sshsig", name, &line, want)?;
        self.set.add(
            "sshsig",
            name,
            vec![
                ("msg", message.to_vec()),
                ("sig", file.to_vec()),
                ("keys", keys.to_vec()),
                ("ns", namespace.to_vec()),
            ],
            &line,
        );
        Ok(())
    }

    fn file_case(&mut self, name: &str, file: &[u8], want: Want) -> Result<(), String> {
        let line = match dearmor(file) {
            Ok(blob) => format!("accept sha256:{}", hex(&sha256(&blob))),
            Err(e) => format!("refuse {}", e.code.as_str()),
        };
        check("sshsig-file", name, &line, want)?;
        self.set
            .add("sshsig-file", name, vec![("in", file.to_vec())], &line);
        Ok(())
    }

    fn blob_case(&mut self, name: &str, blob: &[u8], want: Want) -> Result<(), String> {
        let line = match parse_blob(blob) {
            Ok(_) => format!("accept sha256:{}", hex(&sha256(blob))),
            Err(e) => format!("refuse {}", e.code.as_str()),
        };
        check("sshsig-blob", name, &line, want)?;
        self.set
            .add("sshsig-blob", name, vec![("in", blob.to_vec())], &line);
        Ok(())
    }
}

/// The five strings of a blob put together again.
fn blob_of(b: &Blob) -> Vec<u8> {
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

/// The group order added to the second half of the raw signature inside a signature blob.
fn scalar_plus_order(signature_blob: &[u8]) -> Vec<u8> {
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut out = signature_blob.to_vec();
    // string(type), then string(raw): the second half of the raw signature starts 32 bytes in
    let type_len = signature_blob
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, |b| usize::try_from(u32::from_be_bytes(b)).unwrap_or(0));
    let start = 4 + type_len + 4 + 32;
    let mut carry = 0u16;
    for (i, o) in ORDER.iter().enumerate() {
        if let Some(byte) = out.get_mut(start + i) {
            let sum = u16::from(*byte) + u16::from(*o) + carry;
            *byte = u8::try_from(sum & 0xff).unwrap_or(0);
            carry = sum >> 8;
        }
    }
    out
}

pub(super) fn flip(bytes: &[u8], at: usize, mask: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(b) = out.get_mut(at) {
        *b ^= mask;
    }
    out
}

/// The OpenSSH text line of a software key made from a fixed test seed.
fn software_line(seed_byte: u8) -> Result<String, String> {
    let public = ed25519_public(&[seed_byte; 32]).ok_or("a software key")?;
    authorized_line(&sshsig::ed25519_blob(&public)).ok_or_else(|| "a software key line".to_string())
}

/// A signature file made with a namespace of `len` bytes. It grows with the namespace, which
/// makes files of the sizes around the limit of 4096 bytes.
fn with_namespace_of(stand: &Stand, message: &[u8], len: usize) -> Option<Vec<u8>> {
    let namespace = vec![b'n'; len];
    make_sk_signature(&stand.seed, message, &namespace, b"ssh:", 0x01, 1).map(|(f, _)| f)
}

/// A namespace length and the signature file made with it.
type Sized = (usize, Vec<u8>);

/// The namespace length and the file of the largest valid signature file of at most 4096 bytes,
/// and of the smallest one over it. No valid file is exactly 4096 bytes long.
fn size_limit_files(stand: &Stand, message: &[u8]) -> Result<(Sized, Sized), String> {
    let mut below = None;
    let mut above = None;
    for len in 2000..3200 {
        let Some(file) = with_namespace_of(stand, message, len) else {
            continue;
        };
        if file.len() <= 4096 {
            below = Some((len, file));
        } else if above.is_none() {
            above = Some((len, file));
        }
    }
    below
        .zip(above)
        .ok_or_else(|| "no signature files around 4096 bytes".to_string())
}

/// Adds the groups about signatures.
///
/// # Errors
///
/// A case that did not come out as it was meant to.
pub fn add_all(set: &mut Set, built: &Built, fixed: &Fixed) -> Result<(), String> {
    let keys = Keys::new().map_err(|_| "the stand-in keys".to_string())?;
    let mut s = Sigs { set };
    file_and_blob_cases(&mut s, built, fixed, &keys)?;
    verification_cases(&mut s, built, fixed, &keys)?;
    bundle_cases(s.set, built, &keys)?;
    intent_cases(s.set, built, &keys)?;
    super::ecdsa_cases::add_all(s.set)?;
    Ok(())
}

fn file_and_blob_cases(
    s: &mut Sigs<'_>,
    built: &Built,
    fixed: &Fixed,
    keys: &Keys,
) -> Result<(), String> {
    let get = |p: &str| built.get(p).map(<[u8]>::to_vec).unwrap_or_default();
    let intent = get("intent");
    // ---- valid files: the stand-in's, and the ones that OpenSSH wrote
    for (name, path) in [
        ("intent-admin-lead", "intent.admin-lead.sig"),
        ("intent-admin-dev", "intent.admin-dev.sig"),
        ("policy-owner", "policy.sig"),
        ("login-answer", "api/challenge.sig"),
    ] {
        s.file_case(&format!("valid-{name}"), &get(path), Want::Accept)?;
    }
    for path in [
        "wire/receipt1.sig",
        "wire/receipt2.sig",
        "wire/report.sig",
        "wire/logs.sig",
        "wire/csr.sig",
        "api/enrol.sig",
    ] {
        let name = path.replace(['/', '.'], "-");
        s.file_case(
            &format!("valid-written-by-openssh-{name}"),
            fixed.get(path).unwrap_or_default(),
            Want::Accept,
        )?;
    }
    // ---- the armor
    let good = get("intent.admin-lead.sig");
    let text = String::from_utf8_lossy(&good).into_owned();
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let join = |ls: &[String]| format!("{}\n", ls.join("\n")).into_bytes();
    let (first, last) = (
        lines.first().cloned().unwrap_or_default(),
        lines.last().cloned().unwrap_or_default(),
    );
    let shifted_back = {
        // the last character of the first base64 line moves to the second line: 69 and 71
        let mut l = lines.clone();
        if let Some(c) = l.get_mut(1).and_then(String::pop)
            && let Some(next) = l.get_mut(2)
        {
            next.insert(0, c);
        }
        join(&l)
    };
    let shifted_forward = {
        // the first character of the second line moves to the first: 71 and 69
        let mut l = lines.clone();
        let c = l.get_mut(2).map(|x| x.remove(0));
        if let (Some(c), Some(line)) = (c, l.get_mut(1)) {
            line.push(c);
        }
        join(&l)
    };
    let bad_armor: Vec<(&str, Vec<u8>)> = vec![
        ("crlf-line-ends", text.replace('\n', "\r\n").into_bytes()),
        (
            "begin-line-with-four-dashes",
            text.replacen("SIGNATURE-----\n", "SIGNATURE----\n", 1)
                .into_bytes(),
        ),
        (
            "begin-line-says-signed-message",
            text.replacen("SSH SIGNATURE", "SSH SIGNED MESSAGE", 1)
                .into_bytes(),
        ),
        (
            "lower-case-begin",
            text.replacen("BEGIN", "begin", 1).into_bytes(),
        ),
        (
            "end-line-without-lf",
            text.strip_suffix('\n').unwrap_or(&text).as_bytes().to_vec(),
        ),
        ("empty-line-before", format!("\n{text}").into_bytes()),
        ("empty-line-after", format!("{text}\n").into_bytes()),
        ("text-before", format!("x\n{text}").into_bytes()),
        ("text-after", format!("{text}x\n").into_bytes()),
        (
            "empty-line-inside",
            text.replacen('\n', "\n\n", 2).into_bytes(),
        ),
        (
            "space-at-the-end-of-a-line",
            text.replacen('\n', " \n", 2).into_bytes(),
        ),
        ("no-body", join(&[first, last])),
        ("first-line-69-characters", shifted_back),
        ("first-line-71-characters", shifted_forward),
        (
            "character-outside-the-alphabet",
            text.replacen("U1NIU0lH", "U1NIU0l-", 1).into_bytes(),
        ),
        (
            "padding-in-the-middle",
            text.replacen("U1NIU0lH", "U1NIU0l=", 1).into_bytes(),
        ),
        (
            "base64-length-not-a-multiple-of-4",
            [
                b"-----BEGIN SSH SIGNATURE-----\n".as_slice(),
                &[b'A'; 70],
                b"\nA\n-----END SSH SIGNATURE-----\n",
            ]
            .concat(),
        ),
        (
            "padding-bits-not-zero",
            b"-----BEGIN SSH SIGNATURE-----\nQR==\n-----END SSH SIGNATURE-----\n".to_vec(),
        ),
        (
            "padding-missing",
            b"-----BEGIN SSH SIGNATURE-----\nQQ\n-----END SSH SIGNATURE-----\n".to_vec(),
        ),
    ];
    for (name, file) in bad_armor {
        if file == good {
            return Err(format!("sshsig-file: {name} did not change the file"));
        }
        s.file_case(
            &format!("armor-{name}"),
            &file,
            Want::Refuse(Code::BadSignature),
        )?;
    }
    s.file_case(
        "armor-last-line-of-exactly-70-characters",
        &armor(&[7u8; 105]),
        Want::Accept,
    )?;
    s.file_case(
        "armor-one-short-line",
        b"-----BEGIN SSH SIGNATURE-----\nQQ==\n-----END SSH SIGNATURE-----\n",
        Want::Accept,
    )?;
    // ---- the size limit of 4096 bytes
    let ((_, below), (_, above)) = size_limit_files(&keys.dev, &intent)?;
    s.file_case(
        &format!("limit-valid-file-of-{}-bytes", below.len()),
        &below,
        Want::Accept,
    )?;
    let mut at_limit = below.clone();
    at_limit.resize(4096, b'\n');
    s.file_case(
        "limit-4096-bytes-is-not-too-large",
        &at_limit,
        Want::Refuse(Code::BadSignature),
    )?;
    at_limit.push(b'\n');
    s.file_case(
        "limit-4097-bytes-is-too-large",
        &at_limit,
        Want::Refuse(Code::TooLarge),
    )?;
    s.file_case(
        &format!("limit-valid-file-of-{}-bytes-is-too-large", above.len()),
        &above,
        Want::Refuse(Code::TooLarge),
    )?;

    // ---- the blob
    let blob = dearmor(&good).map_err(|_| "the example signature".to_string())?;
    let parsed = parse_blob(&blob).map_err(|_| "the example blob".to_string())?;
    s.blob_case("valid-intent-admin-lead", &blob, Want::Accept)?;
    s.blob_case(
        "valid-policy-owner",
        &dearmor(&get("policy.sig")).unwrap_or_default(),
        Want::Accept,
    )?;
    s.blob_case(
        "valid-written-by-openssh-report",
        &dearmor(fixed.get("wire/report.sig").unwrap_or_default()).unwrap_or_default(),
        Want::Accept,
    )?;
    for n in [
        0usize,
        1,
        5,
        6,
        9,
        10,
        11,
        13,
        14,
        60,
        100,
        200,
        blob.len() - 1,
    ] {
        s.blob_case(
            &format!("truncated-to-{n}-bytes"),
            blob.get(..n).unwrap_or_default(),
            Want::Refuse(Code::BadSignature),
        )?;
    }
    s.blob_case(
        "one-byte-too-many",
        &[blob.as_slice(), b"\0"].concat(),
        Want::Refuse(Code::BadSignature),
    )?;
    s.blob_case(
        "magic-is-not-sshsig",
        &flip(&blob, 0, 0x20),
        Want::Refuse(Code::BadSignature),
    )?;
    s.blob_case(
        "magic-in-lower-case",
        &flip(&blob, 3, 0x20),
        Want::Refuse(Code::BadSignature),
    )?;
    for version in [0u32, 2, 256] {
        let mut b = blob.clone();
        b.splice(6..10, version.to_be_bytes());
        s.blob_case(
            &format!("version-{version}"),
            &b,
            Want::Refuse(Code::BadSignature),
        )?;
    }
    for (name, length) in [
        ("longer-than-the-blob", 0x7fff_ffffu32),
        ("of-4294967295-bytes", u32::MAX),
    ] {
        let mut b = blob.clone();
        b.splice(10..14, length.to_be_bytes());
        s.blob_case(
            &format!("first-string-{name}"),
            &b,
            Want::Refuse(Code::BadSignature),
        )?;
    }
    // strings that parse, and are refused only later, by the verification
    let mut b = parsed.clone();
    b.reserved = b"x".to_vec();
    s.blob_case(
        "reserved-string-not-empty-still-parses",
        &blob_of(&b),
        Want::Accept,
    )?;
    let mut b = parsed.clone();
    b.hash_algorithm = b"sha256".to_vec();
    s.blob_case("hash-sha256-still-parses", &blob_of(&b), Want::Accept)?;
    let mut b = parsed.clone();
    b.namespace = Vec::new();
    s.blob_case("empty-namespace-still-parses", &blob_of(&b), Want::Accept)?;
    let mut b = parsed.clone();
    b.public_key = Vec::new();
    b.signature = Vec::new();
    s.blob_case(
        "empty-key-and-signature-still-parse",
        &blob_of(&b),
        Want::Accept,
    )?;
    let without_last = [
        blob.get(..10).unwrap_or_default(),
        &put_string(&parsed.public_key),
        &put_string(&parsed.namespace),
        &put_string(&parsed.reserved),
        &put_string(&parsed.hash_algorithm),
    ]
    .concat();
    s.blob_case(
        "last-string-missing",
        &without_last,
        Want::Refuse(Code::BadSignature),
    )?;
    Ok(())
}

fn verification_cases(
    s: &mut Sigs<'_>,
    built: &Built,
    fixed: &Fixed,
    keys: &Keys,
) -> Result<(), String> {
    let get = |p: &str| built.get(p).map(<[u8]>::to_vec).unwrap_or_default();
    let (intent, policy, challenge) = (get("intent"), get("policy"), get("api/challenge"));
    let admins = keys_file(&[&keys.dev.line, &keys.lead.line, &keys.ops.line]);
    let ns_intent: &[u8] = b"starwalk-intent";
    let lead = get("intent.admin-lead.sig");
    let dev = get("intent.admin-dev.sig");
    let sign_as = |who: &Stand, flags: u8, counter: u32, message: &[u8]| {
        make_sk_signature(&who.seed, message, ns_intent, b"ssh:", flags, counter)
            .map(|(f, _)| f)
            .ok_or_else(|| "a signature".to_string())
    };
    // ---- valid
    s.verify_case(
        "valid-intent-admin-lead",
        &intent,
        &lead,
        &admins,
        ns_intent,
        Want::Accept,
    )?;
    s.verify_case(
        "valid-intent-admin-dev",
        &intent,
        &dev,
        &admins,
        ns_intent,
        Want::Accept,
    )?;
    s.verify_case(
        "valid-policy-owner",
        &policy,
        &get("policy.sig"),
        &keys_file(&[&keys.owner.line]),
        b"starwalk-policy",
        Want::Accept,
    )?;
    s.verify_case(
        "valid-login-answer",
        &challenge,
        &get("api/challenge.sig"),
        &keys_file(&[&keys.ops.line]),
        b"starwalk-request",
        Want::Accept,
    )?;
    let signers_key = |path: &str| {
        fixed
            .get(path)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|t| sshsig::allowed_signers_key(t.trim_end()))
            .unwrap_or_default()
    };
    let node_keys = keys_file(&[&signers_key("wire/allowed_signers_node")]);
    for (name, doc, sig) in [
        ("receipt1", "wire/receipt1", "wire/receipt1.sig"),
        ("receipt2", "wire/receipt2", "wire/receipt2.sig"),
        ("report", "wire/report", "wire/report.sig"),
        ("logs", "wire/logs", "wire/logs.sig"),
    ] {
        s.verify_case(
            &format!("valid-written-by-openssh-{name}"),
            &get(doc),
            fixed.get(sig).unwrap_or_default(),
            &node_keys,
            b"starwalk-report",
            Want::Accept,
        )?;
    }
    s.verify_case(
        "valid-written-by-openssh-csr",
        &get("wire/csr"),
        fixed.get("wire/csr.sig").unwrap_or_default(),
        &keys_file(&[&signers_key("wire/allowed_signers_csr")]),
        b"starwalk-csr",
        Want::Accept,
    )?;
    s.verify_case(
        "valid-written-by-openssh-enrol",
        fixed.get("api/enrol").unwrap_or_default(),
        fixed.get("api/enrol.sig").unwrap_or_default(),
        &keys_file(&[&signers_key("api/allowed_signers_enrol")]),
        b"starwalk-csr",
        Want::Accept,
    )?;
    s.verify_case(
        "valid-flags-5-and-the-largest-counter",
        &intent,
        &sign_as(&keys.dev, 0x05, u32::MAX, &intent)?,
        &admins,
        ns_intent,
        Want::Accept,
    )?;
    s.verify_case(
        "valid-flags-0-the-verifier-only-reports-them",
        &intent,
        &sign_as(&keys.dev, 0x00, 0, &intent)?,
        &admins,
        ns_intent,
        Want::Accept,
    )?;
    let soft_line = software_line(0x66)?;
    let soft_keys = keys_file(&[&soft_line]);
    let (soft_sig, _) =
        make_ed25519_signature(&[0x66; 32], &intent, ns_intent).ok_or("a software signature")?;
    s.verify_case(
        "valid-software-key",
        &intent,
        &soft_sig,
        &soft_keys,
        ns_intent,
        Want::Accept,
    )?;
    s.verify_case(
        "valid-key-among-several",
        &intent,
        &soft_sig,
        &keys_file(&[&keys.dev.line, &soft_line, &keys.ops.line]),
        ns_intent,
        Want::Accept,
    )?;

    // ---- the refusals of C1 section 10
    let blob = dearmor(&lead).map_err(|_| "the example".to_string())?;
    let parsed = parse_blob(&blob).map_err(|_| "the example".to_string())?;
    for (name, namespace) in [
        ("policy", &b"starwalk-policy"[..]),
        ("one-letter-longer", b"starwalk-intents"),
        ("empty", b""),
        ("in-upper-case", b"STARWALK-INTENT"),
    ] {
        s.verify_case(
            &format!("wrong-namespace-{name}"),
            &intent,
            &lead,
            &admins,
            namespace,
            Want::Refuse(Code::BadSignature),
        )?;
    }
    s.verify_case(
        "message-with-a-byte-added",
        &[intent.as_slice(), b"x"].concat(),
        &lead,
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    s.verify_case(
        "message-with-one-bit-flipped-in-the-first-byte",
        &flip(&intent, 0, 1),
        &lead,
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    s.verify_case(
        "message-with-one-bit-flipped-in-the-last-byte",
        &flip(&intent, intent.len() - 1, 0x80),
        &lead,
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    s.verify_case(
        "message-empty",
        b"",
        &lead,
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    s.verify_case(
        "message-of-another-document",
        &policy,
        &lead,
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    let sig_start = blob.len() - 5 - 64;
    for (name, at, mask) in [
        ("first-half-of-the-signature", sig_start, 1u8),
        ("middle-of-the-signature", sig_start + 31, 0x40),
        ("second-half-of-the-signature", sig_start + 40, 1),
        ("last-byte-of-the-signature", sig_start + 63, 0x04),
        ("flags-byte", blob.len() - 5, 0x04),
        ("counter-low-byte", blob.len() - 1, 1),
    ] {
        s.verify_case(
            &format!("bit-flipped-in-the-{name}"),
            &intent,
            &armor(&flip(&blob, at, mask)),
            &admins,
            ns_intent,
            Want::Refuse(Code::BadSignature),
        )?;
    }
    let mut big_s = parsed.clone();
    big_s.signature = scalar_plus_order(&parsed.signature);
    s.verify_case(
        "second-half-of-the-signature-not-below-the-group-order",
        &intent,
        &armor(&blob_of(&big_s)),
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    for n in [10usize, 20, 100, blob.len() - 10, blob.len() - 1] {
        s.verify_case(
            &format!("blob-truncated-to-{n}-bytes"),
            &intent,
            &armor(blob.get(..n).unwrap_or_default()),
            &admins,
            ns_intent,
            Want::Refuse(Code::BadSignature),
        )?;
    }
    s.verify_case(
        "blob-with-a-byte-after-the-last-string",
        &intent,
        &armor(&[blob.as_slice(), b"\0"].concat()),
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    let with_signature = |signature: Vec<u8>| {
        let mut b = parsed.clone();
        b.signature = signature;
        armor(&blob_of(&b))
    };
    s.verify_case(
        "signature-blob-with-a-byte-too-many",
        &intent,
        &with_signature([parsed.signature.as_slice(), b"\0"].concat()),
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    s.verify_case(
        "signature-blob-without-its-last-byte",
        &intent,
        &with_signature(
            parsed
                .signature
                .get(..parsed.signature.len() - 1)
                .unwrap_or_default()
                .to_vec(),
        ),
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    s.verify_case(
        "signature-type-of-another-key-type",
        &intent,
        &with_signature([put_string(b"ssh-ed25519"), put_string(&[0u8; 64])].concat()),
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    for (name, len) in [("63-bytes", 63usize), ("65-bytes", 65)] {
        let signature = [
            put_string(b"sk-ssh-ed25519@openssh.com"),
            put_string(&vec![1u8; len]),
            vec![1],
            1u32.to_be_bytes().to_vec(),
        ]
        .concat();
        s.verify_case(
            &format!("raw-signature-of-{name}"),
            &intent,
            &with_signature(signature),
            &admins,
            ns_intent,
            Want::Refuse(Code::BadSignature),
        )?;
    }
    // reserved and hash are checked before the key, so a key that is not trusted makes no difference
    let mut b = parsed.clone();
    b.reserved = b"x".to_vec();
    s.verify_case(
        "reserved-string-not-empty",
        &intent,
        &armor(&blob_of(&b)),
        &admins,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    s.verify_case(
        "reserved-string-not-empty-and-key-not-trusted",
        &intent,
        &armor(&blob_of(&b)),
        &soft_keys,
        ns_intent,
        Want::Refuse(Code::BadSignature),
    )?;
    for (name, hash) in [
        ("sha256", &b"sha256"[..]),
        ("sha512-with-a-space", b"sha512 "),
        ("empty", b""),
    ] {
        let mut b = parsed.clone();
        b.hash_algorithm = hash.to_vec();
        s.verify_case(
            &format!("hash-{name}"),
            &intent,
            &armor(&blob_of(&b)),
            &admins,
            ns_intent,
            Want::Refuse(Code::BadSignature),
        )?;
    }
    let mut b = parsed.clone();
    b.namespace = b"starwalk-policy".to_vec();
    s.verify_case(
        "namespace-in-the-blob-edited-after-signing",
        &intent,
        &armor(&blob_of(&b)),
        &admins,
        b"starwalk-policy",
        Want::Refuse(Code::BadSignature),
    )?;
    // the key
    s.verify_case(
        "key-not-trusted-other-keys",
        &intent,
        &lead,
        &keys_file(&[&keys.dev.line, &keys.ops.line]),
        ns_intent,
        Want::Refuse(Code::UnknownSigner),
    )?;
    s.verify_case(
        "key-not-trusted-no-keys-at-all",
        &intent,
        &lead,
        b"",
        ns_intent,
        Want::Refuse(Code::UnknownSigner),
    )?;
    s.verify_case(
        "key-not-trusted-a-software-key-only",
        &intent,
        &lead,
        &soft_keys,
        ns_intent,
        Want::Refuse(Code::UnknownSigner),
    )?;
    let other_application = {
        let public = ed25519_public(&keys.lead.seed).ok_or("a key")?;
        authorized_line(&sshsig::sk_blob(&public, b"ssh:other")).ok_or("a line")?
    };
    s.verify_case(
        "key-not-trusted-same-key-with-another-application",
        &intent,
        &lead,
        &keys_file(&[&other_application]),
        ns_intent,
        Want::Refuse(Code::UnknownSigner),
    )?;
    let mut b = parsed.clone();
    b.public_key = Vec::new();
    s.verify_case(
        "key-blob-empty",
        &intent,
        &armor(&blob_of(&b)),
        &admins,
        ns_intent,
        Want::Refuse(Code::UnknownSigner),
    )?;
    // sizes: a signature file is at most 4096 bytes
    let mut huge = lead.clone();
    huge.resize(4097, b'A');
    s.verify_case(
        "signature-file-of-4097-bytes",
        &intent,
        &huge,
        &admins,
        ns_intent,
        Want::Refuse(Code::TooLarge),
    )?;
    let ((below_len, below), (above_len, above)) = size_limit_files(&keys.dev, &intent)?;
    s.verify_case(
        &format!(
            "valid-namespace-of-{below_len}-bytes-in-a-file-of-{}-bytes",
            below.len()
        ),
        &intent,
        &below,
        &admins,
        &vec![b'n'; below_len],
        Want::Accept,
    )?;
    s.verify_case(
        &format!(
            "valid-namespace-of-{above_len}-bytes-in-a-file-of-{}-bytes",
            above.len()
        ),
        &intent,
        &above,
        &admins,
        &vec![b'n'; above_len],
        Want::Refuse(Code::TooLarge),
    )?;
    Ok(())
}

fn bundle_cases(set: &mut Set, built: &Built, keys: &Keys) -> Result<(), String> {
    let get = |p: &str| built.get(p).map(<[u8]>::to_vec).unwrap_or_default();
    let (policy, owner, owner_sig) = (get("policy"), get("owner"), get("policy.sig"));
    let ns: &[u8] = b"starwalk-policy";
    let sign = |who: &Stand, doc: &[u8], counter: u32| {
        who.sign(doc, ns, counter)
            .map_err(|_| "a signature".to_string())
    };
    let untouched = |who: &Stand, doc: &[u8], counter: u32| {
        make_sk_signature(&who.seed, doc, ns, b"ssh:", 0, counter)
            .map(|(file, _)| file)
            .ok_or_else(|| "a signature".to_string())
    };
    let two_owners = format!(
        "format = starwalk-owner\nversion = 1\nrequired = 2\nkey_1 = {}\nkey_2 = {}\n",
        keys.owner.line, keys.dev.line
    )
    .into_bytes();
    let one_of_two = format!(
        "format = starwalk-owner\nversion = 1\nrequired = 1\nkey_1 = {}\nkey_2 = {}\n",
        keys.owner.line, keys.dev.line
    )
    .into_bytes();
    let mut add = |name: &str,
                   policy: &[u8],
                   owner: &[u8],
                   node: &str,
                   sigs: Vec<Vec<u8>>,
                   want: Want|
     -> Result<(), String> {
        let bundle = Bundle {
            policy,
            signatures: &sigs,
            owner,
            node,
        };
        let line = match policy::check_bundle(&bundle) {
            Ok(doc) => format!(
                "accept sha256:{}",
                hex(&sha256(&crate::text::write(&doc, &crate::schemas::POLICY)))
            ),
            Err(e) => format!("refuse {}", e.code.as_str()),
        };
        check("bundle", name, &line, want)?;
        let mut files = vec![
            ("in", policy.to_vec()),
            ("owner", owner.to_vec()),
            ("node", format!("{node}\n").into_bytes()),
        ];
        for (ext, sig) in ["sig1", "sig2", "sig3", "sig4"].iter().zip(sigs) {
            files.push((ext, sig));
        }
        set.add("bundle", name, files, &line);
        Ok(())
    };
    let text = String::from_utf8_lossy(&policy).into_owned();
    let star = text
        .replace("applies_to = app-1", "applies_to = *")
        .into_bytes();
    let pair = text
        .replace("applies_to = app-1", "applies_to = app-1,app-2")
        .into_bytes();
    let version2 = text.replace("version = 1", "version = 2").into_bytes();
    let broken = text
        .replace("power_config = no", "power_config = yes")
        .into_bytes();
    let changed = text
        .replace("policy_version = 7", "policy_version = 8")
        .into_bytes();
    let not_canonical = [policy.as_slice(), b"\n"].concat();
    add(
        "valid-example",
        &policy,
        &owner,
        "app-1",
        vec![owner_sig.clone()],
        Want::Accept,
    )?;
    add(
        "valid-policy-for-every-node",
        &star,
        &owner,
        "app-9",
        vec![sign(&keys.owner, &star, 1)?],
        Want::Accept,
    )?;
    add(
        "valid-policy-for-two-nodes-first",
        &pair,
        &owner,
        "app-1",
        vec![sign(&keys.owner, &pair, 1)?],
        Want::Accept,
    )?;
    add(
        "valid-policy-for-two-nodes-second",
        &pair,
        &owner,
        "app-2",
        vec![sign(&keys.owner, &pair, 1)?],
        Want::Accept,
    )?;
    add(
        "wrong-node-not-in-applies-to",
        &pair,
        &owner,
        "app-3",
        vec![sign(&keys.owner, &pair, 1)?],
        Want::Refuse(Code::WrongNode),
    )?;
    add(
        "wrong-node-the-example-for-another-node",
        &policy,
        &owner,
        "app-2",
        vec![owner_sig.clone()],
        Want::Refuse(Code::WrongNode),
    )?;
    add(
        "wrong-node-a-name-that-starts-the-same",
        &policy,
        &owner,
        "app-10",
        vec![owner_sig.clone()],
        Want::Refuse(Code::WrongNode),
    )?;
    add(
        "signature-of-another-policy",
        &changed,
        &owner,
        "app-1",
        vec![owner_sig.clone()],
        Want::Refuse(Code::BadSignature),
    )?;
    add(
        "signature-in-the-namespace-of-an-intent",
        &policy,
        &owner,
        "app-1",
        vec![
            keys.owner
                .sign(&policy, b"starwalk-intent", 5)
                .map_err(|_| "a signature".to_string())?,
        ],
        Want::Refuse(Code::BadSignature),
    )?;
    add(
        "signed-by-an-admin-key-not-an-owner",
        &policy,
        &owner,
        "app-1",
        vec![sign(&keys.lead, &policy, 1)?],
        Want::Refuse(Code::UnknownSigner),
    )?;
    add(
        "signed-by-two-admin-keys-not-owners",
        &policy,
        &owner,
        "app-1",
        vec![sign(&keys.lead, &policy, 1)?, sign(&keys.ops, &policy, 1)?],
        Want::Refuse(Code::UnknownSigner),
    )?;
    add(
        "no-signature-file",
        &policy,
        &owner,
        "app-1",
        Vec::new(),
        Want::Refuse(Code::NotEnoughSigners),
    )?;
    add(
        "signed-without-a-touch",
        &policy,
        &owner,
        "app-1",
        vec![untouched(&keys.owner, &policy, 1)?],
        Want::Refuse(Code::NotEnoughSigners),
    )?;
    add(
        "required-2-one-without-a-touch",
        &policy,
        &two_owners,
        "app-1",
        vec![
            sign(&keys.owner, &policy, 1)?,
            untouched(&keys.dev, &policy, 1)?,
        ],
        Want::Refuse(Code::NotEnoughSigners),
    )?;
    add(
        "without-a-touch-and-an-admin-key",
        &policy,
        &owner,
        "app-1",
        vec![
            untouched(&keys.owner, &policy, 1)?,
            sign(&keys.lead, &policy, 1)?,
        ],
        Want::Refuse(Code::UnknownSigner),
    )?;
    add(
        "not-a-signature-file",
        &policy,
        &owner,
        "app-1",
        vec![b"not a signature\n".to_vec()],
        Want::Refuse(Code::BadSignature),
    )?;
    add(
        "signed-but-power-config-yes",
        &broken,
        &owner,
        "app-1",
        vec![sign(&keys.owner, &broken, 1)?],
        Want::Refuse(Code::BadFormat),
    )?;
    add(
        "signed-but-version-2",
        &version2,
        &owner,
        "app-1",
        vec![sign(&keys.owner, &version2, 1)?],
        Want::Refuse(Code::BadVersion),
    )?;
    add(
        "signed-but-not-canonical",
        &not_canonical,
        &owner,
        "app-1",
        vec![sign(&keys.owner, &not_canonical, 1)?],
        Want::Refuse(Code::BadFormat),
    )?;
    add(
        "signed-but-broken-and-for-another-node",
        &broken,
        &owner,
        "app-2",
        vec![sign(&keys.owner, &broken, 1)?],
        Want::Refuse(Code::BadFormat),
    )?;
    // required = 2
    let both = vec![sign(&keys.owner, &policy, 1)?, sign(&keys.dev, &policy, 1)?];
    add(
        "required-2-one-signature",
        &policy,
        &two_owners,
        "app-1",
        vec![sign(&keys.owner, &policy, 1)?],
        Want::Refuse(Code::NotEnoughSigners),
    )?;
    add(
        "required-2-two-owner-keys",
        &policy,
        &two_owners,
        "app-1",
        both,
        Want::Accept,
    )?;
    add(
        "required-2-the-same-key-twice",
        &policy,
        &two_owners,
        "app-1",
        vec![
            sign(&keys.owner, &policy, 1)?,
            sign(&keys.owner, &policy, 2)?,
        ],
        Want::Refuse(Code::NotEnoughSigners),
    )?;
    add(
        "required-2-one-good-one-for-another-document",
        &policy,
        &two_owners,
        "app-1",
        vec![
            sign(&keys.owner, &policy, 1)?,
            sign(&keys.dev, &changed, 1)?,
        ],
        Want::Refuse(Code::NotEnoughSigners),
    )?;
    add(
        "required-2-one-good-one-admin-key",
        &policy,
        &two_owners,
        "app-1",
        vec![
            sign(&keys.owner, &policy, 1)?,
            sign(&keys.lead, &policy, 1)?,
        ],
        Want::Refuse(Code::NotEnoughSigners),
    )?;
    add(
        "required-2-an-admin-key-then-a-good-one",
        &policy,
        &two_owners,
        "app-1",
        vec![
            sign(&keys.lead, &policy, 1)?,
            sign(&keys.owner, &policy, 1)?,
        ],
        Want::Refuse(Code::NotEnoughSigners),
    )?;
    add(
        "required-1-of-2-one-bad-one-good",
        &policy,
        &one_of_two,
        "app-1",
        vec![
            sign(&keys.dev, &changed, 1)?,
            sign(&keys.owner, &policy, 1)?,
        ],
        Want::Accept,
    )?;
    add(
        "required-1-of-2-the-second-owner-key",
        &policy,
        &one_of_two,
        "app-1",
        vec![sign(&keys.dev, &policy, 1)?],
        Want::Accept,
    )?;
    // limits: at most 3 signature files of at most 4096 bytes, a policy of at most 65536 bytes
    let three = vec![
        sign(&keys.owner, &policy, 1)?,
        sign(&keys.owner, &policy, 2)?,
        sign(&keys.owner, &policy, 3)?,
    ];
    add(
        "limit-3-signature-files",
        &policy,
        &owner,
        "app-1",
        three.clone(),
        Want::Accept,
    )?;
    let mut four = three;
    four.push(sign(&keys.owner, &policy, 4)?);
    add(
        "limit-4-signature-files-is-too-large",
        &policy,
        &owner,
        "app-1",
        four,
        Want::Refuse(Code::TooLarge),
    )?;
    let mut huge = owner_sig.clone();
    huge.resize(4097, b'A');
    add(
        "limit-signature-file-of-4097-bytes",
        &policy,
        &owner,
        "app-1",
        vec![owner_sig.clone(), huge],
        Want::Refuse(Code::TooLarge),
    )?;
    let mut over = policy.clone();
    over.resize(65537, b'x');
    add(
        "limit-policy-of-65537-bytes",
        &over,
        &owner,
        "app-1",
        vec![owner_sig],
        Want::Refuse(Code::TooLarge),
    )?;
    Ok(())
}

fn intent_cases(set: &mut Set, built: &Built, keys: &Keys) -> Result<(), String> {
    let get = |p: &str| built.get(p).map(<[u8]>::to_vec).unwrap_or_default();
    let intent = get("intent");
    let (lead, dev) = (get("intent.admin-lead.sig"), get("intent.admin-dev.sig"));
    let ns: &[u8] = b"starwalk-intent";
    let signers = keys_file(&[&keys.dev.line, &keys.lead.line, &keys.ops.line]);
    let trusted = keys_from_text(std::str::from_utf8(&signers).unwrap_or_default())
        .ok_or("the signer keys")?;
    let sign = |who: &Stand, doc: &[u8], counter: u32| {
        who.sign(doc, ns, counter)
            .map_err(|_| "a signature".to_string())
    };
    let mut add = |name: &str, doc: &[u8], sigs: Vec<Vec<u8>>, want: Want| -> Result<(), String> {
        let line = match policy::check_signed_intent(doc, &sigs, &trusted) {
            Ok(d) => format!(
                "accept sha256:{}",
                hex(&sha256(&crate::text::write(&d, &crate::schemas::INTENT)))
            ),
            Err(e) => format!("refuse {}", e.code.as_str()),
        };
        check("intent-signed", name, &line, want)?;
        let mut files = vec![("in", doc.to_vec()), ("keys", signers.clone())];
        for (ext, sig) in [
            "sig1", "sig2", "sig3", "sig4", "sig5", "sig6", "sig7", "sig8", "sig9",
        ]
        .iter()
        .zip(sigs)
        {
            files.push((ext, sig));
        }
        set.add("intent-signed", name, files, &line);
        Ok(())
    };
    let base = String::from_utf8_lossy(&intent).into_owned();
    add(
        "valid-example-two-signatures",
        &intent,
        vec![lead.clone(), dev.clone()],
        Want::Accept,
    )?;
    add(
        "valid-one-signature",
        &intent,
        vec![dev.clone()],
        Want::Accept,
    )?;
    add(
        "no-signature-file",
        &intent,
        Vec::new(),
        Want::Refuse(Code::BadSignature),
    )?;
    add(
        "one-good-one-for-another-document",
        &intent,
        vec![
            sign(&keys.lead, &intent, 1)?,
            sign(&keys.dev, &get("policy"), 1)?,
        ],
        Want::Accept,
    )?;
    add(
        "all-bad-signatures",
        &intent,
        vec![sign(&keys.lead, b"another", 1)?],
        Want::Refuse(Code::BadSignature),
    )?;
    add(
        "all-from-unknown-keys",
        &intent,
        vec![sign(&keys.owner, &intent, 1)?],
        Want::Refuse(Code::UnknownSigner),
    )?;
    add(
        "signature-in-the-namespace-of-a-policy",
        &intent,
        vec![
            keys.lead
                .sign(&intent, b"starwalk-policy", 1)
                .map_err(|_| "a signature".to_string())?,
        ],
        Want::Refuse(Code::BadSignature),
    )?;
    add(
        "intent-changed-after-signing",
        &base
            .replace("generation = 42", "generation = 43")
            .into_bytes(),
        vec![lead.clone(), dev],
        Want::Refuse(Code::BadSignature),
    )?;
    let no_touch = make_sk_signature(&keys.lead.seed, &intent, ns, b"ssh:", 0x00, 1)
        .map(|(f, _)| f)
        .ok_or("a signature")?;
    add(
        "valid-touch-flag-cleared-is-judged-later-not-here",
        &intent,
        vec![no_touch],
        Want::Accept,
    )?;
    // up to 8 signatures: one key can sign again with another counter
    let many = |n: usize| -> Result<Vec<Vec<u8>>, String> {
        let stands = [&keys.lead, &keys.dev, &keys.ops];
        (0..n)
            .map(|i| {
                sign(
                    stands.get(i % 3).copied().unwrap_or(&keys.lead),
                    &intent,
                    u32::try_from(i + 1).unwrap_or(1),
                )
            })
            .collect()
    };
    add("limit-8-signatures", &intent, many(8)?, Want::Accept)?;
    add(
        "limit-9-signatures-is-too-large",
        &intent,
        many(9)?,
        Want::Refuse(Code::TooLarge),
    )?;
    let mut huge = lead.clone();
    huge.resize(4097, b'A');
    add(
        "limit-signature-file-of-4097-bytes",
        &intent,
        vec![lead.clone(), huge],
        Want::Refuse(Code::TooLarge),
    )?;
    let mut over = intent.clone();
    over.resize(4097, b'x');
    add(
        "limit-intent-of-4097-bytes",
        &over,
        vec![lead],
        Want::Refuse(Code::TooLarge),
    )?;
    // the signatures come first: a signed intent that is not good is refused for what it is
    for (name, text, code) in [
        (
            "signed-but-version-2",
            base.replace("version = 1", "version = 2"),
            Code::BadVersion,
        ),
        (
            "signed-but-generation-0",
            base.replace("generation = 42", "generation = 0"),
            Code::BadFormat,
        ),
        (
            "signed-but-crlf",
            base.replace('\n', "\r\n"),
            Code::BadFormat,
        ),
        (
            "signed-but-expires-before-created",
            base.replace("expires = 1797607010", "expires = 1797603400"),
            Code::BadFormat,
        ),
    ] {
        let sig = sign(&keys.lead, text.as_bytes(), 1)?;
        add(name, text.as_bytes(), vec![sig], Want::Refuse(code))?;
    }
    Ok(())
}
