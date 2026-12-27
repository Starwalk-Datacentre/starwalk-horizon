//! Verification of an SSH signature, step by step as C1 section 6.4 lists the steps.
//!
//! The reader has the document bytes `M`, a signature file, the namespace `N` it expects and a
//! list of keys it trusts from its own state. It never takes a key from the signature itself.

use aws_lc_rs::digest::{SHA256, SHA512, digest};
use sw_text::{KeyKind, MAX_SIGNATURE_FILE_BYTES, MAX_SIGNATURES, Point, PublicKey, Refusal};

use crate::armor;
use crate::blob::Blob;
use crate::ecdsa;
use crate::ed25519;
use crate::wire::{Wire, put_string};

const SOFTWARE_TYPE: &[u8] = b"ssh-ed25519";
const HARDWARE_TYPE: &[u8] = b"sk-ssh-ed25519@openssh.com";

/// The flags bit for user presence: the key was touched.
pub const FLAG_USER_PRESENT: u8 = 0x01;

/// The flags bit for user verification: a PIN or a biometric was used.
pub const FLAG_USER_VERIFIED: u8 = 0x04;

/// The namespaces of C1 section 6.1. The namespace is part of what is signed, so a signature made
/// for one use does not verify for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Namespace {
    /// `starwalk-intent`: an admin's key signs an intent (C2).
    Intent,
    /// `starwalk-list`: an admin's key signs a list of approvals with one touch (C2 4.2).
    List,
    /// `starwalk-policy`: an owner key signs a policy (C4).
    Policy,
    /// `starwalk-report`: a node's report key signs a report or a receipt (C6).
    Report,
    /// `starwalk-request`: an admin's key signs a request that `sw` makes to Horizon (C8).
    Request,
    /// `starwalk-csr`: a node's new key signs a request for a certificate (C5).
    Csr,
}

impl Namespace {
    /// Every namespace.
    pub const ALL: [Namespace; 6] = [
        Namespace::Intent,
        Namespace::List,
        Namespace::Policy,
        Namespace::Report,
        Namespace::Request,
        Namespace::Csr,
    ];

    /// The label that is written into the signature.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Namespace::Intent => "starwalk-intent",
            Namespace::List => "starwalk-list",
            Namespace::Policy => "starwalk-policy",
            Namespace::Report => "starwalk-report",
            Namespace::Request => "starwalk-request",
            Namespace::Csr => "starwalk-csr",
        }
    }
}

/// Which kinds of key may sign for this use. A key of another kind is not trusted for it, even
/// if its blob is in the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Require {
    /// A software key or a hardware key.
    Any,
    /// Only a hardware key, of either type: an owner key, or an admin when the
    /// policy does not allow software keys.
    Hardware,
    /// Only a software key (`ssh-ed25519`): a node's report key.
    Software,
}

impl Require {
    fn permits(self, kind: KeyKind) -> bool {
        match self {
            Require::Any => true,
            Require::Hardware => kind == KeyKind::Hardware,
            Require::Software => kind == KeyKind::Software,
        }
    }
}

/// A signature that verified: which trusted key signed, and what the signature carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The place of the signing key in the list of trusted keys that was given.
    pub index: usize,
    /// The kind of the signing key.
    pub kind: KeyKind,
    /// The flags byte of a hardware key. `None` for a software key.
    pub flags: Option<u8>,
    /// The counter of a hardware key. It is recorded and not enforced. `None` for a software key.
    pub counter: Option<u32>,
    /// The fingerprint of the signing key: the SHA-256 of its blob, as in a receipt.
    pub fingerprint: [u8; 32],
}

impl Verified {
    /// True for a hardware key whose flags say it was touched.
    #[must_use]
    pub fn user_present(&self) -> bool {
        self.flags.is_some_and(|f| f & FLAG_USER_PRESENT != 0)
    }

    /// True for a hardware key whose flags say a PIN or a biometric was used.
    #[must_use]
    pub fn user_verified(&self) -> bool {
        self.flags.is_some_and(|f| f & FLAG_USER_VERIFIED != 0)
    }
}

/// The SHA-256 of bytes: the digest that intents, bundles and receipts are named by. The product
/// takes its hash from the one crypto library, here, and nowhere else.
///
/// # Errors
/// `internal` if the hash library gives a result of the wrong length.
pub fn sha256(data: &[u8]) -> Result<[u8; 32], Refusal> {
    digest(&SHA256, data)
        .as_ref()
        .try_into()
        .map_err(|_| Refusal::Internal)
}

/// Whether `blob` has the shape of a signature blob (C1 6.3): the magic, the version, five
/// strings and nothing after. Nothing in it is checked or trusted.
///
/// # Errors
/// `bad_signature` for anything else.
pub fn check_blob(blob: &[u8]) -> Result<(), Refusal> {
    Blob::parse(blob).map(|_| ())
}

/// The key that a signature file says it was made with, or `None` if it cannot be read.
/// **Nothing here is verified**: the key is the sender's claim, and it is never trusted. It is
/// good for three things only: naming the key of a signature that was already refused, choosing
/// the code of that refusal, and letting a node's agent tell which of its own queued receipts an
/// earlier report key signed (C5 7).
#[must_use]
pub fn claimed_key(signature_file: &[u8]) -> Option<PublicKey> {
    let blob = armor::decode(signature_file).ok()?;
    let claimed = Blob::parse(&blob).ok()?.public_key;
    PublicKey::from_blob(claimed).ok()
}

/// The SHA-256 of a key blob: the fingerprint that `ssh-keygen -l` prints and a receipt carries.
///
/// # Errors
/// `internal` if the hash library gives a result of the wrong length.
pub fn fingerprint(key_blob: &[u8]) -> Result<[u8; 32], Refusal> {
    sha256(key_blob)
}

/// Step 4: the key blob in the signature must equal, byte for byte, the blob of one trusted key,
/// and that key must be of a kind that this use allows.
fn find_key<T: AsRef<[u8]>>(
    claimed: &[u8],
    trusted: &[T],
    require: Require,
) -> Option<(usize, PublicKey)> {
    trusted.iter().enumerate().find_map(|(index, blob)| {
        let blob = blob.as_ref();
        if blob != claimed {
            return None;
        }
        // A trusted blob that is not a key is never a match, so it cannot verify anything.
        let key = PublicKey::from_blob(blob).ok()?;
        require.permits(key.kind()).then_some((index, key))
    })
}

/// The signature of a software key: `string("ssh-ed25519") || string(sig)`, with `sig` 64 bytes
/// and nothing after.
fn software_signature(blob: &[u8]) -> Result<[u8; 64], Refusal> {
    let mut wire = Wire::new(blob);
    if wire.string()? != SOFTWARE_TYPE {
        return Err(Refusal::BadSignature);
    }
    let sig = wire
        .string()?
        .try_into()
        .map_err(|_| Refusal::BadSignature)?;
    if !wire.is_empty() {
        return Err(Refusal::BadSignature);
    }
    Ok(sig)
}

/// The signature of a hardware key: `string("sk-ssh-ed25519@openssh.com") || string(sig) ||
/// byte(flags) || uint32(counter)`, with `sig` 64 bytes and nothing after.
fn hardware_signature(blob: &[u8]) -> Result<([u8; 64], u8, u32), Refusal> {
    let mut wire = Wire::new(blob);
    if wire.string()? != HARDWARE_TYPE {
        return Err(Refusal::BadSignature);
    }
    let sig = wire
        .string()?
        .try_into()
        .map_err(|_| Refusal::BadSignature)?;
    let flags = wire.u8()?;
    let counter = wire.u32()?;
    if !wire.is_empty() {
        return Err(Refusal::BadSignature);
    }
    Ok((sig, flags, counter))
}

/// What a hardware key signs: `X = SHA-256(application) || byte(flags) || uint32(counter) ||
/// SHA-256(D)`.
fn hardware_data(
    key: &PublicKey,
    flags: u8,
    counter: u32,
    signed: &[u8],
) -> Result<Vec<u8>, Refusal> {
    let application = key.application().ok_or(Refusal::Internal)?;
    let mut x = Vec::with_capacity(32 + 1 + 4 + 32);
    x.extend_from_slice(&sha256(application.as_bytes())?);
    x.push(flags);
    x.extend_from_slice(&counter.to_be_bytes());
    x.extend_from_slice(&sha256(signed)?);
    Ok(x)
}

/// Steps 2 to 7, on a signature blob that has been taken out of its file.
pub(crate) fn verify_blob<T: AsRef<[u8]>>(
    raw: &[u8],
    message: &[u8],
    namespace: Namespace,
    trusted: &[T],
    require: Require,
) -> Result<Verified, Refusal> {
    // Step 2: the structure of the blob.
    let blob = Blob::parse(raw)?;

    // Step 3: the namespace, the reserved string and the hash algorithm.
    if blob.namespace != namespace.as_str().as_bytes()
        || !blob.reserved.is_empty()
        || blob.hash_algorithm != b"sha512"
    {
        return Err(Refusal::BadSignature);
    }

    // Step 4: the key, found among the trusted keys.
    let (index, key) = find_key(blob.public_key, trusted, require).ok_or(Refusal::UnknownSigner)?;

    // Step 5: H = SHA-512(M), and D = "SSHSIG" || string(N) || string("") || string("sha512") ||
    // string(H).
    let hash = digest(&SHA512, message);
    let mut signed = Vec::with_capacity(128);
    signed.extend_from_slice(b"SSHSIG");
    put_string(&mut signed, namespace.as_str().as_bytes())?;
    put_string(&mut signed, b"")?;
    put_string(&mut signed, b"sha512")?;
    put_string(&mut signed, hash.as_ref())?;

    // Step 6: over D for a software key, or over X for a hardware key.
    let (holds, flags, counter) = match (key.kind(), key.point()) {
        (KeyKind::Software, Point::Ed25519(public)) => {
            let sig = software_signature(blob.signature)?;
            (ed25519::verify(public, &signed, &sig), None, None)
        }
        (KeyKind::Hardware, Point::Ed25519(public)) => {
            let (sig, flags, counter) = hardware_signature(blob.signature)?;
            let x = hardware_data(&key, flags, counter, &signed)?;
            (
                ed25519::verify(public, &x, &sig),
                Some(flags),
                Some(counter),
            )
        }
        (KeyKind::Hardware, Point::P256(public)) => {
            let sig = ecdsa::Signature::parse(blob.signature)?;
            let x = hardware_data(&key, sig.flags, sig.counter, &signed)?;
            (sig.verifies(public, &x), Some(sig.flags), Some(sig.counter))
        }
        // No such key is ever read: every software key is Ed25519.
        (KeyKind::Software, Point::P256(_)) => return Err(Refusal::Internal),
    };
    if !holds {
        return Err(Refusal::BadSignature);
    }

    // Step 7: the math holds, so the reader has a key, the flags and the counter.
    Ok(Verified {
        index,
        kind: key.kind(),
        flags,
        counter,
        fingerprint: sha256(key.blob())?,
    })
}

/// Verifies one signature file over `message`, as C1 section 6.4 says, in that order:
///
/// 1. The size of the file, then the armor.
/// 2. The structure of the blob.
/// 3. The namespace, the reserved string and the hash algorithm.
/// 4. The key: its blob must equal, byte for byte, one of `trusted` (key blobs in the SSH wire
///    format, from the reader's own state), and be of a kind that `require` allows.
/// 5. The hash and the signed data.
/// 6. Ed25519 or ECDSA over them, by the type of the key, including the checks of the numbers in
///    the signature.
/// 7. The result: the key, the flags and the counter.
///
/// `message` must be the exact bytes that were received.
///
/// # Errors
/// `too_large` if the signature file is over 4096 bytes. `bad_signature` for a file, a blob, a
/// namespace or a signature that is wrong. `unknown_signer` if no trusted key signed it.
/// `internal` for a fault of the library.
pub fn verify<T: AsRef<[u8]>>(
    signature_file: &[u8],
    message: &[u8],
    namespace: Namespace,
    trusted: &[T],
    require: Require,
) -> Result<Verified, Refusal> {
    let blob = armor::decode(signature_file)?;
    verify_blob(&blob, message, namespace, trusted, require)
}

/// Verifies up to 8 signature files over one message. Each result is that file's own.
///
/// The limits of C1 3.6 come first and refuse the whole set: more than 8 files, or any file over
/// 4096 bytes, is `too_large`, and nothing is verified.
///
/// # Errors
/// `too_large` as above.
pub fn verify_all<T: AsRef<[u8]>>(
    signature_files: &[&[u8]],
    message: &[u8],
    namespace: Namespace,
    trusted: &[T],
    require: Require,
) -> Result<Vec<Result<Verified, Refusal>>, Refusal> {
    if signature_files.len() > MAX_SIGNATURES
        || signature_files
            .iter()
            .any(|f| f.len() > MAX_SIGNATURE_FILE_BYTES)
    {
        return Err(Refusal::TooLarge);
    }
    Ok(signature_files
        .iter()
        .map(|file| verify(file, message, namespace, trusted, require))
        .collect())
}
