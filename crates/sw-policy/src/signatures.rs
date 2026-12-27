//! What the decisions learn from the signature files (C1 6.4), and what the receipt records about
//! each one (C6 5).

use sw_sig::{Namespace, Require, Verified, claimed_key, sha256, verify};

use crate::Code;

/// What one signature file counted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weight {
    /// It counts.
    Counted,
    /// It does not count, and this says why.
    NotCounted(Code),
    /// It verified, and the decision ended before signers were weighed.
    NotWeighed,
}

/// One signature file, as a receipt records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Its place among the files given, from 0.
    pub index: usize,
    /// The fingerprint of its key. For a signature that did not verify this is only what the file
    /// claims, and it names nobody.
    pub fingerprint: Option<[u8; 32]>,
    /// The person, when a key of the policy verified it.
    pub person: Option<String>,
    /// The flags of a hardware key.
    pub flags: Option<u8>,
    /// The counter of a hardware key. It is recorded and not enforced.
    pub counter: Option<u32>,
    /// The SHA-256 of the list, when it is over one and not over the item itself (C2 4.2).
    pub list: Option<[u8; 32]>,
    /// What it counted for.
    pub weight: Weight,
}

/// The signature files after step 2: one record each, in the order they came, and for those that
/// verified, what the verifier found.
pub(crate) struct Looked {
    pub(crate) records: Vec<Signature>,
    /// The place of the record, and the verifier's result.
    pub(crate) verified: Vec<(usize, Verified)>,
}

impl Looked {
    /// The code of the first signature that did not verify.
    pub(crate) fn first_failure(&self) -> Option<Code> {
        self.records.iter().find_map(|r| match r.weight {
            Weight::NotCounted(code) => Some(code),
            _ => None,
        })
    }
}

/// Verifies each file against the trusted keys. A failing file is set aside with its code, which
/// `code` may change for what the claimed key says.
pub(crate) fn look(
    message: &[u8],
    files: &[&[u8]],
    namespace: Namespace,
    trusted: &[&[u8]],
    require: Require,
    code: impl Fn(&[u8], Code) -> Code,
) -> Looked {
    let mut looked = Looked {
        records: Vec::with_capacity(files.len()),
        verified: Vec::new(),
    };
    for (index, file) in files.iter().enumerate() {
        match verify(file, message, namespace, trusted, require) {
            Ok(found) => {
                looked.verified.push((looked.records.len(), found));
                looked.records.push(Signature {
                    index,
                    fingerprint: Some(found.fingerprint),
                    person: None,
                    flags: found.flags,
                    counter: found.counter,
                    list: None,
                    weight: Weight::NotWeighed,
                });
            }
            Err(refusal) => looked.records.push(Signature {
                index,
                fingerprint: claimed_key(file).and_then(|key| sha256(key.blob()).ok()),
                person: None,
                flags: None,
                counter: None,
                list: None,
                weight: Weight::NotCounted(code(file, refusal.into())),
            }),
        }
    }
    looked
}
