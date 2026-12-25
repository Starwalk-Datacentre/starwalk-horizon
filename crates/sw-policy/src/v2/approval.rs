//! What a server says to an approval as long as it does not carry one out: the first steps of C2 5, up to the version.
//! The steps after that come with the adding of apps.

use sw_docs::policy::Signer;
use sw_docs::v2::policy::Policy;

use crate::intent::verify_all;
use crate::signatures::Looked;
use crate::{Code, Signature};

/// The most signatures with one approval (C2 5 step 1).
pub const MAX_SIGNATURES: usize = 8;

/// The most bytes in the text of an approval (C2 2).
pub const MAX_BYTES: usize = 131_072;

/// Why this approval is refused, and what was learnt of its signatures. `over_list` says that signatures came that are
/// over a list and not over the text.
#[must_use]
pub fn refuse(
    policy: Option<&Policy>,
    item: &[u8],
    signatures: &[&[u8]],
    over_list: bool,
) -> (Code, Vec<Signature>) {
    if item.len() > MAX_BYTES || signatures.len() > MAX_SIGNATURES {
        return (Code::TooLarge, Vec::new());
    }
    if over_list {
        return (Code::BadVersion, Vec::new());
    }
    // With no policy there are no keys to check against (C3 5).
    let Some(policy) = policy else {
        return (Code::PolicyDenied, Vec::new());
    };
    let keys: Vec<(&[u8], &Signer)> = policy
        .signers
        .iter()
        .flat_map(|signer| signer.keys.iter().map(move |key| (key.blob(), signer)))
        .collect();
    let blobs: Vec<&[u8]> = keys.iter().map(|(blob, _)| *blob).collect();
    let looked = verify_all(item, signatures, &blobs, policy.power_software_keys);
    if looked.verified.is_empty() {
        let code = looked.first_failure().unwrap_or(Code::BadSignature);
        return (code, looked.records);
    }
    let Looked {
        mut records,
        verified,
    } = looked;
    for (at, found) in &verified {
        if let (Some(record), Some((_, signer))) = (records.get_mut(*at), keys.get(found.index)) {
            record.person = Some(signer.person.clone());
        }
    }
    (Code::BadVersion, records)
}
