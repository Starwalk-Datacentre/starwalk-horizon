//! `sw bundle submit` (C8 5.3): an owner's policy and its signatures, checked here and sent to Horizon, which
//! hands them to the servers that the policy names. Each server checks the signatures itself (C4).

use std::path::{Path, PathBuf};

use sw_api::{PARTS, parts};
use sw_docs::Star;
use sw_docs::v2::policy::Policy;
use sw_sig::{Namespace, Require, claimed_key, verify};
use sw_text::KeyKind;

use crate::Fail;
use crate::commands::{Cx, call, ensure};
use crate::{net, node};

/// The most bytes of a policy (C3).
const MOST_POLICY: u64 = 131_072;
/// The most bytes of a signature file.
const MOST_SIGNATURE: u64 = 4096;
/// The most signatures of a bundle (C4).
const MOST_SIGNATURES: usize = 3;

fn read(path: &Path, most: u64) -> Result<Vec<u8>, Fail> {
    sw_files::read(path, most)
        .map_err(|why| Fail::Refused(format!("Cannot read {}: {why}", path.display())))?
        .ok_or_else(|| Fail::Refused(format!("{} is not there.", path.display())))
}

/// `sw bundle submit <policy> <signature>...`.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn submit(cx: &mut Cx<'_>, policy: &Path, signatures: &[PathBuf]) -> Result<(), Fail> {
    if !(1..=MOST_SIGNATURES).contains(&signatures.len()) {
        return Err(Fail::Refused(
            "Give 1 to 3 signatures of the policy, after the policy.".to_owned(),
        ));
    }
    let bytes = read(policy, MOST_POLICY)?;
    let said = Policy::read(&bytes).map_err(|why| {
        Fail::Refused(format!(
            "{} cannot be used as a policy: {}. Nothing was sent.",
            policy.display(),
            sw_policy::files::explain_text::<Policy>(&bytes)
                .unwrap_or_else(|| why.code().to_owned())
        ))
    })?;
    let mut held = Vec::new();
    for file in signatures {
        let signature = read(file, MOST_SIGNATURE)?;
        let key = claimed_key(&signature).filter(|key| {
            verify(
                &signature,
                &bytes,
                Namespace::Policy,
                &[key.blob()],
                Require::Any,
            )
            .is_ok()
        });
        let Some(key) = key else {
            return Err(Fail::Refused(format!(
                "{} is not a signature of this policy. The owner signs it with: ssh-keygen -Y sign -f KEY -n starwalk-policy {}",
                file.display(),
                policy.display()
            )));
        };
        if key.kind() != KeyKind::Hardware {
            cx.tty.say(&format!(
                "note: {} is signed with a software key. A server counts an owner signature only from a security key.",
                file.display()
            ));
        }
        held.push(signature);
    }
    let mut list: Vec<&[u8]> = vec![bytes.as_slice()];
    list.extend(held.iter().map(Vec::as_slice));
    let body = parts::write(&list)
        .map_err(|why| Fail::Failed(format!("Cannot pack the bundle: {why}.")))?;

    let live = ensure(cx, None)?;
    let response = call(
        &cx.folder,
        &live,
        "POST",
        "/api/v1/bundles",
        Some((PARTS, &body)),
    )?;
    match response.status {
        200 => {}
        404 => {
            return Err(Fail::Failed(
                "The policy names no server that is enrolled. Nothing was sent to one.".to_owned(),
            ));
        }
        _ => return Err(Fail::Failed(net::explain(&response))),
    }
    remember(cx, &said)?;
    cx.tty.say(&format!(
        "Sent. Horizon hands policy version {} to the servers it names. Each one checks the signatures itself. See what it decided with: sw receipts NAME",
        said.policy_version
    ));
    Ok(())
}

/// Notes the version in the pins of the servers that the policy names, so that `sw receipts` says `behind` when
/// one of them runs an older one (C8 3.1).
fn remember(cx: &Cx<'_>, policy: &Policy) -> Result<(), Fail> {
    let names = match &policy.applies_to {
        Star::Only(names) => names.clone(),
        Star::All => cx.folder.sub("nodes")?.names()?,
    };
    for name in names {
        // Other files in the folder, such as half written ones, are not pins.
        if node::name(&name).is_err() {
            continue;
        }
        if let Some(mut pin) = node::record(cx, &name)? {
            pin.bundle = pin.bundle.max(Some(policy.policy_version));
            node::save(cx, &pin)?;
        }
    }
    Ok(())
}
