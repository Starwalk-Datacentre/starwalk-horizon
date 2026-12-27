//! What a node does with an intent: the steps of C2 5, in their order, with the signers of C2 4,
//! the replay rules of C2 6 and the caps of C10 5.
//!
//! The first step that fails decides, and nothing after it is looked at. The caller saves the new
//! state of an accepted intent before it acts (C2 5 step 10).

use sw_docs::nodestate::{MAX_APPS, MAX_SEEN, app_user};
use sw_docs::{Action, AppRecord, Intent, NodeState, Open, Policy, Seen, Signer};
use sw_sig::{Namespace, Require, Verified, claimed_key, sha256};
use sw_text::{KeyKind, MAX_SIGNATURE_FILE_BYTES};

use crate::signatures::{Looked, look};
use crate::{Clock, Code, Signature, Weight, state};

/// The most signature files with an intent (C2 5 step 1).
pub const MAX_SIGNATURES: usize = 8;

/// The clock skew that C1 4 allows, in seconds.
pub const SKEW_SECONDS: u64 = 60;

/// The most that a generation may be above the app's (C2 6).
pub const MAX_GENERATION_STEP: u32 = 1000;

/// The most actions at once (C10 5).
pub const MAX_ACTIONS: usize = 4;

/// What the node knows when it decides.
#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    /// The node's own name.
    pub name: &'a str,
    /// The policy in force, or none when there is no file that can be used (C3 5).
    pub policy: Option<&'a Policy>,
    /// The node's state.
    pub state: &'a NodeState,
}

/// An accepted intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The intent.
    pub intent: Intent,
    /// The SHA-256 of its bytes: the request digest.
    pub digest: [u8; 32],
    /// Each signature, with whether it counted.
    pub signatures: Vec<Signature>,
    /// The state to save before acting.
    pub state: NodeState,
}

/// What the node decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Refused, with the code that goes in the receipt.
    Refused {
        /// Why.
        code: Code,
        /// Each signature that was looked at.
        signatures: Vec<Signature>,
    },
    /// Not now. Nothing is recorded and there is no receipt, so Horizon sends it again (C10 5).
    Busy,
    /// Accepted.
    Accepted(Box<Accepted>),
}

fn refused(code: Code, signatures: Vec<Signature>) -> Decision {
    Decision::Refused { code, signatures }
}

/// Steps 1 to 4 as far as they need no policy: the sizes, the signatures against `keys`, and the
/// intent. It is what a reader of the intent can do with the keys alone.
///
/// A signature by a software key that is not among `keys`, where `software_keys` is false, is set
/// aside as `key_type_denied`: C2 4 refuses a software key there, and C3 3.3 keeps such keys out of
/// the file, so this is the only way the code can happen.
///
/// # Errors
/// The code of the step that failed.
pub fn check(
    intent: &[u8],
    signatures: &[&[u8]],
    keys: &[&[u8]],
    software_keys: bool,
) -> Result<Intent, Code> {
    check_sizes(intent, signatures)?;
    let looked = verify_all(intent, signatures, Namespace::Intent, keys, software_keys);
    if looked.verified.is_empty() {
        return Err(looked.first_failure().unwrap_or(Code::BadSignature));
    }
    Intent::parse(intent).map_err(Code::from)
}

fn check_sizes(intent: &[u8], signatures: &[&[u8]]) -> Result<(), Code> {
    if intent.len() > sw_docs::intent::SCHEMA.max_bytes
        || signatures.len() > MAX_SIGNATURES
        || signatures
            .iter()
            .any(|f| f.len() > MAX_SIGNATURE_FILE_BYTES)
    {
        return Err(Code::TooLarge);
    }
    Ok(())
}

/// Verifies each file over `item` in one namespace against the signer keys of a policy.
pub(crate) fn verify_all(
    item: &[u8],
    signatures: &[&[u8]],
    namespace: Namespace,
    keys: &[&[u8]],
    software_keys: bool,
) -> Looked {
    look(
        item,
        signatures,
        namespace,
        keys,
        Require::Any,
        |file, code| {
            let software = claimed_key(file).is_some_and(|key| key.kind() == KeyKind::Software);
            if code == Code::UnknownSigner && software && !software_keys {
                Code::KeyTypeDenied
            } else {
                code
            }
        },
    )
}

/// Decides one intent.
#[must_use]
pub fn decide(
    node: &Node<'_>,
    intent: &[u8],
    signatures: &[&[u8]],
    clock: &impl Clock,
) -> Decision {
    // Step 1: the sizes, before anything is read.
    if let Err(code) = check_sizes(intent, signatures) {
        return refused(code, Vec::new());
    }
    // With no policy there are no keys to check against (C3 5).
    let Some(policy) = node.policy else {
        return refused(Code::PolicyDenied, Vec::new());
    };

    // Step 2: each signature against all signer keys of the policy. Nothing in the intent has
    // been read yet.
    let keys: Vec<(&[u8], &Signer)> = policy
        .signers
        .iter()
        .flat_map(|signer| signer.keys.iter().map(move |key| (key.blob(), signer)))
        .collect();
    let blobs: Vec<&[u8]> = keys.iter().map(|(blob, _)| *blob).collect();
    let software = policy.power_software_keys;
    let looked = verify_all(intent, signatures, Namespace::Intent, &blobs, software);
    if looked.verified.is_empty() {
        let code = looked.first_failure().unwrap_or(Code::BadSignature);
        return refused(code, looked.records);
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

    // Steps 3 and 4: the intent and its own field rules, then the policy's longest life.
    let parsed = match Intent::parse(intent) {
        Ok(parsed) => parsed,
        Err(refusal) => return refused(refusal.into(), records),
    };
    let lifetime = parsed.expires.saturating_sub(parsed.created);
    if lifetime > u64::from(policy.max_validity) {
        return refused(Code::BadFormat, records);
    }

    // Step 5: the clock.
    if !clock.synchronised() {
        return refused(Code::Clock, records);
    }
    let now = clock.now();
    if parsed.created > now.saturating_add(SKEW_SECONDS) {
        return refused(Code::NotYet, records);
    }
    if parsed.expires <= now {
        return refused(Code::Expired, records);
    }

    // Step 6: this node, and the environment.
    if parsed.node != node.name {
        return refused(Code::WrongNode, records);
    }
    let Some(environment) = policy.environment(&parsed.environment) else {
        return refused(Code::UnknownEnvironment, records);
    };
    let mut state = node.state.clone();
    state::prune(&mut state, now);
    let pinned = policy.apps.iter().find(|pin| pin.app == parsed.app);
    let known = state.apps.iter().find(|app| app.name == parsed.app);
    if pinned.is_some_and(|pin| pin.environment != parsed.environment)
        || known.is_some_and(|app| app.environment != parsed.environment)
    {
        return refused(Code::WrongEnvironment, records);
    }

    // Step 7: who counts (C2 4.1). Each signature that does not count keeps its code.
    let mut people: Vec<&str> = Vec::new();
    let mut first_reason = None;
    for (at, found) in &verified {
        let Some((_, signer)) = keys.get(found.index) else {
            return refused(Code::Internal, records);
        };
        let weight = weigh(found, signer, &parsed, policy, environment.verify_required);
        match weight {
            Weight::Counted => {
                if !people.contains(&signer.person.as_str()) {
                    people.push(&signer.person);
                }
            }
            Weight::NotCounted(code) => first_reason = first_reason.or(Some(code)),
            Weight::NotWeighed => {}
        }
        if let Some(record) = records.get_mut(*at) {
            record.weight = weight;
        }
    }
    let needed = usize::try_from(environment.signers).unwrap_or(usize::MAX);
    if people.len() < needed {
        // With nobody counted, the reason of the first signature says more than the count.
        let code = match (people.is_empty(), first_reason) {
            (true, Some(code)) => code,
            _ => Code::NotEnoughSigners,
        };
        return refused(code, records);
    }

    // Step 8: replay and order (C2 6).
    if state.quarantine_until.is_some_and(|until| now < until) {
        return refused(Code::StateLost, records);
    }
    if state.seen.iter().any(|seen| seen.id == parsed.id) {
        return refused(Code::Replayed, records);
    }
    let record = state.apps.iter().find(|app| app.name == parsed.app);
    let highest = record.map_or(0, |app| app.generation);
    if parsed.generation <= highest {
        return refused(Code::OldGeneration, records);
    }
    if parsed.generation > highest.saturating_add(MAX_GENERATION_STEP) {
        return refused(Code::GenerationGap, records);
    }

    // Step 9: the policy's limits.
    if let Action::Deploy(deploy) = &parsed.action {
        let over_memory = deploy
            .memory_mb
            .is_some_and(|mb| mb > policy.memory_mb_per_app);
        let over_cpu = matches!(
            (deploy.cpu_millis, policy.cpu_millis_per_app),
            (Some(asked), Some(ceiling)) if asked > ceiling
        );
        let live = state
            .apps
            .iter()
            .filter(|app| app.removed.is_none())
            .count();
        let is_new = record.is_none_or(|app| app.removed.is_some());
        let too_many = is_new && live >= usize::try_from(policy.apps_max).unwrap_or(usize::MAX);
        if !policy.registries.contains(&deploy.image.registry)
            || over_memory
            || over_cpu
            || too_many
        {
            return refused(Code::PolicyDenied, records);
        }
    }

    // The caps of C10 5: not a refusal, and nothing is recorded.
    let open = state.apps.iter().filter(|app| app.open.is_some()).count();
    if record.is_some_and(|app| app.open.is_some())
        || open >= MAX_ACTIONS
        || (record.is_none() && state.apps.len() >= MAX_APPS)
        || state.seen.len() >= MAX_SEEN
    {
        return Decision::Busy;
    }

    // Step 10: record it.
    let digest = match accept(&mut state, policy, &parsed, intent, now) {
        Ok(digest) => digest,
        Err(code) => return refused(code, records),
    };
    Decision::Accepted(Box::new(Accepted {
        intent: parsed,
        digest,
        signatures: records,
        state,
    }))
}

/// Why one verified signature counts or does not, in the order of C2 4.1.
fn weigh(
    found: &Verified,
    signer: &Signer,
    intent: &Intent,
    policy: &Policy,
    verify_required: Option<bool>,
) -> Weight {
    if found.kind == KeyKind::Software && !policy.power_software_keys {
        Weight::NotCounted(Code::KeyTypeDenied)
    } else if found.kind == KeyKind::Hardware && !found.user_present() {
        Weight::NotCounted(Code::TouchRequired)
    } else if verify_required == Some(true) && !found.user_verified() {
        // A software key has no PIN flag, so it cannot meet this.
        Weight::NotCounted(Code::VerifyRequired)
    } else if !signer.apps.contains(&intent.app) || !signer.actions.contains(intent.action.name()) {
        Weight::NotCounted(Code::ScopeDenied)
    } else {
        Weight::Counted
    }
}

/// Writes the accepted intent into the state: its id, the app's record and the open record.
fn accept(
    state: &mut NodeState,
    policy: &Policy,
    intent: &Intent,
    bytes: &[u8],
    now: u64,
) -> Result<[u8; 32], Code> {
    let digest = sha256(bytes)?;
    let user = app_user(&sha256(intent.app.as_bytes())?);
    if state
        .apps
        .iter()
        .any(|app| app.name != intent.app && app.user == user)
    {
        // Two apps whose names hash alike cannot both run (C10 6.1).
        return Err(Code::Internal);
    }
    let held = state
        .apps
        .iter()
        .find(|app| app.name == intent.app)
        .and_then(|app| app.port);
    let port = match (&intent.action, held) {
        (Action::Deploy(_), None) => Some(free_port(state, policy).ok_or(Code::Internal)?),
        (_, held) => held,
    };
    let open = Open {
        id: intent.id.clone(),
        digest,
        action: intent.action.name().to_owned(),
    };
    match state
        .apps
        .binary_search_by(|app| app.name.as_str().cmp(&intent.app))
    {
        Ok(at) => {
            let app = state.apps.get_mut(at).ok_or(Code::Internal)?;
            app.generation = intent.generation;
            app.port = port;
            app.removed = None;
            app.open = Some(open);
        }
        Err(at) => state.apps.insert(
            at,
            AppRecord {
                name: intent.app.clone(),
                environment: intent.environment.clone(),
                generation: intent.generation,
                port,
                user,
                removed: None,
                open: Some(open),
            },
        ),
    }
    let at = state
        .seen
        .partition_point(|seen| seen.id.as_str() < intent.id.as_str());
    state.seen.insert(
        at,
        Seen {
            id: intent.id.clone(),
            expires: intent.expires,
        },
    );
    if state.quarantine_until.is_some_and(|until| until <= now) {
        state.quarantine_until = None;
    }
    Ok(digest)
}

/// The lowest port of the policy's range that no app holds (C2 3.1).
fn free_port(state: &NodeState, policy: &Policy) -> Option<u16> {
    let (first, last) = policy.ports();
    (first..=last).find(|port| !state.apps.iter().any(|app| app.port == Some(*port)))
}
