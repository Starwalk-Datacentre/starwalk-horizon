//! What a server does with an approval: the steps of C2 5 in their order, with the signers of C2 4, the replay rules
//! of C2 6 and the server's rules of C3.
//!
//! The first step that fails decides, and nothing after it is looked at. The caller saves the new state of an accepted
//! approval before it acts (step 11). What only the running system can say, such as a missing device or a full disk,
//! is found out by the caller: here step 10 asks for what the state and a [`Look`](super::click::Look) know.

use std::collections::BTreeSet;

use sw_docs::nodestate::app_user;
use sw_docs::policy::{Signer, Star};
use sw_docs::v2::approval::{Approval, Ask, Change, Deploy, List, OfApp, Power, Rights, SCHEMA};
use sw_docs::v2::appstate::{self, AppState, Open};
use sw_docs::v2::nodestate::{self, NodeState};
use sw_docs::v2::policy::{
    Access, Click as Allowed, DEFAULT_APPS_MAX, DeviceKind, Environment, Policy, Rights as Rule,
    never_lent_device, never_lent_folder,
};
use sw_docs::v2::report::Updates;
use sw_docs::v2::{Action, Step, Used, Version};
use sw_sig::{Namespace, Verified, sha256};
use sw_text::{KeyKind, MAX_SIGNATURE_FILE_BYTES, Refusal};

use super::click::{self, AT_ONCE, InForce, Server, at_work, deny, something_to_do};
use super::rules::is_in;
use super::state::{is_over, remembered};
use crate::intent::{MAX_GENERATION_STEP, SKEW_SECONDS, verify_all};
use crate::{Clock, Code, Signature, Weight};

/// The most signatures with one approval, those over a list among them (C2 5 step 1).
pub const MAX_SIGNATURES: usize = 8;

/// The most bytes in the text of an approval (C2 3).
pub const MAX_BYTES: usize = SCHEMA.max_bytes;

/// The most bytes in all files of an app (C2 3).
pub const MAX_FILES_BYTES: usize = 524_288;

/// The most files of apps (C10 5 rule 3).
pub const MAX_APPS: usize = 1000;

/// Bytes that people signed, with the signature files over them.
#[derive(Clone, Copy, Debug)]
pub struct Signed<'a> {
    /// What they signed.
    pub bytes: &'a [u8],
    /// The signature files, in the order they came.
    pub signatures: &'a [&'a [u8]],
}

/// An approval as it arrived.
#[derive(Clone, Copy, Debug)]
pub struct Item<'a> {
    /// Its text.
    pub text: Signed<'a>,
    /// The contents of its files, one after the other (C2 3.13).
    pub files: &'a [u8],
    /// The list that names it, when it was signed with others (C2 4.2).
    pub list: Option<Signed<'a>>,
}

/// An approval that is carried out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The approval.
    pub approval: Approval,
    /// The SHA-256 of its bytes.
    pub digest: [u8; 32],
    /// Each signature, with whether it counted.
    pub signatures: Vec<Signature>,
    /// The server's state, to be saved before anything is done. Only for one that is about no app.
    pub state: Option<NodeState>,
    /// The app's state with the approval in it, to be saved before anything is done.
    pub app: Option<AppState>,
    /// It is done as soon as the state is saved: `unlock`. Else a worker starts.
    pub done: bool,
}

/// What the server decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// It is carried out.
    Accepted(Box<Accepted>),
    /// Not now. Nothing is written down and there is no receipt, so Horizon sends it again (C10 5 rule 3).
    Busy,
    /// Refused.
    Refused(Box<Refused>),
}

/// A refused approval, with what its receipt says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// Why.
    pub code: Code,
    /// Each signature that was looked at.
    pub signatures: Vec<Signature>,
    /// The approval, when it came as far as being read. Then a key of the policy signed it.
    pub approval: Option<Approval>,
}

/// What is learnt on the way, whatever the end is.
#[derive(Default)]
struct Learnt {
    signatures: Vec<Signature>,
    approval: Option<Approval>,
}

/// The steps of C2 5, in their order.
#[must_use]
pub fn decide(server: &Server<'_>, item: &Item<'_>, clock: &impl Clock) -> Decision {
    let mut learnt = Learnt::default();
    match accept(server, item, clock, &mut learnt) {
        Ok(mut accepted) => {
            accepted.signatures = learnt.signatures;
            Decision::Accepted(Box::new(accepted))
        }
        Err(Code::Busy) => Decision::Busy,
        Err(code) => Decision::Refused(Box::new(Refused {
            code,
            signatures: learnt.signatures,
            approval: learnt.approval,
        })),
    }
}

fn accept(
    server: &Server<'_>,
    item: &Item<'_>,
    clock: &impl Clock,
    learnt: &mut Learnt,
) -> Result<Accepted, Code> {
    // 1. The sizes, before anything is read.
    check_sizes(item)?;
    // With no policy there are no keys to check against (C3 5).
    let policy = server.policy.ok_or(Code::PolicyDenied)?;

    // 2. Each signature against all signer keys of the policy. Nothing that was sent has been read yet.
    let digest = sha256(item.text.bytes)?;
    let verified = signed_by(item, policy, &mut learnt.signatures)?;

    // 3 and 4. The list and the text, what must fit together, and the files.
    let approval = learnt.approval.insert(read(item, &digest)?);
    let life = approval.expires.saturating_sub(approval.created);
    deny(life > u64::from(policy.max_validity), Code::BadFormat)?;
    files_match(approval, item.files)?;

    // 5. The clock.
    deny(!clock.synchronised(), Code::Clock)?;
    let now = clock.now();
    deny(
        approval.created > now.saturating_add(SKEW_SECONDS),
        Code::NotYet,
    )?;
    deny(approval.expires <= now, Code::Expired)?;

    // 6. This server, the environment, and the app.
    deny(approval.node != server.name, Code::WrongNode)?;
    let environment = match approval.environment() {
        Some(name) => Some(policy.environment(name).ok_or(Code::UnknownEnvironment)?),
        None => None,
    };
    let known = approval.app().and_then(|of| server.apps.get(&of.name));
    // One that was removed long enough ago is not known any more, also when its file is still there.
    let known = known.filter(|app| !is_over(app, now));
    in_its_place(server, policy, approval, known)?;

    // 7. Who counts.
    count(
        policy,
        environment,
        approval,
        &verified,
        &mut learnt.signatures,
    )?;

    // 8. Used before, order, and what it was based on.
    in_order(server, approval, known, now)?;

    // 9. The server's rules.
    allowed(server, policy, environment, approval, known)?;

    // 10. There is something to do.
    let mut state = None;
    match &approval.ask {
        Ask::App(of, change) => can_do(server, of, change, known, now)?,
        // No container in Docker is known here yet: step 6 has refused it.
        Ask::Docker { .. } => return Err(Code::UnknownApp),
        Ask::Unlock(lock) => {
            let unlocked = state.insert(server.state.clone());
            click::unlock(unlocked, Some(*lock))?;
        }
    }

    // 11. Written down. Without room for that it is `busy`.
    let used = Used {
        id: approval.id.clone(),
        until: approval.expires,
    };
    let app = match &approval.ask {
        Ask::App(of, change) => {
            let app = known.map_or_else(|| new_app(server, of), |app| Ok(app.clone()))?;
            Some(open(server, app, of, change, used, digest, now)?)
        }
        _ => {
            let state = state.as_mut().ok_or(Code::Internal)?;
            remember(&mut state.used, used, nodestate::MAX_USED, now)?;
            None
        }
    };
    Ok(Accepted {
        approval: approval.clone(),
        digest,
        signatures: Vec::new(),
        state,
        done: app.is_none(),
        app,
    })
}

fn check_sizes(item: &Item<'_>) -> Result<(), Code> {
    let list = item.list.map_or(&[][..], |list| list.bytes);
    let too_long = item.text.bytes.len() > MAX_BYTES
        || item.files.len() > MAX_FILES_BYTES
        || list.len() > sw_docs::v2::approval::LIST_SCHEMA.max_bytes;
    let mut files = signature_files(item);
    let too_many = files.clone().count() > MAX_SIGNATURES;
    let too_large = files.any(|file| file.len() > MAX_SIGNATURE_FILE_BYTES);
    deny(too_long || too_many || too_large, Code::TooLarge)
}

/// The signature files over the text, then those over the list.
fn signature_files<'a>(item: &Item<'a>) -> impl Iterator<Item = &'a [u8]> + Clone {
    let over_list = item.list.map_or(&[][..], |list| list.signatures);
    item.text.signatures.iter().chain(over_list).copied()
}

/// Each signature that verified: its place among the records, what the verifier found, and whose key it is.
type Verdict<'a> = (usize, Verified, &'a Signer);

/// Step 2. A signature over the text counts in the namespace of an approval only, and one over the list in that of a
/// list only (C2 4.2).
fn signed_by<'a>(
    item: &Item<'_>,
    policy: &'a Policy,
    records: &mut Vec<Signature>,
) -> Result<Vec<Verdict<'a>>, Code> {
    let keys: Vec<(&[u8], &Signer)> = policy
        .signers
        .iter()
        .flat_map(|signer| signer.keys.iter().map(move |key| (key.blob(), signer)))
        .collect();
    let blobs: Vec<&[u8]> = keys.iter().map(|(blob, _)| *blob).collect();
    let mut all = Vec::new();
    let both = [
        (Namespace::Intent, Some(item.text)),
        (Namespace::List, item.list),
    ];
    for (namespace, signed) in both {
        let Some(signed) = signed else { continue };
        let software = policy.power_software_keys;
        let looked = verify_all(signed.bytes, signed.signatures, namespace, &blobs, software);
        let list = match namespace {
            Namespace::List => Some(sha256(signed.bytes)?),
            _ => None,
        };
        let first = records.len();
        records.extend(looked.records.into_iter().map(|record| Signature {
            index: first + record.index,
            list,
            ..record
        }));
        for (at, found) in looked.verified {
            let (_, signer) = keys.get(found.index).ok_or(Code::Internal)?;
            let record = records.get_mut(first + at).ok_or(Code::Internal)?;
            record.person = Some(signer.person.clone());
            all.push((first + at, found, *signer));
        }
    }
    if all.is_empty() {
        let first = records.iter().find_map(|record| match record.weight {
            Weight::NotCounted(code) => Some(code),
            _ => None,
        });
        return Err(first.unwrap_or(Code::BadSignature));
    }
    Ok(all)
}

/// Step 3, and of step 4 what the text decides by itself.
fn read(item: &Item<'_>, digest: &[u8; 32]) -> Result<Approval, Code> {
    let list = item.list.map(|list| List::parse(list.bytes)).transpose();
    let form = sw_text::parse(item.text.bytes, &SCHEMA).map(|_| ());
    // The versions of both come before the form of either.
    let version = Refusal::BadVersion;
    deny(
        list.as_ref().err() == Some(&version) || form.as_ref().err() == Some(&version),
        Code::BadVersion,
    )?;
    let list = list?;
    form?;
    let named = list.is_none_or(|list| list.approvals.contains(digest));
    deny(!named, Code::NotInList)?;
    Ok(Approval::parse(item.text.bytes)?)
}

/// Step 4: the files stand one after the other in the order of their sections, and nothing else came with them.
///
/// # Errors
/// `digest_mismatch` for a file that is another one, and `bad_format` for bytes too many or too few.
pub fn files_match(approval: &Approval, bytes: &[u8]) -> Result<(), Code> {
    let mut left = bytes;
    if let Ask::App(_, Change::Deploy(deploy)) = &approval.ask {
        let sizes = deploy.files.values().map(|file| u64::from(file.bytes));
        let all = u64::try_from(bytes.len()).map_err(|_| Code::Internal)?;
        deny(sizes.sum::<u64>() != all, Code::BadFormat)?;
        for file in deploy.files.values() {
            let size = usize::try_from(file.bytes).map_err(|_| Code::Internal)?;
            let (this, rest) = left.split_at_checked(size).ok_or(Code::BadFormat)?;
            deny(sha256(this)? != file.digest, Code::DigestMismatch)?;
            left = rest;
        }
    }
    deny(!left.is_empty(), Code::BadFormat)
}

/// Step 6, after the server and the environment.
fn in_its_place(
    server: &Server<'_>,
    policy: &Policy,
    approval: &Approval,
    known: Option<&AppState>,
) -> Result<(), Code> {
    match &approval.ask {
        Ask::App(of, change) => {
            let pinned = policy.apps.iter().find(|pin| pin.app == of.name);
            let elsewhere = pinned.is_some_and(|pin| pin.environment != of.environment)
                || known.is_some_and(|app| app.environment != of.environment);
            deny(elsewhere, Code::WrongEnvironment)?;
            let there = known.is_some_and(|app| app.removed.is_none() || app.data_kept)
                || server.damaged.contains(&of.name);
            deny(
                !there && !matches!(change, Change::Deploy(_)),
                Code::UnknownApp,
            )
        }
        Ask::Docker { environment, .. } => {
            deny(
                policy.docker.as_ref() != Some(environment),
                Code::WrongEnvironment,
            )?;
            // The part that talks to Docker comes later. Until then no container of it is known here.
            Err(Code::UnknownApp)
        }
        Ask::Unlock(_) => Ok(()),
    }
}

/// How many people must sign, and whether each needs a PIN or a fingerprint (C2 3.1, 4.1).
fn asks_for(
    policy: &Policy,
    environment: Option<&Environment>,
    approval: &Approval,
) -> (u32, bool) {
    let Some(environment) = environment else {
        // `unlock` opens the clicks again in every environment that takes them, so the strictest of them decides.
        let clicked = || policy.environments.iter().filter(|e| !e.clicks.is_empty());
        let most = clicked().map(|environment| environment.signers).max();
        return (
            most.unwrap_or(1),
            clicked().any(|environment| environment.verify_required),
        );
    };
    let adds_nothing = match &approval.ask {
        Ask::App(_, change) => match change {
            Change::Start | Change::Stop | Change::Restart | Change::Undo | Change::Backup => true,
            Change::Update(take) => take.is_empty(),
            Change::Deploy(_) | Change::Restore(_) | Change::Remove { .. } | Change::MoveBack => {
                false
            }
        },
        Ask::Docker { .. } => true,
        Ask::Unlock(_) => false,
    };
    let signers = if adds_nothing { 1 } else { environment.signers };
    (signers, environment.verify_required)
}

/// Step 7: enough different people. Each signature that does not count keeps its code.
fn count(
    policy: &Policy,
    environment: Option<&Environment>,
    approval: &Approval,
    verified: &[Verdict<'_>],
    records: &mut [Signature],
) -> Result<(), Code> {
    let (needed, verify_required) = asks_for(policy, environment, approval);
    let mut people = BTreeSet::new();
    let mut first_reason = None;
    for (at, found, signer) in verified {
        let weight = match weigh(found, signer, policy, verify_required, approval) {
            Ok(()) => {
                people.insert(signer.person.as_str());
                Weight::Counted
            }
            Err(code) => {
                first_reason = first_reason.or(Some(code));
                Weight::NotCounted(code)
            }
        };
        records.get_mut(*at).ok_or(Code::Internal)?.weight = weight;
    }
    let enough = u32::try_from(people.len()).is_ok_and(|people| people >= needed);
    // With nobody counted, the reason of the first signature says more than the count.
    let code = first_reason
        .filter(|_| people.is_empty())
        .unwrap_or(Code::NotEnoughSigners);
    deny(!enough, code)
}

/// Why one verified signature does not count, in the order of C2 4.1.
fn weigh(
    found: &Verified,
    signer: &Signer,
    policy: &Policy,
    verify_required: bool,
    approval: &Approval,
) -> Result<(), Code> {
    let software = found.kind == KeyKind::Software;
    deny(software && !policy.power_software_keys, Code::KeyTypeDenied)?;
    deny(!software && !found.user_present(), Code::TouchRequired)?;
    // A software key has no flags, so it cannot meet this.
    deny(
        verify_required && !found.user_verified(),
        Code::VerifyRequired,
    )?;
    // The lock and a container in Docker have no app name, so they need somebody for all apps.
    let of = approval.app();
    let app = of.map_or(signer.apps == Star::All, |of| {
        signer.apps.contains(&of.name)
    });
    let needs = match &approval.ask {
        Ask::App(_, Change::Restore(_) | Change::Remove { .. } | Change::MoveBack) => "remove",
        _ => "deploy",
    };
    deny(!app || !signer.actions.contains(needs), Code::ScopeDenied)
}

/// Step 8 (C2 6).
fn in_order(
    server: &Server<'_>,
    approval: &Approval,
    known: Option<&AppState>,
    now: u64,
) -> Result<(), Code> {
    let lost = server.state.quarantine_until.is_some_and(|end| now < end);
    let of = approval.app();
    // An app whose file is damaged waits too, by itself (C10 6.4).
    let damaged = of.is_some_and(|of| server.damaged.contains(&of.name));
    deny(lost || damaged, Code::StateLost)?;
    // The ids of all apps are looked at, so that no id ever stands for two things.
    let is_used = |used: &[Used]| used.iter().any(|used| used.id == approval.id);
    let by_app = server.apps.values().any(|app| is_used(&app.used));
    deny(by_app || is_used(&server.state.used), Code::Replayed)?;
    // `unlock` and what is about Docker have no generation.
    let Some(of) = of else { return Ok(()) };
    let highest = known.map_or(0, |app| app.generation);
    deny(of.generation <= highest, Code::OldGeneration)?;
    let furthest = highest.saturating_add(MAX_GENERATION_STEP);
    deny(of.generation > furthest, Code::GenerationGap)?;
    // A removed app has none in force.
    let in_force = known
        .filter(|app| app.removed.is_none())
        .and_then(|app| app.approval);
    deny(of.base != in_force, Code::BaseChanged)
}

/// Step 9. For `restore` the caller asks [`fits`] about the approval of the copy, which is not in the state.
fn allowed(
    server: &Server<'_>,
    policy: &Policy,
    environment: Option<&Environment>,
    approval: &Approval,
    known: Option<&AppState>,
) -> Result<(), Code> {
    let (Ask::App(_, change), Some(environment)) = (&approval.ask, environment) else {
        return Ok(());
    };
    match change {
        Change::Deploy(deploy) => {
            deny(!fits(policy, environment, deploy), Code::PolicyDenied)?;
            // An app counts until it is removed, also when its deploy failed or its file is damaged.
            let here = |app: &AppState| app.removed.is_none();
            let is_new = !known.is_some_and(here);
            let live = server.apps.values().filter(|app| here(app)).count();
            let most =
                usize::try_from(policy.apps_max.unwrap_or(DEFAULT_APPS_MAX)).unwrap_or(usize::MAX);
            let full = live.saturating_add(server.damaged.len()) >= most;
            deny(is_new && full, Code::PolicyDenied)
        }
        // They bring the approval in force to life again, so it must still fit, as with a click (C2 9.3).
        Change::Start | Change::Restart | Change::Undo | Change::Update(_) => {
            let Some(app) = known.filter(|app| app.removed.is_none() && app.approval.is_some())
            else {
                return Ok(());
            };
            let in_force = (server.look)(&app.app).in_force;
            deny(
                !in_force.is_some_and(|in_force| in_force.fits),
                Code::PolicyDenied,
            )
        }
        Change::Stop
        | Change::Backup
        | Change::Restore(_)
        | Change::Remove { .. }
        | Change::MoveBack => Ok(()),
    }
}

/// Whether an app may be what this approval says, by the rules of the server and of its environment (C3).
#[must_use]
pub fn fits(policy: &Policy, environment: &Environment, deploy: &Deploy) -> bool {
    let within = |asked: Option<u32>, most: Option<u32>| !matches!((asked, most), (Some(a), Some(m)) if a > m);
    let has = |access: Access| environment.accesses.contains(&access);
    let containers = deploy.containers.iter().all(|container| {
        let rights = match environment.rights {
            Rule::Usual => true,
            Rule::None => container.rights == Rights::Only(Vec::new()),
        };
        rights
            && policy.registries.contains(&container.image.registry)
            && container.access.iter().all(|power| match power {
                Power::Device { name, path, .. } => {
                    has(Access::Device) && may_lend_device(policy, name, path)
                }
                other => has(other.access()),
            })
    });
    let lent = deploy.lent.values().all(|lent| {
        let folders = &mut environment.lend.iter();
        !never_lent_folder(&lent.path) && folders.any(|folder| is_in(&lent.path, folder))
    });
    let by_itself = deploy.updates != Updates::SelfDone
        || (environment.clicks.contains(&Allowed::Update) && !owns_the_server(deploy));
    containers
        && lent
        && by_itself
        && (!deploy.open_home || has(Access::Open))
        && within(deploy.memory_mb, policy.memory_mb_per_app)
        && within(deploy.cpu_millis, policy.cpu_millis_per_app)
        && (!environment.memory_named || deploy.memory_mb.is_some())
        && deploy.wait_days >= environment.wait_days_min
}

/// It has one of the two accesses that give away the server.
fn owns_the_server(deploy: &Deploy) -> bool {
    let containers = &mut deploy.containers.iter();
    containers.any(|c| c.has(Access::ServerDocker) || c.has(Access::ServerNetwork))
}

/// A device that root named, or one of a kind that may be lent (C3 6.1).
fn may_lend_device(policy: &Policy, name: &str, path: &str) -> bool {
    let named = &mut policy.more_devices.iter();
    let kind = policy.devices.iter().any(|kind| match kind {
        DeviceKind::Graphics => {
            name == "graphics" && (is_in(path, "/dev/dri") || path == "/dev/kfd")
        }
        DeviceKind::Serial => {
            let port = |start: &str| {
                path.strip_prefix(start)
                    .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
            };
            let by_id = is_in(path, "/dev/serial/by-id");
            name == "serial" && (by_id || port("/dev/ttyUSB") || port("/dev/ttyACM"))
        }
        DeviceKind::Tuner => name == "tuner" && is_in(path, "/dev/dvb"),
    });
    !never_lent_device(path) && (kind || named.any(|d| d.name == name && d.path == path))
}

impl InForce {
    /// What the approval in force says to a click, by the rules of today (C2 9.3, checks 8 and 9).
    #[must_use]
    pub fn of(policy: &Policy, environment: &str, deploy: &Deploy) -> InForce {
        InForce {
            fits: policy
                .environment(environment)
                .is_some_and(|environment| fits(policy, environment, deploy)),
            updates_by_touch: deploy.updates == Updates::Touch,
            updates_by_itself: deploy.updates == Updates::SelfDone,
            server_access: owns_the_server(deploy),
        }
    }
}

/// Step 10, as far as the state and a look at the app say it.
fn can_do(
    server: &Server<'_>,
    of: &OfApp,
    change: &Change,
    known: Option<&AppState>,
    now: u64,
) -> Result<(), Code> {
    let look = (server.look)(&of.name);
    if matches!(change, Change::Deploy(_)) {
        return deny(look.no_filter, Code::NoFilter);
    }
    let app = known.ok_or(Code::UnknownApp)?;
    let removed = app.removed.is_some();
    let verb = match change {
        Change::Deploy(_) => return Ok(()),
        // The data that stayed can still be deleted.
        Change::Remove { delete } => return deny(removed && !delete, Code::NothingToDo),
        Change::MoveBack => {
            let over = app.docker_until.is_none_or(|until| now > until);
            return deny(removed || over, Code::NothingToDo);
        }
        Change::Restore(time) => {
            deny(app.form != 1 && look.no_filter, Code::NoFilter)?;
            let there = app.copies.iter().any(|copy| copy.time == *time);
            return deny(!there, Code::CopyGone);
        }
        Change::Backup => Allowed::Backup,
        Change::Restart => Allowed::Restart,
        Change::Start => Allowed::Start,
        Change::Stop => Allowed::Stop,
        Change::Undo => Allowed::Undo,
        Change::Update(_) => Allowed::Update,
    };
    // Nothing is left of it but its data, or its first deploy failed.
    deny(removed || app.runs.is_empty(), Code::NothingToDo)?;
    match change {
        Change::Update(take) if !take.is_empty() => {
            deny(look.no_filter, Code::NoFilter)?;
            can_take(app, take)
        }
        _ => something_to_do(verb, app, &look, now),
    }
}

/// Versions that people name themselves: of containers that are there, and at least one is another than what runs.
fn can_take(app: &AppState, take: &[Version]) -> Result<(), Code> {
    let runs = |version: &Version| app.runs.iter().find(|r| r.container == version.container);
    let known = take.iter().all(|version| runs(version).is_some());
    deny(app.form == 1 || !known, Code::NothingReady)?;
    let same = |version: &Version| {
        runs(version).is_some_and(|now| {
            now.digest == version.digest && now.tag.as_deref() == Some(&version.tag)
        })
    };
    deny(take.iter().all(same), Code::NothingToDo)
}

/// An app that the server does not know yet.
fn new_app(server: &Server<'_>, of: &OfApp) -> Result<AppState, Code> {
    let files = server.apps.len().saturating_add(server.damaged.len());
    // The file of an app that was removed long ago is written over.
    let more = !server.apps.contains_key(&of.name);
    deny(more && files >= MAX_APPS, Code::Busy)?;
    let user = app_user(&sha256(of.name.as_bytes())?);
    let others = &mut server.apps.values().filter(|app| app.app != of.name);
    // Two apps whose names hash alike cannot both run (C10 6.1).
    deny(others.any(|app| app.user == user), Code::Internal)?;
    Ok(AppState {
        app: of.name.clone(),
        environment: of.environment.clone(),
        generation: of.generation,
        user,
        form: 2,
        approval: None,
        removed: None,
        data_kept: false,
        stopped: false,
        self_off: false,
        undo_until: None,
        docker_until: None,
        open: None,
        ports: Vec::new(),
        runs: Vec::new(),
        before: Vec::new(),
        not_again: Vec::new(),
        copies: Vec::new(),
        clicked: Vec::new(),
        used: Vec::new(),
    })
}

/// Step 11 for an app: its generation, the id, and the record that the action is open. The approval in force stays the
/// one from before until the action has ended well.
fn open(
    server: &Server<'_>,
    mut app: AppState,
    of: &OfApp,
    change: &Change,
    used: Used,
    digest: [u8; 32],
    now: u64,
) -> Result<AppState, Code> {
    let full = server.running.len() >= AT_ONCE;
    deny(at_work(server, &of.name, Some(&app)) || full, Code::Busy)?;
    let id = Some(used.id.clone());
    remember(&mut app.used, used, appstate::MAX_USED, now)?;
    app.generation = of.generation;
    app.removed = None;
    app.data_kept = false;
    app.open = Some(Open {
        id,
        digest,
        action: change.action(),
        step: match change.action() {
            Action::Deploy | Action::Update => Step::Fetch,
            Action::Restore | Action::Undo | Action::Backup => Step::Copy,
            _ => Step::Start,
        },
        rseq: server.newest,
        copy: None,
    });
    Ok(app)
}

/// Puts an id among the used ones, sorted, after those are dropped whose time is over.
fn remember(all: &mut Vec<Used>, used: Used, most: usize, now: u64) -> Result<(), Code> {
    all.retain(|used| remembered(used, now));
    deny(all.len() >= most, Code::Busy)?;
    let at = all.partition_point(|other| other.id < used.id);
    all.insert(at, used);
    Ok(())
}
