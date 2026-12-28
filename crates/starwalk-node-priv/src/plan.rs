//! What a `deploy`, an `update` or an `undo` makes of an app on this server (contract C2 3.1, 3.3 and 3.11): the content
//! that each container starts, the app's ports, and what there is to go back to. It reads the state and asks nobody.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use sw_docs::v2::approval::Deploy;
use sw_docs::v2::appstate::{AppState, MAX_NOT_AGAIN};
use sw_docs::v2::policy::Policy;
use sw_docs::v2::{Published, Running, Version as Named};
use sw_policy::Code;
use sw_text::{Source, Value};

use crate::deploy::{Before, Change, Held, Version, not_built};

/// How long one can go back after an update (C2 3.11), in seconds.
pub const UNDO: u64 = 7 * 86_400;

/// What people approved for an app, with the number of the approval. The settings on the server have it in their names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    /// The generation of the approval, which is not always the highest that the app has seen.
    pub generation: u32,
    /// What it says.
    pub deploy: Deploy,
}

/// The server around an app that is about to change.
pub struct Around<'a> {
    /// Its rules.
    pub policy: &'a Policy,
    /// The ports that another app has, or that a first check uses right now.
    pub taken: BTreeSet<u16>,
    /// Where to begin to look for the ports of the first check.
    pub seed: u16,
    /// The time.
    pub now: u64,
    /// When this server first saw a content of a source.
    pub first_seen: &'a dyn Fn(&Source, &[u8; 32]) -> Option<u64>,
}

impl std::fmt::Debug for Around<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Around").finish_non_exhaustive()
    }
}

/// A change, ready to be carried out.
#[derive(Clone, Debug)]
pub struct Plan {
    /// What the worker does.
    pub change: Change,
    /// What runs when it has ended well.
    pub runs: Vec<Running>,
    /// All ports that the app has from now on, also those that this version does not name. An app of 0.1.0 has its own
    /// under its old name until [`take_over`], because it may come back.
    pub ports: Vec<Published>,
}

/// Why there is no plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    /// It asks for something that this build cannot do yet.
    NotBuilt(&'static str),
    /// The server says no.
    Refused(Code),
}

/// Works out what a `deploy` does. `app` is the state from before it, or `None` for a new app, and `approved` is what is
/// in force for it.
///
/// # Errors
/// `no_port` when the range has no free port, and `nothing_ready` for a container that names no content and has none
/// that runs.
pub fn plan(
    names: (&str, &str),
    app: Option<&AppState>,
    approved: Option<&Approved>,
    new: &Approved,
    around: &Around<'_>,
) -> Result<Plan, No> {
    if let Some(what) = not_built(&new.deploy) {
        return Err(No::NotBuilt(what));
    }
    let (name, user) = names;
    let held = match app {
        Some(app) => held(app, approved, around.policy).ok_or(No::Refused(Code::Internal))?,
        None => Held {
            app: name.to_owned(),
            user: user.to_owned(),
            policy: around.policy.clone(),
            before: Before::Nothing,
            stopped: false,
            undo: Vec::new(),
        },
    };
    let runs = runs(&new.deploy, app, around).ok_or(No::Refused(Code::NothingReady))?;
    let before = app.map(|app| app.ports.clone()).unwrap_or_default();
    let old = app.map(|app| renamed(app, &new.deploy)).unwrap_or_default();
    let range = around.policy.ports();
    let ports = own_ports(&new.deploy, old, range, &around.taken);
    let ports = ports.ok_or(No::Refused(Code::NoPort))?;
    let mut taken = around.taken.clone();
    taken.extend(ports.iter().map(|port| port.host));
    let check_ports = check_ports(&new.deploy, range, around.seed, taken);
    let change = Change {
        held,
        new: Version {
            generation: new.generation,
            deploy: new.deploy.clone(),
            digests: digests(&runs),
            ports: named(&new.deploy, &ports),
        },
        check_ports: check_ports.ok_or(No::Refused(Code::NoPort))?,
        by_name: BTreeMap::new(),
        rests: false,
    };
    let is_new = |port: &&Published| !before.iter().any(|old| old.host == port.host);
    let more = ports.iter().filter(is_new).cloned();
    Ok(Plan {
        change,
        runs,
        ports: sorted(before.iter().cloned().chain(more).collect()),
    })
}

/// Works out a change within the approval that is in force: the same app with these contents. `by_name` says that the
/// lookup found them, and not a person.
///
/// # Errors
/// `no_port` when the range has no free port for the first check.
pub fn within(
    app: &AppState,
    approved: &Approved,
    runs: Vec<Running>,
    by_name: bool,
    around: &Around<'_>,
) -> Result<Plan, No> {
    let held = held(app, Some(approved), around.policy).ok_or(No::Refused(Code::Internal))?;
    let mut taken = around.taken.clone();
    taken.extend(app.ports.iter().map(|port| port.host));
    let range = around.policy.ports();
    let check_ports = check_ports(&approved.deploy, range, around.seed, taken);
    let names = runs.iter().filter(|new| by_name && !app.runs.contains(new));
    let names = names.filter_map(|new| Some((new.container.clone(), new.tag.clone()?)));
    let change = Change {
        new: Version {
            digests: digests(&runs),
            ..version(app, approved)
        },
        check_ports: check_ports.ok_or(No::Refused(Code::NoPort))?,
        by_name: names.collect(),
        rests: held.stopped,
        held,
    };
    Ok(Plan {
        change,
        runs,
        ports: app.ports.clone(),
    })
}

/// What runs when some containers take another version. `seen` says when this server first saw a content of a source.
#[must_use]
pub fn with(app: &AppState, take: &[Named], seen: impl Fn(&Source, &Named) -> u64) -> Vec<Running> {
    let mut runs = app.runs.clone();
    for one in &mut runs {
        let Some(new) = take.iter().find(|new| new.container == one.container) else {
            continue;
        };
        if one.digest == new.digest && one.tag.as_ref() == Some(&new.tag) {
            continue;
        }
        one.seen = seen(&one.source, new);
        one.tag = Some(new.tag.clone());
        one.digest = new.digest;
    }
    runs
}

/// What there is of an app now. `None` when nobody can say it: its approval is not here.
#[must_use]
pub fn held(app: &AppState, approved: Option<&Approved>, policy: &Policy) -> Option<Held> {
    let before = if app.runs.is_empty() {
        Before::Nothing
    } else if app.form == 1 {
        Before::Of010
    } else {
        Before::Version(Box::new(version(app, approved?)))
    };
    Some(Held {
        app: app.app.clone(),
        user: app.user.clone(),
        policy: policy.clone(),
        before,
        stopped: app.stopped,
        undo: undo(app),
    })
}

/// The contents that an `undo` may still need.
#[must_use]
pub fn undo(app: &AppState) -> Vec<[u8; 32]> {
    app.before.iter().map(|runs| runs.digest).collect()
}

/// The version that the state of an app says.
#[must_use]
pub fn version(app: &AppState, approved: &Approved) -> Version {
    Version {
        generation: approved.generation,
        deploy: approved.deploy.clone(),
        digests: digests(&app.runs),
        ports: named(&approved.deploy, &app.ports),
    }
}

fn digests(runs: &[Running]) -> BTreeMap<String, [u8; 32]> {
    let one = |runs: &Running| (runs.container.clone(), runs.digest);
    runs.iter().map(one).collect()
}

/// The ports that an approval names, among those that the app has.
#[must_use]
pub fn named(deploy: &Deploy, ports: &[Published]) -> Vec<Published> {
    let names = |port: &&Published| {
        let container = deploy.container(&port.container);
        container.is_some_and(|container| container.ports.contains(&port.inner))
    };
    ports.iter().filter(names).cloned().collect()
}

/// The port on the server under which the page of an app opens in the home network, when people allowed that.
#[must_use]
pub fn page_at_home(deploy: &Deploy, ports: &[Published]) -> Option<u16> {
    let (container, port) = deploy.page.as_ref().filter(|_| deploy.open_home)?;
    let is_it = |p: &&Published| p.container == *container && !p.inner.udp && p.inner.port == *port;
    Some(ports.iter().find(is_it)?.host)
}

/// What each container runs from now on. With a `line` and no digest the version that runs now stays (C2 3.3), when it
/// comes from the same source.
fn runs(deploy: &Deploy, app: Option<&AppState>, around: &Around<'_>) -> Option<Vec<Running>> {
    let now = app.map(|app| app.runs.as_slice()).unwrap_or_default();
    let mut all = Vec::with_capacity(deploy.containers.len());
    for container in &deploy.containers {
        let source = &container.image;
        let stays = now
            .iter()
            .find(|runs| runs.container == container.name && runs.source == *source);
        let Some(digest) = container.digest else {
            all.push(stays?.clone());
            continue;
        };
        let known = now
            .iter()
            .filter(|runs| runs.source == *source && runs.digest == digest);
        let known = known.map(|runs| runs.seen).min();
        let seen = known
            .into_iter()
            .chain((around.first_seen)(source, &digest));
        all.push(Running {
            container: container.name.clone(),
            source: source.clone(),
            tag: container.version.clone(),
            digest,
            seen: seen.min().unwrap_or(around.now),
        });
    }
    all.sort_by(|a, b| a.container.cmp(&b.container));
    Some(all)
}

/// The ports of an app under the names that a new version gives its containers. An app of 0.1.0 had one container, and
/// nobody gave it a name: its port goes to the container that has the same one inside, so it stays the app's own.
fn renamed(app: &AppState, deploy: &Deploy) -> Vec<Published> {
    let mut ports = app.ports.clone();
    if app.form != 1 {
        return ports;
    }
    let names = |container: &str, inner| {
        let container = deploy.container(container);
        container.is_some_and(|container| container.ports.contains(&inner))
    };
    for at in 0..ports.len() {
        let Some(port) = ports.get(at).cloned() else {
            continue;
        };
        if port.container != app.app || names(&port.container, port.inner) {
            continue;
        }
        let has = |name: &str| {
            let mut all = ports.iter();
            all.any(|other| other.container == name && other.inner == port.inner)
        };
        let to = deploy
            .containers
            .iter()
            .find(|container| container.ports.contains(&port.inner) && !has(&container.name));
        let to = to.map(|container| container.name.clone());
        if let (Some(to), Some(port)) = (to, ports.get_mut(at)) {
            port.container = to;
        }
    }
    sorted(ports)
}

/// The state wants them in the order of its lines.
fn sorted(mut ports: Vec<Published>) -> Vec<Published> {
    ports.sort_by_cached_key(|port| format!("{} {} {}", port.container, port.inner, port.host));
    ports
}

/// The app's own ports. One that it has stays for the app's whole life, and a new one is the lowest free one of the range
/// (C2 3.1 step 1, C10 6.1).
fn own_ports(
    deploy: &Deploy,
    mut ports: Vec<Published>,
    (first, last): (u16, u16),
    taken: &BTreeSet<u16>,
) -> Option<Vec<Published>> {
    for container in &deploy.containers {
        for inner in &container.ports {
            let is_it = |port: &Published| port.container == container.name && port.inner == *inner;
            if ports.iter().any(is_it) {
                continue;
            }
            let free =
                |host: &u16| !taken.contains(host) && !ports.iter().any(|port| port.host == *host);
            let host = (first..=last).find(free)?;
            ports.push(Published {
                container: container.name.clone(),
                inner: *inner,
                host,
            });
        }
    }
    Some(sorted(ports))
}

/// Ports for the first check. They are looked for in the upper half of the range before the whole of it, from a place
/// that `seed` gives: a port that something else holds then does not stop every try.
fn check_ports(
    deploy: &Deploy,
    (first, last): (u16, u16),
    seed: u16,
    mut taken: BTreeSet<u16>,
) -> Option<Vec<Published>> {
    let mut ports = Vec::new();
    for container in &deploy.containers {
        for inner in &container.ports {
            let host = spread(first, last, seed, |port| !taken.contains(&port))?;
            taken.insert(host);
            ports.push(Published {
                container: container.name.clone(),
                inner: *inner,
                host,
            });
        }
    }
    Some(ports)
}

/// A free port from `first` to `last`, in the upper half when there is one.
fn spread(first: u16, last: u16, seed: u16, free: impl Fn(u16) -> bool) -> Option<u16> {
    let pick = |from: u16| {
        // In 32 bits, so that no range of ports can overflow.
        let count = u32::from(last.checked_sub(from)?) + 1;
        let start = u32::from(seed) % count;
        (0..count)
            .filter_map(|i| u16::try_from(u32::from(from) + (start + i) % count).ok())
            .find(|&port| free(port))
    };
    pick(first.checked_add(last.checked_sub(first)? / 2)?).or_else(|| pick(first))
}

/// Takes over what a `deploy` that ended well has made of its app (C2 3.1). The ports are in the state since it began.
pub fn take_over(app: &mut AppState, approval: [u8; 32], deploy: &Deploy, runs: Vec<Running>) {
    app.ports = renamed(app, deploy);
    app.form = 2;
    app.approval = Some(approval);
    app.stopped = false;
    app.self_off = false;
    // One goes back within one approval (C2 3.11).
    app.undo_until = None;
    app.before = Vec::new();
    now_runs(app, deploy, runs);
}

/// Takes over an `update` that ended well: until this time one can go back to what ran before it.
pub fn updated(app: &mut AppState, deploy: &Deploy, runs: Vec<Running>, until: Option<u64>) {
    app.undo_until = until;
    app.before = if until.is_some() {
        app.runs.clone()
    } else {
        Vec::new()
    };
    now_runs(app, deploy, runs);
}

/// Takes over an `undo` that ended well. It is one step, so there is nothing more to go back to, and no click takes the
/// versions again that were left (C2 3.11).
pub fn undone(app: &mut AppState, deploy: &Deploy, runs: Vec<Running>) {
    app.undo_until = None;
    app.before = Vec::new();
    let left = std::mem::take(&mut app.runs);
    now_runs(app, deploy, runs);
    for left in left {
        if app.runs.iter().any(|runs| runs.digest == left.digest) {
            continue;
        }
        if let Some(tag) = left.tag {
            not_again(
                app,
                Named {
                    container: left.container,
                    tag,
                    digest: left.digest,
                },
            );
        }
    }
}

/// Takes over a `remove` that ended well: nothing runs, nothing is in force, and no port is taken. The number of the last
/// approval and the ids stay, so that none that was held back brings the app back (C2 6).
pub fn removed(app: &mut AppState) {
    app.form = 2;
    app.approval = None;
    app.stopped = false;
    app.self_off = false;
    app.undo_until = None;
    app.docker_until = None;
    app.ports = Vec::new();
    app.runs = Vec::new();
    app.before = Vec::new();
    app.not_again = Vec::new();
}

/// Writes down what runs. A version that was not to be taken again is forgotten when it runs, or a higher one of its
/// line does (C10 6.1).
fn now_runs(app: &mut AppState, deploy: &Deploy, runs: Vec<Running>) {
    let is_over = |old: &Named| {
        let Some(now) = runs.iter().find(|runs| runs.container == old.container) else {
            return false;
        };
        let line = deploy
            .container(&old.container)
            .and_then(|c| c.line.as_ref());
        let higher = line
            .zip(now.tag.as_deref())
            .and_then(|(line, tag)| line.compare(tag, &old.tag));
        now.digest == old.digest || higher == Some(Ordering::Greater)
    };
    app.not_again.retain(|old| !is_over(old));
    app.runs = runs;
}

/// Writes down that a version failed here, so that no click takes it (C2 3.8). A content that ran before did not fail:
/// something else in the approval did. A version without a tag cannot be offered, so there is nothing to write.
pub fn failed_here(app: &mut AppState, container: &str, runs: &[Running]) {
    let Some(tried) = runs.iter().find(|runs| runs.container == container) else {
        return;
    };
    let Some(tag) = &tried.tag else { return };
    if app.runs.iter().any(|runs| runs.digest == tried.digest) {
        return;
    }
    let failed = Named {
        container: container.to_owned(),
        tag: tag.clone(),
        digest: tried.digest,
    };
    not_again(app, failed);
}

fn not_again(app: &mut AppState, version: Named) {
    if app.not_again.contains(&version) {
        return;
    }
    if app.not_again.len() >= MAX_NOT_AGAIN {
        app.not_again.remove(0);
    }
    app.not_again.push(version);
    let line = |v: &Named| format!("{} {} {}", v.container, v.tag, Value::Digest(v.digest));
    app.not_again.sort_by_cached_key(line);
}

#[cfg(test)]
mod tests {
    use super::spread;

    #[test]
    fn a_check_port_of_any_range() {
        for seed in [0, 1, 499, 500, 32_767, u16::MAX] {
            let port = spread(20_000, 20_999, seed, |_| true).unwrap();
            assert!((20_499..=20_999).contains(&port), "{seed}: {port}");
            // The widest range a policy can give.
            let wide = spread(1_024, u16::MAX, seed, |_| true).unwrap();
            assert!(wide >= 33_279, "{seed}: {wide}");
            // Only one port free, in the lower half: it is found.
            assert_eq!(spread(1_024, u16::MAX, seed, |p| p == 1_024), Some(1_024));
            assert_eq!(spread(20_000, 20_999, seed, |_| false), None);
        }
        assert_eq!(spread(7_000, 7_000, 3, |_| true), Some(7_000));
        assert_eq!(spread(2, 1, 3, |_| true), None);
    }
}
