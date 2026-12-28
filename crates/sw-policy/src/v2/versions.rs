//! Which version of an app is ready (contract C2 3.8), as pure functions: what a server has to ask a registry, what it
//! remembers of the answers, and what a click may take.
//!
//! The lookup is believed for one thing: which version to look at next. The waiting time is counted by this server's
//! own clock, from the moment when this server first saw a tag with its content.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use sw_docs::v2::Version;
use sw_docs::v2::approval::Deploy;
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::lookup::{MAX_SEEN, Sighting, Versions};
use sw_docs::v2::policy::Policy;
use sw_docs::v2::report::{Found, NextLine, Tagged};
use sw_text::{InnerPort, Source, VersionLine};

use crate::Reading;

/// For how many versions of one line the content is asked, from the highest down. Each question takes a second or two,
/// and somebody may be waiting for the answer.
pub const ASKED: usize = 3;

/// How many more are asked that are old enough: with a new version every day and a wait of 30 days, none of the
/// highest ones ever is.
pub const ASKED_OLD: usize = 2;

const DAY: u64 = 86_400;

/// A container that can take new versions, and what it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// Where its image comes from.
    pub source: Source,
    /// Which versions it may take.
    pub line: VersionLine,
    /// The version that runs.
    pub tag: String,
    /// How long a new version waits, in seconds.
    pub wait: u64,
}

/// The containers of an app for which a registry is asked: they have a line, they run a version with a name, and the
/// rules of today still allow their registry.
#[must_use]
pub fn wanted(app: &AppState, deploy: &Deploy, policy: &Policy) -> Vec<Wanted> {
    members(app, deploy, policy)
        .into_iter()
        .filter_map(|member| {
            Some(Wanted {
                source: member.source.clone(),
                line: member.line?.clone(),
                tag: member.tag.to_owned(),
                wait: wait(deploy),
            })
        })
        .collect()
}

fn wait(deploy: &Deploy) -> u64 {
    u64::from(deploy.wait_days) * DAY
}

/// The lowest of the versions that run: where the list of a registry that does not sort by name may start
/// (C10 5.1.1).
#[must_use]
pub fn lowest<'a>(tags: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    tags.min_by_key(|tag| (numbers(tag), *tag))
}

/// Every number in a tag, from left to right.
fn numbers(tag: &str) -> Vec<u64> {
    pieces(tag)
        .filter(|piece| is_number(piece))
        .filter_map(|piece| piece.parse().ok())
        .collect()
}

fn is_number(piece: &str) -> bool {
    piece.starts_with(|c: char| c.is_ascii_digit())
}

/// A tag or a line, cut into numbers and what stands between them. A star is a piece of its own.
fn pieces(text: &str) -> impl Iterator<Item = &str> {
    let kind = |c: char| match c {
        '*' => 0,
        c if c.is_ascii_digit() => 1,
        _ => 2,
    };
    let mut rest = text;
    std::iter::from_fn(move || {
        let first = kind(rest.chars().next()?);
        let end = rest.find(|c| kind(c) != first).unwrap_or(rest.len());
        let (piece, after) = rest.split_at_checked(end)?;
        rest = after;
        Some(piece)
    })
}

/// The versions of a list whose content is asked: the one that runs, the highest that are higher, and below them the
/// highest that this server has known for long enough.
#[must_use]
pub fn candidates<'a>(
    wanted: &'a Wanted,
    tags: &'a [String],
    seen: &[Sighting],
    now: u64,
) -> Vec<&'a str> {
    let (line, runs) = (&wanted.line, wanted.tag.as_str());
    let mut higher: Vec<&str> = tags
        .iter()
        .map(String::as_str)
        .filter(|tag| line.compare(tag, runs) == Some(Ordering::Greater))
        .collect();
    higher.sort_by(|a, b| line.compare(b, a).unwrap_or(Ordering::Equal));
    let rest = higher.split_off(ASKED.min(higher.len()));
    let old = |tag: &&str| {
        let known = &mut seen.iter().filter(|seen| seen.tag == *tag);
        known.any(|seen| is_old(seen.first, wanted.wait, now))
    };
    higher.extend(rest.into_iter().filter(old).take(ASKED_OLD));
    higher.push(runs);
    higher
}

/// Whether the wait is over. A time to come is no age.
fn is_old(first: u64, wait: u64, now: u64) -> bool {
    now.checked_sub(first).is_some_and(|age| age >= wait)
}

/// The line after this one, and its highest version: from 16 to 17, also when there is an 18. `None` when there is no
/// version beyond the line.
#[must_use]
pub fn next_line(line: &VersionLine, tags: &[String]) -> Option<(VersionLine, String)> {
    let own: Vec<&str> = pieces(line.as_str()).collect();
    let fixed = numbers(line.as_str());
    let mut best: Option<(Vec<u64>, VersionLine, &str)> = None;
    for tag in tags {
        let Some((at, other)) = beside(&own, tag) else {
            continue;
        };
        if at <= fixed {
            continue;
        }
        let better = best.as_ref().is_none_or(|(least, now, highest)| {
            at < *least || (at == *least && now.compare(tag, highest) == Some(Ordering::Greater))
        });
        if better {
            best = Some((at, other, tag));
        }
    }
    best.map(|(_, line, tag)| (line, tag.to_owned()))
}

/// Whether there can be another version than the one that runs: the line has a number or a star in it. Else no list of
/// versions says anything about it.
#[must_use]
pub fn has_next(line: &VersionLine) -> bool {
    !line.is_one_tag() || line.as_str().contains(|c: char| c.is_ascii_digit())
}

/// A tag, cut at its version: `v`, `2.7.0` and `-alpine`. `None` for a tag without a number.
fn version_of(tag: &str) -> Option<(&str, Vec<&str>, &str)> {
    let start = tag.find(|c: char| c.is_ascii_digit())?;
    let (head, mut rest) = tag.split_at_checked(start)?;
    let mut numbers = Vec::new();
    loop {
        let end = rest.find(|c: char| !c.is_ascii_digit());
        let (number, after) = rest.split_at_checked(end.unwrap_or(rest.len()))?;
        numbers.push(number);
        match after.strip_prefix('.') {
            Some(more) if more.starts_with(|c: char| c.is_ascii_digit()) => rest = more,
            _ => return Some((head, numbers, after)),
        }
    }
}

/// Whether the numbers begin like a version that the person typed: with nothing before it, or with a `v`.
fn is_plain(head: &str) -> bool {
    matches!(head, "" | "v")
}

/// The versions that may stand behind a name that somebody typed, the likeliest first: for `16-alpine` that is
/// `16.9-alpine`, for `latest` it is `1.29.4`, and for `alpine` it is `1.29.4-alpine`. Only the content says which one
/// it is (C1 3.4.2). A name that is a whole version has none.
#[must_use]
pub fn behind<'a>(typed: &str, tags: &'a [String]) -> Vec<&'a str> {
    let own = version_of(typed);
    let rank = |tag: &'a str| {
        let (head, numbers, tail) = version_of(tag)?;
        let longer = own
            .as_ref()
            .is_some_and(|(own_head, own_numbers, own_tail)| {
                head == *own_head
                    && tail == *own_tail
                    && numbers.len() > own_numbers.len()
                    && numbers.starts_with(own_numbers)
            });
        // `alpine` and `stable-alpine` name a kind, and the versions of that kind end with it. A name with a number in
        // it, such as that of one build, is never a version of another kind.
        let of_kind = match tail.strip_prefix('-') {
            Some(kind) => kind == typed || typed.ends_with(tail),
            None => tail.is_empty() && own.is_none(),
        };
        let named = !own.as_ref().is_some_and(|(head, _, _)| is_plain(head))
            && is_plain(head)
            && numbers.len() > 1
            && of_kind;
        let numbers: Option<Vec<u64>> = numbers.iter().map(|n| n.parse().ok()).collect();
        (longer || named).then_some((longer, tail.len(), numbers?))
    };
    let mut all: Vec<_> = tags
        .iter()
        .filter_map(|tag| Some((rank(tag)?, tag.as_str())))
        .collect();
    all.sort_by(|a, b| b.cmp(a));
    all.into_iter().take(ASKED).map(|(_, tag)| tag).collect()
}

/// The line for an app that begins with a version, when somebody typed a name for it (C1 3.4.2). The numbers that they
/// typed stay. Of a whole version the first one stays, except when it is a year.
#[must_use]
pub fn line_for(typed: &str, tag: &str) -> Option<VersionLine> {
    let itself = VersionLine::parse(tag);
    let Some((head, numbers, tail)) = version_of(tag) else {
        return itself;
    };
    let year = numbers
        .first()
        .is_some_and(|first| first.len() == 4 && first.starts_with("20"));
    if numbers.len() == 1 {
        // `RELEASE.2026-12-03T21-11-05Z`: a day is no version of a year.
        let day = |piece: Option<&str>| piece.is_some_and(|p| p.len() == 2 && is_number(p));
        let mut after = pieces(tail);
        let date = after.next() == Some("-") && day(after.next());
        if !(year && date && after.next() == Some("-") && day(after.next())) {
            return itself;
        }
        let stars = pieces(tail).map(|piece| if is_number(piece) { "*" } else { piece });
        return VersionLine::parse(&format!("{head}*{}", stars.collect::<String>())).or(itself);
    }
    let own = version_of(typed).filter(|(own, _, _)| typed != tag && *own == head);
    let stay = own.map_or(usize::from(!year), |(_, own, _)| own.len());
    let numbers = numbers.iter().enumerate();
    let numbers: Vec<&str> = numbers
        .map(|(at, number)| if at < stay { *number } else { "*" })
        .collect();
    VersionLine::parse(&format!("{head}{}{tail}", numbers.join("."))).or(itself)
}

/// The versions of a line below one of them, the highest first.
#[must_use]
pub fn below<'a>(line: &VersionLine, version: &str, tags: &'a [String]) -> Vec<&'a str> {
    let mut lower: Vec<&str> = tags
        .iter()
        .map(String::as_str)
        .filter(|tag| line.compare(tag, version) == Some(Ordering::Less))
        .collect();
    lower.sort_by(|a, b| line.compare(b, a).unwrap_or(Ordering::Equal));
    lower
}

/// The line of the same form that a tag belongs to, with its own numbers in the places where the line has numbers, and
/// those numbers.
fn beside(line: &[&str], tag: &str) -> Option<(Vec<u64>, VersionLine)> {
    let tag: Vec<&str> = pieces(tag).collect();
    if tag.len() != line.len() {
        return None;
    }
    let (mut fixed, mut text) = (Vec::new(), String::new());
    for (own, piece) in line.iter().zip(tag) {
        if *own == "*" {
            is_number(piece).then_some(())?;
            text.push('*');
        } else if is_number(own) {
            fixed.push(is_number(piece).then(|| piece.parse().ok())??);
            text.push_str(piece);
        } else {
            (*own == piece).then_some(())?;
            text.push_str(piece);
        }
    }
    Some((fixed, VersionLine::parse(&text)?))
}

/// Writes down that a tag has this content now, if it was never seen with it. A clock that is not right writes nothing:
/// a first time that lies too far back would end the wait too early.
pub fn note(versions: &mut Versions, tag: &str, digest: [u8; 32], clock: Reading) {
    let known = &mut versions.seen.iter();
    if !clock.synchronised || known.any(|seen| seen.tag == tag && seen.digest == digest) {
        return;
    }
    versions.seen.push(Sighting {
        tag: tag.to_owned(),
        digest,
        first: clock.now,
    });
}

/// Puts what was seen in its order, and drops what is too much: the oldest of what the registry does not give any more
/// (C10 6.1).
pub fn tidy(versions: &mut Versions, stand: &Stand) {
    let given = |seen: &Sighting| stand.now.get(&seen.tag) == Some(&seen.digest);
    versions
        .seen
        .sort_by_key(|seen| (!given(seen), std::cmp::Reverse(seen.first)));
    versions.seen.truncate(MAX_SEEN);
    // No sign in a tag stands before the space, so this is the order of the lines.
    versions.seen.sort();
}

/// What a source says today, as far as it was asked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stand {
    /// The content of each version that was asked for.
    pub now: BTreeMap<String, [u8; 32]>,
    /// The versions that run and are no longer there.
    pub gone: BTreeSet<String>,
    /// For each line the one after it, and its highest version.
    pub next: BTreeMap<String, (VersionLine, String)>,
}

/// What an image says that it wants.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wishes {
    /// Its ports.
    pub ports: Vec<InnerPort>,
    /// Its folders for data.
    pub folders: Vec<String>,
}

/// All that a server knows about versions. The sources stand under their written form.
#[derive(Clone, Debug, Default)]
pub struct Market {
    /// What the sources say today.
    pub stands: BTreeMap<String, Stand>,
    /// What this server saw, and when first.
    pub seen: BTreeMap<String, Versions>,
    /// What images want, by their content. `None` when nobody could say it.
    pub wishes: BTreeMap<[u8; 32], Option<Wishes>>,
}

impl Market {
    fn first_seen(&self, source: &str, tag: &str, digest: &[u8; 32]) -> Option<u64> {
        let versions = self.seen.get(source)?;
        let seen = &mut versions.seen.iter();
        seen.find(|seen| seen.tag == tag && seen.digest == *digest)
            .map(|seen| seen.first)
    }
}

/// What there is for an app (C6 6). One line for each container in `ready`, `waiting` and `next`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Offer {
    /// A click takes these, all of them together.
    pub ready: Vec<Found>,
    /// The highest that is too young.
    pub waiting: Vec<Found>,
    /// They want a port or a folder that the app does not have.
    pub wants_more: Vec<Tagged>,
    /// The next lines.
    pub next: Vec<NextLine>,
    /// What runs, and is no longer in the registry.
    pub gone: Vec<Tagged>,
    /// Somebody has to say what these images want before the versions can be ready. Those that still wait are among
    /// them, so that they are ready in the moment when the wait is over.
    pub ask: Vec<(Source, [u8; 32])>,
}

/// A container that runs a version with a name.
struct Member<'a> {
    container: &'a str,
    source: &'a Source,
    key: String,
    tag: &'a str,
    digest: [u8; 32],
    /// `None`: it stays at what it runs.
    line: Option<&'a VersionLine>,
    /// What the approval gives it.
    has: Wishes,
}

fn members<'a>(app: &'a AppState, deploy: &'a Deploy, policy: &Policy) -> Vec<Member<'a>> {
    if app.form == 1 || app.removed.is_some() {
        return Vec::new();
    }
    let member = |runs: &'a sw_docs::v2::Running| {
        let mut containers = deploy.containers.iter();
        let container = containers.find(|c| c.name == runs.container && c.image == runs.source)?;
        let allowed = policy.registries.contains(&runs.source.registry);
        Some(Member {
            container: &container.name,
            source: &runs.source,
            key: runs.source.to_string(),
            tag: runs.tag.as_deref()?,
            digest: runs.digest,
            line: container.line.as_ref().filter(|_| allowed),
            has: Wishes {
                ports: container.ports.clone(),
                folders: container.mounts.iter().map(|m| m.path.clone()).collect(),
            },
        })
    };
    app.runs.iter().filter_map(member).collect()
}

/// Containers of one publisher that run one version move together: the same registry and the same first part of the
/// path. The official images of Docker Hub are not one publisher.
fn together(a: &Member<'_>, b: &Member<'_>) -> bool {
    let official = a.source.registry == "docker.io" && a.source.path.starts_with("library/");
    !official
        && a.source.registry == b.source.registry
        && a.source.path.split('/').next() == b.source.path.split('/').next()
        && a.tag == b.tag
}

/// How far a version is for one container.
enum Stage {
    /// It is what runs.
    Settled,
    /// This container cannot take it.
    Never,
    /// Too young.
    Young(Found),
    /// Old enough, and it wants more than there is.
    WantsMore,
    /// Old enough, and nobody knows yet what it wants.
    Unknown,
    Ready(Found),
}

struct View<'a> {
    app: &'a AppState,
    wait: u64,
    market: &'a Market,
    clock: Reading,
}

impl View<'_> {
    fn stage(&self, member: &Member<'_>, tag: &str) -> Stage {
        let stand = self.market.stands.get(&member.key);
        let given = stand.and_then(|stand| stand.now.get(tag)).copied();
        let same = tag == member.tag;
        let Some(line) = member.line else {
            return if same { Stage::Settled } else { Stage::Never };
        };
        // The registry has to give it today.
        let Some(digest) = given else {
            return Stage::Never;
        };
        if same && digest == member.digest {
            return Stage::Settled;
        }
        let higher = line.compare(tag, member.tag) == Some(Ordering::Greater);
        if !(higher || (same && line.holds(tag))) {
            return Stage::Never;
        }
        let version = Version {
            container: member.container.to_owned(),
            tag: tag.to_owned(),
            digest,
        };
        if self.app.not_again.contains(&version) {
            return Stage::Never;
        }
        let Some(seen) = self.market.first_seen(&member.key, tag, &digest) else {
            return Stage::Never;
        };
        let found = Found { version, seen };
        // A clock that is not right says nothing about how old something is.
        if !(self.clock.synchronised && is_old(seen, self.wait, self.clock.now)) {
            return Stage::Young(found);
        }
        let wishes = |digest: &[u8; 32]| self.market.wishes.get(digest);
        match (wishes(&digest), wishes(&member.digest)) {
            (Some(None), _) => Stage::Never,
            (Some(Some(new)), Some(old)) => {
                let nothing = Wishes::default();
                // When the registry has no word about what runs, the approval alone says what the app has.
                let old = old.as_ref().unwrap_or(&nothing);
                if wants_more(new, &[old, &member.has]) {
                    Stage::WantsMore
                } else {
                    Stage::Ready(found)
                }
            }
            _ => Stage::Unknown,
        }
    }

    /// The images about which somebody has to be asked before this version can be ready.
    fn unknown(&self, member: &Member<'_>, tag: &str) -> Vec<(Source, [u8; 32])> {
        let stand = self.market.stands.get(&member.key);
        let new = stand.and_then(|stand| stand.now.get(tag));
        new.into_iter()
            .chain([&member.digest])
            .filter(|digest| !self.market.wishes.contains_key(*digest))
            .map(|digest| (member.source.clone(), *digest))
            .collect()
    }
}

fn wants_more(new: &Wishes, has: &[&Wishes]) -> bool {
    let port = |p: &InnerPort| has.iter().any(|has| has.ports.contains(p));
    let folder = |f: &String| has.iter().any(|has| has.folders.contains(f));
    !(new.ports.iter().all(port) && new.folders.iter().all(folder))
}

/// What there is for an app now, by the rules of C2 3.8.
#[must_use]
pub fn offer(
    app: &AppState,
    deploy: &Deploy,
    policy: &Policy,
    market: &Market,
    clock: Reading,
) -> Offer {
    let mut offer = Offer::default();
    let mut left = members(app, deploy, policy);
    for member in &left {
        let (Some(stand), Some(line)) = (market.stands.get(&member.key), member.line) else {
            continue;
        };
        if stand.gone.contains(member.tag) {
            offer.gone.push(Tagged {
                container: member.container.to_owned(),
                tag: member.tag.to_owned(),
            });
        }
        if let Some((line, tag)) = stand.next.get(line.as_str()) {
            offer.next.push(NextLine {
                container: member.container.to_owned(),
                line: line.clone(),
                tag: tag.clone(),
            });
        }
    }
    let view = View {
        app,
        wait: wait(deploy),
        market,
        clock,
    };
    while let Some(first) = left.pop() {
        let (mut group, others) = left.into_iter().partition(|m| together(&first, m));
        left = others;
        Vec::push(&mut group, first);
        of_group(&view, &group, &mut offer);
    }
    let mut asked = BTreeSet::new();
    offer.ask.retain(|(_, digest)| asked.insert(*digest));
    offer.ready.sort_by(by_container);
    offer.waiting.sort_by(by_container);
    offer.next.sort_by(|a, b| a.container.cmp(&b.container));
    for tagged in [&mut offer.wants_more, &mut offer.gone] {
        tagged.sort_by_cached_key(|row| format!("{} {}", row.container, row.tag));
    }
    offer
}

fn by_container(a: &Found, b: &Found) -> Ordering {
    a.version.container.cmp(&b.version.container)
}

/// The highest version that every container of a group can take, with what stands above it.
fn of_group(view: &View<'_>, group: &[Member<'_>], offer: &mut Offer) {
    let Some(line) = group.iter().find_map(|member| member.line) else {
        return;
    };
    let mut tags: Vec<&str> = group
        .iter()
        .filter_map(|member| view.market.stands.get(&member.key))
        .flat_map(|stand| stand.now.keys().map(String::as_str))
        .filter(|tag| line.holds(tag))
        .collect();
    tags.sort_by(|a, b| line.compare(b, a).unwrap_or(Ordering::Equal));
    tags.dedup();
    // Of what waits and of what wants more, the highest for each container.
    let (mut waits, mut wants) = (BTreeSet::new(), BTreeSet::new());
    let (mut asked_young, mut asked_old) = (false, false);
    for tag in tags {
        let stages: Vec<Stage> = group.iter().map(|m| view.stage(m, tag)).collect();
        if stages.iter().any(|stage| matches!(stage, Stage::Never)) {
            continue;
        }
        let young = stages.iter().any(|stage| matches!(stage, Stage::Young(_)));
        let more = stages.iter().any(|stage| matches!(stage, Stage::WantsMore));
        let mut ready = Vec::new();
        let mut unknown = false;
        for (member, stage) in group.iter().zip(stages) {
            match stage {
                Stage::Settled | Stage::Never => {}
                // The others of the group wait for the youngest.
                Stage::Young(found) => {
                    if waits.insert(member.container) {
                        offer.waiting.push(found);
                    }
                }
                Stage::Ready(found) if young => {
                    if waits.insert(member.container) {
                        offer.waiting.push(found);
                    }
                }
                Stage::Ready(found) => ready.push(found),
                Stage::WantsMore => {
                    if wants.insert(member.container) {
                        offer.wants_more.push(Tagged {
                            container: member.container.to_owned(),
                            tag: tag.to_owned(),
                        });
                    }
                }
                Stage::Unknown => unknown = true,
            }
        }
        // One version at a time: often the highest is enough.
        let asked = if young {
            &mut asked_young
        } else {
            &mut asked_old
        };
        if (young || unknown) && !std::mem::replace(asked, true) {
            offer
                .ask
                .extend(group.iter().flat_map(|member| view.unknown(member, tag)));
        }
        if !(young || more || unknown || ready.is_empty()) {
            offer.ready.extend(ready);
            return;
        }
    }
}
