//! Looking for new versions (contracts C2 3.8 and C10 5.1).
//!
//! Asking a registry takes time, so a thread of its own does it, the looker. It changes no file. It gets from the
//! writer what to ask, asks the lookup one question after the other, and hands every answer back. The writer notes the
//! time by its own clock and keeps what was seen.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use sw_docs::v2::approval::Deploy;
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::lookup::{Ask, Found, Lookup, Miss, Outcome, Said, Sighting, Versions};
use sw_docs::v2::policy::Policy;
use sw_docs::v2::report::{RegistryTrouble, Trouble};
use sw_frame::OK_TYPE;
use sw_policy::Reading;
use sw_policy::v2::versions::{
    Market, Offer, Stand, Wanted, Wishes, candidates, has_next, lowest, next_line, note, offer,
    tidy, wanted,
};
use sw_text::Source;

use crate::layout::Layout;
use crate::plan::Approved;
use crate::store;
use crate::system::System;
use crate::writer::{Command, Reply, empty_call};

/// Between two looks (C10 5.1), in seconds.
const BETWEEN: u64 = 6 * 3600;

/// The first look comes between one minute and five after the start: the network has to be there, and not every server
/// asks in the same moment after a power cut.
const FIRST: std::ops::Range<u64> = 60..300;

/// When a registry does not say how long it wants to be left alone, or did not answer.
const REST: u64 = 3600;

/// The longest rest. A time beyond it comes from a clock that was set back.
const LONGEST_REST: u64 = 86_400;

/// A clock that is not right yet is looked at again after this.
const NO_CLOCK: u64 = 60;

/// How long one question may take. The lookup itself ends after 30 seconds, and systemd has to start it.
const ANSWER: Duration = Duration::from_secs(45);

/// How often the writer is asked which images are still unknown. Each time it names the next ones.
const ROUNDS: usize = 8;

/// Who answers the questions about registries.
pub trait Registry: Send + Sync + 'static {
    /// Asks one question, and waits this long for the answer.
    ///
    /// # Errors
    /// Why there is no answer.
    fn ask(&self, question: &Lookup, within: Duration) -> Result<Said, Miss>;
}

/// The door to `starwalk-node-lookup` (C10 5.1). Every question starts the program anew.
#[derive(Debug)]
pub struct Door {
    /// The socket.
    pub path: PathBuf,
    /// Where log lines go.
    pub log: fn(&str),
}

const fn miss(outcome: Outcome) -> Miss {
    Miss {
        outcome,
        retry: None,
    }
}

impl Registry for Door {
    fn ask(&self, question: &Lookup, within: Duration) -> Result<Said, Miss> {
        let bytes = question.to_bytes().map_err(|refusal| {
            (self.log)(&format!("{} cannot be asked: {refusal}", question.source));
            miss(Outcome::BadAnswer)
        })?;
        let frame = sw_frame::ask_lookup(&self.path, bytes, within).map_err(|error| {
            (self.log)(&format!("the lookup does not answer: {error}"));
            miss(Outcome::Unreachable)
        })?;
        let answer = frame.parts.first().filter(|_| frame.ftype == OK_TYPE);
        let found = answer.and_then(|answer| Found::parse(answer).ok());
        // An answer to another question is thrown away.
        match found.filter(|found| found.ask == question.ask.kind()) {
            Some(found) => found.result,
            None => {
                (self.log)("the lookup gave no answer that can be used");
                Err(miss(Outcome::BadAnswer))
            }
        }
    }
}

/// Leaves a registry alone when it said that there were too many questions, whoever asked them: the looker, or a person
/// who adds an app.
pub(crate) struct Patient {
    pub(crate) registry: Arc<dyn Registry>,
    pub(crate) system: Arc<dyn System>,
    /// Until when, by the name of the registry.
    pub(crate) limits: Mutex<BTreeMap<String, u64>>,
}

impl Registry for Patient {
    fn ask(&self, question: &Lookup, within: Duration) -> Result<Said, Miss> {
        let name = &question.source.registry;
        let now = self.system.now();
        let until = self.limits.lock().ok().and_then(|l| l.get(name).copied());
        // A longer rest comes from a clock that was set back.
        let left = until.map_or(0, |until| until.saturating_sub(now));
        if (1..=LONGEST_REST).contains(&left) {
            return Err(Miss {
                outcome: Outcome::RegistryLimit,
                retry: u32::try_from(left).ok(),
            });
        }
        let answer = self.registry.ask(question, within);
        if let (Err(miss), Ok(mut limits)) = (&answer, self.limits.lock())
            && miss.outcome == Outcome::RegistryLimit
        {
            let wait = miss.retry.map_or(REST, u64::from);
            limits.insert(name.clone(), now.saturating_add(wait));
        }
        answer
    }
}

/// One source, and what is wanted from it.
#[derive(Clone, Debug)]
pub struct Wish {
    /// As people approved it.
    source: Source,
    /// Where it is asked for: at the mirror, when the rules name one.
    from: Source,
    /// The containers that run something from it.
    wanted: Vec<Wanted>,
    /// What this server saw of it before.
    seen: Vec<Sighting>,
}

/// What a source said.
#[derive(Clone, Debug)]
pub struct Finding {
    source: Source,
    code: Outcome,
    stand: Stand,
    /// It said everything. Else this comes on top of what is known.
    whole: bool,
}

/// What the looker wants from the writer.
#[derive(Debug)]
pub enum Step {
    /// What there is to ask. `None` when nobody can look now.
    Begin(Sender<Option<Vec<Wish>>>),
    /// What a source said.
    Source(Box<Finding>),
    /// What images want, and the images that nobody has asked about.
    Images(
        Vec<([u8; 32], Option<Wishes>)>,
        Sender<Vec<(Source, [u8; 32])>>,
    ),
    /// The look is over. These registries give trouble.
    End(Vec<RegistryTrouble>),
}

/// The apps with the approvals that are in force, as the writer has them.
pub(crate) struct Here<'a> {
    pub(crate) layout: &'a Layout,
    pub(crate) apps: &'a BTreeMap<String, AppState>,
    pub(crate) approved: &'a BTreeMap<String, Approved>,
    pub(crate) policy: &'a Policy,
    pub(crate) clock: Reading,
    pub(crate) log: fn(&str),
}

impl Here<'_> {
    fn each(&self) -> impl Iterator<Item = (&AppState, &Deploy)> {
        let deploy = |(name, app)| Some((app, &self.approved.get(name)?.deploy));
        self.apps.iter().filter_map(deploy)
    }
}

/// All that this server knows about versions. The writer has it.
#[derive(Debug, Default)]
pub(crate) struct Known {
    market: Market,
    /// The end of the last look.
    pub(crate) looked: Option<u64>,
    /// The registries that give trouble.
    pub(crate) trouble: Vec<RegistryTrouble>,
}

impl Known {
    /// What there is for one app.
    pub(crate) fn offer(
        &self,
        app: &AppState,
        deploy: &Deploy,
        policy: &Policy,
        clock: Reading,
    ) -> Offer {
        offer(app, deploy, policy, &self.market, clock)
    }

    /// When this server first saw a content of a source, under any tag.
    pub(crate) fn first_seen(
        &self,
        layout: &Layout,
        source: &Source,
        digest: &[u8; 32],
        log: fn(&str),
    ) -> Option<u64> {
        let first = |versions: &Versions| {
            let same = versions.seen.iter().filter(|seen| seen.digest == *digest);
            same.map(|seen| seen.first).min()
        };
        match self.market.seen.get(&source.to_string()) {
            Some(versions) => first(versions),
            None => first(&store::read_versions(layout, source, log)?),
        }
    }

    /// What has to be asked, source by source.
    pub(crate) fn wishes(&mut self, here: &Here<'_>) -> Vec<Wish> {
        let mut sources: BTreeMap<String, Wish> = BTreeMap::new();
        for (app, deploy) in here.each() {
            for one in wanted(app, deploy, here.policy) {
                let wish = sources
                    .entry(one.source.to_string())
                    .or_insert_with(|| Wish {
                        source: one.source.clone(),
                        from: at_the_mirror(&one.source, here.policy),
                        wanted: Vec::new(),
                        seen: Vec::new(),
                    });
                wish.wanted.push(one);
            }
        }
        for (key, wish) in &mut sources {
            wish.seen.clone_from(&self.seen(key, wish, here).seen);
        }
        sources.into_values().collect()
    }

    fn seen(&mut self, key: &str, wish: &Wish, here: &Here<'_>) -> &mut Versions {
        self.market.seen.entry(key.to_owned()).or_insert_with(|| {
            let read = store::read_versions(here.layout, &wish.source, here.log);
            read.unwrap_or_else(|| nothing_seen(&wish.source))
        })
    }

    /// Takes what a source said, and writes down what was seen for the first time.
    pub(crate) fn take(&mut self, finding: Finding, here: &Here<'_>) {
        let key = finding.source.to_string();
        let stand = self.market.stands.entry(key.clone()).or_default();
        if finding.whole {
            *stand = finding.stand;
        } else {
            let new = finding.stand;
            stand.now.retain(|tag, _| !new.gone.contains(tag));
            stand.gone.retain(|tag| !new.now.contains_key(tag));
            stand.now.extend(new.now);
            stand.gone.extend(new.gone);
            stand.next.extend(new.next);
        }
        let versions = self
            .market
            .seen
            .entry(key)
            .or_insert_with(|| nothing_seen(&finding.source));
        for (tag, digest) in &stand.now {
            note(versions, tag, *digest, here.clock);
        }
        versions.looked = here.clock.now;
        versions.code = finding.code;
        tidy(versions, stand);
        // What is not on disk begins to wait anew after the next start. That is late, and never too early.
        if let Err(error) = store::save_versions(here.layout, versions) {
            (here.log)(&format!("cannot write down what was seen: {error}"));
        }
    }

    /// Takes what images want, and names the ones that nobody has asked about.
    pub(crate) fn images(
        &mut self,
        said: Vec<([u8; 32], Option<Wishes>)>,
        here: &Here<'_>,
    ) -> Vec<(Source, [u8; 32])> {
        self.market.wishes.extend(said);
        let mut ask = Vec::new();
        for (app, deploy) in here.each() {
            for one in self.offer(app, deploy, here.policy, here.clock).ask {
                if !ask.contains(&one) {
                    ask.push(one);
                }
            }
        }
        ask
    }

    /// The registry gave something else under these names than it had said. They are no versions until the next look, and
    /// what is there then begins to wait (C2 3.8).
    pub(crate) fn doubt<'a>(&mut self, tags: impl Iterator<Item = (&'a Source, &'a str)>) {
        for (source, tag) in tags {
            if let Some(stand) = self.market.stands.get_mut(&source.to_string()) {
                stand.now.remove(tag);
            }
        }
    }

    /// The end of a look.
    pub(crate) fn end(&mut self, trouble: Vec<RegistryTrouble>, here: &Here<'_>) {
        self.trouble = trouble;
        self.looked = Some(here.clock.now);
        // Only what still counts is kept.
        let used: BTreeSet<String> = here
            .each()
            .flat_map(|(app, deploy)| wanted(app, deploy, here.policy))
            .map(|one| one.source.to_string())
            .collect();
        self.market.stands.retain(|key, _| used.contains(key));
        self.market.seen.retain(|key, _| used.contains(key));
        let given = self.market.stands.values();
        let runs = here.apps.values().flat_map(|app| &app.runs);
        let images: BTreeSet<[u8; 32]> = given
            .flat_map(|stand| stand.now.values().copied())
            .chain(runs.map(|runs| runs.digest))
            .collect();
        self.market
            .wishes
            .retain(|digest, _| images.contains(digest));
    }
}

fn nothing_seen(source: &Source) -> Versions {
    Versions {
        source: source.clone(),
        looked: 0,
        code: Outcome::Ok,
        seen: Vec::new(),
    }
}

/// Where images of a source come from (C3 3.1).
pub(crate) fn at_the_mirror(source: &Source, policy: &Policy) -> Source {
    let mut mirrors = policy.mirrors.iter();
    let Some(mirror) = mirrors.find(|mirror| mirror.registry == source.registry) else {
        return source.clone();
    };
    match mirror.from.split_once('/') {
        Some((registry, folder)) => Source {
            registry: registry.to_owned(),
            path: format!("{folder}/{}", source.path),
        },
        None => Source {
            registry: mirror.from.clone(),
            path: source.path.clone(),
        },
    }
}

/// A registry that is left alone for a while.
#[derive(Clone, Copy, Debug)]
struct Rest {
    until: u64,
    trouble: Trouble,
}

impl Rest {
    fn is_over(&self, now: u64) -> bool {
        now >= self.until || self.until - now > LONGEST_REST
    }
}

/// Which registries a look asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    /// All but those that asked for a rest.
    All,
    /// Those whose rest is over.
    Rested,
}

/// The thread that asks.
pub(crate) struct Looker {
    pub(crate) registry: Arc<dyn Registry>,
    pub(crate) system: Arc<dyn System>,
    pub(crate) commands: SyncSender<Command>,
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) log: fn(&str),
}

impl Looker {
    /// Starts it. Nobody waits for its end: a question to a registry may take longer than a server has to stop, and it
    /// has nothing that could be left half done.
    pub(crate) fn start(self, asked: Receiver<Reply>) -> io::Result<()> {
        let mut turn = Turn {
            next: self.system.now().saturating_add(at_random(FIRST)),
            first: true,
            looker: self,
            rests: BTreeMap::new(),
            trouble: BTreeMap::new(),
        };
        thread::Builder::new()
            .name("starwalk-looker".to_owned())
            .spawn(move || turn.run(&asked))
            .map(drop)
    }
}

/// A number that differs from server to server.
fn at_random(range: std::ops::Range<u64>) -> u64 {
    let any = RandomState::new().build_hasher().finish();
    range.start + any % (range.end - range.start).max(1)
}

struct Turn {
    looker: Looker,
    /// When it looks by itself.
    next: u64,
    /// It has not looked yet.
    first: bool,
    rests: BTreeMap<String, Rest>,
    trouble: BTreeMap<String, Trouble>,
}

/// The helper stops.
struct Stopped;

impl Turn {
    fn run(&mut self, asked: &Receiver<Reply>) {
        while !self.stops() {
            let mut replies = match asked.recv_timeout(Duration::from_millis(100)) {
                Ok(reply) => vec![reply],
                Err(RecvTimeoutError::Timeout) => Vec::new(),
                Err(RecvTimeoutError::Disconnected) => return,
            };
            replies.extend(asked.try_iter());
            let Some(which) = self.due(!replies.is_empty()) else {
                continue;
            };
            let Ok(looked) = self.look(which) else {
                return;
            };
            if which == Which::All {
                self.plan_next(looked);
            }
            for reply in replies {
                let _ = reply.send(if looked {
                    Ok(vec![empty_call()])
                } else {
                    Err("clock")
                });
            }
        }
    }

    fn stops(&self) -> bool {
        self.looker.stop.load(Ordering::SeqCst)
    }

    /// Whether to look now, and at what.
    fn due(&mut self, asked: bool) -> Option<Which> {
        let now = self.looker.system.now();
        // A clock that was set back must not hold a look off for longer than usual.
        self.next = self.next.min(now.saturating_add(BETWEEN));
        if asked || now >= self.next {
            return Some(Which::All);
        }
        let over = self.rests.values().any(|rest| rest.is_over(now));
        over.then_some(Which::Rested)
    }

    /// Every 6 hours, and the second time after a part of them, so that servers which start together do not go on
    /// asking together.
    fn plan_next(&mut self, looked: bool) {
        let wait = match (looked, self.first) {
            (false, _) => NO_CLOCK,
            (true, true) => at_random(BETWEEN / 2..BETWEEN),
            (true, false) => BETWEEN,
        };
        self.first &= !looked;
        self.next = self.looker.system.now().saturating_add(wait);
    }

    fn send(&self, step: Step) -> Result<(), Stopped> {
        if self.stops() {
            return Err(Stopped);
        }
        let command = Command::Look(step);
        self.looker.commands.send(command).map_err(|_| Stopped)
    }

    /// One look. `false` when nobody can look now.
    fn look(&mut self, which: Which) -> Result<bool, Stopped> {
        let (reply, answer) = channel();
        self.send(Step::Begin(reply))?;
        let Some(wishes) = answer.recv().map_err(|_| Stopped)? else {
            return Ok(false);
        };
        let now = self.looker.system.now();
        let named: BTreeSet<&str> = wishes.iter().map(|w| w.from.registry.as_str()).collect();
        self.rests.retain(|name, _| named.contains(name.as_str()));
        self.trouble.retain(|name, _| named.contains(name.as_str()));
        let asks = |name: &str| match (which, self.rests.get(name)) {
            (_, Some(rest)) if rest.is_over(now) => true,
            // Somebody who asks for a look wants to know whether it answers again. A limit is a limit.
            (Which::All, Some(rest)) => rest.trouble != Trouble::Limit,
            (Which::All, None) => true,
            (Which::Rested, _) => false,
        };
        let open: BTreeSet<String> = named
            .into_iter()
            .filter(|name| asks(name))
            .map(str::to_owned)
            .collect();
        self.rests.retain(|name, _| !open.contains(name));
        self.trouble.retain(|name, _| !open.contains(name));
        for wish in &wishes {
            if self.may_ask(&open, wish) {
                let finding = self.source(wish)?;
                self.send(Step::Source(Box::new(finding)))?;
            }
        }
        self.images(&open, &wishes)?;
        let trouble = self.trouble.iter().map(|(registry, trouble)| {
            let (registry, trouble) = (registry.clone(), *trouble);
            RegistryTrouble { registry, trouble }
        });
        self.send(Step::End(trouble.collect()))?;
        Ok(true)
    }

    fn may_ask(&self, open: &BTreeSet<String>, wish: &Wish) -> bool {
        let registry = &wish.from.registry;
        open.contains(registry) && !self.rests.contains_key(registry)
    }

    /// Asks one question, and remembers when a registry gives trouble.
    fn ask(&mut self, from: &Source, ask: Ask) -> Result<Result<Said, Outcome>, Stopped> {
        if self.stops() {
            return Err(Stopped);
        }
        let kind = ask.kind();
        let question = Lookup {
            ask,
            source: from.clone(),
            // Nothing in the rules says yet that a registry has a private address, and nobody guesses it.
            private: false,
        };
        let miss = match self.looker.registry.ask(&question, ANSWER) {
            Ok(said) if said.kind() == kind => return Ok(Ok(said)),
            Ok(_) => miss(Outcome::BadAnswer),
            Err(miss) => miss,
        };
        let name = &from.registry;
        let trouble = match miss.outcome {
            Outcome::RegistryLimit => Trouble::Limit,
            Outcome::Unreachable | Outcome::BadAnswer => Trouble::Timeout,
            // What is not there is trouble only when it runs here, and a list that is too long is none of the
            // registry's.
            Outcome::NotFound | Outcome::TooLarge | Outcome::Ok => return Ok(Err(miss.outcome)),
        };
        if miss.outcome != Outcome::BadAnswer {
            let wait = miss.retry.map_or(REST, u64::from);
            let until = self.looker.system.now().saturating_add(wait);
            self.rests.insert(name.clone(), Rest { until, trouble });
        }
        self.trouble.insert(name.clone(), trouble);
        Ok(Err(miss.outcome))
    }

    /// Asks a source which versions there are, and which content the highest ones have.
    fn source(&mut self, wish: &Wish) -> Result<Finding, Stopped> {
        let mut finding = Finding {
            source: wish.source.clone(),
            code: Outcome::Ok,
            stand: Stand::default(),
            whole: true,
        };
        let mut tags = Vec::new();
        if wish.wanted.iter().any(|one| has_next(&one.line)) {
            let running = wish.wanted.iter().map(|one| one.tag.as_str());
            let running = lowest(running).map(str::to_owned);
            match self.ask(&wish.from, Ask::Tags(running))? {
                Ok(Said::Tags { tags: all, .. }) => tags = all,
                Ok(_) => {}
                Err(code) => {
                    finding.code = code;
                    finding.whole = false;
                    (self.looker.log)(&format!("no versions of {}: {}", wish.from, code.as_str()));
                }
            }
        }
        for one in &wish.wanted {
            if let Some(next) = next_line(&one.line, &tags) {
                let line = one.line.as_str().to_owned();
                finding.stand.next.insert(line, next);
            }
        }
        let now = self.looker.system.now();
        let mut asked = BTreeSet::new();
        for one in &wish.wanted {
            for tag in candidates(one, &tags, &wish.seen, now) {
                if self.rests.contains_key(&wish.from.registry) {
                    finding.whole = false;
                    return Ok(finding);
                }
                if !asked.insert(tag) {
                    continue;
                }
                match self.ask(&wish.from, Ask::Digest(tag.to_owned()))? {
                    Ok(Said::Digest(digest)) => {
                        finding.stand.now.insert(tag.to_owned(), digest);
                    }
                    Err(Outcome::NotFound) if one.tag == tag => {
                        finding.stand.gone.insert(tag.to_owned());
                    }
                    Err(Outcome::NotFound) => {}
                    Ok(_) => finding.whole = false,
                    Err(code) => {
                        finding.code = code;
                        finding.whole = false;
                    }
                }
            }
        }
        if finding.code == Outcome::NotFound && finding.stand.now.is_empty() {
            // Neither a list nor a version: it is gone, or it does not show itself any more.
            finding.whole = true;
            let name = wish.from.registry.clone();
            self.trouble.entry(name).or_insert(Trouble::Gone);
        }
        Ok(finding)
    }

    /// Asks what the images want that could be taken next.
    fn images(&mut self, open: &BTreeSet<String>, wishes: &[Wish]) -> Result<(), Stopped> {
        let mut said = Vec::new();
        let mut asked = BTreeSet::new();
        for _ in 0..ROUNDS {
            let (reply, answer) = channel();
            self.send(Step::Images(std::mem::take(&mut said), reply))?;
            let unknown = answer.recv().map_err(|_| Stopped)?;
            for (source, digest) in unknown {
                let Some(wish) = wishes.iter().find(|wish| wish.source == source) else {
                    continue;
                };
                if !self.may_ask(open, wish) || !asked.insert(digest) {
                    continue;
                }
                match self.ask(&wish.from, Ask::About(digest))? {
                    Ok(Said::About(about)) => {
                        let (ports, folders) = (about.ports, about.folders);
                        said.push((digest, Some(Wishes { ports, folders })));
                    }
                    // It will not say it the next time either.
                    Err(Outcome::NotFound | Outcome::TooLarge) => said.push((digest, None)),
                    Ok(_) | Err(_) => {}
                }
            }
            if said.is_empty() {
                return Ok(());
            }
        }
        let (reply, _) = channel();
        self.send(Step::Images(said, reply))
    }
}
