//! The talk with a registry (C10 5.1): which content a tag has, which tags there are, and what an image says about
//! itself. The registry is hostile. What it says is taken word by word, and nothing of it goes on that is not a digest,
//! a tag, a port, a folder, a date, a size, a user, a yes or a no, or the address of its source code.

use std::collections::BTreeSet;

use sw_docs::v2::lookup::{
    About, Ask, Found, Kind, Lookup, MAX_RETRY, MAX_TAGS, MAX_WISHES, Miss, Outcome, Said,
};
use sw_text::{InnerPort, Refusal, Scalar, Value};

use crate::json::{self, Json, Wrong};
use crate::web::{Reply, Request, Trouble, Url, Web};

/// The most pages of tags that are asked for (C10 5.1).
pub const MAX_PAGES: usize = 20;

/// How many tags one page should have.
const PAGE: usize = 1000;

/// How often a reply may lead somewhere else before the answer comes.
const MAX_STEPS: usize = 5;

/// A megabyte, as everywhere on a server.
const MB: u64 = 1024 * 1024;

/// The longest word that lets us in.
const MAX_TOKEN: usize = 16_384;

/// The documents that say what an image is made of, one for all kinds of computer or one for one of them.
const MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, \
application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.oci.image.manifest.v1+json, \
application/vnd.docker.distribution.manifest.v2+json";

const JSON: &str = "application/json";

/// The name of this kind of computer in a registry.
#[must_use]
pub const fn this_computer() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    }
}

const fn miss(outcome: Outcome) -> Miss {
    Miss {
        outcome,
        retry: None,
    }
}

const BAD: Miss = miss(Outcome::BadAnswer);

impl From<Trouble> for Miss {
    fn from(trouble: Trouble) -> Miss {
        miss(match trouble {
            Trouble::Unreachable => Outcome::Unreachable,
            Trouble::TooLarge => Outcome::TooLarge,
            Trouble::BadAnswer => Outcome::BadAnswer,
        })
    }
}

impl From<Wrong> for Miss {
    fn from(_: Wrong) -> Miss {
        BAD
    }
}

/// The host that answers for a registry, as [`Url::host`] writes it. Docker Hub has another name for it.
#[must_use]
pub fn host_of(registry: &str) -> &str {
    match registry.strip_suffix(":443").unwrap_or(registry) {
        "docker.io" => "registry-1.docker.io",
        other => other,
    }
}

/// Asks the question and gives the answer, for a computer of the kind `computer`.
pub fn answer(question: &Lookup, computer: &str, web: &mut impl Web) -> Found {
    let ask = question.ask.kind();
    let mut talk = Talk {
        web,
        host: host_of(&question.source.registry).to_owned(),
        path: question.source.path.clone(),
        token: None,
    };
    let found = Found {
        ask,
        result: match &question.ask {
            Ask::Digest(tag) => talk.digest(tag),
            Ask::Tags(running) => talk.tags(running.as_deref()),
            Ask::About(digest) => talk.about(digest, computer),
        },
    };
    // What cannot be written down is what we do not hand on.
    match found.to_bytes() {
        Ok(_) => found,
        Err(why) => refused(ask, why),
    }
}

/// The answer when there is something wrong with what the registry said.
fn refused(ask: Kind, why: Refusal) -> Found {
    let outcome = match why {
        Refusal::TooLarge => Outcome::TooLarge,
        _ => Outcome::BadAnswer,
    };
    Found {
        ask,
        result: Err(miss(outcome)),
    }
}

struct Talk<'a, W> {
    web: &'a mut W,
    /// The registry.
    host: String,
    /// The image in it.
    path: String,
    /// What it gave us to come in with.
    token: Option<String>,
}

/// What a reply without content means.
fn no_content(reply: &Reply) -> Miss {
    match reply.status {
        // A registry says 401 or 403 also for an image that it does not have.
        401 | 403 | 404 => miss(Outcome::NotFound),
        429 => Miss {
            outcome: Outcome::RegistryLimit,
            // A date is allowed there too. It is not read.
            retry: reply
                .retry
                .as_deref()
                .filter(|r| (1..=9).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|r| r.parse().ok())
                .map(|r: u32| r.clamp(1, MAX_RETRY)),
        },
        408 | 500..=599 => miss(Outcome::Unreachable),
        _ => BAD,
    }
}

impl<W: Web> Talk<'_, W> {
    /// Sends a request and goes where the replies lead. The word that lets us in goes to the registry and nowhere else.
    fn follow(&mut self, head: bool, url: &Url, accept: &str) -> Result<Reply, Miss> {
        let mut url = url.clone();
        for _ in 0..=MAX_STEPS {
            let own = url.host() == self.host;
            let reply = self.web.send(&Request {
                head,
                url: &url,
                accept,
                token: self.token.as_deref().filter(|_| own),
            })?;
            if !matches!(reply.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(reply);
            }
            let to = reply.location.as_deref().ok_or(BAD)?;
            url = url.join(to).ok_or(BAD)?;
        }
        Err(BAD)
    }

    /// Asks the registry for something of the image. When it wants us to sign in first, that is done once, without a
    /// name or a password.
    fn get(&mut self, head: bool, what: &str, accept: &str) -> Result<Reply, Miss> {
        let url = Url::new(&self.host, &format!("/v2/{}/{what}", self.path)).ok_or(BAD)?;
        let mut reply = self.follow(head, &url, accept)?;
        if reply.status == 401 && self.token.is_none() {
            self.token = Some(self.sign_in(&reply.challenges)?);
            reply = self.follow(head, &url, accept)?;
        }
        Ok(reply)
    }

    /// As [`Talk::get`], when nothing but the content will do.
    fn content(&mut self, what: &str, accept: &str) -> Result<Reply, Miss> {
        let reply = self.get(false, what, accept)?;
        if reply.status == 200 {
            Ok(reply)
        } else {
            Err(no_content(&reply))
        }
    }

    /// Fetches the word that the registry gives to everybody.
    fn sign_in(&mut self, challenges: &[String]) -> Result<String, Miss> {
        // One that wants a name and a password shows nothing to us.
        let challenge = challenges
            .iter()
            .find_map(|c| bearer(c))
            .ok_or(miss(Outcome::NotFound))?;
        let here = Url::new(&self.host, "/").ok_or(BAD)?;
        let to = here.join(&challenge.realm).ok_or(BAD)?;
        let mut path = to.path().to_owned();
        path.push(if path.contains('?') { '&' } else { '?' });
        if let Some(service) = &challenge.service {
            path.push_str(&format!("service={}&", percent(service)));
        }
        let usual = format!("repository:{}:pull", self.path);
        let scope = challenge.scope.as_deref().unwrap_or(&usual);
        path.push_str(&format!("scope={}", percent(scope)));
        let url = Url::new(to.host(), &path).ok_or(BAD)?;
        let reply = self.follow(false, &url, JSON)?;
        if reply.status != 200 {
            return Err(no_content(&reply));
        }
        Ok(token_in(&reply.body)?)
    }

    fn digest(&mut self, tag: &str) -> Result<Said, Miss> {
        let what = format!("manifests/{tag}");
        // Docker Hub counts a question for the whole document, and not one for its head.
        let reply = self.get(true, &what, MANIFESTS)?;
        match reply.status {
            200 => {}
            // One that does not know this kind of question.
            405 => return self.digest_of_the_whole(&what),
            _ => return Err(no_content(&reply)),
        }
        match reply.digest {
            Some(digest) => Ok(Said::Digest(digest_in(&digest).ok_or(BAD)?)),
            None => self.digest_of_the_whole(&what),
        }
    }

    fn digest_of_the_whole(&mut self, what: &str) -> Result<Said, Miss> {
        let reply = self.content(what, MANIFESTS)?;
        sw_sig::sha256(&reply.body)
            .map(Said::Digest)
            .map_err(|_| BAD)
    }

    /// Which tags there are. `running` is the version that runs today.
    fn tags(&mut self, running: Option<&str>) -> Result<Said, Miss> {
        let mut page = self.page(&format!("tags/list?n={PAGE}"))?;
        let mut asked = 1;
        if let Some(tag) = running
            && page.next.is_some()
            && !by_name(&page.names)
        {
            // This registry lists what was made first. Newer versions stand behind the one that runs.
            asked += 1;
            match self.page(&format!("tags/list?n={PAGE}&last={tag}")) {
                Ok(later) if !later.names.is_empty() => page = later,
                Ok(_) => {}
                Err(why) if matches!(why.outcome, Outcome::NotFound | Outcome::BadAnswer) => {}
                Err(why) => return Err(why),
            }
        }
        let mut tags = BTreeSet::new();
        let mut left_out = 0u32;
        loop {
            for name in page.names {
                if Scalar::Tag.parse(&name).is_ok() {
                    tags.insert(name);
                } else {
                    left_out = left_out.saturating_add(1);
                }
            }
            let Some(next) = page.next else { break };
            if tags.len() > MAX_TAGS || asked >= MAX_PAGES {
                return Err(miss(Outcome::TooLarge));
            }
            page = self.page(&next)?;
            asked += 1;
        }
        if tags.len() > MAX_TAGS {
            return Err(miss(Outcome::TooLarge));
        }
        Ok(Said::Tags {
            left_out,
            tags: tags.into_iter().collect(),
        })
    }

    /// One page of the tags.
    fn page(&mut self, what: &str) -> Result<Page, Miss> {
        let reply = self.content(what, JSON)?;
        Ok(Page {
            names: names_in(&reply.body)?,
            next: self.next_page(reply.link.as_deref())?,
        })
    }

    /// The next page of the tags, from `<address>; rel="next"`. It is a page of this very list or none. Only the path
    /// counts: a registry behind another server often gives a wrong host there, and we ask ours in any case.
    fn next_page(&self, link: Option<&str>) -> Result<Option<String>, Miss> {
        let Some(link) = link.map(str::trim).filter(|l| !l.is_empty()) else {
            return Ok(None);
        };
        let (to, rest) = link
            .strip_prefix('<')
            .and_then(|l| l.split_once('>'))
            .ok_or(BAD)?;
        if !rest.to_ascii_lowercase().contains("next") {
            return Ok(None);
        }
        let path = match to.split_once("://") {
            Some((_, rest)) => {
                rest.split_at_checked(rest.find('/').ok_or(BAD)?)
                    .ok_or(BAD)?
                    .1
            }
            None => to,
        };
        path.strip_prefix(&format!("/v2/{}/", self.path))
            .filter(|what| what.starts_with("tags/list?"))
            .map(|what| Some(what.to_owned()))
            .ok_or(BAD)
    }

    /// Fetches something that is named by its content, and checks that it is that content.
    fn exactly(&mut self, kind: &str, digest: &[u8; 32], accept: &str) -> Result<Vec<u8>, Miss> {
        let what = format!("{kind}/{}", Value::Digest(*digest));
        let body = self.content(&what, accept)?.body;
        if sw_sig::sha256(&body).ok().as_ref() == Some(digest) {
            Ok(body)
        } else {
            Err(BAD)
        }
    }

    fn about(&mut self, digest: &[u8; 32], computer: &str) -> Result<Said, Miss> {
        let mut manifest = manifest_in(&self.exactly("manifests", digest, MANIFESTS)?, computer)?;
        if let Manifest::Many(one) = manifest {
            // The image is not there for this kind of computer.
            let one = one.ok_or(miss(Outcome::NotFound))?;
            manifest = manifest_in(&self.exactly("manifests", &one, MANIFESTS)?, computer)?;
        }
        let Manifest::One(config, bytes) = manifest else {
            return Err(BAD);
        };
        let mut about = about_in(&self.exactly("blobs", &config, "*/*")?)?;
        if about.ports.len() > MAX_WISHES || about.folders.len() > MAX_WISHES {
            return Err(miss(Outcome::TooLarge));
        }
        about.size_mb = bytes.and_then(|bytes| u32::try_from(bytes.div_ceil(MB)).ok());
        Ok(Said::About(Box::new(about)))
    }
}

/// One page of the tags, as the registry gave them.
struct Page {
    names: Vec<String>,
    /// What to ask for the page after it.
    next: Option<String>,
}

/// Whether these names stand in the order of their letters. Some registries put small and capital letters together.
fn by_name(names: &[String]) -> bool {
    names.is_sorted() || names.is_sorted_by_key(|name| name.to_ascii_lowercase())
}

/// What a registry wants before it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Challenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

/// Reads `Bearer realm="…",service="…",scope="…"`. `None` for another way to sign in.
fn bearer(text: &str) -> Option<Challenge> {
    let (scheme, mut rest) = text.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let (mut realm, mut service, mut scope) = (None, None, None);
    loop {
        let (key, after) = rest.trim_start().split_once('=')?;
        let (value, left) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"')?,
            None => after.split_at_checked(after.find(',').unwrap_or(after.len()))?,
        };
        let slot = match key.to_ascii_lowercase().as_str() {
            "realm" => Some(&mut realm),
            "service" => Some(&mut service),
            "scope" => Some(&mut scope),
            _ => None,
        };
        if let Some(slot) = slot {
            *slot = Some(value.to_owned());
        }
        match left.trim_start().strip_prefix(',') {
            Some(more) => rest = more,
            None => break,
        }
    }
    Some(Challenge {
        realm: realm?,
        service,
        scope,
    })
}

/// A text as a part of a query.
fn percent(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn digest_in(text: &str) -> Option<[u8; 32]> {
    Scalar::Digest.parse(text).ok()?.as_digest().copied()
}

/// Puts a value in its place, unless there is one already: a key that stands twice has no meaning that everybody shares.
fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Wrong> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(Wrong),
    }
}

/// The word that lets us in: `token`, or `access_token` in its place.
fn token_in(body: &[u8]) -> Result<String, Wrong> {
    let (mut token, mut other) = (None, None);
    json::read(body, |json| {
        json.object(|key, json| match key {
            "token" => once(&mut token, json.string()?),
            "access_token" => once(&mut other, json.string()?),
            _ => json.skip(),
        })
    })?;
    token
        .filter(|t| !t.is_empty())
        .or(other)
        .filter(|t| (1..=MAX_TOKEN).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(Wrong)
}

/// The names in a list of tags. A list without any can be `null`.
fn names_in(body: &[u8]) -> Result<Vec<String>, Wrong> {
    let mut names = None;
    json::read(body, |json| {
        json.object(|key, json| {
            if key != "tags" {
                return json.skip();
            }
            let mut all = Vec::new();
            if !json.null() {
                json.array(|json| {
                    all.push(json.string()?);
                    Ok(())
                })?;
            }
            once(&mut names, all)
        })
    })?;
    names.ok_or(Wrong)
}

/// What an image is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Manifest {
    /// It is one image. This is what it says about itself, and how many bytes there are to fetch.
    One([u8; 32], Option<u64>),
    /// It is one for each kind of computer, and this is ours.
    Many(Option<[u8; 32]>),
}

/// One line of the list for the kinds of computer: the content, when it is for ours.
fn entry(json: &mut Json<'_>, computer: &str) -> Result<Option<[u8; 32]>, Wrong> {
    let (mut digest, mut system, mut kind) = (None, None, None);
    json.object(|key, json| match key {
        "digest" => once(&mut digest, json.string()?),
        "platform" => json.object(|key, json| match key {
            "os" => once(&mut system, json.string()?),
            "architecture" => once(&mut kind, json.string()?),
            _ => json.skip(),
        }),
        _ => json.skip(),
    })?;
    if system.as_deref() == Some("linux") && kind.as_deref() == Some(computer) {
        digest_in(&digest.ok_or(Wrong)?).map(Some).ok_or(Wrong)
    } else {
        Ok(None)
    }
}

/// A part of an image: its content and its size.
fn part(json: &mut Json<'_>) -> Result<(Option<String>, Option<u64>), Wrong> {
    let (mut digest, mut size) = (None, None);
    json.object(|key, json| match key {
        "digest" => once(&mut digest, json.string()?),
        "size" => once(&mut size, json.whole_if()?),
        _ => json.skip(),
    })?;
    Ok((digest, size.flatten()))
}

fn manifest_in(body: &[u8], computer: &str) -> Result<Manifest, Wrong> {
    let (mut one, mut many, mut layers) = (None, None, None);
    json::read(body, |json| {
        json.object(|key, json| match key {
            "config" => {
                let (digest, size) = part(json)?;
                once(&mut one, (digest.ok_or(Wrong)?, size))
            }
            "layers" => {
                // One layer without a size, and nobody knows the sum.
                let mut sum = Some(0u64);
                json.array(|json| {
                    let (_, size) = part(json)?;
                    sum = sum.zip(size).and_then(|(sum, size)| sum.checked_add(size));
                    Ok(())
                })?;
                once(&mut layers, sum)
            }
            "manifests" => {
                let mut ours = None;
                json.array(|json| {
                    let entry = entry(json, computer)?;
                    // The first one that fits, as the container tools take it.
                    ours = ours.or(entry);
                    Ok(())
                })?;
                once(&mut many, ours)
            }
            _ => json.skip(),
        })
    })?;
    match (one, many) {
        (Some((config, size)), None) => {
            let all = size.zip(layers.flatten());
            let all = all.and_then(|(size, layers)| layers.checked_add(size));
            Ok(Manifest::One(digest_in(&config).ok_or(Wrong)?, all))
        }
        (None, Some(ours)) => Ok(Manifest::Many(ours)),
        _ => Err(Wrong),
    }
}

/// The keys of an object whose values say nothing. It can be `null`.
fn keys(json: &mut Json<'_>) -> Result<Vec<String>, Wrong> {
    let mut all = Vec::new();
    if !json.null() {
        json.object(|key, json| {
            all.push(key.to_owned());
            json.skip()
        })?;
    }
    Ok(all)
}

/// The label that names the source code. No other one is read.
const SOURCE_CODE: &str = "org.opencontainers.image.source";

/// No image is older than Docker. An earlier date is one that a build tool put there so as to say none.
const FIRST_IMAGES: u64 = 1_356_998_400;

/// What an image declares, as it stands there. What has another form than it should counts as not said.
#[derive(Default)]
struct Declared {
    ports: Option<Vec<String>>,
    folders: Option<Vec<String>>,
    user: Option<Option<String>>,
    health: Option<bool>,
    link: Option<Option<String>>,
}

impl Declared {
    fn take(&mut self, key: &str, json: &mut Json<'_>) -> Result<(), Wrong> {
        match key {
            "ExposedPorts" => once(&mut self.ports, keys(json)?),
            "Volumes" => once(&mut self.folders, keys(json)?),
            "User" => once(&mut self.user, json.string_if()?),
            "Healthcheck" => once(&mut self.health, check_in(json)?),
            "Labels" if json.is_object() => json.object(|key, json| match key {
                SOURCE_CODE => once(&mut self.link, json.string_if()?),
                _ => json.skip(),
            }),
            _ => json.skip(),
        }
    }
}

/// Whether there is a check: `{"Test":["CMD", …]}`. `NONE` says that there is none, whatever the image below it has.
fn check_in(json: &mut Json<'_>) -> Result<bool, Wrong> {
    if !json.is_object() {
        return json.skip().map(|()| false);
    }
    let mut test = None;
    json.object(|key, json| {
        if key != "Test" || !json.is_array() {
            return json.skip();
        }
        let mut first = None;
        json.array(|json| {
            let word = json.string_if()?;
            first.get_or_insert(word);
            Ok(())
        })?;
        once(&mut test, first.flatten())
    })?;
    Ok(test.flatten().is_some_and(|word| word != "NONE"))
}

/// What an image says about itself. How large it is stands elsewhere.
fn about_in(body: &[u8]) -> Result<About, Wrong> {
    let (mut declared, mut config, mut created) = (Declared::default(), None, None);
    json::read(body, |json| {
        json.object(|key, json| match key {
            "created" => once(&mut created, json.string_if()?),
            "config" => {
                once(&mut config, ())?;
                if json.null() {
                    return Ok(());
                }
                json.object(|key, json| declared.take(key, json))
            }
            _ => json.skip(),
        })
    })?;
    let mut wanted = BTreeSet::new();
    for text in declared.ports.unwrap_or_default() {
        // One more than an answer holds is enough to know that they are too many.
        wanted.extend(ports_in(&text).ok_or(Wrong)?.take(MAX_WISHES + 1));
        if wanted.len() > MAX_WISHES {
            break;
        }
    }
    let folders = declared.folders.unwrap_or_default().into_iter();
    // `/data/` and `/data` are the same folder.
    let folders: BTreeSet<String> = folders
        .map(|f| f.strip_suffix('/').map(str::to_owned).unwrap_or(f))
        .collect();
    let fits = |kind: Scalar, text: &String| kind.parse(text).is_ok();
    Ok(About {
        ports: wanted.into_iter().collect(),
        folders: folders.into_iter().collect(),
        made: created.flatten().and_then(|text| moment(&text)),
        size_mb: None,
        user: declared.user.flatten().filter(|u| fits(Scalar::Who, u)),
        health: declared.health.unwrap_or(false),
        link: declared.link.flatten().filter(|l| fits(Scalar::Link, l)),
    })
}

/// A date with its time, as `2026-12-03T21:11:05.123Z` or with an offset such as `+02:00` (RFC 3339), in seconds since
/// 1970.
fn moment(text: &str) -> Option<u64> {
    let number = |from: usize, to: usize| -> Option<i64> {
        let digits = text.get(from..to)?;
        let good = digits.bytes().all(|b| b.is_ascii_digit());
        good.then(|| digits.parse().ok())?
    };
    let sign = |at: usize, signs: &str| {
        let sign = text.get(at..at + 1);
        sign.is_some_and(|sign| signs.contains(sign))
    };
    let signs = sign(4, "-") && sign(7, "-") && sign(10, "Tt") && sign(13, ":") && sign(16, ":");
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let in_range = (1..=12).contains(&month)
        && (1..=days_of(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second <= 60;
    let mut rest = text.get(19..)?;
    if let Some(part) = rest.strip_prefix('.') {
        rest = part.trim_start_matches(|c: char| c.is_ascii_digit());
        (rest.len() < part.len()).then_some(())?;
    }
    let ahead = if matches!(rest, "Z" | "z") {
        0
    } else {
        let at = text.len().checked_sub(6).filter(|_| rest.len() == 6)?;
        let (hours, minutes) = (number(at + 1, at + 3)?, number(at + 4, at + 6)?);
        let good = sign(at, "+-") && sign(at + 3, ":") && hours < 24 && minutes < 60;
        let ahead = good.then_some(hours * 3600 + minutes * 60)?;
        if sign(at, "-") { -ahead } else { ahead }
    };
    (signs && in_range).then_some(())?;
    // The days since 1 March of the year 0, with the leap day at the end of each year.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = year * 365 + year.div_euclid(4) - year.div_euclid(100)
        + year.div_euclid(400)
        + (month * 153 + 2) / 5
        + day
        - 1;
    let seconds = (days - 719_468) * 86_400 + hour * 3600 + minute * 60 + second - ahead;
    // The year 9999 is further off than a time can be written.
    let writable = |at: &u64| Scalar::Time.parse(&at.to_string()).is_ok();
    u64::try_from(seconds)
        .ok()
        .filter(|at| *at >= FIRST_IMAGES && writable(at))
}

fn days_of(year: i64, month: i64) -> i64 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `80`, `80/tcp`, `53/udp`, or many in a row as `7000-7010/tcp`.
fn ports_in(text: &str) -> Option<impl Iterator<Item = InnerPort> + use<>> {
    let (numbers, udp) = match text.split_once('/') {
        None => (text, false),
        Some((numbers, "tcp")) => (numbers, false),
        Some((numbers, "udp")) => (numbers, true),
        Some(_) => return None,
    };
    let number = |text: &str| Scalar::Port.parse(text).ok()?.as_port();
    let (low, high) = match numbers.split_once('-') {
        None => (number(numbers)?, number(numbers)?),
        Some((low, high)) => (number(low)?, number(high)?),
    };
    (low <= high).then(|| (low..=high).map(move |port| InnerPort { port, udp }))
}

/// The fuzz target `registry_json`: arbitrary bytes as every document that a registry sends. Nothing may break, and what
/// is read must be something that an answer can say.
pub fn fuzz(data: &[u8]) {
    let _ = token_in(data);
    let _ = names_in(data);
    let _ = manifest_in(data, "amd64");
    if let Ok(about) = about_in(data) {
        // What has a narrow form is in it. Ports and folders can still be too many, or no folders at all.
        let said = About {
            ports: Vec::new(),
            folders: Vec::new(),
            ..about
        };
        let found = Found {
            ask: Kind::About,
            result: Ok(Said::About(Box::new(said))),
        };
        assert!(found.to_bytes().is_ok());
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = bearer(text);
        let _ = moment(text);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        About, Manifest, about_in, bearer, fuzz, manifest_in, moment, names_in, percent, ports_in,
        token_in,
    };

    const SEEDS: [&[u8]; 6] = [
        include_bytes!("../../../tests/fuzz-seeds/registry_json/challenge.txt"),
        include_bytes!("../../../tests/fuzz-seeds/registry_json/token.json"),
        include_bytes!("../../../tests/fuzz-seeds/registry_json/tags.json"),
        include_bytes!("../../../tests/fuzz-seeds/registry_json/index.json"),
        include_bytes!("../../../tests/fuzz-seeds/registry_json/manifest.json"),
        include_bytes!("../../../tests/fuzz-seeds/registry_json/config.json"),
    ];

    /// The seeds of `registry_json` are what they say, and copies with a byte changed or gone break nothing.
    #[test]
    fn the_seeds_are_read() {
        let [challenge, token, tags, index, manifest, config] = SEEDS;
        assert!(bearer(std::str::from_utf8(challenge).unwrap()).is_some());
        assert_eq!(token_in(token).unwrap(), "abc.def");
        assert_eq!(names_in(tags).unwrap().len(), 4);
        assert_eq!(
            manifest_in(index, "arm64"),
            Ok(Manifest::Many(Some([2; 32])))
        );
        assert_eq!(manifest_in(index, "riscv64"), Ok(Manifest::Many(None)));
        let one = Manifest::One([3; 32], Some(25_007_000));
        assert_eq!(manifest_in(manifest, "arm64"), Ok(one));
        let about = about_in(config).unwrap();
        assert_eq!((about.ports.len(), about.folders.len()), (6, 2));
        assert_eq!(about.made, Some(1_796_332_265));
        assert_eq!(about.user.as_deref(), Some("postgres:70"));
        assert_eq!(
            about.link.as_deref(),
            Some("https://github.com/docker-library/postgres")
        );
        assert!(about.health);
        for seed in SEEDS {
            for at in 0..seed.len() {
                let mut copy = seed.to_vec();
                copy.remove(at);
                fuzz(&copy);
                for byte in [0, b'"', b'\\', b'{', b']', b'9', 0xff] {
                    copy.clone_from(&seed.to_vec());
                    copy[at] = byte;
                    fuzz(&copy);
                }
            }
        }
    }

    #[test]
    fn what_a_registry_wants_first() {
        let hub = bearer("Bearer realm=\"https://auth.docker.io/token\",service=\"registry.docker.io\",scope=\"repository:library/nginx:pull\"").unwrap();
        assert_eq!(hub.realm, "https://auth.docker.io/token");
        assert_eq!(hub.service.as_deref(), Some("registry.docker.io"));
        assert_eq!(hub.scope.as_deref(), Some("repository:library/nginx:pull"));
        let odd = bearer("bearer error=\"a, b\", realm=\"https://r.io/t\" , x=1").unwrap();
        assert_eq!((odd.realm.as_str(), odd.service), ("https://r.io/t", None));
        for text in [
            "Basic realm=\"x\"",
            "Bearer",
            "Bearer service=\"x\"",
            "Bearer realm=\"x",
            "",
        ] {
            assert_eq!(bearer(text), None, "{text}");
        }
        assert_eq!(percent("a b&c=d/é:~"), "a%20b%26c%3Dd%2F%C3%A9%3A~");
    }

    #[test]
    fn the_word_that_lets_us_in() {
        let token = |json: &str| token_in(json.as_bytes()).ok();
        assert_eq!(
            token("{\"token\":\"a\",\"access_token\":\"b\"}").unwrap(),
            "a"
        );
        assert_eq!(
            token("{\"access_token\":\"b\",\"expires_in\":300}").unwrap(),
            "b"
        );
        assert_eq!(
            token("{\"token\":\"\",\"access_token\":\"b\"}").unwrap(),
            "b"
        );
        for json in [
            "{}",
            "{\"token\":\"\"}",
            "{\"token\":\"a b\"}",
            "{\"token\":\"a\\r\\nhost: x\"}",
            "{\"token\":\"a\",\"token\":\"b\"}",
            "{\"token\":7}",
            "[]",
        ] {
            assert_eq!(token(json), None, "{json}");
        }
        assert_eq!(
            token(&format!("{{\"token\":\"{}\"}}", "a".repeat(16_385))),
            None
        );
    }

    #[test]
    fn lists_and_wishes() {
        assert_eq!(names_in(b"{\"name\":\"a\",\"tags\":null}"), Ok(Vec::new()));
        assert!(names_in(b"{\"name\":\"a\"}").is_err());
        assert!(names_in(b"{\"tags\":[],\"tags\":[]}").is_err());
        let ports =
            |text: &str| ports_in(text).map(|p| p.map(|p| p.to_string()).collect::<Vec<_>>());
        assert_eq!(ports("80").unwrap(), ["80"]);
        assert_eq!(
            ports("7000-7002/udp").unwrap(),
            ["7000/udp", "7001/udp", "7002/udp"]
        );
        for text in ["0", "080", "80/sctp", "80/TCP", "9-8", "1-65536", "-", ""] {
            assert_eq!(ports(text), None, "{text}");
        }
        let about = about_in(
            b"{\"config\":{\"ExposedPorts\":{\"80/tcp\":{},\"53/udp\":{},\"80\":{}},\"Volumes\":{\"/data/\":{},\"/data\":{}}}}",
        )
        .unwrap();
        assert_eq!((about.ports.len(), about.folders.len()), (2, 1));
        for nothing in ["{}", "{\"config\":null}", "{\"config\":{\"Volumes\":null}}"] {
            assert_eq!(about_in(nothing.as_bytes()), Ok(About::default()));
        }
        assert!(about_in(b"{\"config\":{},\"config\":{}}").is_err());
    }

    /// What an image says in another form than it should is not said. It is no reason to say nothing about the rest.
    #[test]
    fn what_an_image_says_in_its_own_words_is_left_out() {
        let config = |inner: &str| about_in(format!("{{\"config\":{{{inner}}}}}").as_bytes());
        let health = |inner: &str| config(&format!("\"Healthcheck\":{inner}")).unwrap().health;
        assert!(health("{\"Test\":[\"CMD\",\"true\"],\"Interval\":5}"));
        assert!(health("{\"Test\":[\"CMD-SHELL\",\"NONE\"]}"));
        for none in [
            "null",
            "{}",
            "[]",
            "\"yes\"",
            "{\"Test\":null}",
            "{\"Test\":[]}",
            "{\"Test\":[\"NONE\"]}",
            "{\"Test\":[7,\"CMD\"]}",
        ] {
            assert!(!health(none), "{none}");
        }
        let user = |text: &str| config(&format!("\"User\":{text}")).unwrap().user;
        assert_eq!(user("\"1000:1000\"").as_deref(), Some("1000:1000"));
        for none in [
            "\"\"",
            "null",
            "7",
            "\"a b\"",
            "\"a\\nb\"",
            "\"call 10.0.0.1 now!\"",
        ] {
            assert_eq!(user(none), None, "{none}");
        }
        let label = |key: &str, text: &str| {
            let labels = format!("\"Labels\":{{\"title\":\"x\",\"{key}\":{text}}}");
            config(&labels).unwrap().link
        };
        let source = "org.opencontainers.image.source";
        let there = "\"https://github.com/a/b\"";
        assert_eq!(
            label(source, there).as_deref(),
            Some("https://github.com/a/b")
        );
        assert_eq!(label("org.opencontainers.image.url", there), None);
        for none in [
            "null",
            "[]",
            "\"\"",
            "\"http://github.com/a/b\"",
            "\"javascript:alert(1)\"",
            "\"https://a@github.com/b\"",
            "\"https://github.com/a b\"",
            "\"https://github.com/a?b\"",
        ] {
            assert_eq!(label(source, none), None, "{none}");
        }
        assert!(config("\"Labels\":null").is_ok() && config("\"Labels\":[1]").is_ok());
        // Twice is no answer, as everywhere.
        assert!(config("\"User\":\"a\",\"User\":\"b\"").is_err());
        assert!(config("\"Healthcheck\":{},\"Healthcheck\":{}").is_err());
        let twice = format!("\"Labels\":{{\"{source}\":{there},\"{source}\":{there}}}");
        assert!(config(&twice).is_err());
    }

    #[test]
    fn when_an_image_was_made() {
        for (text, at) in [
            ("2026-12-03T21:11:05Z", 1_796_332_265),
            ("2026-12-03T21:11:05.123456789Z", 1_796_332_265),
            ("2026-12-03t23:11:05+02:00", 1_796_332_265),
            ("2026-12-03T15:41:05.5-05:30", 1_796_332_265),
            ("2024-02-29T00:00:00Z", 1_709_164_800),
            ("2013-01-01T00:00:00Z", 1_356_998_400),
        ] {
            assert_eq!(moment(text), Some(at), "{text}");
        }
        for text in [
            "",
            "2026-12-03",
            "2026-12-03T21:11:05",
            "2026-12-03 21:11:05Z",
            "2026-12-03T21:11:05.Z",
            "2026-12-03T21:11:05+0200",
            "2026-12-03T21:11:05Zx",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-03T24:00:00Z",
            "+026-12-03T21:11:05Z",
            "0001-01-01T00:00:00Z",
            "1970-01-01T00:00:01Z",
            "2012-12-31T23:59:59Z",
            "9999-12-03T21:11:05Z",
            "2026-12-03T21:11:0\u{e9}Z",
        ] {
            assert_eq!(moment(text), None, "{text}");
        }
    }

    #[test]
    fn how_much_there_is_to_fetch() {
        let size = |config: &str, layers: &str| {
            let digest = format!("sha256:{}", "03".repeat(32));
            let text =
                format!("{{\"config\":{{\"digest\":\"{digest}\"{config}}},\"layers\":{layers}}}");
            match manifest_in(text.as_bytes(), "amd64").unwrap() {
                Manifest::One(_, size) => size,
                Manifest::Many(_) => panic!("{text}"),
            }
        };
        let own = ",\"size\":1000";
        assert_eq!(size(own, "[{\"size\":20},{\"size\":3}]"), Some(1023));
        assert_eq!(size(own, "[]"), Some(1000));
        for layers in [
            "[{\"size\":20},{}]",
            "[{\"size\":2.5e7}]",
            "[{\"size\":-1}]",
            "[{\"size\":\"20\"}]",
            "[{\"size\":18446744073709551615}]",
            "[{\"size\":99999999999999999999}]",
        ] {
            assert_eq!(size(own, layers), None, "{layers}");
        }
        assert_eq!(size("", "[]"), None);
    }
}
