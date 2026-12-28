//! The commands of `sw` for signing in and approving (C8 5.3): `login`, `logout`, `proposals` and `approve`.
//! The ones about servers are in [`crate::node`].

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sw_api::{PARTS, parts};
use sw_docs::v2::approval::{Approval, Ask, List};
use sw_docs::v2::sending::Of;
use sw_docs::v2::wire::Work;
use sw_docs::{Proposal, Proposals, SessionDoc, SwConf};
use sw_policy::v2::approval::files_match;
use sw_policy::view::{Help, approval};
use sw_sig::{Namespace, claimed_key, fingerprint, sha256};
use sw_text::{Refusal, Scalar, Type};
use zeroize::Zeroizing;

use crate::Fail;
use crate::conf;
use crate::folder::Folder;
use crate::identity::{Identity, MOST_PACKAGE, MOST_PEM};
use crate::keygen;
use crate::net::{self, Target};
use crate::tty::Tty;

const CONF: &str = "sw.conf";
const PACKAGE: &str = "package.p12";
const IDENTITY: &str = "identity.pem";
const SESSION: &str = "session";
const DEFAULT_PORT: u16 = 8443;
/// The most bytes of the session file.
const MOST_SESSION: u64 = 1024;

/// Bytes that are wiped when they go.
type Secret = Zeroizing<Vec<u8>>;

/// The seconds since 1970.
#[must_use]
pub fn system_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What a command works with.
pub struct Cx<'a> {
    /// `sw`'s folder.
    pub folder: Folder,
    /// The person at the terminal.
    pub tty: &'a mut dyn Tty,
    /// The clock.
    pub now: fn() -> u64,
    /// The `ssh-keygen` to use. `None` finds the one that C8 9.3 says.
    pub keygen: Option<PathBuf>,
}

impl std::fmt::Debug for Cx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cx")
    }
}

/// What `sw login` was told.
#[derive(Clone, Debug, Default)]
pub struct LoginArgs {
    /// `host` or `host:port`.
    pub horizon: Option<String>,
    /// The package file, the first time.
    pub package: Option<PathBuf>,
    /// The signing key's file.
    pub key: Option<String>,
}

/// A sign in that is live: the identity, the session and the settings.
#[derive(Debug)]
pub struct Live {
    identity: Identity,
    session: SessionDoc,
    pub(crate) conf: SwConf,
}

impl Live {
    fn target(&self) -> Target {
        Target {
            host: self.conf.horizon.clone(),
            port: self.conf.people_port,
        }
    }
}

fn address(text: &str) -> Result<(String, u16), Fail> {
    let wrong = || {
        Fail::Refused(format!(
            "{text} is not an address. Use a name or an IPv4 address, and a port if it is not {DEFAULT_PORT}, such as 10.0.0.5:8443."
        ))
    };
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(wrong)?,
        ),
        None => (text, DEFAULT_PORT),
    };
    Type::HOST.parse(host).map_err(|_| wrong())?;
    Ok((host.to_owned(), port))
}

fn remove_session(cx: &Cx<'_>) -> Result<(), Fail> {
    cx.folder.remove(IDENTITY)?;
    cx.folder.remove(SESSION)
}

/// The sign in that is live, or none. A session that has ended is removed. The unlocked identity stays until
/// `sw logout` (C8 3.1): it opens a connection, and nothing more without a session.
fn load(cx: &Cx<'_>) -> Result<Option<Live>, Fail> {
    let Some(session) = cx.folder.read(SESSION, MOST_SESSION)? else {
        return Ok(None);
    };
    let session = match SessionDoc::parse(&session) {
        Ok(session) => session,
        // An earlier `sw` wrote it. The key signs in again.
        Err(Refusal::BadVersion) => {
            cx.folder.remove(SESSION)?;
            return Ok(None);
        }
        Err(_) => {
            return Err(Fail::Refused(
                "The session file is not what sw wrote. Run: sw logout".to_owned(),
            ));
        }
    };
    if session.expires <= (cx.now)() {
        cx.folder.remove(SESSION)?;
        return Ok(None);
    }
    let (Some(pem), Some(conf)) = (
        cx.folder.read(IDENTITY, MOST_PEM)?,
        cx.folder.read(CONF, conf::MOST)?,
    ) else {
        remove_session(cx)?;
        return Ok(None);
    };
    Ok(Some(Live {
        identity: from_file(&pem)?,
        session,
        conf: conf::read(&conf)?,
    }))
}

fn from_file(pem: &[u8]) -> Result<Identity, Fail> {
    let text = std::str::from_utf8(pem).map_err(|_| {
        Fail::Refused("identity.pem is not what sw wrote. Run: sw logout".to_owned())
    })?;
    Identity::from_pem(text)
}

/// The identity that a passphrase opens, and the package when it is a new one. Nothing is asked while the identity of
/// the last sign in is still there.
fn unlocked(cx: &mut Cx<'_>, given: Option<&Path>) -> Result<(Identity, Option<Secret>), Fail> {
    let (package, fresh) = match given {
        Some(path) => {
            let bytes = sw_files::read(path, MOST_PACKAGE)
                .map_err(|why| Fail::Refused(format!("Cannot read {}: {why}", path.display())))?
                .ok_or_else(|| Fail::Refused(format!("{} is not there.", path.display())))?;
            (Zeroizing::new(bytes), true)
        }
        None => {
            if let Some(pem) = cx.folder.read(IDENTITY, MOST_PEM)? {
                return Ok((from_file(&pem)?, None));
            }
            let kept = cx.folder.read(PACKAGE, MOST_PACKAGE)?.ok_or_else(|| {
                Fail::Refused("sw has no package yet. Give it once: sw login --package ~/Downloads/starwalk-access-NAME.p12".to_owned())
            })?;
            (kept, false)
        }
    };
    let passphrase = cx
        .tty
        .passphrase("Passphrase of the access package: ")
        .map_err(|why| Fail::Refused(format!("Cannot ask for the passphrase: {why}")))?;
    let identity = Identity::from_package(&package, &passphrase)?;
    Ok((identity, fresh.then_some(package)))
}

pub(crate) fn keygen_for(cx: &Cx<'_>) -> Result<PathBuf, Fail> {
    match &cx.keygen {
        Some(path) => Ok(path.clone()),
        None => keygen::locate(),
    }
}

pub(crate) fn key_file(given: Option<String>, conf: Option<&SwConf>) -> Result<String, Fail> {
    given
        .or_else(|| conf.and_then(|c| c.key.clone()))
        .ok_or_else(|| {
            Fail::Refused(
                "Say which key signs, once: sw login --key ~/.ssh/id_ed25519_sk".to_owned(),
            )
        })
}

/// Signs in (C8 4): the package's passphrase, unless it was typed since the last `sw logout`, then a touch of the key.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn login(cx: &mut Cx<'_>, args: &LoginArgs) -> Result<Live, Fail> {
    remove_session_if_over(cx)?;
    let saved = match cx.folder.read(CONF, conf::MOST)? {
        Some(bytes) => Some(conf::read(&bytes)?),
        None => None,
    };
    let (host, port) = match (&args.horizon, &saved) {
        (Some(text), _) => address(text)?,
        (None, Some(conf)) => (conf.horizon.clone(), conf.people_port),
        (None, None) => {
            return Err(Fail::Refused(
                "Say where Horizon is, and give the package, the first time: sw login --horizon 10.0.0.5 --package ~/Downloads/starwalk-access-NAME.p12".to_owned(),
            ));
        }
    };
    let keygen = keygen_for(cx)?;
    let key = key_file(args.key.clone(), saved.as_ref())?;
    let (identity, fresh) = unlocked(cx, args.package.as_deref())?;
    let conf = SwConf {
        horizon: host,
        people_port: port,
        person: identity.person()?,
        key: Some(key.clone()),
    };
    let target = Target {
        host: conf.horizon.clone(),
        port: conf.people_port,
    };
    let challenge = net::call(&identity, &target, "POST", "/api/v1/login", None, None)?;
    if challenge.status != 200 {
        return Err(Fail::Failed(net::explain(&challenge)));
    }
    let signature = keygen::sign(&keygen, &key, Namespace::Request, &challenge.body, cx.tty)?;
    let body = parts::write(&[&challenge.body, &signature])
        .map_err(|why| Fail::Failed(format!("Cannot pack the answer: {why}.")))?;
    let answer = net::call(
        &identity,
        &target,
        "POST",
        "/api/v1/login/answer",
        None,
        Some((PARTS, &body)),
    )?;
    if answer.status != 200 {
        return Err(Fail::Failed(net::explain(&answer)));
    }
    let session = SessionDoc::parse(&answer.body)
        .map_err(|_| Fail::Failed("Horizon's session is not a session.".to_owned()))?;
    if session.person != conf.person {
        return Err(Fail::Failed(
            "Horizon gave a session to someone else. Nothing was kept.".to_owned(),
        ));
    }
    // Only now is anything kept.
    if let Some(package) = &fresh {
        cx.folder.write(PACKAGE, package)?;
    }
    cx.folder.write(CONF, &conf::write(&conf)?)?;
    cx.folder.write(IDENTITY, identity.to_pem().as_bytes())?;
    cx.folder.write(SESSION, &answer.body)?;
    cx.tty.say(&format!(
        "Signed in as {}. This lasts until {} UTC.",
        conf.person,
        hm(session.expires)
    ));
    Ok(Live {
        identity,
        session,
        conf,
    })
}

fn remove_session_if_over(cx: &Cx<'_>) -> Result<(), Fail> {
    // Looking is enough: `load` removes what has ended.
    load(cx).map(|_| ())
}

fn hm(time: u64) -> String {
    format!("{:02}:{:02}", time / 3600 % 24, time / 60 % 60)
}

/// `sw logout`: nothing unlocked is left.
///
/// # Errors
/// [`Fail::Refused`] if a file cannot be removed.
pub fn logout(cx: &mut Cx<'_>) -> Result<(), Fail> {
    remove_session(cx)?;
    cx.tty
        .say("Signed out. The unlocked key is removed. The package stays, encrypted.");
    Ok(())
}

/// A live sign in, or a new one.
pub(crate) fn ensure(cx: &mut Cx<'_>, key: Option<String>) -> Result<Live, Fail> {
    match load(cx)? {
        Some(live) => Ok(live),
        None => login(
            cx,
            &LoginArgs {
                key,
                ..LoginArgs::default()
            },
        ),
    }
}

/// A call with the token. A token that Horizon no longer takes ends the sign in.
pub(crate) fn call(
    cx: &Cx<'_>,
    live: &Live,
    method: &str,
    path: &str,
    body: Option<(&str, &[u8])>,
) -> Result<sw_api::reply::Response, Fail> {
    let response = net::call(
        &live.identity,
        &live.target(),
        method,
        path,
        Some(&live.session.token),
        body,
    )?;
    if response.status == 401 {
        cx.folder.remove(SESSION)?;
        return Err(Fail::Failed(
            "Horizon no longer takes your sign in, so sw forgot it. Run the command again to sign in.".to_owned(),
        ));
    }
    Ok(response)
}

fn listed(cx: &Cx<'_>, live: &Live) -> Result<Proposals, Fail> {
    let response = call(cx, live, "GET", "/api/v1/proposals", None)?;
    if response.status != 200 {
        return Err(Fail::Failed(net::explain(&response)));
    }
    Proposals::parse(&response.body)
        .map_err(|_| Fail::Failed("Horizon's list of proposals is not one.".to_owned()))
}

/// `sw proposals`.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn proposals(cx: &mut Cx<'_>) -> Result<(), Fail> {
    let live = ensure(cx, None)?;
    let list = listed(cx, &live)?;
    if list.items.is_empty() {
        cx.tty.show("No proposals are waiting.\n");
        return Ok(());
    }
    let now = (cx.now)();
    let mut out = String::from(
        "REF       ACTION     APP                SERVER, ENVIRONMENT           SIGNED  LEFT\n",
    );
    for item in &list.items {
        let left = item.expires.saturating_sub(now);
        let left = if left >= 3600 {
            format!("{} h", left / 3600)
        } else {
            format!("{} min", (left / 60).max(1))
        };
        let (of, place) = match &item.of {
            Of::App { name, environment } => {
                (name.clone(), format!("{}, {environment}", item.node))
            }
            Of::Docker {
                container,
                environment,
            } => (
                container
                    .iter()
                    .take(6)
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                format!("{}, {environment}", item.node),
            ),
            Of::Server => ("-".to_owned(), item.node.clone()),
        };
        out.push_str(&format!(
            "{:<9} {:<10} {of:<18} {place:<29} {:<7} {left}\n",
            item.section,
            item.action.as_str(),
            item.signatures
        ));
    }
    cx.tty.show(&out);
    Ok(())
}

/// The fingerprint of a key as `ssh-keygen -l` prints it.
pub(crate) fn printed(key_blob: &[u8]) -> String {
    fingerprint(key_blob).map_or_else(
        |_| "a key".to_owned(),
        |digest| {
            format!(
                "SHA256:{}",
                sw_text::base64::encode(&digest).trim_end_matches('=')
            )
        },
    )
}

/// A request as Horizon gave it, after its parts were checked against each other.
struct Held {
    approval: Approval,
    text: Vec<u8>,
    list: Option<Vec<u8>>,
    /// The signatures so far, over it or over its list.
    signatures: Vec<Vec<u8>>,
}

fn crooked(what: &str) -> Fail {
    Fail::Refused(format!(
        "What Horizon holds for this request is not right: {what}. Do not sign it, and tell whoever runs Horizon."
    ))
}

/// Takes the parts of a request from Horizon's answer. The header says what came. Every digest is counted again here.
fn unpacked(body: &[u8]) -> Result<Held, Fail> {
    let all = parts::parse(body).map_err(|_| crooked("it is not a list of parts"))?;
    let (head, rest) = all
        .split_first()
        .ok_or_else(|| crooked("it has no parts"))?;
    let work = Work::parse_held(head).map_err(|_| crooked("its header does not read"))?;
    let mut rest = rest.iter().copied();
    let text = rest.next().ok_or_else(|| crooked("it has no approval"))?;
    // What is signed is read as strictly as the server reads it, and it must be the one canonical form.
    let approval = Approval::parse(text).map_err(|_| crooked("its approval does not read"))?;
    if approval.to_bytes().as_deref() != Ok(text) {
        return Err(crooked("its approval is not in its canonical form"));
    }
    if sha256(text) != Ok(work.digest) || approval.id != work.id {
        return Err(crooked("its header is of another approval"));
    }
    let files = match work.parts.files {
        Some(size) => {
            let files = rest
                .next()
                .ok_or_else(|| crooked("its files are missing"))?;
            if u32::try_from(files.len()) != Ok(size) {
                return Err(crooked("its files have another size"));
            }
            files
        }
        None => &[],
    };
    files_match(&approval, files).map_err(|_| crooked("its files are not the ones it names"))?;
    let (list, over_list) = match work.parts.list {
        Some((digest, signatures)) => {
            let list = rest.next().ok_or_else(|| crooked("its list is missing"))?;
            if sha256(list) != Ok(digest) {
                return Err(crooked("its list is another one"));
            }
            (Some(list.to_vec()), signatures)
        }
        None => (None, 0),
    };
    let signatures: Vec<Vec<u8>> = rest.map(<[u8]>::to_vec).collect();
    if u32::try_from(signatures.len()) != Ok(work.parts.signatures + over_list) {
        return Err(crooked("it has another number of signatures"));
    }
    Ok(Held {
        approval,
        text: text.to_vec(),
        list,
        signatures,
    })
}

/// Fetches a request. Horizon's list says what it says. The bytes decide, and a list that disagrees with them is
/// Horizon lying to one of two people (C2 7).
fn fetched(cx: &Cx<'_>, live: &Live, entry: &Proposal) -> Result<Held, Fail> {
    let path = format!("/api/v1/proposals/{}", entry.id);
    let response = call(cx, live, "GET", &path, None)?;
    if response.status != 200 {
        return Err(Fail::Failed(net::explain(&response)));
    }
    let held = unpacked(&response.body)?;
    let it = &held.approval;
    let of = match &it.ask {
        Ask::App(app, _) => Of::App {
            name: app.name.clone(),
            environment: app.environment.clone(),
        },
        Ask::Docker {
            container,
            environment,
            ..
        } => Of::Docker {
            container: *container,
            environment: environment.clone(),
        },
        Ask::Unlock(_) => Of::Server,
    };
    let list = match held.list.as_deref().map(sha256).transpose() {
        Ok(list) => list,
        Err(_) => return Err(Fail::Failed("No hash.".to_owned())),
    };
    if it.id != entry.id
        || it.node != entry.node
        || of != entry.of
        || it.action() != entry.action
        || it.proposer != entry.proposer
        || it.expires != entry.expires
        || sha256(&held.text) != Ok(entry.digest)
        || list != entry.list
    {
        return Err(crooked(
            "its approval says something else than the list of requests",
        ));
    }
    if it.expires <= (cx.now)() {
        return Err(Fail::Refused("That request has ended.".to_owned()));
    }
    Ok(held)
}

/// The others of the same list, if every one of them still waits. A list is signed only by somebody who saw all of it.
fn with_the_others(
    cx: &Cx<'_>,
    live: &Live,
    all: &Proposals,
    entry: &Proposal,
    first: Held,
) -> Result<(Vec<Held>, Option<Vec<u8>>), Fail> {
    let Some(list) = first.list.clone() else {
        return Ok((vec![first], None));
    };
    let read = List::parse(&list).map_err(|_| crooked("its list does not read"))?;
    if read.to_bytes().as_deref() != Ok(list.as_slice()) || !read.names(&entry.digest) {
        return Err(crooked("its list does not name it"));
    }
    let of: Vec<&Proposal> = all
        .items
        .iter()
        .filter(|item| read.names(&item.digest))
        .collect();
    if of.len() != read.approvals.len() {
        return Ok((vec![first], None));
    }
    let mut held = vec![first];
    for other in of.into_iter().filter(|other| other.id != entry.id) {
        held.push(fetched(cx, live, other)?);
    }
    // Each of them is one that the list names, and none is there twice.
    let digests: Result<std::collections::BTreeSet<_>, _> =
        held.iter().map(|one| sha256(&one.text)).collect();
    if digests.as_ref() != Ok(&read.approvals) {
        return Err(crooked("its list names others"));
    }
    Ok((held, Some(list)))
}

/// `sw approve <short reference>`: C8 5.2.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn approve(cx: &mut Cx<'_>, reference: &str, key: Option<String>) -> Result<(), Fail> {
    if reference.len() != 8
        || Scalar::Id
            .parse(&format!("{reference}{}", "0".repeat(18)))
            .is_err()
    {
        return Err(Fail::Refused(
            "A short reference is the first 8 characters of a proposal's id, as the page shows it, such as 7k2f9qxm.".to_owned(),
        ));
    }
    let keygen = keygen_for(cx)?;
    let live = ensure(cx, key.clone())?;
    let key = key_file(key, Some(&live.conf))?;
    // Which proposal the reference names.
    let all = listed(cx, &live)?;
    let mut named = all.items.iter().filter(|p| p.id.starts_with(reference));
    let entry = match (named.next(), named.next()) {
        (Some(only), None) => only,
        (None, _) => {
            return Err(Fail::Failed(format!(
                "No proposal that waits has the reference {reference}. See: sw proposals"
            )));
        }
        _ => {
            return Err(Fail::Failed(format!(
                "More than one proposal has the reference {reference}."
            )));
        }
    };
    let first = fetched(cx, &live, entry)?;
    let came_in_a_list = first.list.is_some();
    let (held, list) = with_the_others(cx, &live, &all, entry, first)?;
    if came_in_a_list && list.is_none() {
        cx.tty.say(
            "It came in a list, and not all of that list still waits. You sign this one alone.",
        );
    }
    let asked = held.first().ok_or_else(|| crooked("it is gone"))?;
    let signed: Vec<String> = asked
        .signatures
        .iter()
        .map(|file| {
            claimed_key(file).map_or_else(
                || "a key that does not read".to_owned(),
                |k| printed(k.blob()),
            )
        })
        .collect();
    let signed_refs: Vec<&str> = signed.iter().map(String::as_str).collect();
    let texts: Vec<&[u8]> = held.iter().map(|one| one.text.as_slice()).collect();
    let soonest = held.iter().map(|one| one.approval.expires).min();
    let view = approval(
        &texts,
        list.as_deref(),
        &Help {
            policy_version: None,
            signers: None,
            signed: &signed_refs,
            seconds_left: soonest.unwrap_or(0).saturating_sub((cx.now)()),
            signer: &live.conf.person,
        },
        cx.tty.width(),
    )
    .map_err(|why| Fail::Refused(format!("Cannot show the approval ({why}). Do not sign it.")))?;
    cx.tty.show(&view);
    let (message, namespace) = match &list {
        Some(list) => (list.as_slice(), Namespace::List),
        None => (asked.text.as_slice(), Namespace::Intent),
    };
    let signature = keygen::sign(&keygen, &key, namespace, message, cx.tty)?;
    let body = parts::write(&[&signature])
        .map_err(|why| Fail::Failed(format!("Cannot pack the signature: {why}.")))?;
    let sent = call(
        cx,
        &live,
        "POST",
        &format!("/api/v1/proposals/{}/signature", entry.id),
        Some((PARTS, &body)),
    )?;
    if sent.status != 200 {
        return Err(Fail::Failed(match sent.refusal() {
            sw_api::Fail::Forbidden => "Horizon does not know that key as yours. Add it in Horizon, on the page of your account, then sign again.".to_owned(),
            sw_api::Fail::Conflict => "That key has signed this proposal already, or it holds the most signatures it takes.".to_owned(),
            _ => net::explain(&sent),
        }));
    }
    let count = Proposals::parse(&sent.body)
        .ok()
        .and_then(|p| p.items.first().map(|i| i.signatures));
    cx.tty.say(&match count {
        Some(n) => format!(
            "Signed. Horizon holds {n} {} for {reference}, and sends them to {}.",
            if n == 1 { "signature" } else { "signatures" },
            asked.approval.node
        ),
        None => format!("Signed {reference}."),
    });
    if held.len() > 1 {
        let others: Vec<String> = held
            .iter()
            .skip(1)
            .map(|one| Proposal::short(&one.approval.id))
            .collect();
        cx.tty
            .say(&format!("It counts for {} as well.", others.join(", ")));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use sw_docs::v2::wire::Work;
    use sw_sig::sha256;

    use super::{List, parts, unpacked};
    use crate::Fail;

    /// The parts of a request as Horizon gives them: the header, the approval, its file, its list and a signature.
    fn whole() -> Vec<Vec<u8>> {
        let folder = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/contracts/examples/"
        );
        let example = |name: &str| std::fs::read(format!("{folder}{name}")).unwrap();
        // The example names a file by its digest. This one takes its place.
        let file = b"port: 3001";
        let digest: String = sha256(file)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let text = String::from_utf8(example("intent-2-photos")).unwrap();
        let (before, after) = text
            .split_once("[file photos-yml]\ndigest = sha256:")
            .unwrap();
        let text = format!(
            "{before}[file photos-yml]\ndigest = sha256:{digest}{}",
            &after[64..]
        );
        let digest = sha256(text.as_bytes()).unwrap();
        let list = List {
            approvals: [digest, [7; 32]].into_iter().collect(),
        };
        let list = list.to_bytes().unwrap();
        let mut work = Work::parse_held(&example("api/held")).unwrap();
        work.digest = digest;
        work.parts.list = Some((sha256(&list).unwrap(), 1));
        vec![
            work.to_held_bytes().unwrap(),
            text.into_bytes(),
            file.to_vec(),
            list,
            example("list.admin-lead.sig"),
        ]
    }

    fn read(all: &[Vec<u8>]) -> Result<super::Held, Fail> {
        let all: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
        unpacked(&parts::write(&all).unwrap())
    }

    #[test]
    fn a_request_is_taken_whole_or_not_at_all() {
        let good = whole();
        let held = read(&good).unwrap();
        assert_eq!(held.text, good[1]);
        assert_eq!(held.list.as_ref(), Some(&good[3]));
        assert_eq!(held.signatures, [good[4].clone()]);
        // Any part gone, any part doubled, and any part that is a little different.
        for at in 0..good.len() {
            let mut less = good.clone();
            less.remove(at);
            assert!(read(&less).is_err(), "without part {at}");
            let mut more = good.clone();
            more.insert(at, good[at].clone());
            assert!(read(&more).is_err(), "part {at} twice");
        }
        for at in 0..4 {
            let mut other = good.clone();
            let last = other[at].len() - 2;
            other[at][last] ^= 1;
            assert!(read(&other).is_err(), "part {at} changed");
        }
        // A header that is right about an approval that is not in its one form, and one of another id.
        let head = |change: &dyn Fn(&mut Work)| {
            let mut work = Work::parse_held(&good[0]).unwrap();
            change(&mut work);
            work.to_held_bytes().unwrap()
        };
        let mut loose = good.clone();
        loose[1] = String::from_utf8(good[1].clone())
            .unwrap()
            .replace("node = app-1", "node =  app-1")
            .into_bytes();
        let digest = sha256(&loose[1]).unwrap();
        loose[0] = head(&|work| work.digest = digest);
        assert!(read(&loose).is_err());
        let mut named = good.clone();
        named[0] = head(&|work| work.id = "3m8v1x7c5n2b9k4j6h0g8f3d2s".to_owned());
        assert!(matches!(read(&named), Err(Fail::Refused(_))));
    }
}
