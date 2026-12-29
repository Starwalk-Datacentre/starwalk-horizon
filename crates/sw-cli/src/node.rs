//! `sw node add`, `sw node pin` and `sw node revoke` (C8 5.3 and 6). `add` is an Admin's act, done from their own
//! machine over their own SSH: Horizon never connects to a server. What it does on the server is behind
//! [`Server`], so that a test can stand in for one.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sw_api::{PARTS, parts};
use sw_docs::hcall::Direction;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Environment, Policy, Set};
use sw_docs::{Enrol, NodeConf, OwnerFile, SwNode};
use sw_journal::both::Report;
use sw_release::{Signature, Version};
use sw_sig::{Namespace, Require, claimed_key, verify};
use sw_text::{KeyKind, PublicKey, Scalar};

use crate::Fail;
use crate::commands::{Cx, Live, call, ensure, key_file, keygen_for, printed};
use crate::folder::Folder;
use crate::release::{self, Release};
use crate::{keygen, net, ssh};

/// The most bytes of a pin (C8 3.1).
const MOST_PIN: u64 = 512;
/// A node's clock and Horizon's agree to within this (C8 6).
const SKEW: u64 = 300;
/// Where the proof's signature starts, after the enrol document.
const SIGNATURE: &[u8] = b"-----BEGIN SSH SIGNATURE-----\n";
/// Root's command on a server that prints its report key.
pub(crate) const KEY_ON_SERVER: &str =
    "sudo /usr/lib/starwalk-node/starwalk-node-priv key | ssh-keygen -lf -";

/// The host key of a server, as it was read before logging in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKey {
    /// `ED25519`, `ECDSA` or `RSA`.
    pub kind: String,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

/// How `sw` gets to be root on a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Root {
    /// It logged in as root.
    Direct,
    /// `sudo` asks for no password.
    Sudo,
    /// `sudo` asks the person for one, on a terminal of the server.
    Asks,
}

/// What a server is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    /// `x86_64` or `aarch64`.
    pub arch: String,
    /// Its system, Podman and systemd, as the person reads them.
    pub system: String,
    /// `None` when there is no way to be root.
    pub root: Option<Root>,
    /// The name that it is enrolled with, when it is.
    pub node: Option<String>,
    /// It has the node software, set to run.
    pub installed: bool,
    /// The version of that software. `None` when it does not say.
    pub version: Option<Version>,
    /// Horizon runs on it.
    pub horizon: bool,
    /// The node's policy, as it is on the server, when there is one.
    pub policy: Option<Vec<u8>>,
    /// It has an owner file (C4 3).
    pub owner: bool,
}

/// A server that `sw` works on over SSH. The real one is [`ssh::Ssh`].
pub trait Server {
    /// The host key, read before any log in.
    ///
    /// # Errors
    /// A [`Fail`] that says what to do.
    fn host_key(&mut self) -> Result<HostKey, Fail>;

    /// Logs in, taking the key that [`Server::host_key`] read and no other, and looks at the server.
    ///
    /// # Errors
    /// A [`Fail`] that says what to do.
    fn look(&mut self) -> Result<Look, Fail>;

    /// As root: installs the node from `release` when there is one, and starts the enrolment. The enrol
    /// document, then its proof.
    ///
    /// # Errors
    /// A [`Fail`] that says what to do.
    fn begin(
        &mut self,
        root: Root,
        release: Option<&Release>,
        node: &str,
        replace: bool,
    ) -> Result<Vec<u8>, Fail>;

    /// As root: finishes the enrolment with this `enrol-finish` request frame (C10 4.2).
    ///
    /// # Errors
    /// A [`Fail`] that says what to do.
    fn finish(&mut self, root: Root, frame: &[u8]) -> Result<(), Fail>;

    /// As root: installs `release` over the software that is there, and nothing else.
    ///
    /// # Errors
    /// A [`Fail`] that says what to do.
    fn update(&mut self, root: Root, release: &Release) -> Result<(), Fail>;

    /// Runs `swn`, root's command on a server (C10 4.6), with these words. What it said, or nothing when the person
    /// saw it already.
    ///
    /// # Errors
    /// A [`Fail`] that says what to do.
    fn swn(&mut self, root: Root, words: &[&str]) -> Result<String, Fail>;
}

/// What `sw node add` was told.
#[derive(Clone, Debug, Default)]
pub struct AddArgs {
    /// `user@host`, as `ssh` takes it.
    pub destination: String,
    pub node: String,
    /// The folder of the release files.
    pub release: Option<PathBuf>,
    /// The host key that the person expects.
    pub fingerprint: Option<String>,
    pub replace: bool,
    /// The signing key's file, in place of the one `sw` signs in with.
    pub key: Option<String>,
    /// The owner key's file, when it is not the signing key.
    pub owner_key: Option<String>,
    /// `SW_REQUIRE_SIGNATURE=1`: only a release whose signature `cosign` verified.
    pub require_signature: bool,
}

/// How long `sw` waits for a report of the server.
#[derive(Clone, Copy, Debug)]
pub struct Wait {
    pub every: Duration,
    pub most: Duration,
}

impl Default for Wait {
    fn default() -> Wait {
        Wait {
            every: Duration::from_secs(2),
            most: Duration::from_secs(120),
        }
    }
}

pub(crate) fn name(node: &str) -> Result<(), Fail> {
    Scalar::Name.parse(node).map(|_| ()).map_err(|_| {
        Fail::Refused(format!(
            "{node} is not a server name. Use small letters, digits and hyphens, such as web-1."
        ))
    })
}

/// `<node>/<app>`, as `command` takes it.
pub(crate) fn and_app(command: &str, what: &str) -> Result<(String, String), Fail> {
    let (node, app) = what.split_once('/').ok_or_else(|| {
        Fail::Refused(format!(
            "Name the server and the app, such as: sw {command} app-1/shop"
        ))
    })?;
    name(node)?;
    if Scalar::Name.parse(app).is_err() {
        return Err(Fail::Refused(format!("{app} is not an app's name.")));
    }
    Ok((node.to_owned(), app.to_owned()))
}

/// `SHA256:…` as the person gave it, with or without its first part.
pub(crate) fn fingerprint_form(text: &str) -> Result<String, Fail> {
    let digest = text.strip_prefix("SHA256:").unwrap_or(text);
    if digest.len() == 43
        && digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        Ok(format!("SHA256:{digest}"))
    } else {
        Err(Fail::Refused(format!(
            "{text} is not a host key fingerprint. It looks like SHA256: and 43 characters."
        )))
    }
}

/// The one fingerprint in what a person pasted: `ssh-keygen -l` prints it between other words, and the line with the
/// command may have come along. Two different ones are as good as none.
pub(crate) fn fingerprint_in(pasted: &str) -> Option<String> {
    let mut found = pasted
        .split_ascii_whitespace()
        .filter(|word| word.starts_with("SHA256:"))
        .filter_map(|word| fingerprint_form(word).ok());
    let first = found.next()?;
    found.all(|other| other == first).then_some(first)
}

/// One line for each step, such as `[2/6]  Checking the server`.
pub(crate) fn step(cx: &mut Cx<'_>, number: u8, of: u8, label: &str, detail: &str) {
    cx.tty
        .say(format!("[{number}/{of}]  {label:<26}{detail}").trim_end());
}

pub(crate) fn note(cx: &mut Cx<'_>, line: &str) {
    cx.tty.say(&format!("      {line}"));
}

pub(crate) fn ask(cx: &mut Cx<'_>, prompt: &str) -> Result<String, Fail> {
    cx.tty
        .line(prompt)
        .map_err(|why| Fail::Refused(format!("Cannot ask: {why}")))
}

/// A report as Horizon holds it: the document, and the node's signature over it.
pub(crate) struct Held {
    pub(crate) document: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

/// The newest report Horizon holds for a node.
fn report_of(cx: &Cx<'_>, live: &Live, node: &str) -> Result<Option<Held>, Fail> {
    let response = call(
        &cx.folder,
        live,
        "GET",
        &format!("/api/v1/nodes/{node}/report"),
        None,
    )?;
    match response.status {
        200 => {
            let held = parts::parse(&response.body).map_err(|_| not_a_report())?;
            let [document, signature] = held.as_slice() else {
                return Err(not_a_report());
            };
            Ok(Some(Held {
                document: document.to_vec(),
                signature: signature.to_vec(),
            }))
        }
        404 => Ok(None),
        // Too many calls: the next look will do.
        429 => Ok(None),
        _ => Err(Fail::Failed(net::explain(&response))),
    }
}

fn not_a_report() -> Fail {
    Fail::Failed("Horizon's answer is not a report.".to_owned())
}

/// The report, if `key` signed it and it is the node's.
pub(crate) fn verified(held: &Held, key: &PublicKey, node: &str) -> Option<Report> {
    signed(held, key)?;
    let report = Report::parse(&held.document).ok()?;
    (report.node == node).then_some(report)
}

/// Whether `key` signed a report that this `sw` cannot read, as one of newer software than its own.
pub(crate) fn unreadable(held: &Held, key: &PublicKey) -> bool {
    signed(held, key).is_some() && Report::parse(&held.document).is_err()
}

/// What `sw` can say about how many people a server asks for (C2 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asks {
    /// This computer never compared the server's key, or no report says it.
    Unknown,
    /// Horizon shows a report that the server's key did not sign.
    Forged,
    /// The server's last report says it.
    For { policy_version: u32, signers: u32 },
}

/// How many signers a server asks for in an environment, by its own signed report. It is a line of help and no more:
/// the server decides by its policy.
pub(crate) fn asks_for(
    cx: &Cx<'_>,
    live: &Live,
    node: &str,
    environment: &str,
) -> Result<Asks, Fail> {
    let Some(pin) = record(cx, node)? else {
        return Ok(Asks::Unknown);
    };
    let Some(held) = report_of(cx, live, node)? else {
        return Ok(Asks::Unknown);
    };
    if unreadable(&held, &pin.report_key) {
        return Ok(Asks::Unknown);
    }
    let Some(checked) = verified(&held, &pin.report_key, node) else {
        return Ok(Asks::Forged);
    };
    // A report of version 1 has no environments.
    let all = sw_docs::v2::report::Report::parse(&held.document).map(|r| r.environments);
    let all = all.unwrap_or_default();
    let found = all.iter().find(|one| one.name == environment);
    Ok(found.map_or(Asks::Unknown, |one| Asks::For {
        policy_version: checked.policy_version,
        signers: one.signers,
    }))
}

fn signed(held: &Held, key: &PublicKey) -> Option<()> {
    verify(
        &held.signature,
        &held.document,
        Namespace::Report,
        &[key.blob()],
        Require::Software,
    )
    .ok()
    .map(|_| ())
}

/// What `sw` keeps about a node it has pinned, if it pinned it (C8 3.1).
pub(crate) fn record(cx: &Cx<'_>, node: &str) -> Result<Option<SwNode>, Fail> {
    pinned_in(&cx.folder, node)
}

/// The same, out of `sw`'s folder.
pub(crate) fn pinned_in(folder: &Folder, node: &str) -> Result<Option<SwNode>, Fail> {
    let Some(bytes) = folder.sub("nodes")?.read(node, MOST_PIN)? else {
        return Ok(None);
    };
    SwNode::parse(&bytes)
        .ok()
        .filter(|pin| pin.node == node)
        .map(Some)
        .ok_or_else(|| {
            Fail::Refused(format!(
                "sw's record of {node} is not one it wrote. Remove {}.",
                folder.path().join("nodes").join(node).display()
            ))
        })
}

/// Writes the record of a node.
pub(crate) fn save(cx: &Cx<'_>, pin: &SwNode) -> Result<(), Fail> {
    save_in(&cx.folder, pin)
}

fn save_in(folder: &Folder, pin: &SwNode) -> Result<(), Fail> {
    let bytes = pin
        .to_bytes()
        .map_err(|why| Fail::Failed(format!("Cannot write the pin ({}).", why.code())))?;
    folder.sub("nodes")?.write(&pin.node, &bytes)
}

/// The key that `sw` pinned for a node, if it pinned one.
fn pinned(cx: &Cx<'_>, node: &str) -> Result<Option<PublicKey>, Fail> {
    Ok(record(cx, node)?.map(|pin| pin.report_key))
}

/// Pins a key for a node. Where the node's journal stands belongs to the key, so it starts again. The bundles
/// that were sent for the name stay known.
fn pin_key(cx: &Cx<'_>, node: &str, key: &PublicKey) -> Result<(), Fail> {
    pin_in(&cx.folder, node, key, (cx.now)()).map(|_| ())
}

/// The same, in `sw`'s folder. It gives what was written.
pub(crate) fn pin_in(
    folder: &Folder,
    node: &str,
    key: &PublicKey,
    now: u64,
) -> Result<SwNode, Fail> {
    let old = pinned_in(folder, node).ok().flatten();
    let pin = SwNode {
        node: node.to_owned(),
        report_key: key.clone(),
        pinned: now,
        epoch: None,
        rseq: None,
        rdigest: None,
        seq: None,
        bundle: old.and_then(|old| old.bundle),
    };
    save_in(folder, &pin)?;
    Ok(pin)
}

/// `sw node add`, over the person's own `ssh`.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn add(cx: &mut Cx<'_>, args: &AddArgs) -> Result<(), Fail> {
    let mut server = ssh::Ssh::new(&args.destination)?;
    add_on(
        cx,
        &mut server,
        &sw_release::Installed,
        args,
        Wait::default(),
    )
}

/// The steps of `sw node add` that a person sees.
const STEPS: u8 = 6;
/// The version of the server software that this `sw` downloads: its own.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// With `SW_REQUIRE_SIGNATURE=1`, only a signature that `cosign` verified is taken (C9 4).
fn required(require: bool, signature: Signature) -> Result<Signature, Fail> {
    let why = match signature {
        Signature::Verified => return Ok(signature),
        _ if !require => return Ok(signature),
        Signature::NoCosign => "cosign is not installed here",
        Signature::Absent => "the release folder holds no signature",
    };
    Err(Fail::Refused(format!("SW_REQUIRE_SIGNATURE=1, and {why}.")))
}

/// The keys of the first policy: the signer and the owner, when they are security keys.
struct Keys {
    /// The person's signing key, of any kind.
    own: PublicKey,
    signer: Option<PublicKey>,
    owner: Option<PublicKey>,
}

fn keys(cx: &Cx<'_>, live: &Live, args: &AddArgs) -> Result<Keys, Fail> {
    let keygen = keygen_for(cx)?;
    let file = key_file(args.key.clone(), Some(&live.conf))?;
    let hardware = |key: PublicKey| (key.kind() == KeyKind::Hardware).then_some(key);
    let own = keygen::public_key(&keygen, &file)?;
    let signer = hardware(own.clone());
    let owner = match &args.owner_key {
        Some(file) => Some(hardware(keygen::public_key(&keygen, file)?).ok_or_else(|| {
            Fail::Refused(format!(
                "{file} is not a security key. An owner key is one."
            ))
        })?),
        None => signer.clone(),
    };
    Ok(Keys { own, signer, owner })
}

/// The policy that a server has, when it reads and is for this server. `sw` keeps it (C8 6): what root set
/// on a server is changed by root there, and never by adding the server again.
fn kept_policy(bytes: &[u8], node: &str) -> Result<Policy, Fail> {
    let policy = Policy::read(bytes).map_err(|why| {
        Fail::Refused(format!(
            "The server's policy does not read ({}). Fix /etc/starwalk-node/policy there, or remove it, and run this again. Nothing was changed on the server.",
            why.code()
        ))
    })?;
    if policy.applies_to.contains(node) {
        Ok(policy)
    } else {
        Err(Fail::Refused(format!(
            "The server's policy is not for {node}. Change applies_to in /etc/starwalk-node/policy there, or remove the file, and run this again. Nothing was changed on the server."
        )))
    }
}

/// The document and the proof that the server sent, one after the other.
fn proof(begun: &[u8], node: &str) -> Result<(Enrol, Vec<u8>, Vec<u8>), Fail> {
    let wrong = || {
        Fail::Failed("The server's enrolment is not one. Nothing was sent to Horizon.".to_owned())
    };
    let at = begun
        .windows(SIGNATURE.len())
        .position(|window| window == SIGNATURE)
        .ok_or_else(wrong)?;
    let (document, signature) = begun.split_at_checked(at).ok_or_else(wrong)?;
    let enrol = Enrol::parse(document).map_err(|_| wrong())?;
    verify(
        signature,
        document,
        Namespace::Csr,
        &[enrol.public_key.blob()],
        Require::Software,
    )
    .map_err(|_| wrong())?;
    if enrol.node != node {
        return Err(wrong());
    }
    Ok((enrol, document.to_vec(), signature.to_vec()))
}

/// Whether a policy that reads is of version 1, from a server that began with 0.1.0.
pub(crate) fn is_old(bytes: &[u8]) -> bool {
    Policy::parse(bytes).is_err()
}

/// The policy of version 1 with the set Normal in each environment (C3 3.5). The server's registries, people and limits
/// stay, and so does how many people have to sign: a yes to the daily clicks is not a yes to fewer signers.
fn with_daily_clicks(old: &Policy) -> Result<Policy, Fail> {
    let mut new = old.clone();
    for environment in &mut new.environments {
        *environment = Environment {
            signers: environment.signers,
            verify_required: environment.verify_required,
            ..Environment::new(&environment.name, Set::Normal)
        };
    }
    new.policy_version = old.policy_version.checked_add(1).ok_or_else(|| {
        Fail::Refused("The version of the server's policy cannot go higher.".to_owned())
    })?;
    Ok(new)
}

/// Asks once whether a server that began with 0.1.0 gets the rules of a new one (C3 3.5). The new policy after a yes.
fn ask_daily_clicks(cx: &mut Cx<'_>, old: &Policy, node: &str) -> Result<Option<Policy>, Fail> {
    for line in [
        "The rules of this server are from 0.1.0. No click works there: each change takes a signature.",
        "As on a new server, a click in Horizon could start, stop, restart, update, undo and back up its apps.",
        "People who sign could lend an app folders from /media, /mnt and /srv, and give it special access, such as a device or a VPN.",
        "Who signs, and how many of them, stays as it is. Root can change all of this later: sudo swn rules show",
    ] {
        note(cx, line);
    }
    let answer = ask(
        cx,
        "      Allow the daily clicks here, as on a new server? [yes/no] ",
    )?;
    if answer == "yes" {
        return with_daily_clicks(old).map(Some);
    }
    note(
        cx,
        &format!(
            "The rules stay as they are. To be asked again: sw node add with --replace, for {node}."
        ),
    );
    Ok(None)
}

/// Reads the server's host key, before any log in, and goes on only when it is the one that the person means.
pub(crate) fn confirm_host(
    cx: &mut Cx<'_>,
    server: &mut dyn Server,
    wanted: Option<&str>,
) -> Result<(), Fail> {
    let host = server.host_key()?;
    match wanted {
        Some(wanted) if wanted == host.fingerprint => {
            note(
                cx,
                &format!("Host key {} is the one you gave.", host.fingerprint),
            );
        }
        Some(_) => {
            return Err(Fail::Refused(format!(
                "The server's host key is {} ({}), not the one you gave. Nothing was sent to it.",
                host.fingerprint, host.kind
            )));
        }
        None => {
            let answer = ask(
                cx,
                &format!(
                    "      Host key {} ({}). Is this the server you mean? [yes/no] ",
                    host.fingerprint, host.kind
                ),
            )?;
            if answer != "yes" {
                return Err(Fail::Ended("Nothing was sent to the server.".to_owned()));
            }
        }
    }
    Ok(())
}

/// The release folder that was given: its list and its signature, checked before anything is sent anywhere.
pub(crate) fn given_release(
    folder: Option<&Path>,
    require: bool,
    tools: &dyn sw_release::Tools,
) -> Result<Option<Signature>, Fail> {
    folder
        .map(|folder| required(require, release::check(folder, tools)?))
        .transpose()
}

/// The release for the server's processor, out of the folder that was given or downloaded, and checked.
pub(crate) fn fetch(
    cx: &mut Cx<'_>,
    given: Option<(&Path, Signature)>,
    require: bool,
    arch: &str,
    tools: &dyn sw_release::Tools,
) -> Result<Release, Fail> {
    let (release, signature) = if let Some((folder, signature)) = given {
        (release::load(folder, arch)?, signature)
    } else {
        if require && !tools.cosign_present() {
            required(true, Signature::NoCosign)?;
        }
        note(cx, &format!("Downloading v{VERSION} from GitHub."));
        release::download(VERSION, arch, tools)?
    };
    required(require, signature)?;
    note(cx, &release::checked(&release.name, signature));
    Ok(release)
}

/// The way to be root on a server that StarWalk can run on.
pub(crate) fn usable(look: &Look) -> Result<Root, Fail> {
    if look.arch != "x86_64" && look.arch != "aarch64" {
        return Err(Fail::Refused(
            "StarWalk runs on x86_64 and aarch64 servers.".to_owned(),
        ));
    }
    look.root.ok_or_else(|| {
        Fail::Refused(
            "sw needs root on the server. Log in as root, or give your user sudo.".to_owned(),
        )
    })
}

/// `sw node add` on a server.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn add_on(
    cx: &mut Cx<'_>,
    server: &mut dyn Server,
    tools: &dyn sw_release::Tools,
    args: &AddArgs,
    wait: Wait,
) -> Result<(), Fail> {
    let node = args.node.as_str();
    name(node)?;
    ssh::destination(&args.destination)?;
    let wanted = args
        .fingerprint
        .as_deref()
        .map(fingerprint_form)
        .transpose()?;
    let given = given_release(args.release.as_deref(), args.require_signature, tools)?;
    let live = ensure(cx, args.key.clone())?;
    let keys = keys(cx, &live, args)?;
    if !args.replace && report_of(cx, &live, node)?.is_some() {
        return Err(Fail::Refused(format!(
            "Horizon knows {node} already. To enrol it again, add --replace."
        )));
    }

    step(cx, 1, STEPS, "Connecting over SSH", &args.destination);
    confirm_host(cx, server, wanted.as_deref())?;

    let look = server.look()?;
    step(cx, 2, STEPS, "Checking the server", &look.system);
    if look.horizon {
        return Err(Fail::Refused(
            "That server runs Horizon. One machine for both is chosen at setup, not here."
                .to_owned(),
        ));
    }
    let root = usable(&look)?;
    // Software that does not say its version is taken for older, and replaced.
    let older = match (&look.version, Version::parse(VERSION)) {
        (Some(there), Some(here)) if *there > here => {
            return Err(Fail::Refused(
                "That server has newer software than this sw. Install the newer sw on this computer first. Nothing was changed on the server."
                    .to_owned(),
            ));
        }
        (Some(there), Some(here)) => *there < here,
        _ => true,
    };
    let mut kept = match look.policy {
        Some(bytes) => Some((kept_policy(&bytes, node)?, bytes)),
        None => None,
    };
    let release = if look.installed && !older {
        step(cx, 3, STEPS, "Installing the agent", "it is up to date");
        None
    } else {
        if look.installed {
            step(
                cx,
                3,
                STEPS,
                "Updating the agent",
                "its rules and its apps stay",
            );
        } else {
            step(
                cx,
                3,
                STEPS,
                "Installing the agent",
                "unprivileged, with its root helper",
            );
        }
        Some(fetch(
            cx,
            args.release.as_deref().zip(given),
            args.require_signature,
            &look.arch,
            tools,
        )?)
    };
    // Asked before the enrolment begins, so that whoever ends it here has changed nothing.
    let mut clicks = false;
    if let Some((policy, bytes)) = &mut kept
        && is_old(bytes)
        && let Some(new) = ask_daily_clicks(cx, policy, node)?
    {
        *bytes = new
            .to_bytes()
            .map_err(|why| Fail::Failed(format!("Cannot write the policy ({}).", why.code())))?;
        *policy = new;
        clicks = true;
    }
    if root == Root::Asks {
        note(cx, "sudo on the server asks for your password.");
    }
    let begun = server.begin(root, release.as_ref(), node, args.replace)?;
    let (enrol, document, signature) = proof(&begun, node)?;

    // What Root on the server has to add by hand, said at the end.
    let missing = match &kept {
        Some((policy, _)) if policy.signers.is_empty() => Some(
            "Nobody can sign for it yet: its policy names no signer. Root on the server adds one in /etc/starwalk-node/policy.",
        ),
        Some((policy, _)) if !policy.signers.iter().any(|s| s.keys.contains(&keys.own)) => Some(
            "Its policy does not list your signing key. Root on the server adds it in /etc/starwalk-node/policy.",
        ),
        None if keys.signer.is_none() => Some(
            "Nobody can sign for it yet: your signing key is not a security key. Root on the server adds a signer in /etc/starwalk-node/policy.",
        ),
        _ => None,
    };
    let policy = match kept {
        Some((policy, bytes)) => {
            step(
                cx,
                4,
                STEPS,
                if clicks {
                    "Changing its policy"
                } else {
                    "Keeping its policy"
                },
                &if clicks {
                    format!("version {}, with the daily clicks", policy.policy_version)
                } else {
                    format!("version {}, as it is", policy.policy_version)
                },
            );
            bytes
        }
        None => {
            step(
                cx,
                4,
                STEPS,
                "Writing the first policy",
                if keys.signer.is_some() {
                    "your signing key is the only signer"
                } else {
                    "no signer yet"
                },
            );
            Policy::first(node, &live.conf.person, keys.signer.as_ref())
                .to_bytes()
                .map_err(|why| Fail::Failed(format!("Cannot write the policy ({}).", why.code())))?
        }
    };
    // An owner file that is there stays, unless another owner is named (C8 6).
    let owner = keys
        .owner
        .filter(|_| !look.owner || args.owner_key.is_some())
        .map(|key| {
            OwnerFile {
                required: 1,
                keys: vec![key],
            }
            .to_bytes()
        })
        .transpose()
        .map_err(|why| Fail::Failed(format!("Cannot write the owner file ({}).", why.code())))?;

    step(cx, 5, STEPS, "Enrolling", "its certificate is installed");
    let body = parts::write(&[&document, &signature])
        .map_err(|why| Fail::Failed(format!("Cannot pack the enrolment: {why}.")))?;
    let path = if args.replace {
        "/api/v1/nodes?replace=1"
    } else {
        "/api/v1/nodes"
    };
    let response = call(&cx.folder, &live, "POST", path, Some((PARTS, &body)))?;
    if response.status != 200 {
        let clock = (cx.now)().abs_diff(enrol.time) > SKEW - 60;
        return Err(Fail::Failed(match response.refusal() {
            sw_api::Fail::Conflict => {
                format!("Horizon knows {node} already. To enrol it again, add --replace.")
            }
            sw_api::Fail::Forbidden => "Only an Admin adds a server.".to_owned(),
            sw_api::Fail::BadFormat if clock => {
                "Horizon refused the enrolment: the server's clock is wrong. Set it (timedatectl set-ntp true) and run this again.".to_owned()
            }
            _ => net::explain(&response),
        }));
    }
    let not_one = || Fail::Failed("Horizon's answer is not an enrolment.".to_owned());
    let answer = parts::parse(&response.body).map_err(|_| not_one())?;
    let [conf, certificate, ca] = answer.as_slice() else {
        return Err(not_one());
    };
    let horizon = NodeConf::parse(conf)
        .ok()
        .filter(|conf| conf.node == node)
        .ok_or_else(|| Fail::Failed("Horizon's answer is for another server.".to_owned()))?;
    let call_document = Hcall {
        owner: Some(owner.is_some()),
        ..Hcall::default()
    }
    .to_bytes(Verb::EnrolFinish, Direction::Request)
    .map_err(|why| Fail::Failed(format!("Cannot write the call ({}).", why.code())))?;
    let mut frame = vec![
        call_document,
        (*conf).to_vec(),
        (*certificate).to_vec(),
        (*ca).to_vec(),
    ];
    frame.extend(owner);
    frame.push(policy);
    let frame = sw_frame::Frame::new(Verb::EnrolFinish.type_byte(), frame)
        .to_bytes()
        .map_err(|why| Fail::Failed(format!("Cannot pack the end of the enrolment: {why}.")))?;
    if root == Root::Asks {
        note(cx, "sudo asks once more.");
    }
    server.finish(root, &frame)?;

    step(
        cx,
        6,
        STEPS,
        &format!("Waiting for {node}"),
        "it connects out to Horizon",
    );
    // The report key that the server itself made, carried over the person's own SSH (C6 9).
    if let Some(old) = pinned(cx, node)?
        && old != enrol.report_key
    {
        note(
            cx,
            &format!(
                "This replaces the report key that sw had pinned, {}.",
                printed(old.blob())
            ),
        );
    }
    pin_key(cx, node, &enrol.report_key)?;
    let until = Instant::now() + wait.most;
    loop {
        if let Some(held) = report_of(cx, &live, node)?
            && verified(&held, &enrol.report_key, node).is_some()
        {
            break;
        }
        if Instant::now() >= until {
            return Err(Fail::Failed(format!(
                "{node} is enrolled, but it has not reported yet. It must reach {}:{}. On the server, see: sudo journalctl -u starwalk-node",
                horizon.horizon, horizon.agent_port
            )));
        }
        std::thread::sleep(wait.every);
    }
    cx.tty.say(&format!(
        "{node} is enrolled. It appears under Servers. sw pinned its report key, {}.",
        printed(enrol.report_key.blob())
    ));
    if let Some(missing) = missing {
        cx.tty.say(missing);
    }
    Ok(())
}

/// `sw node pin <node>`: pins a node that another Admin added, after the person has compared its key with the
/// server's own (C6 9).
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn pin(cx: &mut Cx<'_>, node: &str) -> Result<(), Fail> {
    name(node)?;
    let live = ensure(cx, None)?;
    let held = report_of(cx, &live, node)?.ok_or_else(|| {
        Fail::Failed(format!(
            "Horizon has no report from {node}. It can be pinned once it has connected."
        ))
    })?;
    let key = claimed_key(&held.signature)
        .filter(|key| verified(&held, key, node).is_some())
        .ok_or_else(|| {
            Fail::Failed(format!(
                "Horizon's report of {node} does not verify. Nothing was pinned."
            ))
        })?;
    match pinned(cx, node)? {
        Some(old) if old == key => {
            cx.tty.say(&format!(
                "{node} is pinned already, with {}.",
                printed(key.blob())
            ));
            return Ok(());
        }
        Some(old) => cx.tty.say(&format!(
            "sw had pinned another key for {node}, {}. Either it was enrolled again, or something is wrong.",
            printed(old.blob())
        )),
        None => {}
    }
    cx.tty.say(&format!(
        "Horizon holds this report key for {node}:\n  {}\nOn the server, print its own with:\n  {KEY_ON_SERVER}",
        printed(key.blob())
    ));
    if ask(cx, "Do the two match? Type yes to pin it: ")? != "yes" {
        return Err(Fail::Ended("Nothing was pinned.".to_owned()));
    }
    pin_key(cx, node, &key)?;
    cx.tty.say(&format!("Pinned {node}."));
    Ok(())
}

/// `sw node revoke <node>`: cuts a server off, after its name is typed.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn revoke(cx: &mut Cx<'_>, node: &str) -> Result<(), Fail> {
    name(node)?;
    let typed = ask(
        cx,
        &format!(
            "Cut {node} off from Horizon? Its apps keep running on it. Type its name to go on: "
        ),
    )?;
    if typed != node {
        return Err(Fail::Ended("Nothing was changed.".to_owned()));
    }
    let live = ensure(cx, None)?;
    let response = call(
        &cx.folder,
        &live,
        "POST",
        &format!("/api/v1/nodes/{node}/revoke"),
        None,
    )?;
    match response.status {
        200 => {
            cx.tty.say(&format!(
                "{node} is cut off. Its apps keep running on the server."
            ));
            Ok(())
        }
        404 => Err(Fail::Failed(format!("Horizon has no server named {node}."))),
        _ => Err(Fail::Failed(net::explain(&response))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Signature, fingerprint_form, fingerprint_in, name, required};

    #[test]
    fn a_required_signature_is_one_that_cosign_verified() {
        use Signature::{Absent, NoCosign, Verified};
        for (require, signature) in [(true, Verified), (false, NoCosign), (false, Absent)] {
            assert!(required(require, signature).is_ok());
        }
        for signature in [NoCosign, Absent] {
            assert!(required(true, signature).is_err(), "{signature:?}");
        }
    }

    /// What `ssh-keygen -l` prints, however it was copied.
    #[test]
    fn a_pasted_fingerprint_is_found() {
        let print = format!("SHA256:{}", "Ab3+/".repeat(9).split_at(43).0);
        let other = format!("SHA256:{}", "a".repeat(43));
        for pasted in [
            print.clone(),
            format!("  256 {print} app-1 (ED25519)\r\n"),
            format!("$ sudo key | ssh-keygen -lf - 256 {print} no comment (ED25519) $"),
            format!("256 {print} app-1 256 {print} app-1"),
        ] {
            assert_eq!(fingerprint_in(&pasted), Some(print.clone()), "{pasted}");
        }
        let cut = print.split_at(40).0;
        for pasted in [
            "",
            "yes",
            "SHA256:",
            cut,
            print.trim_start_matches("SHA256:"),
            &format!("{print} {other}"),
            &format!("{print}x"),
        ] {
            assert_eq!(fingerprint_in(pasted), None, "{pasted}");
        }
    }

    #[test]
    fn what_a_person_types_is_read() {
        let digest = "a".repeat(41) + "+/";
        assert_eq!(
            fingerprint_form(&format!("SHA256:{digest}")).unwrap(),
            fingerprint_form(&digest).unwrap()
        );
        for bad in ["", "SHA256:", "MD5:aa:bb", &"a".repeat(44), &"a".repeat(42)] {
            assert!(fingerprint_form(bad).is_err(), "{bad}");
        }
        name("web-1").unwrap();
        for bad in ["", "Web-1", "web 1", "../etc", "-x"] {
            assert!(name(bad).is_err(), "{bad}");
        }
    }
}
