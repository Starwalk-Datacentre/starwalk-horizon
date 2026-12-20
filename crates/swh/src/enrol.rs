//! Enrolling this machine as a node, in single machine mode (C8 6 steps 3 to 6, done as root with no SSH and no
//! session, C9 8): the helper makes the node's keys, the issuer its certificate, Horizon records it, and the
//! node gets the first policy (C3 8), signed for by the security key of the first person if there is one.

use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sw_docs::config::Mode;
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::policy::{Environment, Signer, Star};
use sw_docs::{Enrol, ErrorDoc, Icall, NodeConf, NodeRecord, Op, OwnerFile, Policy, RecordState};
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE};
use sw_horizon::{issuer, registry};
use sw_sig::{Namespace, Require};
use sw_store::People;
use sw_text::{KeyKind, PublicKey};

use crate::finish::config;
use crate::host::{Host, must};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, files};

/// The longest the helper takes to answer (C10 4.5), with room.
const WITHIN: Duration = Duration::from_secs(20);
/// Where the sample app comes from, `traefik/whoami` pinned by digest (the phase 1 plan). Nodes take images from
/// nowhere else until root or a bundle says so.
const SAMPLE_REGISTRY: &str = "docker.io";
/// A node's clock and Horizon's agree to within this (C8 6).
const SKEW: u64 = 300;

fn failed(what: &str) -> impl Fn(io::Error) -> Fail {
    let what = what.to_owned();
    move |e| Fail::Failed(format!("{what}: {e}"))
}

fn refused(what: &str) -> impl Fn(sw_text::Refusal) -> Fail {
    let what = what.to_owned();
    move |r| Fail::Failed(format!("{what} is refused: {}", r.code()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Installs the node software of this release on this machine (C9 9), from the folder its programs are in.
///
/// # Errors
/// The node installer's, which names what is missing.
pub fn install_node(paths: &Paths, host: &dyn Host) -> Result<(), Fail> {
    let programs = paths.programs();
    let node = programs.join("starwalk-node-priv");
    let (Some(node), Some(programs)) = (node.to_str(), programs.to_str()) else {
        return Err(Fail::Failed("a path that is not text".to_owned()));
    };
    must(host, node, &["install", programs]).map_err(Fail::Failed)?;
    Ok(())
}

/// What the helper answers on its root socket.
enum Helper {
    Ok(Vec<Vec<u8>>),
    Refused(String),
}

fn ask(paths: &Paths, verb: Verb, call: &Hcall, parts: Vec<Vec<u8>>) -> Result<Helper, Fail> {
    let mut all = vec![call.to_bytes().map_err(refused("the call"))?];
    all.extend(parts);
    let answer = sw_frame::ask(
        &paths.node_socket,
        &Frame::new(verb.type_byte(), all),
        WITHIN,
    )
    .map_err(|e| Fail::Failed(format!("the node's helper: {e}")))?;
    match answer.ftype {
        OK_TYPE => Ok(Helper::Ok(answer.parts)),
        ERROR_TYPE => Ok(Helper::Refused(
            answer
                .parts
                .first()
                .and_then(|p| ErrorDoc::parse(p).ok())
                .map_or_else(|| "internal".to_owned(), |e| e.code),
        )),
        _ => Err(Fail::Failed(
            "the node's helper answered with no frame".to_owned(),
        )),
    }
}

/// The node's new keys and the proof that it holds its TLS key.
fn begin(paths: &Paths, node: &str) -> Result<Enrol, Fail> {
    let mut call = Hcall {
        node: Some(node.to_owned()),
        ..Hcall::default()
    };
    let parts = match ask(paths, Verb::EnrolBegin, &call, Vec::new())? {
        // Enrolled before, by a run that did not reach the end.
        Helper::Refused(code) if code == "already_enrolled" => {
            call.replace = Some(true);
            match ask(paths, Verb::EnrolBegin, &call, Vec::new())? {
                Helper::Ok(parts) => parts,
                Helper::Refused(code) => {
                    return Err(Fail::Failed(format!("the node refused: {code}")));
                }
            }
        }
        Helper::Ok(parts) => parts,
        Helper::Refused(code) => return Err(Fail::Failed(format!("the node refused: {code}"))),
    };
    let [_, document, signature] = parts.as_slice() else {
        return Err(Fail::Failed("the node sent no enrolment".to_owned()));
    };
    let enrol = Enrol::parse(document).map_err(refused("the enrolment"))?;
    if enrol.node != node {
        return Err(Fail::Failed("the enrolment is for another node".to_owned()));
    }
    if enrol.time.abs_diff(now()) > SKEW {
        return Err(Fail::Failed("the enrolment is too old".to_owned()));
    }
    sw_sig::verify(
        signature,
        document,
        Namespace::Csr,
        &[enrol.public_key.blob()],
        Require::Software,
    )
    .map_err(refused("the node's proof"))?;
    Ok(enrol)
}

/// The first person of setup and their security key, if they registered one.
fn first_person(paths: &Paths) -> Result<(String, Option<PublicKey>), Fail> {
    let path = paths.layout.app_db();
    if !path.exists() {
        return Err(Fail::Failed("Horizon has no people yet".to_owned()));
    }
    let people = People::open(&path).map_err(|e| Fail::Failed(format!("the people: {e}")))?;
    let person = people
        .list()
        .map_err(|e| Fail::Failed(format!("the people: {e}")))?
        .into_iter()
        .find(|p| p.first)
        .ok_or_else(|| Fail::Failed("the first person is not recorded".to_owned()))?;
    let key = people
        .keys()
        .map_err(|e| Fail::Failed(format!("the people: {e}")))?
        .into_iter()
        .filter(|(owner, _, _)| *owner == person.name)
        .filter_map(|(_, line, _)| PublicKey::parse(&line).ok())
        .find(|key| key.kind() == KeyKind::Hardware);
    Ok((person.name, key))
}

/// The first policy of a node (C3 8).
fn first_policy(node: &str, person: &str, key: Option<&PublicKey>) -> Policy {
    Policy {
        policy_version: 1,
        applies_to: Star::Only(vec![node.to_owned()]),
        max_validity: 3600,
        registries: vec![SAMPLE_REGISTRY.to_owned()],
        memory_mb_per_app: 512,
        cpu_millis_per_app: None,
        apps_max: 20,
        app_ports_first: None,
        app_ports_last: None,
        power_config: false,
        power_self_update: false,
        power_software_keys: false,
        environments: ["production", "staging"]
            .map(|name| Environment {
                name: name.to_owned(),
                signers: 1,
                verify_required: None,
            })
            .to_vec(),
        apps: Vec::new(),
        signers: key
            .map(|key| Signer {
                person: person.to_owned(),
                keys: vec![key.clone()],
                apps: Star::All,
                actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
            })
            .into_iter()
            .collect(),
    }
}

/// `swh enrol-local`.
///
/// # Errors
/// The mode is not single, or a step did not work.
pub fn enrol_local(paths: &Paths, host: &dyn Host, out: &mut Report<'_>) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    let config = config(paths)?;
    let (Mode::Single, Some(node)) = (config.mode, config.node.as_deref()) else {
        return Err(Fail::Failed(
            "Horizon does not run on the same machine as its apps here".to_owned(),
        ));
    };
    if matches!(
        registry::look(&paths.layout, node),
        registry::Lookup::Active(_)
    ) {
        out.line(&format!("{node} is enrolled already."));
        return Ok(());
    }
    let (person, key) = first_person(paths)?;
    let enrol = begin(paths, node)?;
    let call = Icall {
        node: Some(node.to_owned()),
        public_key: Some(enrol.public_key.clone()),
        ..Icall::default()
    };
    let answer = issuer::call(&paths.layout.issuer_root_socket(), Op::IssueNode, &call)
        .map_err(|e| Fail::Failed(e.to_string()))?;
    let certificate = answer
        .rest
        .first()
        .cloned()
        .ok_or_else(|| Fail::Failed("the issuer sent no certificate".to_owned()))?;
    // The issuer's folder: read without following a link.
    let root = sw_files::read(&paths.layout.agent_ca(), 16 * 1024)
        .map_err(failed("the agent CA"))?
        .ok_or_else(|| Fail::Failed("there is no agent CA".to_owned()))?;
    record(paths, host, node, &enrol.report_key, &person)?;
    let conf = NodeConf {
        node: node.to_owned(),
        horizon: config.address.clone(),
        agent_port: config.agent_port,
    };
    let mut parts = vec![
        conf.to_bytes().map_err(refused("the node's config"))?,
        certificate,
        root,
    ];
    if let Some(key) = &key {
        let owner = OwnerFile {
            required: 1,
            keys: vec![key.clone()],
        };
        parts.push(owner.to_bytes().map_err(refused("the owner file"))?);
    }
    parts.push(
        first_policy(node, &person, key.as_ref())
            .to_bytes()
            .map_err(refused("the first policy"))?,
    );
    let finish = Hcall {
        owner: Some(key.is_some()),
        ..Hcall::default()
    };
    match ask(paths, Verb::EnrolFinish, &finish, parts)? {
        Helper::Ok(_) => {}
        Helper::Refused(code) => {
            return Err(Fail::Failed(format!(
                "the node refused the enrolment: {code}"
            )));
        }
    }
    if key.is_some() {
        out.line(&format!(
            "This machine is enrolled as {node}. {person}'s security key may sign for it."
        ));
    } else {
        out.line(&format!("This machine is enrolled as {node}. Nothing may sign for it yet: add a signer to its policy as root."));
    }
    Ok(())
}

/// The node's record, as the web process writes it (C10 9.4), and its own to change later.
fn record(
    paths: &Paths,
    host: &dyn Host,
    node: &str,
    report_key: &PublicKey,
    by: &str,
) -> Result<(), Fail> {
    let time = now();
    let record = NodeRecord {
        node: node.to_owned(),
        report_key: report_key.clone(),
        state: RecordState::Active,
        enrolled: time,
        by: by.to_owned(),
        changed: time,
    };
    registry::write(&paths.layout, &record).map_err(failed("the node's record"))?;
    give_to_web(paths, host, node)
}

/// Gives a registry record to the web process, which owns the folder and reads the records.
pub(crate) fn give_to_web(paths: &Paths, host: &dyn Host, node: &str) -> Result<(), Fail> {
    let path = paths.layout.registry().join(node);
    let (uid, _) = host
        .user("swh-web")
        .ok_or_else(|| Fail::Failed("there is no user swh-web".to_owned()))?;
    let gid = host
        .group("swh-inbox")
        .ok_or_else(|| Fail::Failed("there is no group swh-inbox".to_owned()))?;
    host.chown(&path, uid, gid)
        .map_err(failed("the node's record"))?;
    if !files::there(&path) {
        return Err(Fail::Failed("the node's record is gone".to_owned()));
    }
    Ok(())
}
