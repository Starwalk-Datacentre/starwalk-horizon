//! What a server says of itself, through Horizon: its newest report, and what it finds out about an image (C6 6 and 7.2).
//! Both are signed by the server's report key. Only the key that this computer pinned counts, and never one that Horizon
//! names (C6 9).

use sw_api::reply::Response;
use sw_api::{TEXT, parts};
use sw_docs::SwNode;
use sw_docs::v2::facts::{Facts, Image};
use sw_docs::v2::lookup::Outcome;
use sw_docs::v2::report::Report;
use sw_docs::v2::wire::{Lines, Read, ReadKind};
use sw_sig::{Namespace, Require, claimed_key, new_id, verify};
use sw_text::{PublicKey, Refusal};

use crate::Fail;
use crate::commands::call;
use crate::net;
use crate::request::Line;
use crate::write::Typed;

/// How far the time of an answer may be from now (C8 5).
const NEAR: u64 = 120;

fn forged(node: &str) -> Fail {
    Fail::Refused(format!(
        "Horizon gave an answer in the name of {node} that {node} did not sign. Do not approve anything there, and tell whoever runs Horizon. If somebody added {node} again since you pinned it, compare its new key in a terminal: sw node pin {node}"
    ))
}

/// The document, if the pinned key signed it.
fn signed<'a>(body: &'a [u8], key: &PublicKey, node: &str) -> Result<&'a [u8], Fail> {
    let all = parts::parse(body)
        .map_err(|_| Fail::Failed(format!("Horizon's answer is not one of {node}.")))?;
    let [document, signature] = all.as_slice() else {
        return Err(Fail::Failed(format!(
            "Horizon's answer is not one of {node}."
        )));
    };
    verify(
        signature,
        document,
        Namespace::Report,
        &[key.blob()],
        Require::Software,
    )
    .map_err(|_| forged(node))?;
    Ok(document)
}

/// Why something that the server signed does not read: one of the two programs is older than the other.
fn unreadable(node: &str, why: Refusal) -> Fail {
    Fail::Refused(if why == Refusal::BadVersion {
        format!(
            "{node} and sw do not have the same version. Update the one that is older: sw with the command on the page of a server, {node} with sw node update."
        )
    } else {
        format!(
            "sw cannot read what {node} says ({why}). Install sw again, from the newest release."
        )
    })
}

fn failed(response: &Response, node: &str) -> Fail {
    Fail::Failed(match response.refusal() {
        sw_api::Fail::NodeOffline => {
            format!("{node} is not connected to Horizon now. Try again when it is back.")
        }
        sw_api::Fail::Timeout => format!("{node} did not answer in time. Try again."),
        sw_api::Fail::BadVersion => {
            format!("{node} still has 0.1.0. Update it first, in a terminal: sw node update")
        }
        _ => net::explain(response),
    })
}

/// The newest report that Horizon has of the server, as it came.
fn newest(line: Line<'_>, node: &str) -> Result<Response, Fail> {
    let path = format!("/api/v1/nodes/{node}/report");
    let response = call(line.folder, line.live, "GET", &path, None)?;
    match response.status {
        200 => Ok(response),
        404 => Err(Fail::Failed(format!(
            "Horizon has no report of {node} yet."
        ))),
        _ => Err(failed(&response, node)),
    }
}

/// The key that signed the newest report which Horizon has of a server. Nobody has compared it, so it says nothing of
/// the server before a person did (C6 9).
pub(crate) fn unproven(line: Line<'_>, node: &str) -> Result<PublicKey, Fail> {
    let response = newest(line, node)?;
    let wrong = || {
        Fail::Refused(format!(
            "What Horizon has from {node} is not signed as a report of {node}. Approve nothing there, and tell whoever runs Horizon."
        ))
    };
    let all = parts::parse(&response.body).map_err(|_| wrong())?;
    let key = all.last().and_then(|signature| claimed_key(signature));
    let key = key.ok_or_else(wrong)?;
    let document = signed(&response.body, &key, node).map_err(|_| wrong())?;
    let report = Report::parse(document).map_err(|why| unreadable(node, why))?;
    if report.node == node {
        Ok(key)
    } else {
        Err(wrong())
    }
}

/// The newest report, if the pinned key signed it.
pub(crate) fn report(line: Line<'_>, pin: &SwNode) -> Result<Report, Fail> {
    let node = pin.node.as_str();
    let response = newest(line, node)?;
    let document = signed(&response.body, &pin.report_key, node)?;
    let report = Report::parse(document).map_err(|why| unreadable(node, why))?;
    if report.node != node {
        return Err(forged(node));
    }
    let seen = (pin.epoch.unwrap_or(0), pin.seq.unwrap_or(0));
    if (report.epoch, report.seq) < seen {
        return Err(Fail::Refused(format!(
            "Horizon shows a report of {node} that is older than one this computer has seen. Check it in a terminal: sw receipts {node}"
        )));
    }
    Ok(report)
}

/// What the server finds out about an image, asked now. It can take half a minute, so the clock is read again after it.
pub(crate) fn image(
    line: Line<'_>,
    pin: &SwNode,
    typed: &Typed,
    now: fn() -> u64,
) -> Result<Image, Fail> {
    let node = pin.node.as_str();
    let bad = |why: Refusal| Fail::Failed(format!("A question that sw cannot write: {why}."));
    let question = Read {
        id: new_id().map_err(bad)?,
        kind: ReadKind::Image,
        app: None,
        container: None,
        docker: Vec::new(),
        image: Some((typed.source.clone(), typed.tag.clone())),
        lines: Lines::default(),
    };
    let question = question.to_bytes().map_err(bad)?;
    let path = format!("/api/v1/nodes/{node}/facts");
    let body = Some((TEXT, question.as_slice()));
    let response = call(line.folder, line.live, "POST", &path, body)?;
    if response.status != 200 {
        return Err(failed(&response, node));
    }
    let document = signed(&response.body, &pin.report_key, node)?;
    let facts = Facts::parse(document).map_err(|why| unreadable(node, why))?;
    answer(facts, node, typed, now())
}

/// The answer, if it is one to this question and of now. Horizon could keep an old one, or give one to another question.
fn answer(facts: Facts, node: &str, typed: &Typed, now: u64) -> Result<Image, Fail> {
    if facts.node != node {
        return Err(forged(node));
    }
    if facts.source != typed.source || facts.asked != typed.tag {
        return Err(Fail::Refused(format!(
            "Horizon gave what {node} said about another image. Try again. If it stays like this, tell whoever runs Horizon."
        )));
    }
    if facts.time.abs_diff(now) > NEAR {
        return Err(Fail::Refused(format!(
            "What {node} said about the image is not of now. Its clock or the one of this computer is wrong, or Horizon gave an old answer."
        )));
    }
    let name = format!("{}:{}", typed.source, typed.tag);
    facts.found.map(|image| *image).map_err(|code| {
        let registry = &typed.source.registry;
        Fail::Refused(match Outcome::from_word(&code) {
            Some(Outcome::NotFound) => format!(
                "{node} found no image {name}. Check how it is written. An image that needs a password cannot be added yet."
            ),
            Some(Outcome::RegistryLimit) => format!(
                "{registry} takes no more questions from {node} for now. Try again in an hour."
            ),
            Some(Outcome::Unreachable) => format!("{node} cannot reach {registry}."),
            _ => format!("{node} cannot use what {registry} says about {name} ({code})."),
        })
    })
}
