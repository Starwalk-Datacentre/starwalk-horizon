//! The reader of a case: what a program that uses the vectors has to do. Given the files of one
//! case, it gives the verdict line. The generator checks that every case it makes has the verdict
//! that this reading gives, and a test reads the files on disk the same way.

use std::collections::BTreeMap;

use super::docs;
use crate::frames::{
    AGENT_DOOR, AGENT_DOOR_2, ANSWER, ANSWER_2, ISSUER, ROOT_DOOR, ROOT_DOOR_2, Sender, repack,
    unpack_local, unpack_wire, unpack_wire_2,
};
use crate::internal::receipt_position;
use crate::policy::{self, Bundle};
use crate::prim::{hex, sha256};
use crate::sshsig::{dearmor, keys_from_text, parse_blob, verify};
use crate::text::Refuse;

/// The files of one case, by extension.
pub type Files = BTreeMap<String, Vec<u8>>;

/// The groups whose cases name a verb in `<case>.verb`.
pub const VERB_GROUPS: [&str; 6] = [
    "hcall",
    "hcall-answer",
    "icall",
    "icall-answer",
    "hcall-2",
    "hcall-2-answer",
];

fn line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_end_matches('\n')
        .to_string()
}

fn refused(e: Refuse) -> String {
    format!("refuse {}", e.code.as_str())
}

fn accepted_digest(bytes: &[u8]) -> String {
    format!("accept sha256:{}", hex(&sha256(bytes)))
}

/// The verdict of a case of `group`, from its files.
#[must_use]
pub fn evaluate(group: &str, files: &Files) -> String {
    let get = |ext: &str| files.get(ext).map_or(&[][..], Vec::as_slice);
    match group {
        "sshsig" => {
            let Some(keys) = std::str::from_utf8(get("keys"))
                .ok()
                .and_then(keys_from_text)
            else {
                return "refuse internal".to_string();
            };
            match verify(get("sig"), get("msg"), get("ns"), &keys) {
                Ok(v) => match (v.flags, v.counter) {
                    (Some(f), Some(c)) => format!("accept flags={f} counter={c}"),
                    _ => "accept".to_string(),
                },
                Err(e) => refused(e),
            }
        }
        "sshsig-file" => match dearmor(get("in")) {
            Ok(blob) => accepted_digest(&blob),
            Err(e) => refused(e),
        },
        "sshsig-blob" => match parse_blob(get("in")) {
            Ok(_) => accepted_digest(get("in")),
            Err(e) => refused(e),
        },
        "sshsig-ecdsa" => super::ecdsa_cases::verdict(get("in")),
        "bundle" => {
            let sigs: Vec<Vec<u8>> = ["sig1", "sig2", "sig3", "sig4"]
                .iter()
                .filter_map(|e| files.get(*e).cloned())
                .collect();
            let node = line(get("node"));
            let bundle = Bundle {
                policy: get("in"),
                signatures: &sigs,
                owner: get("owner"),
                node: &node,
            };
            match policy::check_bundle(&bundle) {
                Ok(doc) => accepted_digest(&crate::text::write(&doc, &crate::schemas::POLICY)),
                Err(e) => refused(e),
            }
        }
        "intent-signed" => {
            let sigs: Vec<Vec<u8>> = (1..=9)
                .filter_map(|i| files.get(&format!("sig{i}")).cloned())
                .collect();
            let Some(keys) = std::str::from_utf8(get("keys"))
                .ok()
                .and_then(keys_from_text)
            else {
                return "refuse internal".to_string();
            };
            match policy::check_signed_intent(get("in"), &sigs, &keys) {
                Ok(doc) => accepted_digest(&crate::text::write(&doc, &crate::schemas::INTENT)),
                Err(e) => refused(e),
            }
        }
        "frame" => {
            let input = get("in");
            frame_verdict(match line(get("sender")).as_str() {
                "horizon" => unpack_wire(input, Sender::Horizon),
                "node-2" => unpack_wire_2(input, Sender::Node),
                "horizon-2" => unpack_wire_2(input, Sender::Horizon),
                _ => unpack_wire(input, Sender::Node),
            })
        }
        "lframe" => {
            let which = line(get("table"));
            let (table, other): (&[_], Option<&[_]>) = match which.as_str() {
                "agent" => (&AGENT_DOOR, Some(&ROOT_DOOR)),
                "root" => (&ROOT_DOOR, Some(&AGENT_DOOR)),
                "answer" => (&ANSWER, None),
                "agent-2" => (&AGENT_DOOR_2, Some(&ROOT_DOOR_2)),
                "root-2" => (&ROOT_DOOR_2, Some(&AGENT_DOOR_2)),
                "answer-2" => (&ANSWER_2, None),
                _ => (&ISSUER, None),
            };
            frame_verdict(unpack_local(get("in"), table, other))
        }
        "line-order" => super::text_cases::line_order(get("in")),
        "receipt-position" => match receipt_position(get("in")) {
            Ok((epoch, rseq)) => format!("accept epoch={epoch} rseq={rseq}"),
            Err(e) => refused(e),
        },
        _ => {
            let verb = files.get("verb").map(|v| line(v));
            match docs::read(group, get("in"), verb.as_deref()) {
                Ok(canonical) => accepted_digest(&canonical),
                Err(e) => refused(e),
            }
        }
    }
}

fn frame_verdict(result: Result<crate::frames::Frame, Refuse>) -> String {
    match result {
        Ok(frame) => {
            repack(&frame).map_or_else(|| "refuse internal".to_string(), |b| accepted_digest(&b))
        }
        Err(e) => refused(e),
    }
}
