//! The product against the second reader (docs/phase1-plan.md step 1.1): every case in
//! `tests/vectors/` is read by the product's code, and its verdict is compared with the one that
//! `sw-ref` wrote down. `tests/vectors/README.md` states the shape of a case.
//!
//! Nothing here reads the second reader's code. The verdict files are plain text.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead};
use std::path::Path;

use sw_docs::hcall::{Direction, Hcall, Verb};
use sw_docs::icall::{self, Icall, Op};
use sw_docs::{
    Bye, Challenge, Config, Csr, Denylist, Enrol, ErrorDoc, Hello, Intent, IssuerState, Keys, Logs,
    NodeConf, NodeKey, NodeRecord, NodeSerials, NodeState, OwnerFile, Person, Policy, Proposals,
    Read, Receipt, Report as NodeReport, Sending, SessionDoc, Stored, Welcome, Work, WorkAck, v2,
};
use sw_policy::{bundle, intent};
use sw_sig::{Namespace, Require, armor, check_blob, check_ecdsa, sha256, verify};
use sw_text::{
    Cell, Field, Fields, Order, PublicKey, Refusal, Scalar, Schema, SectionKind, Type, Value,
    VersionLine,
};

/// The groups that no product code reads yet, each with the step of the plan that adds it. None is left:
/// the four of step 1.5 are read now.
pub const LATER: [(&str, &str); 0] = [];

/// The files of one case, by their endings.
pub type Files = BTreeMap<String, Vec<u8>>;

/// A case where the two readings differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch {
    /// The group folder.
    pub group: String,
    /// The case's name.
    pub case: String,
    /// The verdict of the second reader.
    pub expected: String,
    /// The verdict of the product.
    pub got: String,
}

/// What a run over the vectors found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The number of cases the product read, by group.
    pub checked: BTreeMap<String, usize>,
    /// The cases where the two differ.
    pub mismatches: Vec<Mismatch>,
    /// The cases that the product's interface cannot express, as `group/case`. A signature case
    /// that expects a namespace which C1 6.1 does not have is one: the product takes a namespace
    /// from that list only.
    pub not_expressible: Vec<String>,
    /// The groups that are read in a later step, with their number of cases.
    pub later: BTreeMap<String, usize>,
    /// Folders that are in neither list: a new group must be put in one.
    pub unknown: Vec<String>,
}

impl Report {
    /// The number of cases the product read.
    #[must_use]
    pub fn total(&self) -> usize {
        self.checked.values().sum()
    }

    /// Reads one case and compares.
    fn read(&mut self, group: &str, case: &str, files: &Files) {
        let Some(got) = verdict(group, files) else {
            self.not_expressible.push(format!("{group}/{case}"));
            return;
        };
        let expected = files
            .get("verdict")
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_default();
        *self.checked.entry(group.to_owned()).or_default() += 1;
        if expected != format!("{got}\n") {
            self.mismatches.push(Mismatch {
                group: group.to_owned(),
                case: case.to_owned(),
                expected: expected.trim_end().to_owned(),
                got,
            });
        }
    }
}

/// Reads every case below `dir`.
///
/// # Errors
/// An error of the file system.
pub fn run(dir: &Path) -> io::Result<Report> {
    let mut report = Report::default();
    let mut groups = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            groups.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    groups.sort();

    for group in groups {
        let cases = read_group(&dir.join(&group))?;
        if LATER.iter().any(|(name, _)| *name == group) {
            report.later.insert(group, cases.len());
            continue;
        }
        if !is_covered(&group) {
            report.unknown.push(group);
            continue;
        }
        for (case, files) in &cases {
            report.read(&group, case, files);
        }
    }
    Ok(report)
}

/// Reads the cases of `sw-ref more`: one on each line, as the group and then each file as `<ending>:<hex>`. A
/// case is called by the number of its line.
///
/// # Errors
/// An error of the reader, or `InvalidData` for a line that is not such a case.
pub fn run_lines(lines: impl BufRead) -> io::Result<Report> {
    let mut report = Report::default();
    for (n, line) in lines.lines().enumerate() {
        let line = line?;
        let mut words = line.split(' ');
        let group = words.next().unwrap_or_default();
        let files: Option<Files> = words
            .map(|word| {
                let (ending, hex) = word.split_once(':')?;
                Some((ending.to_owned(), unhex(hex)?))
            })
            .collect();
        let Some(files) = files.filter(|files| files.contains_key("verdict")) else {
            let why = format!("line {} is not a case", n + 1);
            return Err(io::Error::new(io::ErrorKind::InvalidData, why));
        };
        if is_covered(group) {
            report.read(group, &format!("line-{}", n + 1), &files);
        } else if !report.unknown.iter().any(|known| known == group) {
            report.unknown.push(group.to_owned());
        }
    }
    Ok(report)
}

/// The bytes that lowercase hex stands for.
fn unhex(hex: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some((digit(high)? << 4) | digit(low)?))
        .collect()
}

/// The groups that the product reads today.
fn is_covered(group: &str) -> bool {
    matches!(
        group,
        "intent"
            | "policy"
            | "owner"
            | "nodestate"
            | "nodekey"
            | "noderecord"
            | "issuerstate"
            | "nodeserials"
            | "denylist"
            | "config"
            | "person"
            | "hcall"
            | "hcall-answer"
            | "icall"
            | "icall-answer"
            | "sshsig"
            | "sshsig-file"
            | "sshsig-blob"
            | "sshsig-ecdsa"
            | "bundle"
            | "intent-signed"
            | "hello"
            | "welcome"
            | "bye"
            | "work"
            | "workack"
            | "read"
            | "stored"
            | "csr"
            | "receipt"
            | "report"
            | "logs"
            | "enrol"
            | "nodeconf"
            | "error"
            | "challenge"
            | "session"
            | "open"
            | "window"
            | "allowed"
            | "keys"
            | "proposals"
            | "sending"
            | "changes"
            | "held"
            | "frame"
            | "lframe"
            | "receipt-position"
            | "types"
            | "line-order"
            | "policy-2"
            | "click"
            | "ask"
            | "answer"
            | "work-2"
            | "workack-2"
            | "read-2"
            | "receipt-2"
            | "report-2"
            | "logs-2"
            | "hcall-2"
            | "hcall-2-answer"
            | "nodestate-2"
            | "appstate"
            | "intent-2"
            | "list"
            | "lookup"
            | "found"
            | "versions"
            | "facts"
    )
}

/// The cases of a group: every file that has a `.verdict` beside it, by name.
fn read_group(dir: &Path) -> io::Result<BTreeMap<String, Files>> {
    let mut cases: BTreeMap<String, Files> = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some((case, ending)) = name.rsplit_once('.') {
            let bytes = fs::read(entry.path())?;
            cases
                .entry(case.to_owned())
                .or_default()
                .insert(ending.to_owned(), bytes);
        }
    }
    cases.retain(|_, files| files.contains_key("verdict"));
    Ok(cases)
}

fn file<'a>(files: &'a Files, ending: &str) -> &'a [u8] {
    files.get(ending).map_or(&[], Vec::as_slice)
}

fn refused(code: Refusal) -> String {
    format!("refuse {code}")
}

fn accepted(bytes: &[u8]) -> String {
    match sha256(bytes) {
        Ok(digest) => {
            let mut line = String::from("accept sha256:");
            for byte in digest {
                line.push_str(&format!("{byte:02x}"));
            }
            line
        }
        Err(code) => refused(code),
    }
}

/// The product's verdict line for one case, or `None` when its interface cannot express the case.
#[must_use]
pub fn verdict(group: &str, files: &Files) -> Option<String> {
    let input = file(files, "in");
    Some(match group {
        "sshsig" => signature(files)?,
        "bundle" => bundle(files),
        "intent-signed" => signed_intent(files),
        "frame" => wire_frame(files),
        "lframe" => local_frame(files),
        "line-order" => match line_order(input) {
            Ok(word) => format!("accept {word}"),
            Err(code) => refused(code),
        },
        "receipt-position" => match sw_journal::position::read(input) {
            Ok(at) => format!("accept epoch={} rseq={}", at.epoch, at.rseq),
            Err(code) => refused(code),
        },
        "sshsig-file" => match armor::decode(input) {
            Ok(blob) => accepted(&blob),
            Err(code) => refused(code),
        },
        "sshsig-ecdsa" => match check_ecdsa(input) {
            Ok(()) => accepted(input),
            Err(code) => refused(code),
        },
        "sshsig-blob" => match check_blob(input) {
            Ok(()) => accepted(input),
            Err(code) => refused(code),
        },
        _ => {
            let verb = String::from_utf8_lossy(file(files, "verb"));
            let verb = verb.trim_end_matches('\n');
            // A verb that no call has: the frame refuses its type byte before the document is
            // read (C10 3.2), which is step 1.2.
            let version_2 = matches!(group, "hcall-2" | "hcall-2-answer");
            if version_2 && v2::hcall::Verb::from_name(verb).is_none() {
                return None;
            }
            if group.starts_with("hcall")
                && !version_2
                && Verb::ALL.iter().all(|v| v.name() != verb)
            {
                return None;
            }
            if group.starts_with("icall") && Op::ALL.iter().all(|o| o.name() != verb) {
                return None;
            }
            match canonical(group, input, verb) {
                Ok(bytes) => accepted(&bytes),
                Err(code) => refused(code),
            }
        }
    })
}

/// A frame of C5 4, from the sender in `.sender`.
fn wire_frame(files: &Files) -> String {
    let table = match String::from_utf8_lossy(file(files, "sender")).trim_end() {
        "node" => sw_frame::from_node(),
        "horizon" => sw_frame::from_horizon(),
        "node-2" => sw_frame::v2::from_node(),
        "horizon-2" => sw_frame::v2::from_horizon(),
        _ => return refused(Refusal::Internal),
    };
    packed(sw_frame::parse(file(files, "in"), &table))
}

/// A frame of a local socket (C10 3.2), against the table in `.table`.
fn local_frame(files: &Files) -> String {
    let table = match String::from_utf8_lossy(file(files, "table")).trim_end() {
        "agent" => sw_frame::AGENT_DOOR,
        "root" => sw_frame::ROOT_DOOR,
        "answer" => sw_frame::ANSWER_ANY,
        "issuer" => sw_frame::ISSUER_DOOR,
        "agent-2" => sw_frame::v2::AGENT_DOOR,
        "root-2" => sw_frame::v2::ROOT_DOOR,
        "answer-2" => sw_frame::v2::ANSWER_ANY,
        _ => return refused(Refusal::Internal),
    };
    packed(sw_frame::parse(file(files, "in"), &table))
}

fn packed(result: Result<sw_frame::Frame, sw_frame::Reject>) -> String {
    match result.and_then(|frame| frame.to_bytes()) {
        Ok(bytes) => accepted(&bytes),
        Err(code) => format!("refuse {code}"),
    }
}

/// The signature files of a case, `.sig1` and on.
fn signature_files(files: &Files) -> Vec<&[u8]> {
    (1..=9)
        .filter_map(|n| files.get(&format!("sig{n}")).map(Vec::as_slice))
        .collect()
}

/// The trusted keys of a `.keys` file, as blobs. `None` when a line is not a key.
fn key_blobs(files: &Files) -> Option<Vec<Vec<u8>>> {
    String::from_utf8_lossy(file(files, "keys"))
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| PublicKey::parse(line).ok().map(|key| key.blob().to_vec()))
        .collect()
}

/// A bundle case: steps 1 to 4 of C4 5, with the node's owner file and name.
fn bundle(files: &Files) -> String {
    let node = String::from_utf8_lossy(file(files, "node"));
    // The owner file is the node's own, so a bad one is its own fault.
    let Ok(owner) = OwnerFile::parse(file(files, "owner")) else {
        return refused(Refusal::Internal);
    };
    match bundle::check(
        file(files, "in"),
        &signature_files(files),
        &owner,
        node.trim_end_matches('\n'),
    ) {
        Ok((policy, _)) => match policy.to_bytes() {
            Ok(bytes) => accepted(&bytes),
            Err(code) => refused(code),
        },
        Err((code, _)) => format!("refuse {code}"),
    }
}

/// A signed intent: steps 1 to 4 of C2 5, with the signer keys of a policy.
fn signed_intent(files: &Files) -> String {
    let Some(keys) = key_blobs(files) else {
        return refused(Refusal::Internal);
    };
    let keys: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    match intent::check(file(files, "in"), &signature_files(files), &keys, true) {
        Ok(intent) => match intent.to_bytes() {
            Ok(bytes) => accepted(&bytes),
            Err(code) => refused(code),
        },
        Err(code) => format!("refuse {code}"),
    }
}

/// A signature case: C1 6.4 with the keys and the namespace of the case.
fn signature(files: &Files) -> Option<String> {
    let namespace = Namespace::ALL
        .into_iter()
        .find(|n| n.as_str().as_bytes() == file(files, "ns"))?;
    let mut keys = Vec::new();
    for line in String::from_utf8_lossy(file(files, "keys")).lines() {
        if line.is_empty() {
            continue;
        }
        match PublicKey::parse(line) {
            Ok(key) => keys.push(key.blob().to_vec()),
            // The trusted keys are the reader's own state, so a bad one is its own fault.
            Err(_) => return Some(refused(Refusal::Internal)),
        }
    }
    let result = verify(
        file(files, "sig"),
        file(files, "msg"),
        namespace,
        &keys,
        Require::Any,
    );
    Some(match result {
        Ok(verified) => match (verified.flags, verified.counter) {
            (Some(flags), Some(counter)) => format!("accept flags={flags} counter={counter}"),
            _ => "accept".to_owned(),
        },
        Err(code) => refused(code),
    })
}

/// Reads a document of the group `types`: a small format with one key for each type that revisions 23 and 24 added
/// to C1 3.4. No contract has it. `tests/vectors/README.md` lists its keys.
fn every_type(input: &[u8]) -> Result<Vec<u8>, Refusal> {
    const IMAGE: Type = Type::Row(&[
        Cell::Is(Scalar::Name),
        Cell::Is(Scalar::Tag),
        Cell::OrDash(Scalar::Digest),
    ]);
    const MOUNT: Type = Type::Row(&[Cell::Is(Scalar::Name), Cell::Is(Scalar::Folder)]);
    const MIRROR: Type = Type::Row(&[
        Cell::Is(Scalar::Registry),
        Cell::Either(Scalar::Registry, Scalar::Source),
    ]);
    let fields = [
        Field::optional("names", Type::Set(Scalar::Name)),
        Field::optional("folders", Type::Set(Scalar::Folder)),
        Field::optional("choice", Type::Set(Scalar::Name)),
        Field::optional("source", Type::SOURCE),
        Field::optional("tag", Type::TAG),
        Field::optional("line", Type::LINE),
        Field::optional("docker", Type::DOCKERID),
        Field::optional("alias", Type::ALIAS).repeated(Order::Sorted, 3),
        Field::optional("user", Type::WHO),
        Field::optional("inside", Type::INSIDE),
        Field::optional("folder", Type::FOLDER),
        Field::optional("link", Type::LINK),
        Field::optional("text", Type::STRING),
        Field::optional("word", Type::STRING).repeated(Order::Given, 3),
        Field::optional("setting", Type::Named(Scalar::Setting)).repeated(Order::SortedBy(0), 3),
        Field::optional("port", Type::INNER_PORT),
        Field::optional("image", IMAGE).repeated(Order::SortedBy(0), 3),
        Field::optional("mount", MOUNT).repeated(Order::SortedBy(1), 3),
        Field::optional("mirror", MIRROR),
        Field::optional("moment", Type::MOMENT),
        Field::optional("device", Type::DEVICE),
        Field::required("mark", Type::UINT),
    ];
    let words = [Field::optional("word", Type::STRING).repeated(Order::Given, 2)];
    let sections = [SectionKind::new("part", 2100, &words)];
    let schema = Schema::new("starwalk-types", 1, &fields, &sections)
        .with_max_bytes(131_072)
        .with_max_lines(4096)
        .with_max_line(16640);
    let document = sw_text::parse(input, &schema)?;
    // The rule of a field, after the whole document is read (C1 3.8, step 6).
    let known = |item: &Value| matches!(item.as_str(), Some("restart" | "start" | "stop"));
    let chosen = document.get("choice").and_then(Value::as_list);
    if chosen.is_some_and(|items| !items.iter().all(known)) {
        return Err(Refusal::BadFormat);
    }
    sw_text::write(&document, &schema)
}

/// Which of two tags is the higher one in a line (C1 3.4.2): three lines, a `line` and two tags.
fn line_order(input: &[u8]) -> Result<&'static str, Refusal> {
    let text = std::str::from_utf8(input).map_err(|_| Refusal::BadFormat)?;
    let text = text.strip_suffix('\n').ok_or(Refusal::BadFormat)?;
    let [line, first, second] = text.split('\n').collect::<Vec<_>>()[..] else {
        return Err(Refusal::BadFormat);
    };
    let line = VersionLine::parse(line).ok_or(Refusal::BadFormat)?;
    Type::TAG.check(first)?;
    Type::TAG.check(second)?;
    Ok(match line.compare(first, second) {
        None => "outside",
        Some(Ordering::Greater) => "first",
        Some(Ordering::Less) => "second",
        Some(Ordering::Equal) => "same",
    })
}

/// Reads a document with the product's parser and writes it again: the canonical bytes.
fn canonical(group: &str, input: &[u8], verb: &str) -> Result<Vec<u8>, Refusal> {
    match group {
        "types" => every_type(input),
        "intent" => Intent::parse(input)?.to_bytes(),
        "policy" => Policy::parse(input)?.to_bytes(),
        "owner" => OwnerFile::parse(input)?.to_bytes(),
        "nodestate" => {
            let state = NodeState::parse(input)?;
            // The helper checks each app's user against the hash of its name (G11).
            state.check_users(|name| sha256(name).unwrap_or_default())?;
            state.to_bytes()
        }
        "nodekey" => NodeKey::parse(input)?
            .to_bytes()
            .map(|secret| secret.expose().to_vec()),
        "noderecord" => NodeRecord::parse(input)?.to_bytes(),
        "issuerstate" => IssuerState::parse(input)?.to_bytes(),
        "nodeserials" => NodeSerials::parse(input)?.to_bytes(),
        "denylist" => Denylist::parse(input)?.to_bytes(),
        "config" => Config::parse(input)?.to_bytes(),
        "person" => Person::parse(input)?.to_bytes(),
        "hello" => Hello::parse(input)?.to_bytes(),
        "welcome" => Welcome::parse(input)?.to_bytes(),
        "bye" => Bye::parse(input)?.to_bytes(),
        "work" => Work::parse(input)?.to_bytes(),
        "workack" => WorkAck::parse(input)?.to_bytes(),
        "read" => Read::parse(input)?.to_bytes(),
        "stored" => Stored::parse(input)?.to_bytes(),
        "csr" => Csr::parse(input)?.to_bytes(),
        "receipt" => Receipt::parse(input)?.to_bytes(),
        "report" => NodeReport::parse(input)?.to_bytes(),
        "logs" => Logs::parse(input)?.to_bytes(),
        "enrol" => Enrol::parse(input)?.to_bytes(),
        "nodeconf" => NodeConf::parse(input)?.to_bytes(),
        "error" => ErrorDoc::parse(input)?.to_bytes(),
        "challenge" => Challenge::parse(input)?.to_bytes(),
        "session" => SessionDoc::parse(input)?.to_bytes(),
        "open" => v2::open::Open::parse(input)?.to_bytes(),
        "window" => v2::open::Window::parse(input)?.to_bytes(),
        "allowed" => v2::allowed::Allowed::parse(input)?.to_bytes(),
        "keys" => Keys::parse(input)?.to_bytes(),
        "proposals" => Proposals::parse(input)?.to_bytes(),
        "sending" => Sending::parse(input)?.to_bytes(),
        "changes" => v2::changes::Changes::parse(input)?.to_bytes(),
        "held" => v2::wire::Work::parse_held(input)?.to_held_bytes(),
        "hcall" | "hcall-answer" => {
            let direction = if group == "hcall" {
                Direction::Request
            } else {
                Direction::Answer
            };
            let verb = Verb::ALL
                .into_iter()
                .find(|v| v.name() == verb)
                .ok_or(Refusal::Internal)?;
            let call = Hcall::parse(input)?;
            call.check(verb, direction)?;
            call.to_bytes()
        }
        "icall" | "icall-answer" => {
            let direction = if group == "icall" {
                icall::Direction::Request
            } else {
                icall::Direction::Answer
            };
            let op = Op::ALL
                .into_iter()
                .find(|op| op.name() == verb)
                .ok_or(Refusal::Internal)?;
            let call = Icall::parse(input)?;
            call.check(op, direction)?;
            call.to_bytes()
        }
        "policy-2" => v2::policy::Policy::parse(input)?.to_bytes(),
        "click" => v2::click::Click::parse(input)?.to_bytes(),
        "ask" => v2::click::Ask::parse(input)?.to_bytes(),
        "answer" => v2::click::Answer::parse(input)?.to_bytes(),
        "work-2" => v2::wire::Work::parse(input)?.to_bytes(),
        "workack-2" => v2::wire::WorkAck::parse(input)?.to_bytes(),
        "read-2" => v2::wire::Read::parse(input)?.to_bytes(),
        "receipt-2" => v2::receipt::Receipt::parse(input)?.to_bytes(),
        "report-2" => v2::report::Report::parse(input)?.to_bytes(),
        "logs-2" => v2::logs::Logs::parse(input)?.to_bytes(),
        "nodestate-2" => v2::nodestate::NodeState::parse(input)?.to_bytes(),
        "intent-2" => v2::approval::Approval::parse(input)?.to_bytes(),
        "list" => v2::approval::List::parse(input)?.to_bytes(),
        "lookup" => v2::lookup::Lookup::parse(input)?.to_bytes(),
        "found" => v2::lookup::Found::parse(input)?.to_bytes(),
        "versions" => v2::lookup::Versions::parse(input)?.to_bytes(),
        "facts" => v2::facts::Facts::parse(input)?.to_bytes(),
        "appstate" => {
            let state = v2::appstate::AppState::parse(input)?;
            // As for version 1 of the state (G11).
            state.check_user(|name| sha256(name).unwrap_or_default())?;
            state.to_bytes()
        }
        "hcall-2" | "hcall-2-answer" => {
            let direction = if group == "hcall-2" {
                Direction::Request
            } else {
                Direction::Answer
            };
            let verb = v2::hcall::Verb::from_name(verb).ok_or(Refusal::Internal)?;
            v2::hcall::Hcall::parse(input, verb, direction)?.to_bytes(verb, direction)
        }
        _ => Err(Refusal::Internal),
    }
}
