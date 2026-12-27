//! The checks that the phase 0 scripts made on the worked examples, ported: the signatures, the
//! receipt chain, the frames, the bad variants that must be refused with the code each contract
//! gives, and the seeded mutation runs where every document that is still accepted must be
//! exactly what the writer produces.
//!
//! The mutation runs use the generator of `rng`, not Python's, so the counts differ from the
//! ones printed in the contracts. The invariant is the same.

use std::path::Path;

use crate::examples::{BuildError, Built, Fixed, Keys, build};
use crate::frames::{
    AGENT_DOOR, ANSWER, LocalType, Sender, pack, repack, unpack_local, unpack_wire,
};
use crate::internal::{
    check_hcall, check_hcall_answer, check_icall, check_icall_answer, check_nodeserials,
    check_nodestate, issuer_allowed, receipt_position,
};
use crate::prim::digest_text;
use crate::rng::Rng;
use crate::schemas::{self, by_name};
use crate::sshsig::{self, key_from_line, make_sk_signature};
use crate::text::{self, Code, Refuse, Schema};

/// A frame of C5 that a check reads: its name, its bytes, who sent it, and what must come out.
type WireCase = (&'static str, Vec<u8>, Sender, Result<(), Code>);

/// A local frame of C10 that a check reads: its name, its bytes, the table it is read against,
/// the table of the other door, and the code that must come out.
type LocalCase = (
    &'static str,
    Vec<u8>,
    &'static [LocalType],
    Option<&'static [LocalType]>,
    Code,
);

/// What the checks found: one line for each thing checked, and the failures.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// What was checked and what came out, one line each.
    pub lines: Vec<String>,
    /// The checks that failed. Empty when all is well.
    pub failures: Vec<String>,
}

impl Report {
    fn note(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
    }

    /// Records that `what` was checked: a failure when `ok` is false.
    fn expect(&mut self, what: &str, ok: bool) {
        if ok {
            self.lines.push(format!("ok: {what}"));
        } else {
            self.lines.push(format!("FAILED: {what}"));
            self.failures.push(what.to_string());
        }
    }

    /// Did every check pass?
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

/// The numbers of one mutation run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Mutations the reader refused.
    pub refused: usize,
    /// Mutations the reader accepted.
    pub accepted: usize,
    /// Accepted mutations that were not what the writer produces. It must stay zero.
    pub not_canonical: usize,
}

impl Counts {
    fn add(&mut self, other: Counts) {
        self.refused += other.refused;
        self.accepted += other.accepted;
        self.not_canonical += other.not_canonical;
    }
}

/// The bytes the phase 0 scripts put in their mutations: replacements and insertions.
const FLIP: &[u8] = b"abcxyz019 =[]\n\t\r,:/@*";
const INSERT: &[u8] = b" \n=ab1[]\t";

/// One to three random changes to a document: a byte replaced, a byte inserted, a byte removed,
/// a line repeated, two lines swapped, a space inserted, or the first LF made a CRLF.
fn mutate_document(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut b = base.to_vec();
    for _ in 0..rng.between(1, 3) {
        if b.is_empty() {
            break;
        }
        let i = rng.below(b.len());
        match rng.below(7) {
            0 => {
                let c = rng.pick(FLIP);
                if let Some(slot) = b.get_mut(i) {
                    *slot = c;
                }
            }
            1 => b.insert(i, rng.pick(INSERT)),
            2 => {
                b.remove(i);
            }
            3 | 4 => {
                let mut lines: Vec<Vec<u8>> =
                    b.split(|c| *c == b'\n').map(<[u8]>::to_vec).collect();
                let k = rng.below(lines.len());
                if rng.below(2) == 0 {
                    let line = lines.get(k).cloned().unwrap_or_default();
                    lines.insert(k, line);
                } else if lines.len() > 3 {
                    let k = rng.below(lines.len() - 1);
                    lines.swap(k, k + 1);
                }
                b = lines.join(&b'\n');
            }
            5 => b.insert(i, b' '),
            _ => {
                if let Some(p) = b.iter().position(|c| *c == b'\n') {
                    b.insert(p, b'\r');
                }
            }
        }
    }
    b
}

/// One to three random changes to a frame: a byte replaced, a byte inserted, a byte removed, or
/// the frame cut short.
fn mutate_frame(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut b = base.to_vec();
    for _ in 0..rng.between(1, 3) {
        if b.is_empty() {
            break;
        }
        let i = rng.below(b.len());
        match rng.below(4) {
            0 => {
                let c = rng.byte();
                if let Some(slot) = b.get_mut(i) {
                    *slot = c;
                }
            }
            1 => b.insert(i, rng.byte()),
            2 => {
                b.remove(i);
            }
            _ => b.truncate(i + 1),
        }
    }
    b
}

/// Mutates a document `count` times. Whatever the reader accepts must be exactly what the writer
/// makes from it.
pub fn mutate_documents(schema: &Schema, base: &[u8], count: usize, rng: &mut Rng) -> Counts {
    let mut counts = Counts::default();
    for _ in 0..count {
        let mutated = mutate_document(rng, base);
        match text::parse(&mutated, schema) {
            Err(_) => counts.refused += 1,
            Ok(doc) => {
                counts.accepted += 1;
                if text::write(&doc, schema) != mutated {
                    counts.not_canonical += 1;
                }
            }
        }
    }
    counts
}

/// The frame readers a mutation run can use.
#[derive(Debug, Clone, Copy)]
pub enum Reader {
    /// A frame of C5, from this sender.
    Wire(Sender),
    /// A local frame of C10, against this table.
    Local(&'static [LocalType]),
}

fn read_frame(reader: Reader, data: &[u8]) -> Result<crate::frames::Frame, Refuse> {
    match reader {
        Reader::Wire(sender) => unpack_wire(data, sender),
        Reader::Local(table) => unpack_local(data, table, None),
    }
}

/// Mutates a frame `count` times. Whatever the reader accepts must pack again to the same bytes.
pub fn mutate_frames(reader: Reader, base: &[u8], count: usize, rng: &mut Rng) -> Counts {
    let mut counts = Counts::default();
    for _ in 0..count {
        let mutated = mutate_frame(rng, base);
        match read_frame(reader, &mutated) {
            Err(_) => counts.refused += 1,
            Ok(frame) => {
                counts.accepted += 1;
                if repack(&frame).as_deref() != Some(mutated.as_slice()) {
                    counts.not_canonical += 1;
                }
            }
        }
    }
    counts
}

fn bytes(built: &Built, path: &str) -> Vec<u8> {
    built.get(path).map(<[u8]>::to_vec).unwrap_or_default()
}

fn replace_all(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(rest) = hay.get(i..) {
        if !from.is_empty() && rest.starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else if let Some(c) = rest.first() {
            out.push(*c);
            i += 1;
        } else {
            break;
        }
    }
    out
}

fn replace_first(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    match hay.windows(from.len().max(1)).position(|w| w == from) {
        Some(p) => [
            hay.get(..p).unwrap_or_default(),
            to,
            hay.get(p + from.len()..).unwrap_or_default(),
        ]
        .concat(),
        None => hay.to_vec(),
    }
}

/// How a bad variant is read.
#[derive(Debug, Clone, Copy)]
enum How {
    /// A document under its own schema.
    Plain(&'static str),
    /// A call to the helper, for a verb.
    Hcall(&'static str),
    /// A call to the issuer, for an operation.
    Icall(&'static str),
    /// An answer of the issuer, for an operation.
    IcallAnswer(&'static str),
    /// The state document and its rules.
    Nodestate,
    /// The record of a node's serials and its rules.
    Nodeserials,
}

fn read_variant(how: How, raw: &[u8]) -> Result<(), Refuse> {
    match how {
        How::Plain(name) => match by_name(name) {
            Some(schema) => text::check(raw, schema).map(|_| ()),
            None => Err(Refuse::new(Code::Internal, "no such schema")),
        },
        How::Hcall(verb) => check_hcall(raw, verb).map(|_| ()),
        How::Icall(verb) => check_icall(raw, verb).map(|_| ()),
        How::IcallAnswer(verb) => check_icall_answer(raw, verb).map(|_| ()),
        How::Nodestate => check_nodestate(raw).map(|_| ()),
        How::Nodeserials => check_nodeserials(raw).map(|_| ()),
    }
}

/// The bad variants of C10 (`batchd.py`): each is refused with the code the contract gives.
fn c10_variants(built: &Built) -> Vec<(&'static str, Vec<u8>, How, Code)> {
    let get = |p: &str| bytes(built, p);
    let report = get("internal/hcall-report");
    let logs = get("internal/hcall-logs");
    let person = get("internal/icall-person");
    let export = get("internal/icall-export");
    let issued = get("internal/icall-issued");
    let state = get("internal/nodestate");
    let key = get("internal/nodekey");
    let issuer = get("internal/issuerstate");
    let record = get("internal/noderecord");
    let serials = get("internal/nodeserials");
    let version2 = |doc: &[u8]| replace_all(doc, b"version = 1", b"version = 2");
    let seed = key
        .split(|c| *c == b'\n')
        .find_map(|l| l.strip_prefix(b"seed = "))
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let open_digest_line: Vec<u8> = state
        .split(|c| *c == b'\n')
        .find(|l| l.starts_with(b"open_digest = "))
        .map(|l| [l, b"\n"].concat())
        .unwrap_or_default();
    let digest_line: Vec<u8> = issued
        .split(|c| *c == b'\n')
        .find(|l| l.starts_with(b"digest = "))
        .map(|l| [l, b"\n"].concat())
        .unwrap_or_default();
    let head = b"format = starwalk-icall\nversion = 1\n";
    let with_head = |tail: &[u8]| [&head[..], tail].concat();
    vec![
        ("hcall version 2", version2(&report), How::Plain("hcall"), Code::BadVersion),
        ("hcall report with no cert_expires", b"format = starwalk-hcall\nversion = 1\n".to_vec(), How::Hcall("report"), Code::BadFormat),
        ("hcall report with an extra key", [&report[..], b"node = app-1\n"].concat(), How::Hcall("report"), Code::BadFormat),
        ("hcall lines = 1001", replace_all(&logs, b"lines = 3", b"lines = 1001"), How::Plain("hcall"), Code::BadFormat),
        ("hcall leading zero", replace_all(&report, b"= 18", b"= 018"), How::Plain("hcall"), Code::BadFormat),
        ("icall version 2", version2(&person), How::Plain("icall"), Code::BadVersion),
        ("icall person with no name", head.to_vec(), How::Icall("issue-person"), Code::BadFormat),
        ("icall export with reason lost", replace_all(&export, b"seal", b"lost"), How::Icall("export-keys"), Code::BadFormat),
        ("icall passphrase of 201 characters", replace_all(&issued, b"lantern-copper-meadow-quartz-harbor", &[b'a'; 201]), How::Plain("icall"), Code::BadFormat),
        ("icall answer to issue-person without digest", replace_all(&issued, &digest_line, b""), How::IcallAnswer("issue-person"), Code::BadFormat),
        ("icall with the old key expires", [&person[..], b"expires = 1829139000\n"].concat(), How::Plain("icall"), Code::BadFormat),
        ("icall digest that is not a digest", replace_all(&issued, b"sha256:", b"sha1:"), How::Plain("icall"), Code::BadFormat),
        ("nodestate version 2", version2(&state), How::Nodestate, Code::BadVersion),
        ("nodestate with no epoch", replace_first(&state, b"epoch = 1797599000\n", b""), How::Nodestate, Code::BadFormat),
        ("nodestate generation over 4294967295", replace_all(&state, b"generation = 43", b"generation = 4294967296"), How::Nodestate, Code::BadFormat),
        ("nodestate open_id without open_digest", replace_all(&state, &open_digest_line, b""), How::Nodestate, Code::BadFormat),
        ("nodestate seen sections out of order", replace_all(&state, b"4m3k5p7r9t2v4x6z1a3c5e7g9j]", b"9m3k5p7r9t2v4x6z1a3c5e7g9j]"), How::Nodestate, Code::BadFormat),
        ("nodestate removed app that has a port", replace_all(&state, b"removed = 1797600100", b"port = 20001\nremoved = 1797600100"), How::Nodestate, Code::BadFormat),
        ("nodekey seed of 63 characters", replace_all(&key, &seed, seed.get(..seed.len().saturating_sub(1)).unwrap_or_default()), How::Plain("nodekey"), Code::BadFormat),
        ("nodekey version 2", version2(&key), How::Plain("nodekey"), Code::BadVersion),
        ("issuerstate with no address", replace_all(&issuer, b"address = 10.0.0.5\n", b""), How::Plain("issuerstate"), Code::BadFormat),
        ("noderecord state = paused", replace_all(&record, b"state = active", b"state = paused"), How::Plain("noderecord"), Code::BadFormat),
        ("noderecord with a hardware key", replace_first(&record, b"ssh-ed25519 ", b"sk-ssh-ed25519@openssh.com "), How::Plain("noderecord"), Code::BadFormat),
        ("icall revoke of a node with a serial", with_head(b"serial = 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e\nkind = node\nwho = app-2\nreason = revoked\n"), How::Icall("revoke"), Code::BadFormat),
        ("icall revoke of a person with no serial", with_head(b"kind = person\nwho = admin-old\nreason = revoked\n"), How::Icall("revoke"), Code::BadFormat),
        ("nodeserials previous with no previous_issued", replace_all(&serials, b"previous_issued = 1793700000\n", b""), How::Nodeserials, Code::BadFormat),
        ("nodeserials previous equal to serial", replace_all(&serials, b"previous = 5c1e7b4d0a93f2e86d1b3c5a7f409a02", b"previous = 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e"), How::Nodeserials, Code::BadFormat),
    ]
}

fn code_name(r: &Result<(), Refuse>) -> &'static str {
    match r {
        Ok(()) => "accepted",
        Err(e) => e.code.as_str(),
    }
}

/// Runs the checks of the four phase 0 scripts on the examples in `dir`.
#[must_use]
pub fn run_all(dir: &Path) -> Report {
    let mut r = Report::default();
    let fixed = Fixed::read(dir);
    let built = match build(&fixed) {
        Ok(b) => b,
        Err(e) => {
            r.expect(&format!("the examples can be made: {e:?}"), false);
            return r;
        }
    };
    r.expect("the examples can be made", true);
    batch_a(&mut r, &built, &fixed);
    batch_b(&mut r, &built, &fixed);
    batch_c(&mut r, &built, &fixed);
    batch_d(&mut r, &built, &fixed);
    r
}

fn owner_key(built: &Built, path: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(built.get(path)?).ok()?;
    key_from_line(&sshsig::allowed_signers_key(text.lines().next()?)?)
}

fn batch_a(r: &mut Report, built: &Built, _fixed: &Fixed) {
    let (intent, policy) = (bytes(built, "intent"), bytes(built, "policy"));
    r.expect(
        "the intent is 428 bytes with the digest of C2 8",
        intent.len() == 428
            && digest_text(&intent)
                == "sha256:4ab5aa23a53abeef62e9ce7efdee6476f86e60db5ca7f2e86aee9c1c0bcafdfe",
    );
    r.expect(
        "the policy is 940 bytes with the digest of C3 9",
        policy.len() == 940
            && digest_text(&policy)
                == "sha256:4db191be57316c276f719367f74cf28c9583b94d8a511495f411277f2e5932ab",
    );
    let signers: Vec<Vec<u8>> = bytes(built, "allowed_signers_intent")
        .split(|c| *c == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            std::str::from_utf8(l)
                .ok()
                .and_then(sshsig::allowed_signers_key)
                .and_then(|k| key_from_line(&k))
        })
        .collect();
    r.expect("three intent signer keys", signers.len() == 3);
    let intent_ns: &[u8] = b"starwalk-intent";
    let lead = bytes(built, "intent.admin-lead.sig");
    let dev = bytes(built, "intent.admin-dev.sig");
    for (name, sig) in [("admin-lead", &lead), ("admin-dev", &dev)] {
        let v = sshsig::verify(sig, &intent, intent_ns, &signers);
        r.expect(
            &format!("the signature of {name} verifies with the touch flag"),
            v.is_ok_and(|v| v.flags.is_some_and(|f| f & 1 == 1)),
        );
    }
    approvals(r, built, &signers);
    let owner = owner_key(built, "allowed_signers_owner")
        .into_iter()
        .collect::<Vec<_>>();
    r.expect(
        "the owner signature verifies over the policy",
        sshsig::verify(
            &bytes(built, "policy.sig"),
            &policy,
            b"starwalk-policy",
            &owner,
        )
        .is_ok(),
    );
    r.expect(
        "the same signature under the wrong namespace is refused",
        sshsig::verify(&dev, &intent, b"starwalk-policy", &signers).is_err(),
    );
    r.expect(
        "the same signature after one byte is added to the message is refused",
        sshsig::verify(&dev, &[&intent[..], b"x"].concat(), intent_ns, &signers).is_err(),
    );
    let touchless = Keys::new().ok().and_then(|k| {
        make_sk_signature(&k.dev.seed, &intent, intent_ns, b"ssh:", 0x00, 4).map(|(f, _)| f)
    });
    r.expect(
        "a signature with the touch flag cleared verifies and reports the flag as clear",
        touchless.is_some_and(|f| {
            sshsig::verify(&f, &intent, intent_ns, &signers).is_ok_and(|v| v.flags == Some(0))
        }),
    );
    // the mutation run of batch A
    let mut rng = Rng::new(8032);
    let mut total = Counts::default();
    for (schema, base) in [
        (&schemas::INTENT, &intent),
        (&schemas::POLICY, &policy),
        (&schemas::OWNER, &bytes(built, "owner")),
    ] {
        total.add(mutate_documents(schema, base, 4000, &mut rng));
    }
    mutation_line(
        r,
        "batch A: 12000 mutations of the intent, the policy and the owner file",
        total,
    );
}

/// The two approvals of C2 8 and the list of both: each is signed under its own namespace, and only under that one.
fn approvals(r: &mut Report, built: &Built, signers: &[Vec<u8>]) {
    let list = bytes(built, "list");
    for (path, signed, namespace, other) in [
        (
            "intent-2",
            "intent-2.admin-lead.sig",
            "starwalk-intent",
            "starwalk-list",
        ),
        (
            "intent-2-photos",
            "intent-2-photos.admin-lead.sig",
            "starwalk-intent",
            "starwalk-list",
        ),
        (
            "list",
            "list.admin-lead.sig",
            "starwalk-list",
            "starwalk-intent",
        ),
    ] {
        let (text, signature) = (bytes(built, path), bytes(built, signed));
        let under = |name: &str| sshsig::verify(&signature, &text, name.as_bytes(), signers);
        r.expect(
            &format!("the signature over {path} verifies with the touch flag"),
            under(namespace).is_ok_and(|v| v.flags.is_some_and(|f| f & 1 == 1)),
        );
        r.expect(
            &format!("the signature over {path} is refused under {other}"),
            under(other).is_err(),
        );
        if path != "list" {
            let line = format!("approval = {}\n", digest_text(&text));
            r.expect(
                &format!("the list names {path}"),
                list.windows(line.len()).any(|part| part == line.as_bytes()),
            );
        }
    }
}

fn mutation_line(r: &mut Report, what: &str, c: Counts) {
    r.note(format!(
        "mutations, {what}: {} refused, {} accepted, {} accepted that are not canonical",
        c.refused, c.accepted, c.not_canonical
    ));
    r.expect(
        &format!("every accepted mutation is canonical ({what})"),
        c.not_canonical == 0 && c.accepted + c.refused > 0,
    );
}

fn batch_b(r: &mut Report, built: &Built, fixed: &Fixed) {
    let (intent, policy) = (bytes(built, "intent"), bytes(built, "policy"));
    let (r1, r2) = (bytes(built, "wire/receipt1"), bytes(built, "wire/receipt2"));
    let report = bytes(built, "wire/report");
    let parse = |schema: &Schema, raw: &[u8]| text::parse(raw, schema).ok();
    let (d1, d2, dr) = (
        parse(&schemas::RECEIPT, &r1),
        parse(&schemas::RECEIPT, &r2),
        parse(&schemas::REPORT, &report),
    );
    let zero = format!("sha256:{}", "0".repeat(64));
    let chain = match (&d1, &d2, &dr) {
        (Some(d1), Some(d2), Some(dr)) => {
            d1.get("prev") == Some(zero.as_str())
                && d2.get("prev") == Some(digest_text(&r1).as_str())
                && d1.get("rseq") == Some("1")
                && d2.get("rseq") == Some("2")
                && dr.get("rdigest") == Some(digest_text(&r2).as_str())
                && dr.get("rseq") == d2.get("rseq")
                && d1.get("epoch") == d2.get("epoch")
        }
        _ => false,
    };
    r.expect(
        "receipt 2 follows receipt 1, and the report points at receipt 2",
        chain,
    );
    // the signatures of the real keys were checked when the fixed files were
    let hello = bytes(built, "wire/frame-hello.bin");
    let work = bytes(built, "wire/frame-work.bin");
    r.expect(
        "the example frames have the sizes of C5 12",
        hello.len() == 148 && work.len() == 1357,
    );
    r.expect(
        "the hello frame starts 01 01 0000008e and the work frame 10 04 000000b1 000001ac 0000016f 0000016f",
        hello.get(..6) == Some(&[0x01, 0x01, 0, 0, 0, 0x8e][..])
            && work.get(..18)
                == Some(&[0x10, 4, 0, 0, 0, 0xb1, 0, 0, 1, 0xac, 0, 0, 1, 0x6f, 0, 0, 1, 0x6f][..]),
    );
    let hello_ok = unpack_wire(&hello, Sender::Node)
        .is_ok_and(|(t, p)| t == 1 && p == vec![bytes(built, "wire/hello")]);
    r.expect("the hello frame holds the hello document", hello_ok);
    let work_frame = unpack_wire(&work, Sender::Horizon);
    let header = text::parse(&bytes(built, "wire/work"), &schemas::WORK).ok();
    r.expect(
        "the work frame has 2 plus signatures parts, and the digest of its header is the intent's",
        work_frame.as_ref().is_ok_and(|(t, p)| {
            *t == 0x10
                && header.as_ref().is_some_and(|h| {
                    h.get("signatures")
                        .and_then(crate::types::uint_value)
                        .and_then(|n| usize::try_from(n).ok())
                        .map(|n| n + 2)
                        == Some(p.len())
                        && h.get("digest") == Some(digest_text(&intent).as_str())
                })
        }),
    );
    let _ = policy;
    // the refusals of batchb.py, each with its code
    let two_parts = [
        &[0x01, 2][..],
        &5u32.to_be_bytes(),
        &5u32.to_be_bytes(),
        &[b'x'; 10],
    ]
    .concat();
    let empty_part = [&[0x01, 1][..], &0u32.to_be_bytes()].concat();
    let over = pack(0x01, &[&[b'x'; 4097]]).unwrap_or_default();
    let cases: Vec<WireCase> = vec![
        (
            "a hello frame from Horizon",
            hello.clone(),
            Sender::Horizon,
            Err(Code::BadFormat),
        ),
        (
            "a trailing byte",
            [&hello[..], b"x"].concat(),
            Sender::Node,
            Err(Code::BadFormat),
        ),
        (
            "a short body",
            hello.get(..hello.len() - 1).unwrap_or_default().to_vec(),
            Sender::Node,
            Err(Code::BadFormat),
        ),
        (
            "two parts for hello",
            two_parts,
            Sender::Node,
            Err(Code::BadFormat),
        ),
        (
            "an empty part",
            empty_part,
            Sender::Node,
            Err(Code::BadFormat),
        ),
        (
            "an unknown type",
            vec![0x09, 0],
            Sender::Node,
            Err(Code::BadFormat),
        ),
        (
            "a part over the limit",
            over,
            Sender::Node,
            Err(Code::TooLarge),
        ),
        ("a ping", vec![0x04, 0], Sender::Node, Ok(())),
    ];
    for (what, data, sender, want) in cases {
        let got = unpack_wire(&data, sender).map(|_| ()).map_err(|e| e.code);
        r.expect(
            &format!(
                "frame: {what} is {}",
                match want {
                    Ok(()) => "accepted",
                    Err(c) => c.as_str(),
                }
            ),
            got == want,
        );
    }
    // the mutation runs of batch B
    let mut rng = Rng::new(2119);
    let mut docs = Counts::default();
    for path in [
        "wire/hello",
        "wire/welcome",
        "wire/bye",
        "wire/work",
        "wire/workack",
        "wire/read",
        "wire/stored",
        "wire/csr",
        "wire/receipt1",
        "wire/receipt2",
        "wire/report",
        "wire/logs",
    ] {
        let Some(schema) = crate::examples::schema_of(path).and_then(by_name) else {
            r.expect(&format!("{path} has a schema"), false);
            continue;
        };
        docs.add(mutate_documents(
            schema,
            &bytes(built, path),
            1200,
            &mut rng,
        ));
    }
    mutation_line(r, "batch B: 14400 mutations of 12 documents", docs);
    let report_sig = fixed.get("wire/report.sig").unwrap_or_default();
    let report_frame = pack(0x20, &[&report, report_sig]).unwrap_or_default();
    let mut frames = Counts::default();
    for (base, sender) in [
        (&hello, Sender::Node),
        (&work, Sender::Horizon),
        (&report_frame, Sender::Node),
    ] {
        frames.add(mutate_frames(Reader::Wire(sender), base, 3000, &mut rng));
    }
    mutation_line(r, "batch B: 9000 mutations of 3 frames", frames);
}

fn batch_c(r: &mut Report, built: &Built, fixed: &Fixed) {
    let challenge = bytes(built, "api/challenge");
    let keys: Vec<Vec<u8>> = owner_key(built, "api/allowed_signers_request")
        .into_iter()
        .collect();
    let sig = bytes(built, "api/challenge.sig");
    r.expect(
        "the login answer verifies with the namespace starwalk-request",
        sshsig::verify(&sig, &challenge, b"starwalk-request", &keys).is_ok(),
    );
    r.expect(
        "the same answer is refused as an intent signature",
        sshsig::verify(&sig, &challenge, b"starwalk-intent", &keys)
            .is_err_and(|e| e.code == Code::BadSignature),
    );
    let mut rng = Rng::new(7443);
    let mut docs = Counts::default();
    for path in [
        "install/first-person",
        "install/denylist",
        "install/config",
        "api/challenge",
        "api/session",
        "api/proposals",
        "api/error",
        "api/nodeconf",
        "api/keys",
        "api/swnode",
    ] {
        let Some(schema) = crate::examples::schema_of(path).and_then(by_name) else {
            r.expect(&format!("{path} has a schema"), false);
            continue;
        };
        docs.add(mutate_documents(
            schema,
            &bytes(built, path),
            1200,
            &mut rng,
        ));
    }
    // api/enrol is fixed data: it is mutated as the committed file is
    match fixed.get("api/enrol") {
        Some(enrol) => docs.add(mutate_documents(&schemas::ENROL, enrol, 1200, &mut rng)),
        None => r.expect("api/enrol is there to mutate", false),
    }
    mutation_line(r, "batch C: 13200 mutations of 11 documents", docs);
}

fn batch_d(r: &mut Report, built: &Built, fixed: &Fixed) {
    let get = |p: &str| bytes(built, p);
    let calls: [(&str, &str, bool); 10] = [
        ("internal/hcall-decide", "decide", false),
        ("internal/hcall-logs", "logs", false),
        ("internal/hcall-position", "receipts", false),
        ("internal/hcall-report", "report", false),
        ("internal/icall-init", "init", true),
        ("internal/icall-person", "issue-person", true),
        ("internal/icall-node", "issue-node", true),
        ("internal/icall-revoke", "revoke", true),
        ("internal/icall-revoke-node", "revoke", true),
        ("internal/icall-export", "export-keys", true),
    ];
    for (path, verb, issuer) in calls {
        let raw = get(path);
        let ok = if issuer {
            check_icall(&raw, verb).is_ok()
        } else {
            check_hcall(&raw, verb).is_ok()
        };
        r.expect(&format!("{path} meets the rules of {verb}"), ok);
    }
    r.expect(
        "the two example answers meet theirs",
        check_icall_answer(&get("internal/icall-issued"), "issue-person").is_ok()
            && check_hcall_answer(&get("internal/hcall-position"), "receipts").is_ok(),
    );
    r.expect(
        "the state document meets its rules",
        check_nodestate(&get("internal/nodestate")).is_ok(),
    );
    r.expect(
        "the serials record meets its rules",
        check_nodeserials(&get("internal/nodeserials")).is_ok(),
    );
    // the bad variants
    let variants = c10_variants(built);
    r.note(format!("{} bad variants of C10", variants.len()));
    for (what, raw, how, want) in variants {
        let got = read_variant(how, &raw);
        r.expect(
            &format!("{what} is {}", want.as_str()),
            got.as_ref().err().map(|e| e.code) == Some(want),
        );
        let _ = code_name(&got);
    }
    // the largest state document
    let big = largest_state();
    let lines = big.iter().filter(|c| **c == b'\n').count();
    r.expect(
        &format!(
            "the largest state document is {lines} lines and {} bytes",
            big.len()
        ),
        lines == 1971 && big.len() == 35817 && check_nodestate(&big).is_ok(),
    );
    // frames
    let (report_frame, ok_frame) = (
        get("internal/frame-report.bin"),
        get("internal/frame-ok.bin"),
    );
    let (busy, accepted) = (
        get("internal/frame-busy.bin"),
        get("internal/frame-accepted.bin"),
    );
    let journal = get("internal/journal.bin");
    r.expect(
        "the example frames have the sizes of C10 10",
        (
            report_frame.len(),
            ok_frame.len(),
            busy.len(),
            accepted.len(),
            journal.len(),
        ) == (68, 1140, 54, 42, 1709),
    );
    r.expect(
        "the report frame starts 04 01 0000003e and the ok frame 80 03 00000024 0000030c 00000136",
        report_frame.get(..6) == Some(&[4, 1, 0, 0, 0, 0x3e][..])
            && ok_frame.get(..14)
                == Some(&[0x80, 3, 0, 0, 0, 0x24, 0, 0, 3, 0x0c, 0, 0, 1, 0x36][..]),
    );
    let first_len = 2 + 8 + 430 + 310;
    r.expect(
        "the journal holds two receipt frames, receipt 1 then receipt 2",
        journal
            .get(..first_len)
            .and_then(|f| unpack_wire(f, Sender::Node).ok())
            .is_some_and(|(_, p)| {
                p.first() == Some(&get("wire/receipt1"))
                    && p.get(1).map(Vec::as_slice) == fixed.get("wire/receipt1.sig")
            })
            && journal
                .get(first_len..)
                .and_then(|f| unpack_wire(f, Sender::Node).ok())
                .is_some_and(|(_, p)| p.first() == Some(&get("wire/receipt2"))),
    );
    r.expect(
        "lines 4 and 5 of the receipts, read by position",
        receipt_position(&get("wire/receipt2")) == Ok((1_797_599_000, 2))
            && receipt_position(&get("wire/receipt1")) == Ok((1_797_599_000, 1)),
    );
    let refusals: Vec<LocalCase> = vec![
        (
            "a report call on the root door",
            report_frame.clone(),
            &crate::frames::ROOT_DOOR[..],
            Some(&AGENT_DOOR[..]),
            Code::WrongDoor,
        ),
        (
            "a key call on the agent door",
            pack(0x15, &[b"format = starwalk-hcall\nversion = 1\n"]).unwrap_or_default(),
            &AGENT_DOOR[..],
            Some(&crate::frames::ROOT_DOOR[..]),
            Code::WrongDoor,
        ),
        (
            "an unknown type",
            [&[0x09, 1][..], &5u32.to_be_bytes(), b"xxxxx"].concat(),
            &AGENT_DOOR[..],
            Some(&crate::frames::ROOT_DOOR[..]),
            Code::BadFormat,
        ),
        (
            "no parts",
            vec![0x04, 0],
            &AGENT_DOOR[..],
            Some(&crate::frames::ROOT_DOOR[..]),
            Code::BadFormat,
        ),
        (
            "33 parts in an answer",
            pack(0x80, &vec![&b"x"[..]; 33]).unwrap_or_default(),
            &ANSWER[..],
            None,
            Code::BadFormat,
        ),
        (
            "a zero length part",
            [&[0x04, 1][..], &0u32.to_be_bytes()].concat(),
            &AGENT_DOOR[..],
            Some(&crate::frames::ROOT_DOOR[..]),
            Code::BadFormat,
        ),
        (
            "find over its limit",
            pack(0x02, &[&[b'x'; 2049]]).unwrap_or_default(),
            &AGENT_DOOR[..],
            Some(&crate::frames::ROOT_DOOR[..]),
            Code::TooLarge,
        ),
        (
            "decide with 2 parts",
            pack(0x01, &[b"x", b"y"]).unwrap_or_default(),
            &AGENT_DOOR[..],
            Some(&crate::frames::ROOT_DOOR[..]),
            Code::BadFormat,
        ),
        (
            "a trailing byte",
            [&report_frame[..], b"x"].concat(),
            &AGENT_DOOR[..],
            Some(&crate::frames::ROOT_DOOR[..]),
            Code::BadFormat,
        ),
        (
            "a short body",
            report_frame
                .get(..report_frame.len() - 1)
                .unwrap_or_default()
                .to_vec(),
            &AGENT_DOOR[..],
            Some(&crate::frames::ROOT_DOOR[..]),
            Code::BadFormat,
        ),
    ];
    r.note(format!("{} bad frames of C10", refusals.len()));
    for (what, data, table, other, want) in refusals {
        let got = unpack_local(&data, table, other).err().map(|e| e.code);
        r.expect(
            &format!("frame: {what} is {}", want.as_str()),
            got == Some(want),
        );
    }
    for (what, socket, user, op, want) in [
        (
            "swh-agent asks revoke",
            "issuer.sock",
            "swh-agent",
            "revoke",
            false,
        ),
        (
            "swh-web asks issue-node",
            "issuer.sock",
            "swh-web",
            "issue-node",
            true,
        ),
        (
            "swh-web asks export-keys",
            "issuer.sock",
            "swh-web",
            "export-keys",
            false,
        ),
        ("root asks init", "issuer-root.sock", "root", "init", false),
        (
            "swh-setup asks init",
            "issuer-setup.sock",
            "swh-setup",
            "init",
            true,
        ),
    ] {
        r.expect(
            &format!(
                "issuer: {what} is {}",
                if want { "allowed" } else { "refused" }
            ),
            issuer_allowed(socket, user, op) == want,
        );
    }
    // the mutation runs of batch D
    let mut rng = Rng::new(1219);
    let mut docs = Counts::default();
    for path in [
        "internal/hcall-decide",
        "internal/hcall-logs",
        "internal/hcall-position",
        "internal/hcall-report",
        "internal/icall-init",
        "internal/icall-person",
        "internal/icall-node",
        "internal/icall-revoke",
        "internal/icall-export",
        "internal/icall-issued",
        "internal/nodestate",
        "internal/nodekey",
        "internal/issuerstate",
        "internal/noderecord",
        "internal/nodeserials",
        "internal/icall-revoke-node",
    ] {
        let Some(schema) = crate::examples::schema_of(path).and_then(by_name) else {
            r.expect(&format!("{path} has a schema"), false);
            continue;
        };
        docs.add(mutate_documents(schema, &get(path), 1500, &mut rng));
    }
    mutation_line(r, "batch D: 24000 mutations of 16 documents", docs);
    let first_receipt_frame = journal.get(..first_len).unwrap_or_default().to_vec();
    let mut frames = Counts::default();
    for (base, reader) in [
        (&report_frame, Reader::Local(&AGENT_DOOR)),
        (&ok_frame, Reader::Local(&ANSWER)),
        (&busy, Reader::Local(&ANSWER)),
        (&first_receipt_frame, Reader::Wire(Sender::Node)),
    ] {
        frames.add(mutate_frames(reader, base, 3000, &mut rng));
    }
    mutation_line(r, "batch D: 12000 mutations of 4 frames", frames);
}

/// The largest state document the caps allow: 200 app records, 4 of them open, and 250 remembered
/// ids (C10 6.1). It must fit the 2048 lines of C1.
#[must_use]
pub fn largest_state() -> Vec<u8> {
    state_with(200, 250, 4)
}

/// A state document with `apps` app records, the first `open` of them with an open record, and
/// `seen` remembered intent ids. The names and ids are made so that they are in order.
#[must_use]
pub fn state_with(apps: usize, seen: usize, open: usize) -> Vec<u8> {
    let policy_digest = format!("sha256:{}", "a".repeat(64));
    let open_digest = digest_text(b"the second deploy of shop, example bytes");
    let mut lines = vec![
        "format = starwalk-nodestate".to_string(),
        "version = 1".to_string(),
        "node = app-1".to_string(),
        "epoch = 1797599000".to_string(),
        "seq = 1600".to_string(),
        "bundle_version = 7".to_string(),
        format!("bundle_digest = {policy_digest}"),
        "quarantine_until = 1797603000".to_string(),
        "created = 1797599000".to_string(),
    ];
    for i in 0..apps {
        let name = format!("app-{i:03}");
        lines.push(String::new());
        lines.push(format!("[app {name}]"));
        lines.push("environment = production".to_string());
        lines.push("generation = 4294967295".to_string());
        lines.push(format!("port = {}", 20000 + i));
        lines.push(format!("user = {}", crate::internal::user_of(&name)));
        if i < open {
            lines.push("open_id = 4m3k5p7r9t2v4x6z1a3c5e7g9j".to_string());
            lines.push(format!("open_digest = {open_digest}"));
            lines.push("open_action = deploy".to_string());
        }
    }
    for i in 0..seen {
        // ids in ascending order: a 4, then 25 base32 digits of i
        const DIGITS: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
        let mut id = String::from("4");
        for shift in (0..25usize).rev() {
            let digit = i
                .checked_shr(u32::try_from(shift * 5).unwrap_or(0))
                .unwrap_or(0)
                & 31;
            id.push(char::from(DIGITS.get(digit).copied().unwrap_or(b'0')));
        }
        lines.push(String::new());
        lines.push(format!("[seen {id}]"));
        lines.push("expires = 1797607900".to_string());
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text.into_bytes()
}

/// A failure of the examples as an error, for the program.
#[must_use]
pub fn describe(e: &BuildError) -> String {
    match e {
        BuildError::MissingFixed(p) => format!("a file the examples need is missing: {p}"),
        BuildError::BadFixed(p) => format!("a fixed file is not what the examples need: {p}"),
        BuildError::NotCanonical(p) => format!("made here, and not canonical: {p}"),
        BuildError::Crypto => "a key or a signature could not be made".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn committed() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("docs")
            .join("contracts")
            .join("examples")
    }

    #[test]
    fn all_the_checks_of_the_phase_0_scripts_pass() {
        let report = run_all(&committed());
        assert!(report.is_ok(), "failed: {:#?}", report.failures);
        // the runs were really made: every mutation run says how many it refused and accepted
        let runs: Vec<&String> = report
            .lines
            .iter()
            .filter(|l| l.starts_with("mutations"))
            .collect();
        assert_eq!(runs.len(), 6);
    }

    #[test]
    fn the_replace_helpers_work() {
        assert_eq!(replace_all(b"abcabc", b"bc", b"X"), b"aXaX");
        assert_eq!(replace_first(b"abcabc", b"bc", b"X"), b"aXabc");
        assert_eq!(replace_first(b"abc", b"zz", b"X"), b"abc");
        assert_eq!(replace_all(b"abc", b"", b"X"), b"abc");
    }

    #[test]
    fn mutations_that_are_accepted_are_canonical_for_a_document_with_every_feature() {
        let built = build(&Fixed::read(&committed())).unwrap();
        let mut rng = Rng::new(99);
        let c = mutate_documents(
            &schemas::RECEIPT,
            &bytes(&built, "wire/receipt2"),
            3000,
            &mut rng,
        );
        assert_eq!(c.not_canonical, 0);
        assert!(c.refused > 0 && c.accepted > 0, "{c:?}");
    }
}
