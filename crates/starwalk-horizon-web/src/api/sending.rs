//! `POST /api/v1/proposals` (C8 5): approvals that `sw` wrote on a person's computer, one or a list, with their files and
//! maybe a signature. Horizon keeps them, sends what is signed to its server, and shows the rest to whoever has to
//! agree. What it looks at here keeps junk out. It is not what makes an approval count: the server checks everything
//! again (C2 5).

use std::collections::BTreeSet;
use std::sync::Arc;

use sw_api::Fail;
use sw_docs::v2::approval::{Approval, Ask, Change, List};
use sw_docs::{Proposal as Listed, Sending};
use sw_horizon::registry::{self, Lookup};
use sw_sig::{Namespace, sha256};
use sw_store::{Beside, NewProposal, StoredSignature};

use super::journal::view;
use super::proposals::{answer, key_of, waiting};
use super::{Answer, from_refusal, internal, relay};
use crate::door::Client;
use crate::state::App;
use crate::views;

/// The most requests that wait at once, and of one person. A list of what waits has room for this many (C1 3.6), and
/// nobody can fill it alone.
const MOST_WAITING: usize = 100;
const MOST_OF_ONE: usize = 50;
/// The most approvals that have not ended, decided or not.
const MOST_OPEN: u64 = 500;
/// The most bytes that one person's approvals and files take, with those of the last 30 days.
const MOST_KEPT: u64 = 256 * 1024 * 1024;
/// A server takes no approval that was made further ahead than this (C2 5, step 5).
const AHEAD: u64 = 60;
/// The longest draft.
const MOST_DRAFT: usize = 262_144;

/// One approval that came, read.
struct Came<'a> {
    text: &'a [u8],
    digest: [u8; 32],
    approval: Approval,
    files: Option<&'a [u8]>,
}

/// The parts after the first, in their order.
struct Parts<'a> {
    texts: Vec<&'a [u8]>,
    files: Option<&'a [u8]>,
    list: Option<&'a [u8]>,
    signature: Option<&'a [u8]>,
    draft: Option<&'a [u8]>,
}

fn parts<'a>(all: &[&'a [u8]]) -> Result<Parts<'a>, Fail> {
    let (head, rest) = all.split_first().ok_or(Fail::BadFormat)?;
    let says = Sending::parse(head).map_err(from_refusal)?;
    if u32::try_from(rest.len()) != Ok(says.parts()) {
        return Err(Fail::BadFormat);
    }
    let count = usize::try_from(says.approvals).map_err(|_| Fail::Internal)?;
    let (texts, beside) = rest.split_at_checked(count).ok_or(Fail::BadFormat)?;
    let mut beside = beside.iter().copied();
    let mut next = |there: bool| if there { beside.next() } else { None };
    Ok(Parts {
        texts: texts.to_vec(),
        files: next(says.files),
        list: next(says.list()),
        signature: next(says.signature),
        draft: next(says.draft),
    })
}

/// Takes the files of one approval from the front of what is left. Each has the size and the digest that the approval
/// says (C2 3.13).
fn take_files<'a>(approval: &Approval, left: &mut &'a [u8]) -> Result<Option<&'a [u8]>, Fail> {
    let Ask::App(_, Change::Deploy(deploy)) = &approval.ask else {
        return Ok(None);
    };
    let all = *left;
    for file in deploy.files.values() {
        let size = usize::try_from(file.bytes).map_err(|_| Fail::Internal)?;
        let (this, rest) = left.split_at_checked(size).ok_or(Fail::BadFormat)?;
        if sha256(this).map_err(from_refusal)? != file.digest {
            return Err(Fail::BadFormat);
        }
        *left = rest;
    }
    let taken = all.len() - left.len();
    Ok(all.get(..taken).filter(|files| !files.is_empty()))
}

/// Reads every approval with its files. No byte of the files is left over.
fn read<'a>(texts: &[&'a [u8]], files: Option<&'a [u8]>) -> Result<Vec<Came<'a>>, Fail> {
    let mut left = files.unwrap_or_default();
    let mut all = Vec::new();
    for &text in texts {
        let approval = Approval::parse(text).map_err(from_refusal)?;
        // What gets signed has one form, and this is it.
        if approval.to_bytes().as_deref() != Ok(text) {
            return Err(Fail::BadFormat);
        }
        all.push(Came {
            text,
            digest: sha256(text).map_err(from_refusal)?,
            files: take_files(&approval, &mut left)?,
            approval,
        });
    }
    if !left.is_empty() {
        return Err(Fail::BadFormat);
    }
    Ok(all)
}

/// The list names exactly these approvals, each of them once.
fn names_all(list: &[u8], all: &[Came<'_>]) -> Result<(), Fail> {
    let read = List::parse(list).map_err(from_refusal)?;
    let digests: BTreeSet<[u8; 32]> = all.iter().map(|one| one.digest).collect();
    if read.approvals != digests || digests.len() != all.len() {
        return Err(Fail::BadFormat);
    }
    Ok(())
}

/// Whether this person can send this approval now: in their own name, for a server that is there and takes approvals, and
/// neither ended nor made ahead of time.
fn may_come(app: &App, client: &Client, approval: &Approval) -> Result<(), Fail> {
    if approval.proposer != client.person {
        return Err(Fail::Forbidden);
    }
    let now = app.now();
    if approval.expires <= now || approval.created > now.saturating_add(AHEAD) {
        return Err(Fail::BadFormat);
    }
    if !matches!(
        registry::look(&app.layout, &approval.node),
        Lookup::Active(_)
    ) {
        return Err(Fail::NotFound);
    }
    let seen = views::node(view(app)?.as_ref(), approval.node.clone(), false);
    // A server with 0.1.0 gets no work (C5 3). It would wait there until it ends.
    if seen.report.as_ref().is_some_and(|report| report.outdated) {
        return Err(Fail::BadVersion);
    }
    Ok(())
}

/// Whether Horizon has room for these. A person who sends without end fills neither the list nor the disk.
fn room(app: &App, person: &str, all: &[Came<'_>]) -> Result<(), Fail> {
    let count = u64::try_from(all.len()).map_err(|_| Fail::Internal)?;
    let new: usize = all
        .iter()
        .map(|one| one.text.len() + one.files.map_or(0, <[u8]>::len))
        .sum();
    let new = u64::try_from(new).map_err(|_| Fail::Internal)?;
    let (open, kept) = {
        let people = app.people();
        (people.open_proposals(app.now()), people.bytes_of(person))
    };
    let open = open.map_err(|why| internal(app, &why))?;
    let kept = kept.map_err(|why| internal(app, &why))?;
    if open.saturating_add(count) > MOST_OPEN || kept.saturating_add(new) > MOST_KEPT {
        return Err(Fail::Busy);
    }
    let waiting = waiting(app)?;
    let own = waiting.iter().filter(|(one, _)| one.proposer == person);
    if waiting.len() + all.len() > MOST_WAITING || own.count() + all.len() > MOST_OF_ONE {
        return Err(Fail::Busy);
    }
    Ok(())
}

/// No other request has this short reference. Two with the same one could not stand in one list, and nobody could name
/// either of them.
fn fresh(app: &App, all: &[Came<'_>]) -> Result<(), Fail> {
    let shorts: BTreeSet<String> = all
        .iter()
        .map(|one| Listed::short(&one.approval.id))
        .collect();
    if shorts.len() != all.len() {
        return Err(Fail::Conflict);
    }
    for short in &shorts {
        let held = app.people().proposals_starting(short);
        if !held.map_err(|why| internal(app, &why))?.is_empty() {
            return Err(Fail::Conflict);
        }
    }
    Ok(())
}

/// The draft is kept as text, and never read (C8 5).
fn draft_of<'a>(draft: Option<&'a [u8]>, all: &[Came<'_>]) -> Result<Option<&'a str>, Fail> {
    let Some(draft) = draft else {
        return Ok(None);
    };
    if draft.len() > MOST_DRAFT {
        return Err(Fail::TooLarge);
    }
    let text = std::str::from_utf8(draft).map_err(|_| Fail::BadFormat)?;
    if text.contains('\0') || all.iter().any(|one| one.approval.app().is_none()) {
        return Err(Fail::BadFormat);
    }
    Ok(Some(text))
}

fn new<'a>(came: &'a Came<'_>) -> NewProposal<'a> {
    let approval = &came.approval;
    let of = approval.app();
    NewProposal {
        id: &approval.id,
        node: &approval.node,
        app: of.map(|app| app.name.as_str()),
        docker: match &approval.ask {
            Ask::Docker { container, .. } => Some(container),
            _ => None,
        },
        environment: approval.environment(),
        action: approval.action().as_str(),
        proposer: &approval.proposer,
        created: approval.created,
        expires: approval.expires,
        intent: came.text,
        digest: &came.digest,
        generation: of.map_or(0, |app| app.generation),
        files: came.files,
    }
}

/// `POST /api/v1/proposals`. It stores all of them or none.
pub(super) async fn send(app: &Arc<App>, client: &Client, body: &[u8]) -> Answer {
    let all_parts = sw_api::parts::parse(body)?;
    let came = parts(&all_parts)?;
    let all = read(&came.texts, came.files)?;
    let draft = draft_of(came.draft, &all)?;
    let list = match came.list {
        Some(list) => {
            names_all(list, &all)?;
            Some((sha256(list).map_err(from_refusal)?, list))
        }
        None => None,
    };
    for one in &all {
        may_come(app, client, &one.approval)?;
    }
    let _turn = app.changing.lock().await;
    let now = app.now();
    let signature = match (came.signature, all.first()) {
        (Some(file), Some(first)) => {
            let (message, namespace) = list.map_or((first.text, Namespace::Intent), |(_, list)| {
                (list, Namespace::List)
            });
            Some(StoredSignature {
                key: key_of(app, client, file, &[(message, namespace)])?.0,
                person: client.person.clone(),
                signature: file.to_vec(),
                added: now,
                over_list: list.is_some(),
            })
        }
        _ => None,
    };
    fresh(app, &all)?;
    room(app, &client.person, &all)?;
    // `changes` names a list of changes of this person, which goes with this. There are none before that call is built.
    let new: Vec<NewProposal<'_>> = all.iter().map(new).collect();
    let beside = Beside {
        list: list.as_ref().map(|(digest, list)| (digest, *list)),
        signature: signature.as_ref(),
        draft,
    };
    let added = app.people().add_proposals(&new, &beside, now);
    added.map_err(|why| {
        if why.is_conflict() {
            Fail::Conflict
        } else {
            internal(app, &why)
        }
    })?;
    let ids: Vec<&str> = new.iter().map(|one| one.id).collect();
    let shorts: Vec<String> = ids.iter().map(|id| Listed::short(id)).collect();
    let word = if signature.is_some() {
        "sent and signed"
    } else {
        "sent"
    };
    (app.log)(&format!("{} {word} {}", client.person, shorts.join(", ")));
    if signature.is_some() {
        for id in &ids {
            if let Err(why) = relay::queue_by_id(app, id) {
                (app.log)(&format!("the outbox: {why}"));
            }
        }
    }
    answer(app, &ids)
}
