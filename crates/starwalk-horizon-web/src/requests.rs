//! What waits for people: an approval that somebody asked for and that its server has not decided. It stands on the
//! overview and with its app, or with its server while the app is not there (docs/ui-plan.md section 8). Nothing is
//! approved on a page. `sw` shows what is asked for and signs it, on the person's own computer (C8 5).

use std::sync::Arc;

use sw_docs::v2::Action;
use sw_docs::v2::approval::{Approval, Ask, Change, List};
use sw_docs::v2::open::{About, Address};
use sw_store::Proposal;
use sw_ui::page::Told;

use crate::api::links;
use crate::api::relay::{self, Progress};
use crate::http::{Reply, redirect};
use crate::members::Ctx;
use crate::pressed::tell;
use crate::session::hex;
use crate::state::App;
use crate::views::requests::{self as view, Request, Standing};
use crate::views::scene::Scene;

/// The most requests that are looked at.
const MOST_LISTED: u32 = 300;

/// Where a request stands, or `None` when it is over: the server decided it for good, or its time ran out.
fn standing(now: u64, proposal: &Proposal, progress: &Progress) -> Option<Standing> {
    match &progress.decision {
        _ if proposal.expires <= now => None,
        Some(decision) if decision.is_final() => None,
        Some(decision) => Some(Standing::Refused(decision.code.clone())),
        None if progress.signatures == 0 => Some(Standing::Unsigned),
        None => Some(Standing::Sent),
    }
}

/// The start of an id, which names a request in `sw` and in an address.
fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

/// The images that an approval asks for, each once.
fn images(approval: &Approval) -> Vec<String> {
    let Ask::App(_, Change::Deploy(deploy)) = &approval.ask else {
        return Vec::new();
    };
    let mut images: Vec<String> = deploy
        .containers
        .iter()
        .map(|container| container.image.to_string())
        .collect();
    images.sort_unstable();
    images.dedup();
    images
}

/// What a request is, in a few words: "Deploy of photos".
fn what(proposal: &Proposal) -> String {
    let word = match Action::from_word(&proposal.action) {
        Some(Action::Deploy) => "Deploy",
        Some(Action::Remove) => "Removal",
        Some(Action::Update) => "Update",
        Some(Action::Undo) => "Undo",
        Some(Action::Backup) => "Backup",
        Some(Action::Restore) => "Restore",
        Some(Action::Start) => "Start",
        Some(Action::Stop) => "Stop",
        Some(Action::Restart) => "Restart",
        Some(Action::MoveBack) => return format!("Move of {} back to Docker", of(proposal)),
        Some(Action::Unlock) => "Unlock",
        Some(Action::Lock | Action::SelfOff) | None => "Request",
    };
    format!("{word} of {}", of(proposal))
}

/// What a request is about, by name.
fn of(proposal: &Proposal) -> &str {
    match (&proposal.app, &proposal.docker) {
        (Some(app), _) => app,
        (None, Some(_)) => "a container in Docker",
        (None, None) => &proposal.node,
    }
}

/// What a request is about, and where.
fn of_where(proposal: &Proposal) -> String {
    if proposal.app.is_none() && proposal.docker.is_none() {
        proposal.node.clone()
    } else {
        format!("{} on {}", of(proposal), proposal.node)
    }
}

/// How many others came in the same list.
fn others(app: &App, proposal: &Proposal) -> Result<usize, sw_store::Error> {
    let Some(digest) = &proposal.list else {
        return Ok(0);
    };
    let list = app.people().proposal_list(digest)?;
    let list = list.and_then(|list| List::parse(&list).ok());
    Ok(list.map_or(0, |list| list.approvals.len().saturating_sub(1)))
}

fn request(app: &App, proposal: Proposal) -> Result<Option<Request>, sw_store::Error> {
    let held = app.people().signatures(&proposal.id)?;
    let progress = relay::progress(app, &proposal, &held);
    let Some(standing) = standing(app.now(), &proposal, &progress) else {
        return Ok(None);
    };
    let approval = Approval::parse(&proposal.intent).ok();
    let mut signers: Vec<String> = held.into_iter().map(|one| one.person).collect();
    signers.sort_unstable();
    signers.dedup();
    Ok(Some(Request {
        short: short(&proposal.id),
        what: what(&proposal),
        others: others(app, &proposal)?,
        images: approval.as_ref().map(images).unwrap_or_default(),
        reason: approval.and_then(|it| it.reason).unwrap_or_default(),
        digest: hex(&proposal.digest),
        deploys: Action::from_word(&proposal.action) == Some(Action::Deploy),
        app: proposal.app,
        node: proposal.node,
        by: proposal.proposer,
        expires: proposal.expires,
        // A file on its way is not sent a second time.
        again: progress.signatures > 0 && !progress.outstanding,
        signers,
        standing,
    }))
}

/// The requests that are not over, the soonest to end first.
pub(crate) fn waiting(ctx: &Ctx<'_>) -> Result<Vec<Request>, Reply> {
    let failed = |why: sw_store::Error| ctx.failed(&format!("the proposals: {why}"));
    let stored = ctx.app.people().proposals(ctx.app.now(), MOST_LISTED);
    let mut list = Vec::new();
    for proposal in stored.map_err(failed)? {
        list.extend(request(ctx.app, proposal).map_err(failed)?);
    }
    list.sort_by_key(|request| request.expires);
    Ok(list)
}

/// The proposal that a short reference names, if exactly one does.
fn find(app: &App, reference: &str) -> Result<Option<Proposal>, sw_store::Error> {
    if reference.len() != 8 {
        return Ok(None);
    }
    let mut found = app.people().proposals_starting(reference)?.into_iter();
    Ok(match (found.next(), found.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    })
}

/// `GET /proposals/<reference>`, where a request had a page in 0.1.0: to its app, or its server.
pub(crate) fn moved(ctx: &Ctx<'_>, reference: &str) -> Reply {
    if let Err(denied) = ctx.sees_apps() {
        return denied;
    }
    let proposal = match find(ctx.app, reference) {
        Ok(Some(proposal)) => proposal,
        Ok(None) => return ctx.missing(),
        Err(why) => return ctx.failed(&format!("the proposals: {why}")),
    };
    match Scene::of(ctx) {
        Ok(scene) => redirect(&scene.place(&proposal.node, proposal.app.as_deref())),
        Err(reply) => reply,
    }
}

/// `POST /requests/<reference>/open`: a page that goes on to StarWalk's window with a code for this request (C8 4.1). It
/// approves nothing. The window shows the request, and the person's key signs it there.
pub(crate) fn open(ctx: &Ctx<'_>, reference: &str) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    let proposal = match find(ctx.app, reference) {
        Ok(Some(proposal)) if proposal.expires > ctx.app.now() => proposal,
        Ok(_) => return ctx.missing(),
        Err(why) => return ctx.failed(&format!("the proposals: {why}")),
    };
    let about = About::Approve(proposal.id.clone());
    to_window(ctx, about, |scene, address| {
        view::opens(
            scene,
            &short(&proposal.id),
            &of_where(&proposal),
            &scene.place(&proposal.node, proposal.app.as_deref()),
            address,
        )
    })
}

/// A page that goes on to StarWalk's window by itself, with a new code for this person. `draw` gets the address.
pub(crate) fn to_window(
    ctx: &Ctx<'_>,
    about: About,
    draw: impl FnOnce(&Scene<'_>, &str) -> Reply,
) -> Reply {
    let code = match links::make(ctx.app, &ctx.client.person, about) {
        Ok(code) => code,
        Err(why) => return ctx.failed(&format!("the code of a link: {why:?}")),
    };
    let address = Address {
        host: ctx.app.config.address.clone(),
        code,
    }
    .to_string();
    match Scene::of(ctx) {
        Ok(scene) => draw(&scene, &address),
        Err(reply) => reply,
    }
}

/// `POST /requests/<reference>/send`: the same signatures again, for a server whose policy changed.
pub(crate) async fn send_again(ctx: &Ctx<'_>, reference: &str) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let proposal = match find(&app, reference) {
        Ok(Some(proposal)) => proposal,
        Ok(None) => return ctx.missing(),
        Err(why) => return ctx.failed(&format!("the proposals: {why}")),
    };
    let sent = if proposal.expires > app.now() {
        match relay::queue_by_id(&app, &proposal.id) {
            Ok(sent) => sent,
            Err(why) => return ctx.failed(&format!("the outbox: {why}")),
        }
    } else {
        false
    };
    let words = if sent {
        format!(
            "The approval of {} was sent to {} again",
            of(&proposal),
            proposal.node
        )
    } else {
        format!("The approval of {} cannot be sent now", of(&proposal))
    };
    tell(
        ctx,
        Told {
            good: sent,
            words,
            again: false,
        },
    );
    match Scene::of(ctx) {
        Ok(scene) => redirect(&scene.place(&proposal.node, proposal.app.as_deref())),
        Err(reply) => reply,
    }
}
