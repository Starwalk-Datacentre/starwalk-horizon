//! The proposals pages (C8 5, and the boards Proposals, Propose a deploy and Propose a removal): what waits for
//! people, one proposal with the command that signs it, and the forms that make one. Only an Admin or an
//! Operator proposes. A proposal is an intent that Horizon writes and stores. It carries no authority until
//! enough people have signed it, and the node decides again whatever Horizon says.

use std::sync::Arc;

use hyper::StatusCode;
use sw_docs::{Action, Deploy, Intent};
use sw_horizon::form::Form;
use sw_sig::{new_id, sha256};
use sw_store::{NewProposal, Proposal};
use sw_text::{Health, PublicKey, Scalar, Type};

use crate::api::relay::{self, Progress};
use crate::http::{Reply, page, redirect};
use crate::members::Ctx;
use crate::state::App;
use crate::views::proposals::{self as view, DeployForm, Problems, RemovalForm, Signer, Standing};
use crate::views::{self, Section};

/// How long an ended proposal stays on the list.
const KEPT: u64 = 7 * 86_400;
/// The most proposals open at once.
const MOST_OPEN: u64 = 200;
/// How long a node remembers the version of an app that it removed (C2 6), with the clock skew: a proposal that
/// ended longer ago than this says nothing about what the node will accept.
const REMEMBERED: u64 = 86_520;
/// The most proposals one page lists.
const MOST_LISTED: u32 = 300;

/// Where a proposal stands, from what the node said about it.
fn standing(now: u64, proposal: &Proposal, progress: &Progress) -> Standing {
    match &progress.decision {
        Some(decision) if decision.is_final() => match decision.result.as_str() {
            "applied" => Standing::Applied,
            "rolled_back" => Standing::RolledBack(decision.code.clone()),
            "failed" => Standing::Failed(decision.code.clone()),
            _ => Standing::Refused(decision.code.clone()),
        },
        _ if proposal.expires <= now => Standing::Expired,
        Some(decision) => Standing::Waiting(decision.code.clone()),
        None if progress.signatures == 0 => Standing::Unsigned,
        // The file waits in the outbox until the server's receipt is in, so with none it has not been queued.
        None if !progress.outstanding => Standing::Unsent,
        None => Standing::Sent,
    }
}

fn csrf(ctx: &Ctx<'_>) -> String {
    ctx.signed.csrf()
}

/// `GET /proposals`.
pub(crate) fn list(ctx: &Ctx<'_>) -> Reply {
    if let Err(denied) = ctx.sees_apps() {
        return denied;
    }
    let app = ctx.app;
    let now = app.now();
    let stored = app
        .people()
        .proposals(now.saturating_sub(KEPT), MOST_LISTED);
    let stored = match stored {
        Ok(stored) => stored,
        Err(why) => return ctx.failed(&format!("the proposals: {why}")),
    };
    let mut rows = Vec::new();
    for proposal in stored {
        match row(ctx, proposal) {
            Ok(row) => rows.push(row),
            Err(reply) => return reply,
        }
    }
    // What can still be signed first, the soonest to end on top, then what is over, the newest on top.
    rows.sort_by(|a, b| match (a.standing.open(), b.standing.open()) {
        (true, true) => a.expires.cmp(&b.expires),
        (false, false) => b.expires.cmp(&a.expires),
        (open_a, _) => open_b_first(open_a),
    });
    let body = view::list(&rows, ctx.writer().is_ok(), now);
    ctx.view(
        StatusCode::OK,
        Section::Proposals,
        "Proposals",
        &["Proposals"],
        body,
    )
}

/// A proposal as a list shows it, with what its server said about it.
pub(crate) fn row(ctx: &Ctx<'_>, proposal: Proposal) -> Result<view::Row, Reply> {
    let app = ctx.app;
    let held = app.people().signatures(&proposal.id);
    let held = held.map_err(|why| ctx.failed(&format!("the proposals: {why}")))?;
    let progress = relay::progress(app, &proposal, &held);
    Ok(view::Row {
        short: short(&proposal.id),
        standing: standing(app.now(), &proposal, &progress),
        action: proposal.action,
        app: proposal.app,
        node: proposal.node,
        environment: proposal.environment,
        proposer: proposal.proposer,
        expires: proposal.expires,
        signatures: held.len(),
    })
}

/// The proposals that people can still act on, the soonest to end first.
pub(crate) fn waiting(ctx: &Ctx<'_>) -> Result<Vec<view::Row>, Reply> {
    let now = ctx.app.now();
    let stored = ctx.app.people().proposals(now, MOST_LISTED);
    let stored = stored.map_err(|why| ctx.failed(&format!("the proposals: {why}")))?;
    let mut rows = Vec::new();
    for proposal in stored {
        let row = row(ctx, proposal)?;
        if row.standing.open() {
            rows.push(row);
        }
    }
    rows.sort_by_key(|row| row.expires);
    Ok(rows)
}

fn open_b_first(a_is_open: bool) -> std::cmp::Ordering {
    if a_is_open {
        std::cmp::Ordering::Less
    } else {
        std::cmp::Ordering::Greater
    }
}

fn short(id: &str) -> String {
    id.chars().take(8).collect()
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

/// `GET /proposals/<reference>`.
pub(crate) fn show(ctx: &Ctx<'_>, reference: &str) -> Reply {
    if let Err(denied) = ctx.sees_apps() {
        return denied;
    }
    let app = ctx.app;
    let proposal = match find(app, reference) {
        Ok(Some(proposal)) => proposal,
        Ok(None) => return ctx.missing(),
        Err(why) => return ctx.failed(&format!("the proposals: {why}")),
    };
    let stored = app.people().signatures(&proposal.id);
    let held = match stored {
        Ok(held) => held,
        Err(why) => return ctx.failed(&format!("the proposals: {why}")),
    };
    let Ok(intent) = Intent::parse(&proposal.intent) else {
        return ctx.failed("a stored proposal is not an intent");
    };
    let now = app.now();
    let progress = relay::progress(app, &proposal, &held);
    let standing = standing(now, &proposal, &progress);
    let digest: String = proposal.digest.iter().map(|b| format!("{b:02x}")).collect();
    let signers = held
        .iter()
        .map(|s| Signer {
            person: s.person.clone(),
            fingerprint: PublicKey::parse(&s.key).map_or_else(
                |_| "a key that does not read".to_owned(),
                |k| crate::signing::fingerprint(&k),
            ),
            added: s.added,
        })
        .collect();
    let can_send_again =
        ctx.writer().is_ok() && standing.open() && !progress.outstanding && !held.is_empty();
    let body = view::detail(&view::Detail {
        short: short(&proposal.id),
        intent,
        digest,
        standing,
        signers,
        can_send_again,
        csrf: csrf(ctx),
        now,
    });
    let title = format!("Proposal {}", short(&proposal.id));
    ctx.view(
        StatusCode::OK,
        Section::Proposals,
        &title,
        &["Proposals", &short(&proposal.id)],
        body,
    )
}

/// `POST /proposals/<reference>/send`: the same signatures again, for a server whose policy changed.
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
    if proposal.expires > app.now()
        && let Err(why) = relay::queue_by_id(&app, &proposal.id)
    {
        return ctx.failed(&format!("the outbox: {why}"));
    }
    redirect(&format!("/proposals/{}", short(&proposal.id)))
}

/// How long an approval may live on a server that does not say, which is what a new server accepts (C6 6).
const AN_HOUR: u64 = 3600;

/// The enrolled nodes' names, for the forms, each with the longest life of an approval that it accepts.
fn node_names(app: &App) -> (Vec<String>, Vec<u64>) {
    views::nodes(app)
        .into_iter()
        .map(|n| {
            let longest = n
                .report
                .and_then(|r| r.max_validity)
                .map_or(AN_HOUR, u64::from);
            (n.name, longest)
        })
        .unzip()
}

/// The time that a form names, if this server accepts one so long.
///
/// # Errors
/// What to say beside the field.
fn lifetime(form: &Form, node: &str, names: &[String], longest: &[u64]) -> Result<u64, String> {
    let most = names
        .iter()
        .zip(longest)
        .find(|(name, _)| *name == node)
        .map_or(AN_HOUR, |(_, most)| *most);
    let every = view::lifetimes(longest.iter().copied().max().unwrap_or(AN_HOUR));
    let chosen = every
        .iter()
        .find(|(seconds, _)| seconds.to_string() == form.get("lifetime"))
        .ok_or("Choose when it expires.")?
        .0;
    if chosen > most {
        return Err(format!(
            "{node} accepts at most {}. Root can allow more in its rules, with max_validity.",
            view::spell(most)
        ));
    }
    Ok(chosen)
}

/// `GET /proposals/new`.
pub(crate) fn deploy_form(ctx: &Ctx<'_>) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    let (nodes, longest) = node_names(ctx.app);
    let mut typed = DeployForm::default();
    if let Some(first) = nodes.first() {
        first.clone_into(&mut typed.node);
    }
    let body = view::deploy_form(&csrf(ctx), &typed, &Problems::default(), &nodes, &longest);
    ctx.view(
        StatusCode::OK,
        Section::Proposals,
        "Propose a deploy",
        &["Proposals", "Propose a deploy"],
        body,
    )
}

fn number(text: &str, low: u32, high: u32) -> Option<u32> {
    (!text.is_empty() && text.len() <= 6 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse::<u32>().ok())
        .flatten()
        .filter(|n| (low..=high).contains(n))
}

fn reason(text: &str, problems: &mut Problems) {
    if Type::TEXT.parse(text).is_err() {
        problems.0.push((
            "reason",
            "A line of plain characters, up to 200, for the people who sign.".to_owned(),
        ));
    }
}

/// What a deploy form asks for, as an intent without its id and times, or what is wrong with it.
fn deploy_of(
    typed: &DeployForm,
    nodes: &[String],
) -> Result<(Deploy, String, String, String), Problems> {
    let mut problems = Problems::default();
    if !nodes.contains(&typed.node) {
        problems
            .0
            .push(("node", "Choose one of your servers.".to_owned()));
    }
    if Scalar::Name.parse(&typed.app).is_err() {
        problems.0.push((
            "app",
            "Use lowercase letters, digits and hyphens, up to 40.".to_owned(),
        ));
    }
    if Scalar::Name.parse(&typed.environment).is_err() {
        problems.0.push((
            "environment",
            "Use lowercase letters, digits and hyphens.".to_owned(),
        ));
    }
    let image = match Type::IMAGE
        .parse(&typed.image)
        .ok()
        .and_then(|v| v.as_image().cloned())
    {
        Some(image) => Some(image),
        None => {
            problems.0.push((
                "image",
                "Use a registry, a path and a digest, such as docker.io/traefik/whoami@sha256:… A tag can move.".to_owned(),
            ));
            None
        }
    };
    let port = match number(&typed.port, 1, 65_535).and_then(|n| u16::try_from(n).ok()) {
        Some(port) => Some(port),
        None => {
            problems
                .0
                .push(("port", "A port from 1 to 65535.".to_owned()));
            None
        }
    };
    let health = match typed.health.as_str() {
        "tcp" => Some(Health::Tcp),
        "http" => {
            let parsed = Type::HEALTH.parse(&format!("http:{}", typed.path)).ok();
            let parsed = parsed.and_then(|v| v.as_health().cloned());
            if parsed.is_none() {
                problems.0.push((
                    "path",
                    "A path that starts with a slash, with no query.".to_owned(),
                ));
            }
            parsed
        }
        _ => {
            problems
                .0
                .push(("health", "Choose HTTP or TCP.".to_owned()));
            None
        }
    };
    let optional =
        |name: &'static str, text: &str, low: u32, high: u32, problems: &mut Problems| {
            if text.is_empty() {
                return None;
            }
            let found = number(text, low, high);
            if found.is_none() {
                problems.0.push((
                    name,
                    format!("A number from {low} to {high}, or leave it empty."),
                ));
            }
            found
        };
    let memory = optional("memory", &typed.memory, 16, 65_536, &mut problems);
    let cpu = optional("cpu", &typed.cpu, 50, 64_000, &mut problems);
    let wait = optional("wait", &typed.wait, 1, 600, &mut problems);
    reason(&typed.reason, &mut problems);
    match (image, port, health) {
        (Some(image), Some(port), Some(health)) if !problems.any() => Ok((
            Deploy {
                image,
                port,
                health,
                health_wait: wait,
                memory_mb: memory,
                cpu_millis: cpu,
            },
            typed.node.clone(),
            typed.app.clone(),
            typed.environment.clone(),
        )),
        _ => Err(problems),
    }
}

/// Makes and stores a proposal, and gives its short reference.
fn make(
    ctx: &Ctx<'_>,
    node: &str,
    app_name: &str,
    environment: &str,
    action: Action,
    reason: &str,
    lasts: u64,
) -> Result<String, String> {
    let app = ctx.app;
    let now = app.now();
    let open = app
        .people()
        .open_proposals(now)
        .map_err(|e| e.to_string())?;
    if open >= MOST_OPEN {
        return Err("Too many proposals are open. Let some end, then try again.".to_owned());
    }
    // One past the highest version that the server reported or that Horizon already proposed for the app.
    let reported = views::nodes(app)
        .into_iter()
        .find(|n| n.name == node)
        .and_then(|n| n.report)
        .and_then(|r| {
            r.apps
                .iter()
                .find(|a| a.name == app_name)
                .map(|a| a.generation)
        })
        .unwrap_or(0);
    let proposed = app
        .people()
        .highest_generation(node, app_name, now.saturating_sub(REMEMBERED))
        .map_err(|e| e.to_string())?
        .unwrap_or(0);
    let generation = reported.max(proposed).saturating_add(1);
    // An id whose first eight characters are free, so that a short reference names one proposal.
    let mut id = new_id().map_err(|r| r.code().to_owned())?;
    for _ in 0..8 {
        let taken = app.people().proposals_starting(&short(&id));
        if taken.map_err(|e| e.to_string())?.is_empty() {
            break;
        }
        id = new_id().map_err(|r| r.code().to_owned())?;
    }
    let intent = Intent {
        id: id.clone(),
        node: node.to_owned(),
        app: app_name.to_owned(),
        environment: environment.to_owned(),
        generation,
        created: now,
        expires: now.saturating_add(lasts),
        proposer: ctx.client.person.clone(),
        action,
        reason: reason.to_owned(),
    };
    intent.check().map_err(|r| r.code().to_owned())?;
    let bytes = intent.to_bytes().map_err(|r| r.code().to_owned())?;
    let digest = sha256(&bytes).map_err(|r| r.code().to_owned())?;
    app.people()
        .add_proposal(&NewProposal {
            id: &id,
            node,
            app: app_name,
            environment,
            action: intent.action.name(),
            proposer: &ctx.client.person,
            created: now,
            expires: intent.expires,
            intent: &bytes,
            digest: &digest,
            generation,
        })
        .map_err(|e| e.to_string())?;
    (app.log)(&format!(
        "{} proposed {} {} on {}",
        ctx.client.person,
        intent.action.name(),
        app_name,
        node
    ));
    Ok(short(&id))
}

fn form_error(why: &str) -> Problems {
    Problems(vec![("form", why.to_owned())])
}

/// `POST /proposals/new`.
pub(crate) async fn deploy(ctx: &Ctx<'_>, form: &Form) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let typed = DeployForm {
        node: form.get("node").to_owned(),
        app: form.get("app").to_owned(),
        environment: form.get("environment").to_owned(),
        image: form.get("image").to_owned(),
        port: form.get("port").to_owned(),
        health: form.get("health").to_owned(),
        path: form.get("path").to_owned(),
        memory: form.get("memory").to_owned(),
        cpu: form.get("cpu").to_owned(),
        wait: form.get("wait").to_owned(),
        reason: form.get("reason").to_owned(),
        lifetime: form.get("lifetime").to_owned(),
    };
    let (nodes, longest) = node_names(&app);
    let again = |problems: Problems| {
        let body = view::deploy_form(&csrf(ctx), &typed, &problems, &nodes, &longest);
        page(
            StatusCode::UNPROCESSABLE_ENTITY,
            views::app_page(
                &app,
                ctx.client,
                ctx.signed,
                Section::Proposals,
                "Propose a deploy",
                &["Proposals", "Propose a deploy"],
                body,
            ),
        )
    };
    let (deploy, node, app_name, environment) = match deploy_of(&typed, &nodes) {
        Ok(found) => found,
        Err(problems) => return again(problems),
    };
    let lasts = match lifetime(form, &node, &nodes, &longest) {
        Ok(lasts) => lasts,
        Err(why) => return again(Problems(vec![("lifetime", why)])),
    };
    match make(
        ctx,
        &node,
        &app_name,
        &environment,
        Action::Deploy(deploy),
        &typed.reason,
        lasts,
    ) {
        Ok(short) => redirect(&format!("/proposals/{short}")),
        Err(why) => {
            (app.log)(&format!("a proposal was not made: {why}"));
            again(form_error(
                "It could not be made. If this keeps happening, look at the log of Horizon.",
            ))
        }
    }
}

/// The apps that servers report: server, app, environment.
fn targets(app: &App) -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    for node in views::nodes(app) {
        if let Some(report) = &node.report {
            for entry in &report.apps {
                found.push((
                    node.name.clone(),
                    entry.name.clone(),
                    entry.environment.clone(),
                ));
            }
        }
    }
    found
}

/// `GET /proposals/remove`.
pub(crate) fn removal_form(ctx: &Ctx<'_>) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    let found = targets(ctx.app);
    let body = view::removal_form(
        &csrf(ctx),
        &RemovalForm::default(),
        &Problems::default(),
        &found,
        &node_names(ctx.app).1,
    );
    ctx.view(
        StatusCode::OK,
        Section::Proposals,
        "Propose a removal",
        &["Proposals", "Propose a removal"],
        body,
    )
}

/// `POST /proposals/remove`.
pub(crate) async fn removal(ctx: &Ctx<'_>, form: &Form) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let typed = RemovalForm {
        target: form.get("target").to_owned(),
        confirm: form.get("confirm").to_owned(),
        reason: form.get("reason").to_owned(),
        lifetime: form.get("lifetime").to_owned(),
    };
    let found = targets(&app);
    let (nodes, longest) = node_names(&app);
    let again = |problems: Problems| {
        let body = view::removal_form(&csrf(ctx), &typed, &problems, &found, &longest);
        page(
            StatusCode::UNPROCESSABLE_ENTITY,
            views::app_page(
                &app,
                ctx.client,
                ctx.signed,
                Section::Proposals,
                "Propose a removal",
                &["Proposals", "Propose a removal"],
                body,
            ),
        )
    };
    let mut problems = Problems::default();
    let chosen = found
        .iter()
        .find(|(node, name, _)| format!("{node}/{name}") == typed.target);
    if chosen.is_none() {
        problems.0.push((
            "target",
            "Choose one of the apps that a server reports.".to_owned(),
        ));
    }
    if chosen.is_some_and(|(_, name, _)| *name != typed.confirm) {
        problems.0.push((
            "confirm",
            "Type the app's name exactly, to confirm.".to_owned(),
        ));
    }
    reason(&typed.reason, &mut problems);
    let on = chosen.map_or("", |(node, _, _)| node.as_str());
    let lasts = lifetime(form, on, &nodes, &longest)
        .map_err(|why| problems.0.push(("lifetime", why)))
        .ok();
    let (Some((node, name, environment)), Some(lasts), false) = (chosen, lasts, problems.any())
    else {
        return again(problems);
    };
    match make(
        ctx,
        node,
        name,
        environment,
        Action::Remove,
        &typed.reason,
        lasts,
    ) {
        Ok(short) => redirect(&format!("/proposals/{short}")),
        Err(why) => {
            (app.log)(&format!("a proposal was not made: {why}"));
            again(form_error(
                "It could not be made. If this keeps happening, look at the log of Horizon.",
            ))
        }
    }
}
