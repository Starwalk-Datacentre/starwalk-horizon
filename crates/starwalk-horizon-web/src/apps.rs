//! The app pages (step 1.5c): every app that a server reports, one app with what was proposed for it and what
//! the server decided, and its newest log lines. Whoever sees servers sees apps (C7 8). Only an Admin and an
//! Operator read logs, since an app can print a secret into them (C6 7).

use hyper::StatusCode;
use sw_api::{DEFAULT_LINES, Fail, MOST_LINES};
use sw_docs::v2::{
    self,
    wire::{Read, ReadKind},
};
use sw_horizon::form::Form;
use sw_horizon::registry::{self, Lookup};
use sw_text::Scalar;

use crate::api::journal;
use crate::http::Reply;
use crate::members::Ctx;
use crate::proposals;
use crate::seen::{self, Lines};
use crate::views::apps::{self as view, Listed, LogsPage, SINCE, Shown};
use crate::views::audit::Decided;
use crate::views::{self, Section};

/// The most proposals and receipts that one app's page shows.
const MOST_SHOWN: u32 = 30;

/// `GET /apps`.
pub(crate) fn list(ctx: &Ctx<'_>) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let now = ctx.app.now();
    let nodes = views::nodes(ctx.app);
    let mut apps: Vec<Listed<'_>> = nodes
        .iter()
        .flat_map(|node| {
            node.report
                .iter()
                .flat_map(|report| &report.apps)
                .map(move |app| Listed {
                    node: &node.name,
                    app,
                    live: node.reporting(now),
                })
        })
        .collect();
    apps.sort_by(|a, b| (&a.app.name, a.node).cmp(&(&b.app.name, b.node)));
    let body = view::list(&apps, ctx.writer().is_ok(), now);
    ctx.view(StatusCode::OK, Section::Apps, "Apps", &["Apps"], body)
}

/// Whether the two names are names, and the server is one that Horizon knows. `true` when it was cut off.
fn known(ctx: &Ctx<'_>, node: &str, name: &str) -> Result<bool, Reply> {
    if Scalar::Name.parse(node).is_err() || Scalar::Name.parse(name).is_err() {
        return Err(ctx.missing());
    }
    match registry::look(&ctx.app.layout, node) {
        Lookup::Active(_) => Ok(false),
        Lookup::Revoked(_) => Ok(true),
        Lookup::Missing => Err(ctx.missing()),
        Lookup::Damaged(why) => Err(ctx.failed(&format!("the record of {node}: {why}"))),
    }
}

/// `GET /apps/{node}/{app}`.
pub(crate) fn show(ctx: &Ctx<'_>, node: &str, name: &str) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let cut = match known(ctx, node, name) {
        Ok(cut) => cut,
        Err(reply) => return reply,
    };
    let now = ctx.app.now();
    let seen = views::view(ctx.app);
    let found = views::node(seen.as_ref(), node.to_owned(), cut);
    let running = found
        .report
        .as_ref()
        .and_then(|report| report.apps.iter().find(|a| a.name == name))
        .map(|app| (app, found.reporting(now) && !cut));
    let stored = ctx.app.people().proposals_of(node, name, MOST_SHOWN);
    let stored = match stored {
        Ok(stored) => stored,
        Err(why) => return ctx.failed(&format!("the proposals: {why}")),
    };
    let mut rows = Vec::new();
    for proposal in stored {
        match proposals::row(ctx, proposal) {
            Ok(row) => rows.push(row),
            Err(reply) => return reply,
        }
    }
    let held = match seen.map(|view| view.app_receipts(node, name, MOST_SHOWN)) {
        Some(Ok(held)) => held,
        Some(Err(why)) => return ctx.failed(&format!("the view: {why}")),
        None => Vec::new(),
    };
    let decided: Vec<Decided> = held.iter().filter_map(Decided::of).collect();
    if running.is_none() && rows.is_empty() && decided.is_empty() {
        return ctx.missing();
    }
    let body = view::one(&Shown {
        now,
        node,
        name,
        running,
        writer: ctx.writer().is_ok(),
        here: (ctx.app.config.node.as_deref() == Some(node))
            .then_some(ctx.app.config.address.as_str()),
        proposals: &rows,
        decided: &decided,
    });
    ctx.view(StatusCode::OK, Section::Apps, name, &["Apps", name], body)
}

/// What the logs page is asked to show.
struct Asked<'a> {
    node: &'a str,
    name: &'a str,
    lines: &'a str,
    error: &'a str,
    problem: Option<&'a str>,
    answer: Option<&'a Lines>,
}

fn logs_view(ctx: &Ctx<'_>, status: StatusCode, asked: &Asked<'_>) -> Reply {
    let body = view::logs(&LogsPage {
        now: ctx.app.now(),
        node: asked.node,
        name: asked.name,
        csrf: &ctx.signed.csrf(),
        lines: asked.lines,
        error: asked.error,
        problem: asked.problem,
        answer: asked.answer,
    });
    ctx.view(
        status,
        Section::Apps,
        "Logs",
        &["Apps", asked.name, "Logs"],
        body,
    )
}

/// `GET /apps/{node}/{app}/logs`: the form. Nothing is asked of the server until a button is pressed.
pub(crate) fn logs_form(ctx: &Ctx<'_>, node: &str, name: &str) -> Reply {
    if let Err(reply) = ctx.writer() {
        return reply;
    }
    if let Err(reply) = known(ctx, node, name) {
        return reply;
    }
    let lines = DEFAULT_LINES.to_string();
    logs_view(
        ctx,
        StatusCode::OK,
        &Asked {
            node,
            name,
            lines: &lines,
            error: "",
            problem: None,
            answer: None,
        },
    )
}

/// `POST /apps/{node}/{app}/logs`: asks the server for its newest lines.
pub(crate) async fn logs(ctx: &Ctx<'_>, node: &str, name: &str, form: &Form) -> Reply {
    if let Err(reply) = ctx.writer() {
        return reply;
    }
    if let Err(reply) = known(ctx, node, name) {
        return reply;
    }
    let typed = form.get("lines").trim();
    let mut asked = Asked {
        node,
        name,
        lines: typed,
        error: "",
        problem: None,
        answer: None,
    };
    let Some(lines) = typed
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=MOST_LINES).contains(n))
    else {
        asked.error = "A number from 1 to 1000.";
        return logs_view(ctx, StatusCode::UNPROCESSABLE_ENTITY, &asked);
    };
    let Some(seconds) = SINCE
        .iter()
        .find(|(_, value, _)| *value == form.get("since"))
        .map(|(_, _, seconds)| *seconds)
    else {
        asked.error = "Press one of the buttons.";
        return logs_view(ctx, StatusCode::UNPROCESSABLE_ENTITY, &asked);
    };
    let since = (seconds > 0).then(|| ctx.app.now().saturating_sub(seconds));
    let question = Read {
        id: String::new(),
        kind: ReadKind::Logs,
        app: Some(name.to_owned()),
        container: None,
        docker: Vec::new(),
        image: None,
        lines: v2::wire::Lines {
            lines: Some(lines),
            since,
            ..v2::wire::Lines::default()
        },
    };
    let problem = match journal::fetch(ctx.app, node, &question).await {
        Ok(held) => {
            let Some(answer) = seen::logs(&held.document, &held.body) else {
                return ctx.failed("stored logs do not read");
            };
            (ctx.app.log)(&format!(
                "the logs of {name} on {node} were read by {}",
                ctx.client.person
            ));
            asked.answer = Some(&answer);
            return logs_view(ctx, StatusCode::OK, &asked);
        }
        Err(Fail::NotFound) => format!("{node} does not report an app named {name} now."),
        Err(Fail::NodeOffline) => {
            format!("{node} has not reported for a while, so it cannot be asked now.")
        }
        Err(Fail::Rate(wait)) => format!(
            "A server is asked for logs at most once every 2 seconds. Wait {wait} seconds and ask again."
        ),
        Err(Fail::Timeout) => format!("{node} did not answer in time. Ask again."),
        Err(_) => "Horizon could not ask the server. Ask again.".to_owned(),
    };
    asked.problem = Some(&problem);
    logs_view(ctx, StatusCode::OK, &asked)
}
