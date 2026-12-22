//! The server pages (step 1.5b): the list, one server, how to add one, and cutting one off. Whoever sees apps
//! sees servers (C7 8). Only an Admin adds and removes one. Removing takes access away, so it needs no hardware
//! key, only the server's name, typed. Adding is not done here: it happens over the admin's own SSH.

use hyper::StatusCode;
use sw_api::Fail;
use sw_horizon::form::Form;
use sw_horizon::registry::{self, Lookup};
use sw_store::Role;

use crate::api::nodes::revoke_node;
use crate::http::{Reply, redirect};
use crate::members::Ctx;
use crate::signing::fingerprint;
use crate::views::{self, Section, servers};

/// `GET /servers`.
pub(crate) fn list(ctx: &Ctx<'_>) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let nodes = views::fleet(ctx.app);
    let body = servers::list(&servers::Fleet {
        now: ctx.app.now(),
        admin: ctx.client.role == Role::Admin,
        nodes: &nodes,
    });
    ctx.view(
        StatusCode::OK,
        Section::Servers,
        "Servers",
        &["Servers"],
        body,
    )
}

/// `GET /add-server`.
pub(crate) fn add(ctx: &Ctx<'_>) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let body = servers::add(ctx.client.role == Role::Admin, ctx.app.config.agent_port);
    ctx.view(
        StatusCode::OK,
        Section::Servers,
        "Add a server",
        &["Servers", "Add a server"],
        body,
    )
}

/// `GET /servers/{name}`.
pub(crate) fn show(ctx: &Ctx<'_>, name: &str) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let (record, cut) = match registry::look(&ctx.app.layout, name) {
        Lookup::Active(record) => (record, false),
        Lookup::Revoked(record) => (record, true),
        Lookup::Missing => return ctx.missing(),
        Lookup::Damaged(why) => return ctx.failed(&format!("the record of {name}: {why}")),
    };
    let node = views::node(views::view(ctx.app).as_ref(), name.to_owned(), cut);
    let body = servers::one(&servers::Shown {
        now: ctx.app.now(),
        admin: ctx.client.role == Role::Admin,
        node: &node,
        key: &fingerprint(&record.report_key),
        added_by: &record.by,
        added: record.enrolled,
    });
    ctx.view(
        StatusCode::OK,
        Section::Servers,
        name,
        &["Servers", name],
        body,
    )
}

fn removal_page(ctx: &Ctx<'_>, name: &str, error: &str, status: StatusCode) -> Reply {
    let body = servers::remove(name, &ctx.signed.csrf(), error);
    ctx.view(
        status,
        Section::Servers,
        "Remove a server",
        &["Servers", name, "Remove"],
        body,
    )
}

/// Whether an Admin asks about a server that is there, and whether it is cut off already. A server that is cut
/// off can be cut off again, so that a try that stopped half way can be made again.
fn removable(ctx: &Ctx<'_>, name: &str) -> Result<bool, Reply> {
    ctx.admin()?;
    match registry::look(&ctx.app.layout, name) {
        Lookup::Active(_) => Ok(false),
        Lookup::Revoked(_) => Ok(true),
        Lookup::Missing => Err(ctx.missing()),
        Lookup::Damaged(why) => Err(ctx.failed(&format!("the record of {name}: {why}"))),
    }
}

/// `GET /servers/{name}/remove`.
pub(crate) fn removal_form(ctx: &Ctx<'_>, name: &str) -> Reply {
    match removable(ctx, name) {
        Ok(false) => removal_page(ctx, name, "", StatusCode::OK),
        Ok(true) => redirect(&format!("/servers/{name}")),
        Err(reply) => reply,
    }
}

/// `POST /servers/{name}/remove`.
pub(crate) async fn remove(ctx: &Ctx<'_>, name: &str, form: &Form) -> Reply {
    if let Err(reply) = removable(ctx, name) {
        return reply;
    }
    if form.get("confirm") != name {
        return removal_page(
            ctx,
            name,
            "Type the server name exactly.",
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }
    match revoke_node(ctx.app, name).await {
        Ok(()) => {
            (ctx.app.log)(&format!("removed: {name} by {}", ctx.client.person));
            redirect(&format!("/servers/{name}"))
        }
        Err(Fail::NotFound) => ctx.missing(),
        Err(_) => removal_page(
            ctx,
            name,
            "That did not finish. Try again, or run swh node revoke as root on the Horizon host.",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    }
}
