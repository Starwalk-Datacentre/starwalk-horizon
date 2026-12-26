//! The settings (docs/ui-plan.md section 8), for Admins. What can be changed here is how long a session lasts (C7 7.2).
//! Everything else belongs to root on the machine of Horizon, and the page says with which command.

use std::sync::Arc;

use sw_docs::config::Mode;
use sw_horizon::form::Form;
use sw_store::{Change, SessionRule, State};
use sw_ui::page::Told;

use crate::http::{Reply, redirect};
use crate::members::{Ctx, note};
use crate::pressed::tell;
use crate::views::scene::{Scene, Sheet};
use crate::views::settings::{self as view, Certificates, General, Instance, Part};

/// The largest root file that is read.
const MOST_ROOT: u64 = 16 * 1024;

fn general(ctx: &Ctx<'_>) -> Result<General, Reply> {
    let rule = ctx.app.people().session_rule();
    Ok(General {
        org: ctx.app.config.org.clone(),
        site: ctx.app.site(),
        rule: rule.map_err(|why| ctx.failed(&format!("the people: {why}")))?,
        software_keys: ctx.app.config.software_keys,
        csrf: ctx.signed.csrf(),
    })
}

/// When the certificate of a CA ends. Its file is public, and written by the issuer.
fn ends(ctx: &Ctx<'_>, path: &std::path::Path) -> Option<u64> {
    let read = || -> Option<u64> {
        let text = String::from_utf8(sw_files::read(path, MOST_ROOT).ok()??).ok()?;
        let der = sw_pki::pem_decode(&text, "CERTIFICATE").ok()?;
        u64::try_from(sw_pki::inspect(&der).ok()?.not_after).ok()
    };
    let found = read();
    if found.is_none() {
        (ctx.app.log)(&format!("{} cannot be read", path.display()));
    }
    found
}

fn certificates(ctx: &Ctx<'_>, scene: &Scene<'_>) -> Result<Certificates, Reply> {
    let people = ctx.app.people().list();
    let people = people.map_err(|why| ctx.failed(&format!("the people: {why}")))?;
    Ok(Certificates {
        users: people.iter().filter(|p| p.state != State::Revoked).count(),
        servers: scene.nodes.len(),
        access: ends(ctx, &ctx.app.layout.access_ca()),
        agent: ends(ctx, &ctx.app.layout.agent_ca()),
        revoked: ctx.app.door.cut_off(),
    })
}

/// `GET /settings`, `/settings/certificates` and `/settings/instance`.
pub(crate) fn show(ctx: &Ctx<'_>, part: &str) -> Reply {
    if let Err(reply) = ctx.admin() {
        return reply;
    }
    let Some(part) = Part::of(part) else {
        return ctx.missing();
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let body = match part {
        Part::General => general(ctx).map(|general| view::general(&general)),
        Part::Certificates => {
            certificates(ctx, &scene).map(|held| view::certificates(&held, scene.now))
        }
        Part::Instance => Ok(view::instance(&Instance {
            version: env!("CARGO_PKG_VERSION"),
            single: ctx.app.config.mode == Mode::Single,
            created: ctx.app.config.created,
            now: scene.now,
        })),
    };
    let body = match body {
        Ok(body) => body,
        Err(reply) => return reply,
    };
    let crumbs = [("Settings", "/settings"), (part.word(), part.address())];
    let sheet = Sheet {
        // Where something is chosen, the page is not loaded again under the hand.
        live: part != Part::General,
        ..Sheet::live("Settings", "settings", &crumbs)
    };
    scene.page(&sheet, &scene.needs(), view::page(part, body))
}

/// `POST /settings/session`: how long every session lasts, also the open ones.
pub(crate) async fn session(ctx: &Ctx<'_>, form: &Form) -> Reply {
    if let Err(reply) = ctx.admin() {
        return reply;
    }
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let told = |good, words: String| {
        tell(
            ctx,
            Told {
                good,
                words,
                again: false,
            },
        );
        redirect("/settings")
    };
    let (Ok(idle_minutes), Ok(life_hours)) = (form.get("idle").parse(), form.get("life").parse())
    else {
        return told(false, "The session length was not changed.".to_owned());
    };
    let rule = SessionRule {
        idle_minutes,
        life_hours,
    };
    let done = {
        let mut people = app.people();
        people.session_rule().and_then(|before| {
            people.set_session_rule(rule)?;
            Ok(before != rule)
        })
    };
    match done {
        Ok(changed) => {
            if changed {
                let person = &ctx.client.person;
                note(&app, person, person, Change::Sessions, &view::said(rule));
                (app.log)(&format!("session length changed by {person}"));
            }
            told(true, format!("Session length: {}.", view::said(rule)))
        }
        // Longer ones do not exist.
        Err(sw_store::Error::Value) => told(
            false,
            "A session lasts 1 to 12 hours, and 5 to 30 minutes without activity.".to_owned(),
        ),
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}
