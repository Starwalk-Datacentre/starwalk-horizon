//! The signing keys of people (C8 4): their own, added and removed on the Keys page. A security key, or a
//! software key only where root has allowed one.

use std::sync::Arc;

use hyper::StatusCode;
use sw_text::{KeyKind, PublicKey};

use crate::http::{Reply, redirect};
use crate::members::Ctx;
use crate::session::sha256;
use crate::views::{self, Section, errors, keys};
use sw_horizon::form::Form;

/// The keys page, with what was typed and why it was refused, if anything.
pub(crate) fn page(ctx: &Ctx<'_>, typed: &str, error: &str) -> Reply {
    let app = ctx.app;
    let (held, people) = {
        let people = app.people();
        match (people.keys(), people.list()) {
            (Ok(keys), Ok(list)) => (keys, list.len()),
            _ => return page_error(ctx),
        }
    };
    let held: Vec<keys::Key> = held
        .into_iter()
        .filter_map(|(person, line, added)| {
            let key = PublicKey::parse(&line).ok()?;
            let mine = person == ctx.client.person;
            Some(keys::Key {
                person,
                kind: key.kind(),
                fingerprint: fingerprint(&key),
                line,
                added,
                mine,
            })
        })
        .collect();
    let csrf = ctx.signed.csrf();
    let body = keys::keys(
        &held,
        people,
        &csrf,
        app.config.software_keys,
        typed,
        error,
        app.now(),
    );
    let status = if error.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    crate::http::page(
        status,
        views::app_page(
            app,
            ctx.client,
            ctx.signed,
            Section::Keys,
            "Keys and access",
            &["Keys and access"],
            body,
        ),
    )
}

fn page_error(ctx: &Ctx<'_>) -> Reply {
    crate::http::page(StatusCode::INTERNAL_SERVER_ERROR, errors::internal(ctx.app))
}

/// `SHA256:` and the key's digest in base64 without padding, as OpenSSH writes it.
pub(crate) fn fingerprint(key: &PublicKey) -> String {
    let digest = sw_text::base64::encode(&sha256(key.blob()));
    format!("SHA256:{}", digest.trim_end_matches('='))
}

/// The key of a pasted line: its type and the key, without the comment OpenSSH puts after them.
fn pasted(line: &str) -> Option<PublicKey> {
    let mut words = line.split_ascii_whitespace();
    let (kind, blob) = (words.next()?, words.next()?);
    PublicKey::parse(&format!("{kind} {blob}")).ok()
}

/// `POST /keys`.
pub(crate) async fn add(ctx: &Ctx<'_>, form: &Form) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let typed = form.get("key");
    let Some(key) = pasted(typed) else {
        return page(
            ctx,
            typed,
            "That is not a public key line. Paste the line from the .pub file of your key.",
        );
    };
    if key.kind() == KeyKind::Software && !app.config.software_keys {
        return page(
            ctx,
            typed,
            "That is a software key. This Horizon takes security keys only (sk-ssh-ed25519@openssh.com).",
        );
    }
    let line = key.to_string();
    let held = app
        .people()
        .keys()
        .map(|keys| keys.iter().any(|(_, k, _)| *k == line));
    match held {
        Ok(false) => {}
        Ok(true) => return page(ctx, typed, "That key is registered already."),
        Err(_) => return page_error(ctx),
    }
    let added = app.people().add_key(&ctx.client.person, &line, app.now());
    if let Err(why) = added {
        (app.log)(&format!("the people: {why}"));
        return page_error(ctx);
    }
    (app.log)(&format!("signing key registered by {}", ctx.client.person));
    redirect("/keys")
}

/// `POST /keys/remove`: your own key.
pub(crate) async fn remove(ctx: &Ctx<'_>, form: &Form) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let removed = app.people().remove_key(&ctx.client.person, form.get("key"));
    match removed {
        Ok(true) => {
            (app.log)(&format!("signing key removed by {}", ctx.client.person));
            redirect("/keys")
        }
        Ok(false) => crate::http::page(StatusCode::NOT_FOUND, errors::not_found(&app)),
        Err(why) => {
            (app.log)(&format!("the people: {why}"));
            page_error(ctx)
        }
    }
}
