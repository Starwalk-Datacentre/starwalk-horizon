//! Signing in with a password, and a new person's activation (contract C7 6 and 7.2). The certificate has
//! already said who it is: the username is never typed.

use std::sync::Arc;

use hyper::StatusCode;
use sw_docs::{Icall, Op};
use sw_horizon::issuer;
use sw_password::code_digest;
use sw_store::{Change, How, Person, State};
use zeroize::Zeroizing;

use crate::door::Client;
use crate::http::{Reply, page, redirect, with_cookie};
use crate::limits::{LOCK_WINDOW, locked_until};
use crate::members::note;
use crate::session::{self, Signed};
use crate::state::{App, lock};
use crate::views::front::{
    Code, Notice, Visitor, activate as activation_page, sign_in as sign_in_page,
};
use crate::views::{self, errors};
use crate::{handover, time};
use sw_horizon::form::Form;

/// The most wrong tries of an activation code (C7 6).
const CODE_TRIES: u32 = 5;

fn internal(app: &App, why: &str) -> Reply {
    (app.log)(why);
    page(StatusCode::INTERNAL_SERVER_ERROR, errors::internal())
}

fn person(app: &App, client: &Client) -> Result<Person, Reply> {
    let held = app.people().person(&client.person);
    match held {
        Ok(Some(person)) => Ok(person),
        Ok(None) => Err(internal(
            app,
            "the door let in a person who is not recorded",
        )),
        Err(why) => Err(internal(app, &format!("the people: {why}"))),
    }
}

fn show(app: &App, client: &Client, notice: Notice, status: StatusCode) -> Reply {
    let token = session::form_token(app, client);
    let visitor = Visitor {
        org: &app.config.org,
        person: &client.person,
        token: &token,
        days: views::client_days(app, client),
    };
    page(status, sign_in_page(&visitor, notice))
}

fn show_activation(
    app: &App,
    client: &Client,
    typed: &str,
    state: &Code,
    status: StatusCode,
) -> Reply {
    let token = session::form_token(app, client);
    let visitor = Visitor {
        org: &app.config.org,
        person: &client.person,
        token: &token,
        days: views::client_days(app, client),
    };
    page(status, activation_page(&visitor, typed, state))
}

/// The front door: the sign in form, or the activation form of a person who is pending.
pub(crate) fn front(app: &App, client: &Client, ended: bool) -> Reply {
    let person = match person(app, client) {
        Ok(person) => person,
        Err(reply) => return reply,
    };
    if person.state == State::Pending {
        let open = person.code.is_some() && app.now() < person.code_until;
        let state = if open { Code::Fresh } else { Code::Void };
        return show_activation(app, client, "", &state, StatusCode::OK);
    }
    let notice = if ended {
        Notice::Ended(app.people().session_rule().ok())
    } else {
        Notice::None
    };
    show(app, client, notice, StatusCode::OK)
}

/// Opens the session of a person who has proved who they are, and does what their first sign in with this
/// certificate asks for.
async fn enter(app: &Arc<App>, client: &Client) -> Reply {
    let cookie = match session::open(app, client) {
        Ok(cookie) => cookie,
        Err(why) => return internal(app, &why),
    };
    let noted = app
        .people()
        .signed_in(&client.person, &client.serial, How::Password, app.now());
    if let Err(why) = noted {
        return internal(app, &format!("the people: {why}"));
    }
    (app.log)(&format!("signed in: {}", client.person));
    cut_replaced(app, client).await;
    handover::first_sign_in(app, &client.person);
    let to = if views::client_days(app, client) <= views::RENEW_AT {
        "/renew"
    } else {
        "/"
    };
    with_cookie(redirect(to), cookie)
}

/// A certificate that replaces another cuts the old one off at its first sign in (C7 9).
async fn cut_replaced(app: &Arc<App>, client: &Client) {
    let old = app
        .people()
        .certificate(&client.serial)
        .ok()
        .flatten()
        .and_then(|c| c.replaces);
    let Some(old) = old else {
        return;
    };
    let call = Icall {
        kind: Some("person".to_owned()),
        who: Some(client.person.clone()),
        serial: Some(old.clone()),
        reason: Some("replaced".to_owned()),
        ..Icall::default()
    };
    let socket = app.layout.issuer_socket();
    let revoked =
        tokio::task::spawn_blocking(move || issuer::call(&socket, Op::Revoke, &call).map(|_| ()))
            .await;
    match revoked {
        Ok(Ok(())) => {
            let mut people = app.people();
            if let Err(why) = people
                .forget(&old)
                .and_then(|()| people.replaced(&client.serial))
            {
                (app.log)(&format!("the people: {why}"));
            }
        }
        // It stays recorded as replaced, and the next sign in tries again.
        Ok(Err(why)) => (app.log)(&format!(
            "the replaced certificate is not cut off yet: {why}"
        )),
        Err(why) => (app.log)(&format!(
            "the replaced certificate is not cut off yet: {why}"
        )),
    }
}

/// `POST /sign-in`.
pub(crate) async fn sign_in(app: &Arc<App>, client: &Client, form: &Form) -> Reply {
    if !session::form_token_holds(app, client, form.get("t")) {
        return show(app, client, Notice::Stale, StatusCode::FORBIDDEN);
    }
    let _turn = app.signing_in.lock().await;
    let person = match person(app, client) {
        Ok(person) => person,
        Err(reply) => return reply,
    };
    if person.state == State::Pending {
        return front(app, client, false);
    }
    let now = app.now();
    let counted = app
        .people()
        .failures(&client.person, now.saturating_sub(2 * LOCK_WINDOW));
    let failures = match counted {
        Ok(failures) => failures,
        Err(why) => return internal(app, &format!("the people: {why}")),
    };
    if let Some(until) = locked_until(&failures, now) {
        return show(
            app,
            client,
            Notice::Locked(until),
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let wait = lock(&app.limits).rate(now);
    if let Some(wait) = wait {
        return show(
            app,
            client,
            Notice::Rate(wait),
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let password = Zeroizing::new(form.get("password").to_owned());
    let stored = person.hash.clone();
    let right = tokio::task::spawn_blocking(move || match stored {
        Some(hash) => sw_password::verify(&password, &hash),
        None => sw_password::verify_nothing(&password),
    })
    .await
    .unwrap_or(false);
    if right {
        return enter(app, client).await;
    }
    lock(&app.limits).wrong(now);
    let noted = app.people().failed(&client.person, &client.serial, now);
    if let Err(why) = noted {
        return internal(app, &format!("the people: {why}"));
    }
    (app.log)(&format!("wrong password: {}", client.person));
    let failures = app
        .people()
        .failures(&client.person, now.saturating_sub(2 * LOCK_WINDOW))
        .unwrap_or_default();
    match locked_until(&failures, now) {
        Some(until) => {
            (app.log)(&format!(
                "sign in locked until {} UTC: {}",
                time::hm(until),
                client.person
            ));
            show(
                app,
                client,
                Notice::Locked(until),
                StatusCode::TOO_MANY_REQUESTS,
            )
        }
        None => show(app, client, Notice::Wrong, StatusCode::UNAUTHORIZED),
    }
}

/// `POST /activate`: the code, then the password it lets the person set.
pub(crate) async fn activate(app: &Arc<App>, client: &Client, form: &Form) -> Reply {
    if !session::form_token_holds(app, client, form.get("t")) {
        return show(app, client, Notice::Stale, StatusCode::FORBIDDEN);
    }
    let _turn = app.signing_in.lock().await;
    let person = match person(app, client) {
        Ok(person) => person,
        Err(reply) => return reply,
    };
    if person.state != State::Pending {
        return redirect("/");
    }
    let now = app.now();
    let typed = form.get("code").to_owned();
    let Some(code) = person.code.filter(|_| now < person.code_until) else {
        return show_activation(app, client, "", &Code::Void, StatusCode::FORBIDDEN);
    };
    if code_digest(&typed) != code {
        let counted = app.people().wrong_code(&client.person, CODE_TRIES);
        if let Err(why) = counted {
            return internal(app, &format!("the people: {why}"));
        }
        (app.log)(&format!("wrong activation code: {}", client.person));
        let left = CODE_TRIES.saturating_sub(person.code_tries.saturating_add(1));
        let state = if left == 0 {
            Code::Void
        } else {
            Code::Wrong(left)
        };
        return show_activation(app, client, &typed, &state, StatusCode::UNAUTHORIZED);
    }
    let password = Zeroizing::new(form.get("password").to_owned());
    let broken = sw_password::broken(&password, &client.person);
    if !broken.is_empty() {
        return show_activation(
            app,
            client,
            &typed,
            &Code::Refused(broken),
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }
    let hashed = tokio::task::spawn_blocking(move || sw_password::hash(&password)).await;
    let hash = match hashed {
        Ok(Ok(hash)) => hash,
        _ => return internal(app, "the password could not be hashed"),
    };
    let set = app.people().set_password(&client.person, &hash, now);
    match set {
        Ok(true) => {
            note(app, &client.person, &client.person, Change::Activated, "");
            (app.log)(&format!("activated: {}", client.person));
            enter(app, client).await
        }
        Ok(false) => redirect("/"),
        Err(why) => internal(app, &format!("the people: {why}")),
    }
}

/// `POST /sign-out`.
pub(crate) fn sign_out(app: &App, signed: &Signed) -> Reply {
    let ended = app.people().end_session(&signed.token);
    if let Err(why) = ended {
        return internal(app, &format!("the people: {why}"));
    }
    with_cookie(redirect("/"), session::cleared())
}
