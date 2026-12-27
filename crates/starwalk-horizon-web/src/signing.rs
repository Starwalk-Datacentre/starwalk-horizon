//! The signing keys of people (C8 4): their own, added and removed on their own page. A security key, or a software key
//! only where root has allowed one. What a server accepts is decided there, and nothing here reaches it.

use std::sync::Arc;

use hyper::StatusCode;
use sw_store::{Change, HeldKey, People};
use sw_text::{KeyKind, PublicKey};
use sw_ui::page::Told;

use crate::http::{Reply, redirect};
use crate::members::{Ctx, form_page, note};
use crate::pressed::tell;
use crate::session::sha256;
use crate::views::users::{self, Key, MOST_KEYS};
use sw_horizon::form::Form;

/// The longest name of a key.
const LONGEST_NAME: usize = 40;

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

/// What a key is called on a page: its name, or what it is.
fn called(name: &str, kind: KeyKind) -> String {
    match (name, kind) {
        ("", KeyKind::Hardware) => "Security key".to_owned(),
        ("", KeyKind::Software) => "Software key".to_owned(),
        _ => name.to_owned(),
    }
}

/// A key as a page shows it. One that does not read was never registered here.
fn shown(held: &HeldKey) -> Option<Key> {
    let key = PublicKey::parse(&held.key).ok()?;
    let digest = sha256(key.blob());
    Some(Key {
        id: digest.iter().take(8).map(|b| format!("{b:02x}")).collect(),
        name: called(&held.name, key.kind()),
        kind: key.kind(),
        fingerprint: fingerprint(&key),
        added: held.added,
    })
}

/// The keys of a person, the oldest first.
pub(crate) fn keys_of(store: &People, person: &str) -> Result<Vec<Key>, sw_store::Error> {
    Ok(store.held_keys(person)?.iter().filter_map(shown).collect())
}

/// The name that somebody typed for a key, or the comment behind the line they pasted: one line of plain signs.
fn name_of(typed: &str, line: &str) -> String {
    let typed = typed.trim();
    let name = if typed.is_empty() {
        line.trim().splitn(3, char::is_whitespace).nth(2)
    } else {
        Some(typed)
    };
    name.unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(LONGEST_NAME)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// `GET /keys/add`, and the same page with what was typed and why it was refused.
pub(crate) fn page(ctx: &Ctx<'_>, typed: (&str, &str), error: &str) -> Reply {
    let name = &ctx.client.person;
    let body = users::add_key(
        &ctx.signed.csrf(),
        &format!("/users/{name}"),
        ctx.app.config.software_keys,
        typed,
        error,
    );
    let status = if error.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    form_page(ctx, status, name, "Add security key", body)
}

fn done(ctx: &Ctx<'_>, words: String) -> Reply {
    tell(
        ctx,
        Told {
            good: true,
            words,
            again: false,
        },
    );
    redirect(&format!("/users/{}", ctx.client.person))
}

/// `POST /keys/add`.
pub(crate) async fn add(ctx: &Ctx<'_>, form: &Form) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let (typed, line) = (form.get("name"), form.get("key"));
    let refuse = |why: &str| page(ctx, (typed, line), why);
    let Some(key) = pasted(line) else {
        return refuse(
            "That is not a public key line. Paste the line from the .pub file of your key.",
        );
    };
    if key.kind() == KeyKind::Software && !app.config.software_keys {
        return refuse(
            "That is a software key. This Horizon takes security keys only. The line of one begins with sk-.",
        );
    }
    let text = key.to_string();
    let held = app.people().keys();
    match held {
        Ok(keys) if keys.iter().any(|(_, held, _)| *held == text) => {
            return refuse("That key is registered already.");
        }
        Ok(keys) => {
            let own = keys
                .iter()
                .filter(|(person, _, _)| *person == ctx.client.person);
            if own.count() >= MOST_KEYS {
                return refuse("You have 4 keys, and that is the most. Remove one first.");
            }
        }
        Err(why) => return ctx.failed(&format!("the people: {why}")),
    }
    let name = name_of(typed, line);
    let added = {
        let mut store = app.people();
        store
            .add_key(&ctx.client.person, &text, app.now())
            .and_then(|()| {
                if name.is_empty() {
                    Ok(())
                } else {
                    store.name_key(&text, &name)
                }
            })
    };
    if let Err(why) = added {
        return ctx.failed(&format!("the people: {why}"));
    }
    let person = &ctx.client.person;
    note(&app, person, person, Change::KeyAdded, &name);
    (app.log)(&format!("signing key registered by {person}"));
    done(ctx, format!("{} is added.", called(&name, key.kind())))
}

/// `POST /keys/{id}/remove`: your own key, and never the only one.
pub(crate) async fn remove(ctx: &Ctx<'_>, id: &str) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let person = &ctx.client.person;
    let held = app.people().held_keys(person);
    let held = match held {
        Ok(held) => held,
        Err(why) => return ctx.failed(&format!("the people: {why}")),
    };
    let found = held
        .iter()
        .find_map(|held| Some((held, shown(held).filter(|key| key.id == id)?)));
    let Some((held, key)) = found.filter(|_| held.len() > 1) else {
        return ctx.missing();
    };
    let removed = app.people().remove_key(person, &held.key);
    match removed {
        Ok(true) => {
            note(&app, person, person, Change::KeyRemoved, &held.name);
            (app.log)(&format!("signing key removed by {person}"));
            done(ctx, format!("{} is removed.", key.name))
        }
        Ok(false) => ctx.missing(),
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

#[cfg(test)]
mod tests {
    use super::name_of;

    #[test]
    fn a_key_is_called_what_was_typed_or_its_comment() {
        let line = "sk-ssh-ed25519@openssh.com AAAA admin-ops at laptop";
        assert_eq!(name_of(" Desk ", line), "Desk");
        assert_eq!(name_of("", line), "admin-ops at laptop");
        assert_eq!(name_of("", "ssh-ed25519 AAAA"), "");
        assert_eq!(name_of("a\u{7}b\nc", line), "abc");
        assert_eq!(name_of(&"x".repeat(99), line).len(), 40);
    }
}
