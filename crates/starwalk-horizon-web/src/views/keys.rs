//! The signing keys page (C8 4): a person registers their own keys here, signed in with their password.
//! Registering a key here does not put it in any server's policy.

use sw_text::KeyKind;
use sw_ui::{
    Button, Field, Html, Icon, Tone, card, card_flush, cmd, field, html, page_head, pill, rail,
    submit, table,
};

use super::people::{access_tabs, avatar, csrf_field};

/// A registered key.
#[derive(Debug)]
pub(crate) struct Key {
    pub person: String,
    pub kind: KeyKind,
    /// The whole line, as OpenSSH writes it.
    pub line: String,
    /// As `ssh-keygen -lf` prints it, so that a person can check which key this is.
    pub fingerprint: String,
    pub added: u64,
    pub mine: bool,
}

/// The keys page.
pub(crate) fn keys(
    list: &[Key],
    people: usize,
    csrf: &str,
    software: bool,
    typed: &str,
    error: &str,
    now: u64,
) -> Html {
    let rows: Vec<Vec<Html>> = list
        .iter()
        .map(|k| {
            vec![
                html! { span class="cell" { (avatar(&k.person, false)) (k.person) } },
                html! { span class="mono mut wrap" { (k.fingerprint) } },
                match k.kind {
                    KeyKind::Hardware => pill("Security key", Tone::Ok),
                    KeyKind::Software => pill("Software key", Tone::Warn),
                },
                html! { span class="dim" { (crate::time::day(k.added, now)) } },
                if k.mine {
                    html! { form method="post" action="/keys/remove" { (csrf_field(csrf)) input type="hidden" name="key" value=(k.line); button type="submit" class="btn btn-sm btn-danger" { "Remove" } } }
                } else {
                    html! { span class="dim" { "None" } }
                },
            ]
        })
        .collect();
    let hint = if software {
        "The line from your .pub file. A software key works too on this Horizon, and is labelled."
    } else {
        "The line from your .pub file. It starts with sk-ssh-ed25519@openssh.com."
    };
    html! {
        (page_head("Trust", "Keys and access", "People sign changes with hardware keys. What each key may sign is set in the policy of each server, not here.", html! {}))
        (access_tabs(people, true))
        (card_flush("Signing keys", &format!("{} registered", list.len()), Icon::Key, html! {
            @if rows.is_empty() {
                div class="empty" { p { "No key yet. Register your security key below." } }
            } @else {
                (table(&["Person", "Key", "Kind", "Added", "Actions"], &rows))
            }
        }))
        div class="row row-stretch" {
            div class="grow-3" {
                (card("Register your security key", "Only your own keys, and only here or in setup the first time", Some(Icon::Plus), html! {}, "", html! {
                    form method="post" action="/keys" class="stack" {
                        (csrf_field(csrf))
                        p class="mut" { "On your computer, with the key plugged in:" }
                        div { (cmd("ssh-keygen -t ed25519-sk")) }
                        (field(&Field { name: "key", label: "Public key", value: typed, error, hint, mono: true, ..Field::default() }))
                        div { (submit("Register key", Button::Primary)) }
                    }
                }))
            }
            div class="grow-2" {
                (card("How it fits together", "", Some(Icon::Key), html! {}, "", rail(&[
                    ("", "A key lives with a person", "A hardware key never leaves their hands. Signing needs a touch.", ""),
                    ("", "The server holds the rules", "Each server lists which keys may sign for which apps.", ""),
                    ("", "This page only shows it", "It cannot add a key to any server. Only root on that server can.", ""),
                ])))
            }
        }
    }
}
