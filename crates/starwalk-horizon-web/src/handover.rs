//! What setup hands to the web process (C9 8): while setup is unfinished, the first person is taken in from
//! `bootstrap/first-person` whenever that file is there, and their first sign in leaves `bootstrap/first-signin`
//! for the setup page to see.

use sw_docs::Person;
use sw_horizon::files;
use sw_store::{First, Role};

use crate::state::App;

/// The longest the first person's document is.
const MAX: u64 = 2048;

/// Whether setup has finished.
pub(crate) fn finished(app: &App) -> bool {
    app.layout.setup_done().exists()
}

/// Takes in the first person, if setup left one, and removes the file.
pub(crate) fn import(app: &App) {
    if finished(app) {
        return;
    }
    let path = app.layout.bootstrap().join("first-person");
    let bytes = match sw_files::read(&path, MAX) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return,
        Err(why) => {
            (app.log)(&format!("the first person: {why}"));
            return;
        }
    };
    match Person::parse(&bytes) {
        Ok(person) => {
            let Some(role) = Role::of(&person.role) else {
                return;
            };
            let key = person.key_1.as_ref().map(ToString::to_string);
            let first = First {
                name: &person.name,
                role,
                hash: &person.hash,
                serial: &person.serial,
                digest: &person.digest,
                key: key.as_deref(),
            };
            let imported = app.people().import_first(&first, app.now());
            match imported {
                Ok(true) => (app.log)(&format!("the first person is taken in: {}", person.name)),
                Ok(false) => {}
                Err(why) => {
                    // The file stays, and the next look tries again.
                    (app.log)(&format!("the people: {why}"));
                    return;
                }
            }
        }
        Err(refusal) => (app.log)(&format!("the first person is refused: {}", refusal.code())),
    }
    if let Err(why) = std::fs::remove_file(&path) {
        (app.log)(&format!("the first person: {why}"));
    }
}

/// Tells setup that the first person has signed in.
pub(crate) fn first_sign_in(app: &App, person: &str) {
    if finished(app) {
        return;
    }
    let first = app
        .people()
        .person(person)
        .ok()
        .flatten()
        .is_some_and(|p| p.first);
    if !first {
        return;
    }
    if let Err(why) = files::put_new(&app.layout.bootstrap().join("first-signin"), b"") {
        (app.log)(&format!("the first sign in: {why}"));
    }
}
