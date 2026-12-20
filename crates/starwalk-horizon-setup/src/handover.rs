//! What setup hands to the rest of Horizon when it goes live (C9 8): `bootstrap/config` for root, which writes
//! `horizon.conf` from it, `bootstrap/first-person` for the web process, and the empty file `golive`, which
//! starts `swh golive`. The web process leaves `first-signin` when the first person has signed in.

use std::io;
use std::path::PathBuf;

use sw_docs::{Config, Person};
use sw_horizon::{Layout, files};

/// The group of the web process reads these; setup and root write them.
const SHARED_WRITE: u32 = 0o660;

fn bootstrap(layout: &Layout, name: &str) -> PathBuf {
    layout.bootstrap().join(name)
}

fn refused(refusal: sw_text::Refusal) -> io::Error {
    io::Error::other(refusal.code())
}

/// Whether root is still going live with what was written last.
pub(crate) fn pending(layout: &Layout) -> bool {
    bootstrap(layout, "golive").exists()
}

/// When the first person signed in, if they have.
pub(crate) fn signed_in(layout: &Layout) -> Option<u64> {
    let found = std::fs::metadata(bootstrap(layout, "first-signin")).ok()?;
    let at = found.modified().ok()?;
    at.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}

/// Writes the two documents, forgets an earlier sign in, and asks root to go live.
pub(crate) fn go_live(layout: &Layout, config: &Config, person: &Person) -> io::Result<()> {
    files::replace(
        &bootstrap(layout, "config"),
        &config.to_bytes().map_err(refused)?,
        SHARED_WRITE,
    )?;
    files::replace(
        &bootstrap(layout, "first-person"),
        &person.to_bytes().map_err(refused)?,
        SHARED_WRITE,
    )?;
    match std::fs::remove_file(bootstrap(layout, "first-signin")) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    files::put_new(&bootstrap(layout, "golive"), b"")?;
    Ok(())
}
