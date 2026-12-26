//! `swh backup` (C9 10.3): everything a restore needs, in one file encrypted with a passphrase that is typed at
//! the terminal. Horizon's web, listener and parse units stop for the copy, and apps keep running.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use sw_backup::{BackupHeader, BodyWriter, Item, Kind, Sealer};
use sw_docs::{Icall, Op};
use sw_horizon::issuer;
use zeroize::Zeroizing;

use crate::Fail;
use crate::HERE;
use crate::data::{self, failed};
use crate::host::Host;
use crate::paths::Paths;
use crate::report::Report;
use sw_release::Version;

/// The fewest characters of the passphrase of a backup.
const PASSPHRASE: usize = 12;

/// The two CA keys, in PEM, as the issuer gives them for a backup.
fn keys(paths: &Paths) -> Result<[Zeroizing<Vec<u8>>; 2], Fail> {
    let call = Icall {
        reason: Some("backup".to_owned()),
        ..Icall::default()
    };
    let mut answer = issuer::call(&paths.layout.issuer_root_socket(), Op::ExportKeys, &call)
        .map_err(|why| Fail::Failed(format!("the CA keys: {why}")))?;
    let [access, agent] = answer.rest.as_mut_slice() else {
        return Err(Fail::Failed("the issuer sent no keys".to_owned()));
    };
    Ok([
        Zeroizing::new(std::mem::take(access)),
        Zeroizing::new(std::mem::take(agent)),
    ])
}

/// The passphrase of a new backup, typed twice.
fn new_passphrase(host: &dyn Host) -> Result<Zeroizing<String>, Fail> {
    let asked = |why: std::io::Error| Fail::Failed(why.to_string());
    let passphrase = host
        .secret("A passphrase for the backup, at least 12 characters: ")
        .map_err(asked)?;
    if passphrase.chars().count() < PASSPHRASE {
        return Err(Fail::Failed(format!(
            "the passphrase of a backup has at least {PASSPHRASE} characters"
        )));
    }
    let again = host.secret("The same again: ").map_err(asked)?;
    if *again == *passphrase {
        Ok(passphrase)
    } else {
        Err(Fail::Failed(
            "the two are not the same: nothing was written".to_owned(),
        ))
    }
}

/// Writes the backup into the open file, and gives the number of servers in it. What writes to the data has
/// been stopped.
fn write(
    paths: &Paths,
    host: &dyn Host,
    file: File,
    header: &[u8],
    key: &[u8; 32],
    stop: &AtomicBool,
) -> Result<usize, Fail> {
    data::settle(paths)?;
    let why = |e: sw_backup::Error| Fail::Failed(format!("the backup: {e}"));
    let keys = keys(paths)?;
    let sealer = Sealer::new(file, header, key).map_err(why)?;
    let mut body = BodyWriter::new(sealer, Kind::Backup);
    for (item, key) in [Item::AccessKey, Item::AgentKey].iter().zip(&keys) {
        body.bytes(item, key).map_err(why)?;
    }
    let mut servers = 0;
    for item in data::held(paths)? {
        if data::copy(paths, host, &item, &mut body, stop)? && matches!(item, Item::Node(_)) {
            servers += 1;
        }
    }
    let file = body
        .finish()
        .map_err(why)?
        .finish()
        .map_err(failed("the backup"))?;
    file.sync_all().map_err(failed("the backup"))?;
    Ok(servers)
}

/// A size for a person.
pub(crate) fn size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    let tenths = |unit: u64| {
        format!(
            "{}.{}",
            bytes / unit,
            (bytes % unit).saturating_mul(10) / unit
        )
    };
    match bytes {
        0..KIB => format!("{bytes} bytes"),
        KIB..1_048_576 => format!("{} KiB", bytes / KIB),
        1_048_576..1_073_741_824 => format!("{} MiB", tenths(1_048_576)),
        _ => format!("{} GiB", tenths(1_073_741_824)),
    }
}

/// `swh backup --output <file>`.
///
/// # Errors
/// Not root, setup unfinished, a file that is there, or a step that did not work. The units are started again
/// either way, and no part of a file is left. A whole file stays, whatever the units do.
pub fn backup(
    paths: &Paths,
    host: &dyn Host,
    output: &Path,
    stop: &AtomicBool,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    if !paths.layout.setup_done().exists() {
        return Err(Fail::Failed(
            "setup has not finished: there is nothing to back up yet".to_owned(),
        ));
    }
    let shown = std::path::absolute(output)
        .unwrap_or_else(|_| output.to_path_buf())
        .display()
        .to_string();
    if crate::files::there(output) {
        return Err(Fail::Failed(format!(
            "{shown} is there already: a backup never writes over a file"
        )));
    }
    let release = Version::parse(HERE)
        .and_then(|v| v.base())
        .ok_or_else(|| Fail::Failed(format!("{HERE} is not a version")))?;
    let passphrase = new_passphrase(host)?;
    let random = |_| Fail::Failed("no random bytes".to_owned());
    let salt = sw_password::backup_salt().map_err(random)?;
    let header = BackupHeader {
        release,
        created: data::now(),
        salt,
    }
    .to_bytes()
    .map_err(|e| Fail::Failed(e.to_string()))?;
    let key = sw_password::backup_key(&passphrase, &salt)
        .map_err(|_| Fail::Failed("the key of the passphrase could not be made".to_owned()))?;
    drop(passphrase);
    // Made now, so that a place that cannot be written stops nothing.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)
        .map_err(failed(&shown))?;
    let result = data::stop_writers(host).and_then(|ran| {
        out.line("Horizon's web and listener stop while it is copied. Apps keep running.");
        let written = if stop.load(Ordering::Relaxed) {
            Err(Fail::Failed("stopped, as asked".to_owned()))
        } else {
            write(paths, host, file, &header, &key, stop)
        };
        let started = data::start(host, &ran);
        written.map(|servers| (servers, started))
    });
    let (servers, started) = match result {
        Ok(done) => done,
        Err(why) => {
            let _ = fs::remove_file(output);
            return Err(why);
        }
    };
    // The folder, so that the name is on the disk too. A file system that cannot is left as it is.
    let _ = sw_files::sync_folder(output);
    let written = fs::metadata(output).map_or(0, |found| found.len());
    out.line(&format!(
        "Backup written: {shown}, {}, with {}.",
        size(written),
        match servers {
            1 => "1 server".to_owned(),
            n => format!("{n} servers"),
        }
    ));
    out.line("It holds the CA keys and the password hashes, encrypted with your passphrase.");
    out.line("Keep it off this machine, and the passphrase apart from it. Check it with:");
    out.line(&format!("  sudo swh restore --input {shown} --verify-only"));
    // A whole copy is kept, whatever became of the units.
    started.map_err(|why| {
        Fail::Failed(format!(
            "the backup is written, but Horizon did not start again: {why}. Look with: sudo swh doctor"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::size;

    #[test]
    fn a_size_for_a_person() {
        for (bytes, said) in [
            (7, "7 bytes"),
            (2048, "2 KiB"),
            (1_572_864, "1.5 MiB"),
            (3_221_225_472, "3.0 GiB"),
        ] {
            assert_eq!(size(bytes), said);
        }
    }
}
