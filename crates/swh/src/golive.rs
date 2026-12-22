//! Going live (C9 8), run by `starwalk-horizon-live` when setup asks: the config, the CA keys sealed to this
//! host (C7 3.2, C10 8), and the web, agent and parse units. The request is taken whatever happens, so that the
//! setup page can say what did not start.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use sw_docs::{Config, Icall, Op};
use sw_horizon::issuer;
use zeroize::Zeroizing;

use crate::host::{Host, active, systemctl};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, files};

/// The two CA keys, by their credential names.
const KEYS: [&str; 2] = ["access-ca-key", "agent-ca-key"];
/// The longest the units take to be up.
pub(crate) const UP_WITHIN: Duration = Duration::from_secs(20);

/// The request of setup, removed when this is dropped.
struct Request(PathBuf);

impl Drop for Request {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn failed(what: &str) -> impl Fn(io::Error) -> Fail {
    let what = what.to_owned();
    move |e| Fail::Failed(format!("{what}: {e}"))
}

/// Reads setup's config, without following a link, and checks it with the strict parser.
fn requested(paths: &Paths) -> Result<Config, Fail> {
    let path = paths.layout.bootstrap().join("config");
    let bytes = sw_files::read(&path, 2048)
        .map_err(failed("the config of setup"))?
        .ok_or_else(|| Fail::Failed("setup wrote no config".to_owned()))?;
    Config::parse(&bytes)
        .map_err(|r| Fail::Failed(format!("the config of setup is refused: {}", r.code())))
}

/// Whether `systemd-creds` can seal here: systemd 250 or later.
fn seals(host: &dyn Host) -> bool {
    host.run("/usr/bin/systemd-creds", &["--version"], None)
        .is_ok_and(|o| o.success)
}

/// Where one key is kept, sealed or not.
fn kept(paths: &Paths, name: &str, sealed: bool) -> PathBuf {
    if sealed {
        paths.sealed().join(format!("{name}.cred"))
    } else {
        paths.sealed().join(name)
    }
}

/// Puts a key where the issuer's unit loads it from. Sealed keys are made by `systemd-creds` from a pipe, so
/// that the key is never in a file as it is.
fn keep(paths: &Paths, host: &dyn Host, name: &str, key: &[u8], sealed: bool) -> Result<(), Fail> {
    let place = kept(paths, name, sealed);
    if sealed {
        let next = paths.sealed().join(format!(".{name}.next"));
        let _ = fs::remove_file(&next);
        let named = format!("--name={name}");
        let to = next
            .to_str()
            .ok_or_else(|| Fail::Failed("a path that is not text".to_owned()))?;
        let output = host
            .run(
                "/usr/bin/systemd-creds",
                &["encrypt", "--with-key=host", &named, "-", to],
                Some(key),
            )
            .map_err(failed("systemd-creds"))?;
        if !output.success {
            return Err(Fail::Failed(format!(
                "systemd-creds could not seal {name}: {}",
                output.stderr
            )));
        }
        fs::set_permissions(&next, fs::Permissions::from_mode(0o600)).map_err(failed(name))?;
        fs::rename(&next, &place).map_err(failed(name))?;
    } else {
        files::write(&place, key, 0o600).map_err(failed(name))?;
    }
    // The other form, from an earlier time, goes.
    let _ = fs::remove_file(kept(paths, name, !sealed));
    Ok(())
}

/// Takes both keys from the issuer, once for each `init` (C7 12), and writes the drop-in that loads them.
fn seal(paths: &Paths, host: &dyn Host) -> Result<(), Fail> {
    let sealed = seals(host);
    let call = Icall {
        reason: Some("seal".to_owned()),
        ..Icall::default()
    };
    let answer = match issuer::call(&paths.layout.issuer_root_socket(), Op::ExportKeys, &call) {
        Ok(answer) => answer,
        // Sealed already, by an earlier run for the same `init`.
        Err(issuer::Error::Refused { code, .. })
            if code == "denied"
                && KEYS
                    .iter()
                    .all(|name| files::there(&kept(paths, name, sealed))) =>
        {
            return Ok(());
        }
        Err(why) => return Err(Fail::Failed(why.to_string())),
    };
    let [access, agent] = answer.rest.as_slice() else {
        return Err(Fail::Failed("the issuer sent no keys".to_owned()));
    };
    let keys = [
        Zeroizing::new(access.clone()),
        Zeroizing::new(agent.clone()),
    ];
    seal_keys(paths, host, &keys)
}

/// Seals the two CA keys to this host, the access key first, and writes the drop-in that the issuer loads them
/// with. A restore does the same with the keys of its file.
pub(crate) fn seal_keys(
    paths: &Paths,
    host: &dyn Host,
    keys: &[Zeroizing<Vec<u8>>; 2],
) -> Result<(), Fail> {
    let sealed = seals(host);
    fs::create_dir_all(paths.sealed()).map_err(failed("the sealed folder"))?;
    for (name, key) in KEYS.iter().zip(keys) {
        keep(paths, host, name, key, sealed)?;
    }
    load_keys(paths, host)
}

/// The drop-in that loads the CA keys, from the key files that are there, sealed or plain. `None` when one of
/// the two is missing.
fn drop_in(paths: &Paths) -> Option<String> {
    let mut text = "[Service]\n".to_owned();
    for name in KEYS {
        let (load, path) = [(true, "LoadCredentialEncrypted"), (false, "LoadCredential")]
            .into_iter()
            .map(|(sealed, load)| (load, kept(paths, name, sealed)))
            .find(|(_, path)| files::there(path))?;
        text.push_str(&format!("{load}={name}:{}\n", path.display()));
    }
    Some(text)
}

/// Whether both CA keys are kept on this host.
pub(crate) fn keys_kept(paths: &Paths) -> bool {
    drop_in(paths).is_some()
}

/// Whether the issuer's unit is told to load both CA keys (C9 10, `doctor`).
pub(crate) fn keys_given(paths: &Paths) -> bool {
    drop_in(paths).is_some_and(|wanted| {
        fs::read_to_string(paths.issuer_drop_in()).is_ok_and(|found| found == wanted)
    })
}

/// Writes the drop-in that has the issuer load the CA keys. Without it the issuer holds no keys. `uninstall`
/// removes it, so whatever puts a release in place over an install that has its keys writes it again.
pub(crate) fn load_keys(paths: &Paths, host: &dyn Host) -> Result<(), Fail> {
    let drop_in =
        drop_in(paths).ok_or_else(|| Fail::Failed("a CA key file is missing".to_owned()))?;
    let path = paths.issuer_drop_in();
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder).map_err(failed("the drop-in folder"))?;
        fs::set_permissions(folder, fs::Permissions::from_mode(0o755))
            .map_err(failed("the drop-in folder"))?;
    }
    files::write(&path, drop_in.as_bytes(), 0o644).map_err(failed("the drop-in"))?;
    systemctl(host, &["daemon-reload"]).map_err(Fail::Failed)?;
    Ok(())
}

pub(crate) fn wait_for(host: &dyn Host, units: &[&str], within: Duration) -> Result<(), Fail> {
    let started = Instant::now();
    loop {
        let down: Vec<&&str> = units.iter().filter(|u| !active(host, u)).collect();
        if down.is_empty() {
            return Ok(());
        }
        if started.elapsed() > within {
            let names = down.iter().map(|u| **u).collect::<Vec<_>>().join(", ");
            return Err(Fail::Failed(format!(
                "not up: {names}. Look with: sudo swh doctor"
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// `swh golive`.
///
/// # Errors
/// A config that setup wrote wrong, a key that could not be sealed, or a unit that did not start.
pub fn golive(paths: &Paths, host: &dyn Host, out: &mut Report<'_>) -> Result<(), Fail> {
    golive_within(paths, host, out, UP_WITHIN)
}

/// [`golive`], giving the units this long to be up.
///
/// # Errors
/// As [`golive`].
pub fn golive_within(
    paths: &Paths,
    host: &dyn Host,
    out: &mut Report<'_>,
    within: Duration,
) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run by root".to_owned()));
    }
    if paths.layout.setup_done().exists() {
        return Err(Fail::SetUp);
    }
    // Taken whatever happens: the unit that watches for it would otherwise start again and again.
    let _request = Request(paths.layout.bootstrap().join("golive"));
    let config = requested(paths)?;
    let bytes = config
        .to_bytes()
        .map_err(|r| Fail::Failed(format!("the config is refused: {}", r.code())))?;
    files::write(&paths.layout.config, &bytes, 0o644).map_err(failed("horizon.conf"))?;
    seal(paths, host)?;
    // With the keys loaded from their credentials, then the listeners.
    systemctl(host, &["restart", "starwalk-horizon-issuer.service"]).map_err(Fail::Failed)?;
    wait_for(host, &["starwalk-horizon-issuer.service"], within)?;
    systemctl(
        host,
        &[
            "restart",
            "starwalk-horizon-web.service",
            "starwalk-horizon-agent.service",
        ],
    )
    .map_err(Fail::Failed)?;
    systemctl(host, &["restart", "starwalk-horizon-parse.path"]).map_err(Fail::Failed)?;
    wait_for(
        host,
        &[
            "starwalk-horizon-web.service",
            "starwalk-horizon-agent.service",
        ],
        within,
    )?;
    out.line(&format!(
        "Horizon is live on {}:{}",
        config.address, config.people_port
    ));
    Ok(())
}
