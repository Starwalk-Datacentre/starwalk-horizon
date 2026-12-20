//! Finishing setup (C9 8), run by the setup unit when the program ends. It does nothing unless the program
//! ended well and left `setup/finish`, so that a crash, a stop, five wrong codes or a shutdown finish nothing.

use std::fs;
use std::io;

use sw_docs::Config;
use sw_docs::config::Mode;

use crate::host::{Host, systemctl};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, enrol, files};

fn failed(what: &str) -> impl Fn(io::Error) -> Fail {
    let what = what.to_owned();
    move |e| Fail::Failed(format!("{what}: {e}"))
}

/// Whether the setup program ended as one that finishes does.
fn ended_well(host: &dyn Host) -> bool {
    host.env("SERVICE_RESULT").is_none_or(|r| r == "success")
        && host.env("EXIT_STATUS").is_none_or(|s| s == "0")
}

/// Horizon's config, as going live wrote it.
pub(crate) fn config(paths: &Paths) -> Result<Config, Fail> {
    let bytes = sw_files::read(&paths.layout.config, 2048)
        .map_err(failed("horizon.conf"))?
        .ok_or_else(|| Fail::Failed("horizon.conf is missing".to_owned()))?;
    Config::parse(&bytes)
        .map_err(|r| Fail::Failed(format!("horizon.conf is refused: {}", r.code())))
}

/// `swh finish-setup`.
///
/// # Errors
/// A step that did not work. A node that could not be enrolled is said after everything else is done.
pub fn finish_setup(paths: &Paths, host: &dyn Host, out: &mut Report<'_>) -> Result<(), Fail> {
    if !ended_well(host) || !files::there(&paths.layout.setup().join("finish")) {
        return Ok(());
    }
    if !host.root() {
        return Err(Fail::Unusable("run by root".to_owned()));
    }
    if paths.layout.setup_done().exists() {
        return Ok(());
    }
    let config = config(paths)?;
    let enrolled = match config.mode {
        Mode::Single => {
            enrol::install_node(paths, host).and_then(|()| enrol::enrol_local(paths, host, out))
        }
        Mode::Separate => Ok(()),
    };
    systemctl(
        host,
        &[
            "enable",
            "--now",
            "starwalk-horizon-web.service",
            "starwalk-horizon-agent.service",
            "starwalk-horizon-parse.path",
        ],
    )
    .map_err(Fail::Failed)?;
    // Removed without following any link.
    for folder in [paths.layout.bootstrap(), paths.layout.setup()] {
        match fs::remove_dir_all(&folder) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed(&folder.display().to_string())(e)),
        }
    }
    files::write(&paths.layout.setup_done(), b"", 0o644).map_err(failed("setup.done"))?;
    // The issuer refuses `init` from now on, and its setup socket goes. This runs while the setup unit stops,
    // and systemd stops that socket only after the unit: so the stop is asked for and not waited on.
    systemctl(
        host,
        &["--no-block", "stop", "starwalk-horizon-issuer-setup.socket"],
    )
    .map_err(Fail::Failed)?;
    systemctl(host, &["disable", "--now", "starwalk-horizon-live.path"]).map_err(Fail::Failed)?;
    out.line("Setup is finished.");
    enrolled.map_err(|why| {
        Fail::Failed(format!(
            "this machine is not enrolled yet: {why}. Try again with: sudo swh enrol-local"
        ))
    })
}
