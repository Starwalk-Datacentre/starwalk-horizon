//! `swh doctor` (C9 10): the units, ports, files, certificates, the denylist, the clock and the disk, each with
//! what to do when it is wrong.

use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sw_docs::{Config, Denylist};

use crate::host::{Host, active};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, files};

/// A listener certificate with fewer days than this left is a warning.
const DAYS: i64 = 30;
/// Past this many entries the denylist is a warning (C7 10: at most 300).
const DENIED: usize = 250;
const GIB: u64 = 1024 * 1024 * 1024;

struct Doctor<'a, 'b> {
    out: &'a mut Report<'b>,
    wrong: u32,
}

impl Doctor<'_, '_> {
    fn check(&mut self, ok: bool, what: &str, fix: &str) {
        if ok {
            self.out.line(&format!("ok      {what}"));
        } else {
            self.wrong += 1;
            self.out.line(&format!("wrong   {what}"));
            if !fix.is_empty() {
                self.out.line(&format!("        {fix}"));
            }
        }
    }

    fn warn(&mut self, what: &str) {
        self.out.line(&format!("warning {what}"));
    }
}

fn listening(port: u16) -> bool {
    let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_ok()
}

/// The days a listener's certificate has left, from its identity file.
fn days_left(path: &Path) -> Option<i64> {
    let text = String::from_utf8(sw_files::read(path, 16 * 1024).ok()??).ok()?;
    let from = text.find("-----BEGIN CERTIFICATE-----")?;
    let der = sw_pki::pem_decode(text.get(from..)?, "CERTIFICATE").ok()?;
    let ends = sw_pki::inspect(&der).ok()?.not_after;
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    Some((ends - now) / 86_400)
}

/// `swh doctor`.
///
/// # Errors
/// [`Fail::Failed`] when something is wrong, and [`Fail::Unusable`] when not run by root.
pub fn doctor(paths: &Paths, host: &dyn Host, out: &mut Report<'_>) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    let mut doctor = Doctor { out, wrong: 0 };
    let finished = paths.layout.setup_done().exists();
    doctor.out.line(if finished {
        "Setup has finished."
    } else {
        "Setup has not finished: sudo swh setup gives a new link."
    });
    let mut units = vec![
        "starwalk-horizon-issuer.socket",
        "starwalk-horizon-issuer.service",
    ];
    let config = sw_files::read(&paths.layout.config, 2048)
        .ok()
        .flatten()
        .and_then(|bytes| Config::parse(&bytes).ok());
    if config.is_some() {
        units.extend([
            "starwalk-horizon-web.service",
            "starwalk-horizon-agent.service",
            "starwalk-horizon-parse.path",
        ]);
    }
    for unit in units {
        doctor.check(
            active(host, unit),
            unit,
            &format!("sudo journalctl -u {unit} -n 20"),
        );
    }
    match &config {
        Some(config) => {
            for (what, port) in [
                ("people", config.people_port),
                ("servers", config.agent_port),
            ] {
                doctor.check(
                    listening(port),
                    &format!("port {port} for {what} answers"),
                    "another program may hold it: sudo ss -ltnp",
                );
            }
        }
        None if finished => doctor.check(false, "horizon.conf", "it is missing or damaged"),
        None => doctor.warn("Horizon is not live yet: setup step 5 does that"),
    }
    for (what, path) in [
        ("the access CA root", paths.layout.access_ca()),
        ("the agent CA root", paths.layout.agent_ca()),
    ] {
        if config.is_some() {
            doctor.check(files::there(&path), what, "setup makes it at step 5");
        }
    }
    if files::there(&paths.layout.denylist()) {
        let list = sw_files::read(&paths.layout.denylist(), 128 * 1024)
            .ok()
            .flatten()
            .and_then(|bytes| Denylist::parse(&bytes).ok());
        match list {
            Some(list) if list.entries.len() >= DENIED => doctor.warn(&format!(
                "the denylist has {} of its 300 entries",
                list.entries.len()
            )),
            Some(_) => doctor.check(true, "the denylist", ""),
            None => doctor.check(
                false,
                "the denylist",
                "while it is damaged every certificate is refused",
            ),
        }
    }
    for (what, path) in [
        ("the people listener", paths.layout.web_identity()),
        ("the agent listener", paths.layout.agent_identity()),
    ] {
        if !files::there(&path) {
            continue;
        }
        match days_left(&path) {
            Some(days) if days > DAYS => doctor.check(
                true,
                &format!("the certificate of {what}, {days} days left"),
                "",
            ),
            Some(days) => doctor.check(
                false,
                &format!("the certificate of {what}, {days} days left"),
                "sudo systemctl restart starwalk-horizon-issuer",
            ),
            None => doctor.check(
                false,
                &format!("the certificate of {what}"),
                "it cannot be read",
            ),
        }
    }
    let synced = host
        .run(
            "/usr/bin/timedatectl",
            &["show", "--property=NTPSynchronized", "--value"],
            None,
        )
        .is_ok_and(|o| o.success && o.text() == "yes");
    doctor.check(
        synced,
        "the clock is synchronised",
        "sudo timedatectl set-ntp true",
    );
    let free = host.free_bytes(&paths.layout.state);
    doctor.check(
        free.is_none_or(|f| f >= GIB),
        "1 GiB or more is free for Horizon",
        "free some space",
    );
    let wrong = doctor.wrong;
    if wrong == 0 {
        Ok(())
    } else {
        Err(Fail::Failed(if wrong == 1 {
            "1 thing is wrong".to_owned()
        } else {
            format!("{wrong} things are wrong")
        }))
    }
}
