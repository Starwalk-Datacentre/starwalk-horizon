//! What stands around all apps, kept in place by the monitor: the slice with their memory (C9 9.3) and the filter
//! between them and the server (C9 9.4).

use std::time::{Duration, Instant};

use crate::apps::{Apps, SHORT, brief};
use crate::commands::{Commands, Failed};
use crate::{bounds, filter};

/// The most bytes of the slice's file.
const SLICE_MAX: u64 = 16 * 1024;

/// What the helper knows of the filter.
#[derive(Debug, Default)]
pub(crate) struct Filter {
    /// What was loaded, and how the kernel showed it right after. Each version of `nft` shows it in its own way, so
    /// what it says later is compared with this, and not with what was loaded.
    held: Option<(String, Vec<u8>)>,
    /// That it cannot be loaded was said already.
    told: bool,
}

impl<C: Commands> Apps<C> {
    /// `nft`, run by the system's manager: the helper has no network and no right to change the filter. It is asked
    /// every few seconds, so its starts are kept out of the server's log.
    fn nft(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>, Failed> {
        let mut all = vec![
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "-p",
            "RuntimeMaxSec=10",
            "-p",
            "LogLevelMax=notice",
            filter::NFT,
        ];
        all.extend_from_slice(args);
        self.program_with(
            "/usr/bin/systemd-run",
            &all,
            input,
            SHORT.min(Duration::from_secs(15)),
        )
    }

    /// Sees to it that the filter is there and as it has to be. Says whether it is.
    pub(crate) fn keep_filter(&self, let_through: &[String]) -> bool {
        let Ok(mut filter) = self.filter.lock() else {
            return false;
        };
        let done = self.filter_in_place(&mut filter, let_through);
        if let Err(why) = &done {
            filter.held = None;
            if !filter.told {
                (self.log)(&format!(
                    "the filter between the apps and this server is not in place: {why}"
                ));
            }
        }
        filter.told = done.is_err();
        done.is_ok()
    }

    fn filter_in_place(&self, filter: &mut Filter, let_through: &[String]) -> Result<(), String> {
        let passwd = self.passwd().ok_or("the list of users cannot be read")?;
        let users = filter::kept_out(&passwd, let_through);
        let rules = filter::rules(&users);
        if let Some((loaded, shown)) = &filter.held
            && *loaded == rules
        {
            if self.nft(&filter::SHOW, b"").is_ok_and(|now| now == *shown) {
                return Ok(());
            }
            (self.log)(
                "somebody changed the filter between the apps and this server: it is put back",
            );
        }
        self.nft(&filter::LOAD, rules.as_bytes())
            .map_err(|failed| brief("nft", &failed))?;
        let shown = self
            .nft(&filter::SHOW, b"")
            .map_err(|failed| brief("nft", &failed))?;
        if !filter::is_whole(&shown, &users) {
            return Err("somebody changed it while it was loaded".to_owned());
        }
        filter.held = Some((rules, shown));
        Ok(())
    }

    /// Sees to it that the slice of all apps has the memory that this server can give.
    pub(crate) fn keep_slice(&self, memory_mb: u32) {
        // Nobody knows how much there is.
        if memory_mb == 0 {
            return;
        }
        let path = self.folders.system.join(bounds::SLICE);
        let text = bounds::slice(memory_mb, self.folders.horizon.exists());
        let there = sw_files::read(&path, SLICE_MAX).ok().flatten();
        if there.as_deref() == Some(text.as_bytes()) {
            return;
        }
        let written = sw_files::replace(&path, None, text.as_bytes(), 0o644, self.root)
            .map_err(|error| error.to_string())
            .and_then(|()| {
                let until = Instant::now() + SHORT;
                self.run_program(until, SHORT, "/usr/bin/systemctl", &["daemon-reload"])
                    .map_err(|failed| brief("daemon-reload", &failed))
            });
        if let Err(why) = written {
            (self.log)(&format!("the memory of all apps cannot be set: {why}"));
        }
    }
}
