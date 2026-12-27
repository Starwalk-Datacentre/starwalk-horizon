//! The end of an app (C2 3.1 `remove`, C9 9.2 point 6): what it runs, its units, its user and its files. One that began
//! before a crash can be run again, and goes on where that one was.

use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::actions::Outcome;
use crate::apps::{Apps, SHORT, START, Stop, brief, internal, is_app_user};
use crate::bounds;
use crate::commands::Commands;

/// The longest that all of it takes.
pub(crate) const REMOVE: Duration = Duration::from_secs(900);
/// What stays in the home of an app that is removed with `keep`.
const DATA: [&str; 2] = ["data", "copies"];

impl<C: Commands> Apps<C> {
    /// Ends an app of any form. With `delete` its data goes too. Without it, data stays with the user whom it belongs to,
    /// and for an app that has none nothing stays.
    pub fn remove_app(&self, app: &str, user: &str, delete: bool) -> Outcome {
        match self.take_away(Instant::now() + REMOVE, app, user, delete) {
            Ok(()) => Outcome::APPLIED,
            Err(stop) => {
                (self.log)(&format!("{app}: {}", stop.why));
                stop.outcome
            }
        }
    }

    /// Whether an app has data on this server. When nobody can say it, it has.
    pub fn has_data(&self, user: &str) -> bool {
        is_app_user(user)
            && DATA
                .iter()
                .any(|name| has_files(&self.home_of(user).join(name)))
    }

    fn home_of(&self, user: &str) -> PathBuf {
        self.folders.homes.join(user)
    }

    fn take_away(&self, until: Instant, app: &str, user: &str, delete: bool) -> Result<(), Stop> {
        if !is_app_user(user) {
            return Err(internal("not the name of an app's user"));
        }
        let mut units = self.units_of(app, user)?;
        units.extend(self.own_unit(app, user).ok());
        // First of all it does not start with the server any more.
        let names: Vec<&str> = units.iter().map(String::as_str).collect();
        self.all_at_boot(until, &names, false)?;
        let account = self.account(user);
        if let Some((uid, _)) = account {
            // It is asked to stop, and gets its time. What does not listen ends with its user's manager.
            if let Err(stop) = self.stop_units(until, user, &units) {
                (self.log)(&format!("{app}: {}", stop.why));
            }
            self.end_manager(until, user, uid)?;
        }
        for name in &units {
            self.delete_unit(name, user);
        }
        if !self.units_of(app, user)?.is_empty() || self.own_unit(app, user).is_ok() {
            return Err(internal("a unit of the app is still there"));
        }
        let home = self.home_of(user);
        if !delete && self.has_data(user) {
            return self.keep_data(until, &home);
        }
        if account.is_some() {
            self.drop_user(until, user)?;
        }
        self.delete_files(until, &home)
    }

    /// Ends everything that the app's user runs, now and for the next start of the server, and takes back what root had
    /// set for it: its number may be another's one day.
    fn end_manager(&self, until: Instant, user: &str, uid: u32) -> Result<(), Stop> {
        let run = |limit, program: &str, args: &[&str]| {
            let done = self.run_program(until, limit, program, args);
            done.map_err(|failed| internal(brief(&args.join(" "), &failed)))
        };
        run(SHORT, "/usr/bin/loginctl", &["disable-linger", user])?;
        // It fails when that was the last thing that kept the user there.
        let _ = run(SHORT, "/usr/bin/loginctl", &["terminate-user", user]);
        let service = format!("user@{uid}.service");
        run(START, "/usr/bin/systemctl", &["stop", &service])?;

        let limits = self.folders.system.join(bounds::manager_file(uid));
        match std::fs::remove_file(&limits) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                let why = format!("cannot remove the limits of user {uid}: {error}");
                return Err(internal(why));
            }
            _ => {}
        }
        // Nothing else of ours is in that folder. One that is not empty stays.
        let _ = limits.parent().map(std::fs::remove_dir);
        // What was set for this start of the server, and what 0.1.0 set for its app.
        let slice = format!("user-{uid}.slice");
        run(SHORT, "/usr/bin/systemctl", &["revert", &service, &slice])?;
        run(SHORT, "/usr/bin/systemctl", &["daemon-reload"])?;
        Ok(())
    }

    /// Everything but the data goes: images, settings and logs.
    fn keep_data(&self, until: Instant, home: &Path) -> Result<(), Stop> {
        let cannot = |error: std::io::Error| internal(format!("cannot read a home: {error}"));
        for entry in std::fs::read_dir(home).map_err(cannot)? {
            let entry = entry.map_err(cannot)?;
            if !DATA.iter().any(|name| entry.file_name() == *name) {
                self.delete_files(until, &entry.path())?;
            }
        }
        Ok(())
    }

    fn drop_user(&self, until: Instant, user: &str) -> Result<(), Stop> {
        // A process that is still ending keeps `userdel` from it for a moment.
        let mut tries = 0;
        while let Err(failed) = self.system(until, "/usr/sbin/userdel", &[user]) {
            tries += 1;
            if tries == 5 {
                return Err(internal(brief("userdel", &failed)));
            }
            sleep(self.steady.min(Duration::from_secs(1)));
        }
        Ok(())
    }

    /// Deletes a file or a folder below the homes, and says so only when it is gone. Some files in it belong to the
    /// numbers below the app's user, so it is done outside the sandbox of the helper.
    fn delete_files(&self, until: Instant, path: &Path) -> Result<(), Stop> {
        let text = path
            .to_str()
            .ok_or_else(|| internal("a file has a name that is no text"))?;
        if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(());
        }
        let args = ["-rf", "--one-file-system", "--", text];
        self.system(until, "/usr/bin/rm", &args)
            .map_err(|failed| internal(brief("rm", &failed)))?;
        Ok(())
    }
}

/// Whether there is something in a folder. A link is no folder of an app's data.
fn has_files(folder: &Path) -> bool {
    match std::fs::symlink_metadata(folder) {
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        Ok(found) if !found.is_dir() => false,
        Ok(_) => std::fs::read_dir(folder).map_or(true, |mut files| files.next().is_some()),
    }
}
