//! What starts, stops and restarts an app. The steps here are for an app that 0.1.0 started: one unit, written by 0.1.0.
//! The helper of today changes neither that unit nor its container (C9 10.5). It starts it, stops it, and says
//! whether it comes back when the server starts. An app of today has its steps in [`crate::deploy`].

use std::thread::sleep;
use std::time::{Duration, Instant};

use sw_docs::v2::policy::Policy;
use sw_docs::v2::{Action, Step};

use crate::actions::{Actions, Outcome};
use crate::apps::{Apps, SHORT, START, Stop, brief, internal, is_app_user};
use crate::commands::{Commands, Failed};
use crate::deploy::{Around, Change, Ended, Held, Version};
use crate::filter::Order;
use crate::load::Reading;
use crate::seen::{Readings, Seen, Spot};
use crate::unit;
use crate::walls::Walls;

/// The longest that one of these actions takes. It is well under the limit of the writer, so the writer never gives up
/// on an action whose programs still run.
const BUDGET: Duration = Duration::from_secs(600);

/// How many times the steady time an app may take until it has run that long without a restart.
const TRIES: u32 = 6;

/// One thing to do to an app that is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    /// The app.
    pub app: String,
    /// Its user on the server.
    pub user: String,
    /// `start`, `stop` or `restart`.
    pub verb: Action,
    /// Whether somebody had stopped it before.
    pub stopped: bool,
}

/// The fixed steps that the helper runs for an app, and what it can see of it.
pub trait Runs: Send + Sync + 'static {
    /// Carries out a job for an app of 0.1.0, or stops one whose approval nobody can read. It calls `step` before each
    /// step after the first, and returns when all has ended.
    fn act(&self, job: &Job, step: &dyn Fn(Step)) -> Outcome;
    /// Starts, stops or restarts an app of today. It returns when all has ended.
    fn daily(&self, held: &Held, verb: Action, around: &Around<'_>) -> Ended;
    /// Brings an app back to how it was before an action that was interrupted: stopped, or running. Says whether it is
    /// so now.
    fn back(&self, app: &str, user: &str, stopped: bool) -> bool;
    /// Makes an app what people approved, and goes back when it does not work. It returns when all has ended.
    fn deploy(&self, change: &Change, around: &Around<'_>) -> Ended;
    /// Brings an app back to how it was before a `deploy` that was interrupted. `switched` says that the old version may
    /// have been stopped. Says whether it is so now.
    fn way_back(&self, held: &Held, switched: bool, around: &Around<'_>) -> bool;
    /// Takes away what only the version before needed, but for the contents of `undo`. The receipt is written.
    fn tidy(&self, app: &str, user: &str, policy: &Policy, new: &Version, undo: &[[u8; 32]]);
    /// Ends an app: what it runs, its units, its user and its files. With `delete` its data goes too.
    fn remove(&self, app: &str, user: &str, delete: bool) -> Outcome;
    /// Whether an app has data on this server.
    fn has_data(&self, user: &str) -> bool;
    /// How each container of an app is. One without a unit is left out.
    fn look(&self, spot: &Spot) -> Seen;
    /// The counters of each container of an app that runs now.
    fn load(&self, spot: &Spot) -> Readings;
    /// Has the log of these containers of an app read by the app's user, for a `logs` call. What comes back is from
    /// that user, and is not checked yet. `None` when the reader did not do its work.
    fn read_log(
        &self,
        user: &str,
        form: u32,
        containers: &[&str],
        question: &[u8],
    ) -> Option<Vec<u8>>;
    /// Keeps the file before the one in use, for the log of each container of an app (C9 9.2 point 7).
    fn name_logs(&self, spot: &Spot);
    /// The containers of an app of which lines of a try that failed are kept (C2 3.9).
    fn failed_ones(&self, user: &str) -> Vec<String>;
    /// After an action of 0.1.0 that was interrupted: sets root's bound back to what the unit runs. It starts and
    /// stops nothing.
    fn settle(&self, app: &str, user: &str);
    /// Keeps what stands around all apps in place: the slice with their memory, for a server that has this much, and
    /// the filter that keeps their users from the server, but for the users that are let through, and the pages in the
    /// home network (C9 9.3 and 9.4). Says how it is.
    fn walls(&self, memory_mb: u32, order: &Order) -> Walls;
}

/// What an app's unit says at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Now {
    Runs(u32),
    Starts,
    Ended,
}

impl<C: Commands> Apps<C> {
    /// The name of the app's unit, when it is there and belongs to the app's user.
    pub(crate) fn own_unit(&self, app: &str, user: &str) -> Result<String, Stop> {
        if !is_app_user(user) {
            return Err(internal("not the name of an app's user"));
        }
        let name = format!("starwalk-{app}.service");
        match self.read_unit(&name)? {
            Some(text) if unit::belongs_to(&text, user) => Ok(name),
            Some(_) => Err(internal(format!("{name} belongs to another app"))),
            None => Err(internal(format!("{name} is not there"))),
        }
    }

    /// Whether the app starts when the server does.
    fn at_boot(&self, until: Instant, name: &str, yes: bool) -> Result<(), Stop> {
        self.all_at_boot(until, &[name], yes)
    }

    /// The same for several units.
    pub(crate) fn all_at_boot(
        &self,
        until: Instant,
        names: &[&str],
        yes: bool,
    ) -> Result<(), Stop> {
        if names.is_empty() {
            return Ok(());
        }
        let verb = if yes { "enable" } else { "disable" };
        let mut args = vec!["--global", verb];
        args.extend_from_slice(names);
        self.run_program(until, SHORT, "/usr/bin/systemctl", &args)
            .map_err(|failed| internal(brief(&format!("systemctl {verb}"), &failed)))?;
        Ok(())
    }

    pub(crate) fn now(&self, until: Instant, user: &str, name: &str) -> Result<Now, Failed> {
        let args = ["show", name, "-p", "ActiveState", "-p", "NRestarts"];
        let said = self.manager(until, SHORT, user, &args)?;
        let said = String::from_utf8_lossy(&said);
        let value = |key: &str| {
            said.lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                .unwrap_or_default()
        };
        Ok(match value("ActiveState") {
            "active" => Now::Runs(value("NRestarts").parse().unwrap_or(0)),
            "activating" | "reloading" => Now::Starts,
            _ => Now::Ended,
        })
    }

    /// Waits until the app has run for the steady time without a restart (C2 3.10 `running`). What 0.1.0 was told to
    /// check is not in its unit, so this is all that can be asked.
    fn runs_steadily(&self, until: Instant, user: &str, name: &str) -> bool {
        let last = Instant::now() + self.steady * TRIES;
        let mut since: Option<(Instant, u32)> = None;
        while Instant::now() < last.min(until) {
            match self.now(until, user, name) {
                Ok(Now::Runs(restarts)) => match since {
                    Some((from, before)) if before == restarts => {
                        if from.elapsed() >= self.steady {
                            return true;
                        }
                    }
                    _ => since = Some((Instant::now(), restarts)),
                },
                Ok(Now::Starts) => since = None,
                Ok(Now::Ended) => return false,
                Err(failed) => {
                    (self.log)(&brief("systemctl show", &failed));
                    since = None;
                }
            }
            sleep(self.steady / 10);
        }
        false
    }

    /// `start` or `restart`, and whether the app then runs. A unit that failed too often is allowed to try again.
    fn bring_up(&self, until: Instant, user: &str, name: &str, verb: &str) -> bool {
        let _ = self.manager(until, SHORT, user, &["reset-failed", name]);
        match self.manager(until, START, user, &[verb, name]) {
            Ok(_) => true,
            Err(failed) => {
                (self.log)(&brief(&format!("systemctl {verb}"), &failed));
                false
            }
        }
    }

    /// Off, now and after a start of the server.
    pub(crate) fn take_down(&self, until: Instant, user: &str, name: &str) -> Result<(), Stop> {
        self.at_boot(until, name, false)?;
        self.manager(until, START, user, &["stop", name])
            .map_err(|failed| internal(brief("systemctl stop", &failed)))?;
        Ok(())
    }

    fn act_on(&self, job: &Job, step: &dyn Fn(Step)) -> Result<Outcome, Stop> {
        let until = Instant::now() + BUDGET;
        let user = job.user.as_str();
        let name = match self.own_unit(&job.app, user) {
            Err(_) if job.verb == Action::Stop => {
                self.stop_by_units(until, &job.app, user)?;
                return Ok(Outcome::APPLIED);
            }
            name => name?,
        };
        let (outcome, was_down) = match job.verb {
            Action::Stop => {
                let Err(stop) = self.take_down(until, user, &name) else {
                    return Ok(Outcome::APPLIED);
                };
                (self.log)(&format!("{}: {}", job.app, stop.why));
                (Outcome::UNDONE, job.stopped)
            }
            Action::Start | Action::Restart => {
                let verb = if job.verb == Action::Start {
                    self.at_boot(until, &name, true)?;
                    "start"
                } else {
                    "restart"
                };
                if self.bring_up(until, user, &name, verb) {
                    step(Step::Check);
                    if self.runs_steadily(until, user, &name) {
                        return Ok(Outcome::APPLIED);
                    }
                }
                // An app that nobody had stopped has nothing to go back to: systemd goes on trying to start it.
                if !job.stopped {
                    return Ok(Outcome::NOT_STARTED);
                }
                (Outcome::NOT_RUNNING, true)
            }
            _ => return Err(internal("an action that is not known here")),
        };
        step(Step::Back);
        Ok(if self.back(&job.app, user, was_down) {
            outcome
        } else {
            Outcome {
                result: "failed",
                ..outcome
            }
        })
    }

    pub(crate) fn bring_back(&self, app: &str, user: &str, stopped: bool) -> Result<bool, Stop> {
        let until = Instant::now() + BUDGET;
        let name = self.own_unit(app, user)?;
        // Right after a start of the server the user's manager may not be there yet.
        let soon = Instant::now() + self.steady * TRIES;
        while let Err(failed) = self.manager(until, SHORT, user, &["show", "-p", "Version"]) {
            if Instant::now() >= soon {
                return Err(internal(brief("the user's manager", &failed)));
            }
            sleep(self.steady / 10);
        }
        if stopped {
            self.take_down(until, user, &name)?;
            return Ok(true);
        }
        self.at_boot(until, &name, true)?;
        Ok(self.bring_up(until, user, &name, "start") && self.runs_steadily(until, user, &name))
    }
}

impl<C: Commands> Runs for Apps<C> {
    fn act(&self, job: &Job, step: &dyn Fn(Step)) -> Outcome {
        self.act_on(job, step).unwrap_or_else(|stop| {
            (self.log)(&format!("{}: {}", job.app, stop.why));
            stop.outcome
        })
    }

    fn back(&self, app: &str, user: &str, stopped: bool) -> bool {
        self.bring_back(app, user, stopped).unwrap_or_else(|stop| {
            (self.log)(&format!("{app}: {}", stop.why));
            false
        })
    }

    fn daily(&self, held: &Held, verb: Action, around: &Around<'_>) -> Ended {
        Apps::daily(self, held, verb, around)
    }

    fn deploy(&self, change: &Change, around: &Around<'_>) -> Ended {
        self.deploy_version(change, around)
    }

    fn way_back(&self, held: &Held, switched: bool, around: &Around<'_>) -> bool {
        Apps::way_back(self, held, switched, around)
    }

    fn tidy(&self, app: &str, user: &str, policy: &Policy, new: &Version, undo: &[[u8; 32]]) {
        Apps::tidy(self, app, user, policy, new, undo);
    }

    fn remove(&self, app: &str, user: &str, delete: bool) -> Outcome {
        self.remove_app(app, user, delete)
    }

    fn has_data(&self, user: &str) -> bool {
        Apps::has_data(self, user)
    }

    fn look(&self, spot: &Spot) -> Seen {
        self.observe_all(spot)
    }

    fn load(&self, spot: &Spot) -> Readings {
        let user = spot.user.as_str();
        let Some((uid, _)) = self.account(user).filter(|_| is_app_user(user)) else {
            return Readings::new();
        };
        spot.units()
            .filter_map(|(container, unit)| {
                let mut groups = self.groups(&unit, uid).into_iter();
                let reading = groups.find_map(|group| Reading::of(&group))?;
                Some((container.clone(), reading))
            })
            .collect()
    }

    fn read_log(
        &self,
        user: &str,
        form: u32,
        containers: &[&str],
        question: &[u8],
    ) -> Option<Vec<u8>> {
        if !is_app_user(user) {
            return None;
        }
        Apps::read_log(self, user, form, containers, question)
            .map_err(|failed| (self.log)(&brief("read-log", &failed)))
            .ok()
    }

    fn name_logs(&self, spot: &Spot) {
        Apps::name_logs(self, spot);
    }

    fn failed_ones(&self, user: &str) -> Vec<String> {
        Apps::failed_ones(self, user)
    }

    fn settle(&self, app: &str, user: &str) {
        Actions::settle(self, app, user);
    }

    fn walls(&self, memory_mb: u32, order: &Order) -> Walls {
        self.keep_slice(memory_mb);
        let filter = self.keep_filter(order);
        Walls {
            filter,
            ..self.pages(order)
        }
    }
}
