//! Where the parts of an app are on the server, and what is seen of them (contract C6 6). An app of 0.1.0 has one unit
//! and one container, both with the app's name. An app of today has a unit for each container.

use std::collections::BTreeMap;

use sw_docs::v2::State;
use sw_docs::v2::approval::Deploy;
use sw_docs::v2::appstate::AppState;

use crate::actions::Running;
use crate::container;
use crate::load::Reading;

/// The containers of an app and how each is, by its name. One without a unit is not in it.
pub type Seen = BTreeMap<String, Running>;

/// What the kernel has counted for each container that runs, by its name.
pub type Readings = BTreeMap<String, Reading>;

/// Where to look for an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spot {
    /// The app.
    pub app: String,
    /// Its user.
    pub user: String,
    /// 1: 0.1.0 started it. 2: it has the form of today.
    pub form: u32,
    /// Its containers.
    pub containers: Vec<String>,
}

impl Spot {
    /// The one of 0.1.0 with this name.
    #[must_use]
    pub fn of_010(app: &str, user: &str) -> Spot {
        Spot {
            app: app.to_owned(),
            user: user.to_owned(),
            form: 1,
            containers: vec![app.to_owned()],
        }
    }

    /// Where an app is by its state.
    #[must_use]
    pub fn of(app: &AppState) -> Spot {
        if app.form == 1 {
            return Spot::of_010(&app.app, &app.user);
        }
        let containers = app.runs.iter().map(|runs| runs.container.clone());
        Spot {
            app: app.app.clone(),
            user: app.user.clone(),
            form: app.form,
            containers: containers.collect(),
        }
    }

    /// Each container with the name of its unit, without `.service`.
    pub(crate) fn units(&self) -> impl Iterator<Item = (&String, String)> {
        self.containers.iter().map(|container| {
            let unit = match self.form {
                1 => format!("starwalk-{}", self.app),
                _ => container::unit_name(&self.app, container, false),
            };
            (container, unit)
        })
    }
}

/// How one container is. systemd calls one that was told to stop `failed` when its program says so on the way out.
#[must_use]
pub fn state_of(container: Option<&Running>, once: bool, stopped: bool) -> State {
    match container.map(|now| now.state) {
        Some("running") => State::Running,
        Some("starting") => State::Starting,
        // It is started by a `deploy` and not with the server, so it stands still from then on.
        Some("stopped") if once => State::Done,
        _ if stopped => State::Stopped,
        _ => State::Failed,
    }
}

/// How an app is as a whole, and since when. `None` for one that has never run. Its containers that stay decide: the
/// one that is worst off first. `at` is the time now, for a container that nobody sees.
#[must_use]
pub fn app_of(
    app: &AppState,
    deploy: Option<&Deploy>,
    seen: &Seen,
    at: u64,
) -> Option<(State, u64)> {
    let all: Vec<(State, u64, bool)> = app
        .runs
        .iter()
        .map(|runs| {
            let now = seen.get(&runs.container);
            let once = is_once(deploy, &runs.container);
            let since = now.map_or(at, |now| now.since);
            (state_of(now, once, app.stopped), since, once)
        })
        .collect();
    let only_once = all.iter().all(|(_, _, once)| *once);
    let those: Vec<(State, u64)> = all
        .into_iter()
        .filter(|(_, _, once)| only_once || !once)
        .map(|(state, since, _)| (state, since))
        .collect();
    let order = [
        State::Failed,
        State::Unhealthy,
        State::Starting,
        State::Running,
        State::Stopped,
        State::Done,
    ];
    let state = order
        .into_iter()
        .find(|state| those.iter().any(|(own, _)| own == state))?;
    let times = those.iter().filter(|(own, _)| *own == state);
    let times = times.map(|(_, since)| *since);
    // It runs as a whole since the last of them does, and it fails since the first of them does.
    let since = match state {
        State::Running | State::Stopped | State::Done => times.max(),
        State::Failed | State::Unhealthy | State::Starting => times.min(),
    };
    Some((state, since?))
}

/// Whether a container runs once and ends.
#[must_use]
pub fn is_once(deploy: Option<&Deploy>, container: &str) -> bool {
    let container = deploy.and_then(|deploy| deploy.container(container));
    container.is_some_and(|container| container.once)
}

#[cfg(test)]
mod tests {
    use sw_docs::v2::approval::{Approval, Ask, Change, Deploy};
    use sw_docs::v2::appstate::AppState;
    use sw_docs::v2::{Running as Runs, State};
    use sw_text::Source;

    use super::{Seen, app_of, state_of};
    use crate::actions::Running;

    /// An app of `db`, which stays, `init`, which runs once, and `web`, which stays.
    fn app() -> (AppState, Deploy) {
        let example = include_bytes!("../../../docs/contracts/examples/intent-2");
        let Ask::App(_, Change::Deploy(mut deploy)) = Approval::parse(example).unwrap().ask else {
            panic!("the example is a deploy");
        };
        let web = deploy.containers.remove(0);
        for name in ["db", "init", "web"] {
            let mut one = web.clone();
            name.clone_into(&mut one.name);
            one.once = name == "init";
            deploy.containers.push(one);
        }
        let runs = ["db", "init", "web"].map(|name| Runs {
            container: name.to_owned(),
            source: Source {
                registry: "docker.io".to_owned(),
                path: "library/nginx".to_owned(),
            },
            tag: None,
            digest: [1; 32],
            seen: 1,
        });
        let state = AppState {
            app: "web".to_owned(),
            environment: "production".to_owned(),
            generation: 1,
            user: "swa-0123456789abcdef".to_owned(),
            form: 2,
            approval: Some([2; 32]),
            removed: None,
            data_kept: false,
            stopped: false,
            self_off: false,
            undo_until: None,
            docker_until: None,
            open: None,
            ports: Vec::new(),
            runs: runs.to_vec(),
            before: Vec::new(),
            not_again: Vec::new(),
            copies: Vec::new(),
            clicked: Vec::new(),
            used: Vec::new(),
        };
        (state, *deploy)
    }

    fn seen(all: &[(&str, &'static str, u64)]) -> Seen {
        let one = |&(name, state, since): &(&str, &'static str, u64)| {
            let restarts = 0;
            let now = Running {
                state,
                since,
                restarts,
            };
            (name.to_owned(), now)
        };
        all.iter().map(one).collect()
    }

    #[test]
    fn an_app_is_as_its_worst_container_that_stays() {
        let (mut app, deploy) = app();
        let of = |app: &AppState, all: &[(&str, &'static str, u64)]| {
            app_of(app, Some(&deploy), &seen(all), 99)
        };
        let init = ("init", "stopped", 5);
        // The one that ran once has ended, and that is well. It runs as a whole since the last one does.
        let all = [("db", "running", 10), init, ("web", "running", 20)];
        assert_eq!(of(&app, &all), Some((State::Running, 20)));
        let all = [("db", "failed", 30), init, ("web", "starting", 25)];
        assert_eq!(of(&app, &all), Some((State::Failed, 30)));
        let all = [("db", "running", 10), init, ("web", "starting", 25)];
        assert_eq!(of(&app, &all), Some((State::Starting, 25)));
        // How the one that ran once is says nothing about the app.
        let all = [
            ("db", "running", 10),
            ("init", "failed", 5),
            ("web", "running", 20),
        ];
        assert_eq!(of(&app, &all), Some((State::Running, 20)));
        let ended = seen(&[init]);
        assert_eq!(state_of(ended.get("init"), true, false), State::Done);
        assert_eq!(state_of(ended.get("init"), false, false), State::Failed);
        // It fails since the first one does, and one that nobody sees fails too.
        let all = [("db", "failed", 30), init, ("web", "failed", 40)];
        assert_eq!(of(&app, &all), Some((State::Failed, 30)));
        assert_eq!(of(&app, &all[..2]), Some((State::Failed, 30)));
        assert_eq!(of(&app, &[]), Some((State::Failed, 99)));
        // Somebody stopped it: what does not run is meant to.
        app.stopped = true;
        let all = [("db", "failed", 30), init, ("web", "stopped", 40)];
        assert_eq!(of(&app, &all), Some((State::Stopped, 40)));
        app.runs.clear();
        assert_eq!(of(&app, &all), None);
    }
}
