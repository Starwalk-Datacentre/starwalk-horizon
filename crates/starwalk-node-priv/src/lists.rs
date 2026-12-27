//! What `swn apps` and `swn export` print (contract C10 4.6): texts for people, which no program of ours reads. A
//! reader makes them from the files of the state and from what the monitor saw last, so the writer is not asked.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use sw_docs::v2::Action;
use sw_docs::v2::approval::Deploy;
use sw_docs::v2::appstate::AppState;

use sw_text::Value;

use crate::seen::{self, Seen};
use crate::store::Loaded;
use crate::unit::Limits;

/// The most columns of a name in the list. A longer one moves its line, and nothing is cut.
const WIDEST: usize = 24;

/// How an app is, in one word of the buttons and pages.
fn state(app: &AppState, deploy: Option<&Deploy>, seen: &Seen) -> &'static str {
    match app.open.as_ref().map(|open| open.action) {
        Some(Action::Start | Action::Restart) => return "starting",
        Some(Action::Stop) => return "stopping",
        _ => {}
    }
    match seen::app_of(app, deploy, seen, 0) {
        Some((state, _)) => state.as_str(),
        None if app.open.is_some() => "starting",
        // Its first deploy failed, so it has nothing to run (C10 6).
        None => "never ran",
    }
}

/// `swn apps`: one line for each app that is here.
pub(crate) fn apps(all: &Loaded, seen: &BTreeMap<String, Seen>, docker: bool) -> String {
    let damaged = &all.damaged;
    let nothing = Seen::new();
    let apps = all.apps.values();
    let here: Vec<&AppState> = apps.filter(|app| app.removed.is_none()).collect();
    let mut text = String::new();
    if here.is_empty() && damaged.is_empty() {
        text.push_str("No app of StarWalk is on this server.\n");
    } else {
        let names = here.iter().map(|app| app.app.len());
        let names = names.chain(damaged.iter().map(String::len));
        let wide = names.max().unwrap_or(0).clamp(3, WIDEST);
        let mut line = |name: &str, state: &str, environment: &str, image: &str| {
            let line = format!("{name:wide$}  {state:<9}  {environment:<12}  {image}");
            let _ = writeln!(text, "{}", line.trim_end());
        };
        line("APP", "STATE", "ENVIRONMENT", "IMAGE");
        for app in here {
            let seen = seen.get(&app.app).unwrap_or(&nothing);
            let deploy = all.approved.get(&app.app).map(|approved| &approved.deploy);
            let image = app.runs.first().map_or_else(String::new, |runs| {
                let tag = runs.tag.as_ref();
                format!(
                    "{}{}",
                    runs.source,
                    tag.map_or_else(String::new, |tag| format!(":{tag}"))
                )
            });
            line(&app.app, state(app, deploy, seen), &app.environment, &image);
        }
        for name in damaged {
            line(name, "unknown", "", "its file is damaged");
        }
    }
    if docker {
        text.push_str("\nDocker is on this server too. This version does not list what runs in it: sudo docker ps\n");
    }
    text
}

/// `swn export`: what runs, as a plain compose file. The words are of closed forms, so none can end its quotes.
pub(crate) fn compose(app: &AppState, limits: Option<Limits>) -> String {
    let mut text = format!(
        "# {}, as this server runs it. Its data and settings are not in this file.\nname: \"{}\"\nservices:\n",
        app.app, app.app
    );
    for runs in &app.runs {
        let _ = write!(
            text,
            "  \"{}\":\n    image: \"{}@{}\"\n    restart: unless-stopped\n    cap_drop: [ALL]\n    security_opt: [\"no-new-privileges:true\"]\n    pids_limit: 256\n    sysctls:\n      net.ipv4.ip_unprivileged_port_start: \"0\"\n",
            runs.container,
            runs.source,
            Value::Digest(runs.digest),
        );
        if let Some((memory, cpus)) = limits {
            let _ = writeln!(
                text,
                "    mem_limit: {memory}m\n    memswap_limit: {memory}m"
            );
            if let Some(cpus) = cpus {
                let _ = writeln!(text, "    cpus: {}.{:03}", cpus / 1000, cpus % 1000);
            }
        }
        let ports = app.ports.iter().filter(|p| p.container == runs.container);
        let ports: Vec<String> = ports
            .map(|p| format!("      - \"127.0.0.1:{}:{}\"\n", p.host, p.inner))
            .collect();
        if !ports.is_empty() {
            let _ = write!(text, "    ports:\n{}", ports.concat());
        }
    }
    text
}
