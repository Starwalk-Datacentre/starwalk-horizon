//! `sw app add` and `sw app remove` (C8 5.3): the window's work in the terminal. The same approval is written from the same
//! facts of the server, and its sentences are the same. What the window has as buttons is an option here, and `sw` names
//! it. The person reads all of it, and the touch of their key is the yes.

use sw_docs::v2::approval::{Ask, Change as Act};
use sw_docs::v2::changes::{Change, Changes};
use sw_docs::v2::report::Report;
use sw_docs::{Proposal, SwNode};
use sw_policy::says::Sentence;
use sw_policy::view::{Help, approval, beside};
use sw_sig::{Namespace, new_id};
use sw_text::{InnerPort, Scalar};

use crate::commands::{Cx, Live, ensure, key_file, keygen_for};
use crate::node;
use crate::request::{Besides, Held, Line, old, sent};
use crate::write::{Chosen, Place, Typed, Written, never_ran};
use crate::{Fail, facts, keygen};

/// No app runs with less than this, in megabytes.
const LEAST_MEMORY: u32 = 16;

/// What `sw app add` was told.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddApp {
    /// The server.
    pub node: String,
    /// The image, as people type it.
    pub image: String,
    /// Its name. Without one it is called like the image.
    pub name: Option<String>,
    /// A port that the image does not name itself.
    pub port: Option<String>,
    /// The most memory, in megabytes.
    pub memory: Option<String>,
    /// The environment. Without one it is the first that the server has.
    pub environment: Option<String>,
    /// Which of its ports is the page.
    pub page: Option<String>,
    /// Nobody opens the page from another computer.
    pub only_server: bool,
    /// The key that signs, this once.
    pub key: Option<String>,
}

/// What `sw app remove` was told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveApp {
    /// The server.
    pub node: String,
    /// The app.
    pub app: String,
    /// Its data goes too.
    pub delete_data: bool,
    /// The key that signs, this once.
    pub key: Option<String>,
}

impl RemoveApp {
    /// Reads `<node>/<app>`. The data stays.
    ///
    /// # Errors
    /// [`Fail::Refused`] with the form that it should have.
    pub fn new(what: &str, key: Option<String>) -> Result<RemoveApp, Fail> {
        let (node, app) = node::and_app("app remove", what)?;
        Ok(RemoveApp {
            node,
            app,
            delete_data: false,
            key,
        })
    }
}

fn no(why: impl Into<String>) -> Fail {
    Fail::Refused(why.into())
}

/// The name of the image, when nothing else was typed there. A file or a line of Docker comes with the next part.
fn image_of(text: &str) -> Result<Typed, Fail> {
    let file = text.starts_with(['/', '.', '~'])
        || [".yml", ".yaml"].iter().any(|end| text.ends_with(end));
    if file || text.contains(char::is_whitespace) {
        return Err(no(
            "sw adds an app by the name of its image, such as nginx or ghcr.io/example/app. Compose files and docker run lines come with the next part of this version.",
        ));
    }
    if text.contains("://") {
        return Err(no(format!(
            "{text} is an address. Type only the name of the image, such as nginx or ghcr.io/example/app."
        )));
    }
    Typed::read(text)
}

/// The name of the app: the one that was typed, or else the last word of the image's.
fn name_of(typed: &Typed, given: Option<&str>) -> Result<String, Fail> {
    if let Some(name) = given {
        return Scalar::Name.parse(name).map(|_| name.to_owned()).map_err(|_| {
            no(format!(
                "{name} is not a name for an app. Use 1 to 40 lowercase letters, digits and hyphens, starting with a letter or a digit."
            ))
        });
    }
    let last = typed.source.path.rsplit('/').next().unwrap_or_default();
    let name = last.replace(['_', '.'], "-");
    Scalar::Name
        .parse(&name)
        .map(|_| name)
        .map_err(|_| no("Say what the app is called, such as: --name web"))
}

/// What was typed about a new app, as a page in Horizon would keep it. `sw` writes the approval from the same list.
fn list_of(args: &AddApp, person: &str, now: u64) -> Result<Changes, Fail> {
    let app = name_of(&image_of(&args.image)?, args.name.as_deref())?;
    let mut changes = vec![Change::Image {
        container: app.clone(),
        typed: args.image.clone(),
    }];
    if let Some(text) = &args.port {
        let port: Option<InnerPort> = Scalar::InnerPort
            .parse(text)
            .ok()
            .and_then(|port| port.as_inner_port());
        let port = port.ok_or_else(|| {
            no(format!(
                "--port is a number from 1 to 65535, or one such as 53/udp, not {text}."
            ))
        })?;
        changes.push(Change::Port {
            container: app.clone(),
            port,
        });
    }
    if let Some(text) = &args.memory {
        let most = text.parse().ok().filter(|mb| *mb >= LEAST_MEMORY);
        let most = most.ok_or_else(|| {
            no(format!(
                "--memory is a number of megabytes, at least {LEAST_MEMORY}, not {text}."
            ))
        })?;
        changes.push(Change::Memory(Some(most)));
    }
    Ok(Changes {
        node: args.node.clone(),
        app,
        approval: None,
        by: person.to_owned(),
        time: now,
        changes,
    })
}

/// The option that does what a button of the window does.
fn option(word: &str) -> String {
    match word {
        "open home" => "without --only-server".to_owned(),
        "open server" => "with --only-server".to_owned(),
        "data keep" => "without --delete-data".to_owned(),
        "data delete" => "with --delete-data".to_owned(),
        // `environment test` and `page 8080`.
        other => format!("with --{other}"),
    }
}

/// What the person has to know that is not in the approval, and what they can still choose.
fn notes(report: &Report, written: &Written, now: u64) -> Vec<Sentence> {
    let mut all: Vec<Sentence> = old(&report.node, report.time, now).into_iter().collect();
    all.extend(written.notes.iter().cloned());
    for choice in &written.choices {
        let mut others = Vec::new();
        for (word, says, chosen) in &choice.ways {
            if *chosen {
                all.push(Sentence {
                    text: format!("{}: {says}.", choice.label),
                    note: None,
                    care: false,
                });
            } else {
                others.push(format!("Or {}: {says}.", option(word)));
            }
        }
        if let (Some(last), false) = (all.last_mut(), others.is_empty()) {
            last.note = Some(others.join(" "));
        }
    }
    all
}

/// The server's pinned key. One that this computer does not know yet is compared now, as `sw node pin` does (C6 9).
fn pinned(cx: &mut Cx<'_>, name: &str) -> Result<SwNode, Fail> {
    if let Some(pin) = node::record(cx, name)? {
        return Ok(pin);
    }
    cx.tty.say(&format!(
        "This computer does not know {name} yet, so compare its key once."
    ));
    node::pin(cx, name)?;
    node::record(cx, name)?.ok_or_else(|| Fail::Ended("Nothing was pinned.".to_owned()))
}

/// Shows an approval that `sw` wrote, has the key sign it, and sends it.
fn agreed(
    cx: &mut Cx<'_>,
    live: &Live,
    given: Option<String>,
    report: &Report,
    written: &Written,
    ends: &str,
) -> Result<(), Fail> {
    let keygen = keygen_for(cx)?;
    let key = key_file(given, Some(&live.conf))?;
    let now = (cx.now)();
    let line = Line {
        folder: &cx.folder,
        live,
        now,
    };
    let held = [Held::own(written.approval.clone())?];
    let [own] = &held;
    let besides = Besides::of(line, &held)?;
    let help = Help {
        policy_version: Some(report.policy_version),
        signers: Some(written.signers),
        signed: &[],
        seconds_left: own.approval.expires.saturating_sub(now),
        signer: &live.conf.person,
    };
    let width = cx.tty.width();
    let view = approval(&[&own.text], &besides.known(&held), None, &help, width);
    let view = view.map_err(|why| {
        Fail::Refused(format!(
            "Cannot show the approval ({why}). Nothing was signed."
        ))
    })?;
    cx.tty.show(&beside(&notes(report, written, now), width));
    cx.tty.show(&view);
    let signature = keygen::sign(&keygen, &key, Namespace::Intent, &own.text, cx.tty)?;
    let line = Line {
        folder: &cx.folder,
        live,
        now,
    };
    line.send_own(own, &signature, None)?;
    if let Err(Fail::Refused(why) | Fail::Failed(why)) = besides.remember(&cx.folder, &held) {
        cx.tty.say(&why);
    }
    let node = &own.approval.node;
    cx.tty.say(&sent(node, written.signers, ends));
    if written.signers > 1 {
        cx.tty.say(&format!(
            "In a terminal: sw approve {}",
            Proposal::short(&own.approval.id)
        ));
    }
    Ok(())
}

/// `sw app add <node> <image>`.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn add(cx: &mut Cx<'_>, args: &AddApp) -> Result<(), Fail> {
    let node = args.node.as_str();
    node::name(node)?;
    // What is wrong with what was typed is said before anybody touches a key.
    list_of(args, "nobody", 0)?;
    let page = match &args.page {
        Some(text) => Some(
            text.parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or_else(|| {
                    no(format!(
                        "--page is a port, a number from 1 to 65535, not {text}."
                    ))
                })?,
        ),
        None => None,
    };
    let live = ensure(cx, args.key.clone())?;
    let pin = pinned(cx, node)?;
    let person = live.conf.person.clone();
    let list = list_of(args, &person, (cx.now)())?;
    let app = list.app.as_str();
    let line = Line {
        folder: &cx.folder,
        live: &live,
        now: (cx.now)(),
    };
    let report = facts::report(line, &pin)?;
    let place = |now| Place {
        report: &report,
        person: &person,
        now,
    };
    let there = place(line.now).app(app);
    if there.is_some_and(|app| !never_ran(app)) {
        return Err(no(format!(
            "{node} has an app called {app} already. Give this one another name, such as: --name {app}-2. If you just removed it, try again in half a minute."
        )));
    }
    if let Some(wanted) = &args.environment
        && !report.environments.iter().any(|one| one.name == *wanted)
    {
        let all: Vec<&str> = report
            .environments
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        return Err(no(format!(
            "{node} has no environment {wanted}. It has {}.",
            all.join(", ")
        )));
    }
    let (_, typed) = place(line.now).wanted(&list)?;
    cx.tty
        .say(&format!("{node} is looking for {}.", typed.source));
    let image = facts::image(line, &pin, &typed, cx.now)?;
    let chosen = Chosen {
        environment: args.environment.clone(),
        page,
        open_home: args.only_server.then_some(false),
        delete: false,
    };
    let id = new_id().map_err(|_| Fail::Failed("No random numbers.".to_owned()))?;
    let written = place((cx.now)()).new_app(&list, &image, &chosen, id)?;
    not_as_typed(&written, &chosen, node, app)?;
    let ends = format!("How it goes stands on the page of {app} in Horizon.");
    agreed(cx, &live, args.key.clone(), &report, &written, &ends)
}

/// Whether something that was typed is not in the approval. An option is never left out without a word.
fn not_as_typed(written: &Written, chosen: &Chosen, node: &str, app: &str) -> Result<(), Fail> {
    let has = written.approval.environment();
    if let (Some(wanted), Some(has)) = (chosen.environment.as_deref(), has)
        && wanted != has
    {
        return Err(no(format!(
            "{node} knows {app} from before, in the environment {has}, and there it stays. Leave out --environment, or give this one another name with --name."
        )));
    }
    let page = match &written.approval.ask {
        Ask::App(_, Act::Deploy(deploy)) => deploy.page.as_ref().map(|(_, port)| *port),
        _ => None,
    };
    if let Some(port) = chosen.page.filter(|port| page != Some(*port)) {
        return Err(no(format!(
            "The image does not say that it has a port {port}. If it has one, add: --port {port}"
        )));
    }
    Ok(())
}

/// `sw app remove <node>/<app>`.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn remove(cx: &mut Cx<'_>, args: &RemoveApp) -> Result<(), Fail> {
    let node = args.node.as_str();
    let live = ensure(cx, args.key.clone())?;
    let pin = pinned(cx, node)?;
    let line = Line {
        folder: &cx.folder,
        live: &live,
        now: (cx.now)(),
    };
    let report = facts::report(line, &pin)?;
    let place = Place {
        report: &report,
        person: &live.conf.person,
        now: line.now,
    };
    let app = place.app(&args.app).ok_or_else(|| {
        no(format!(
            "There is no app {} on {node}, so there is nothing to remove. If you just added it, try again in half a minute.",
            args.app
        ))
    })?;
    // Without its text the app can still be removed. Then only the report says whether it has data.
    let before = match app.approval {
        Some(base) => line.had(&base)?,
        None => None,
    };
    let chosen = Chosen {
        delete: args.delete_data,
        ..Chosen::default()
    };
    let id = new_id().map_err(|_| Fail::Failed("No random numbers.".to_owned()))?;
    let written = place.removal(&args.app, before.as_ref(), &chosen, id)?;
    let ends = "Its activity stays in Horizon.";
    agreed(cx, &live, args.key.clone(), &report, &written, ends)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{AddApp, image_of, list_of, name_of};

    #[test]
    fn an_app_is_called_like_its_image() {
        for (image, name) in [
            ("nginx", "nginx"),
            ("grafana/grafana:12.1", "grafana"),
            ("ghcr.io/example/my_app.web", "my-app-web"),
        ] {
            let typed = image_of(image).unwrap();
            assert_eq!(name_of(&typed, None).unwrap(), name);
            assert_eq!(name_of(&typed, Some("web")).unwrap(), "web");
            assert!(name_of(&typed, Some("Web")).is_err());
        }
        let long = format!("example/{}", "a".repeat(41));
        let why = name_of(&image_of(&long).unwrap(), None).unwrap_err();
        assert!(why.to_string().contains("--name web"));
    }

    #[test]
    fn what_is_typed_wrong_is_said() {
        let args = |image: &str, port: Option<&str>, memory: Option<&str>| AddApp {
            node: "app-1".to_owned(),
            image: image.to_owned(),
            port: port.map(str::to_owned),
            memory: memory.map(str::to_owned),
            ..AddApp::default()
        };
        assert_eq!(
            list_of(&args("nginx", Some("53/udp"), Some("16")), "admin-ops", 9)
                .unwrap()
                .changes
                .len(),
            3
        );
        for (wrong, words) in [
            (args("./compose.yml", None, None), "Compose files"),
            (args("shop.yaml", None, None), "Compose files"),
            (args("docker run nginx", None, None), "docker run lines"),
            (args("https://example.com/x", None, None), "is an address"),
            (args("nginx@sha256:00", None, None), "Leave out the part"),
            (args("nginx", Some("0"), None), "--port is a number"),
            (args("nginx", None, Some("15")), "at least 16"),
        ] {
            let why = list_of(&wrong, "admin-ops", 9).unwrap_err().to_string();
            assert!(why.contains(words), "{why}");
        }
    }
}
