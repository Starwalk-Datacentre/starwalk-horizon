//! The door to the server itself (contract C9 9.4): a rule in the kernel's packet filter that keeps the apps from every
//! address of the server, so that no app reaches a database, an admin page or Horizon that listens there for somebody
//! else. And a rule for the way in: a page that opens in the home network is for that network only.
//!
//! It is loaded twice over: by a unit of its own when the server starts, before any app, and by the monitor, which puts
//! it back when somebody took it away. Every app's user is kept out, but for the ones that are known to be let through.
//! A user of whom nobody knows more is kept out.
//!
//! The ports that open are read from the units, because a unit is all that can open one. So the rule holds in the middle
//! of a change and after a crash too.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use sw_docs::v2::approval::Power;
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::{Action, Step};
use sw_text::Subnet;

use crate::apps::{brief, is_app_user};
use crate::commands::Commands;
use crate::home;
use crate::layout::Layout;
use crate::plan::Approved;
use crate::store;

/// The program that loads and shows the rule.
pub const NFT: &str = "/usr/sbin/nft";

/// What loads the rule that it reads.
pub const LOAD: [&str; 2] = ["-f", "-"];

/// What shows the rule without its counters.
pub const SHOW: [&str; 5] = ["-s", "list", "table", "inet", "starwalk"];

/// What the writer knows of the rule. The rest is on the server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Order {
    /// The users that it lets through to the server.
    pub let_through: Vec<String>,
    /// The card of the home network, when the server's rules name one.
    pub home_card: Option<String>,
}

/// What the rule holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holds {
    /// The numbers of the users that are kept out.
    pub apps: BTreeSet<u32>,
    /// The ports that open in the home network, and in no other.
    pub opened: BTreeSet<u16>,
    /// The address at home, with the size of its network. Without one every such port is closed.
    pub near: Option<Subnet>,
}

/// The users that the rule lets through: of an app that 0.1.0 started, until its next `deploy`, and of an app that
/// people allowed the server's network. While that `deploy` runs, the new version starts below the rule (C9 9.4), and
/// when it goes back, the old one gets what it had.
pub fn let_through<'a>(
    apps: impl IntoIterator<Item = &'a AppState>,
    approved: &BTreeMap<String, Approved>,
) -> Vec<String> {
    let allowed = |app: &AppState| {
        let approved = approved.get(&app.app);
        approved.is_some_and(|approved| {
            let containers = approved.deploy.containers.iter();
            let mut powers = containers.flat_map(|one| &one.access);
            powers.any(|power| *power == Power::ServerNetwork)
        })
    };
    // What 0.1.0 left open is no change of today: its approval is not among those of the app.
    let changes = |app: &AppState| {
        app.open.as_ref().is_some_and(|open| {
            open.action == Action::Deploy
                && open.step != Step::Back
                && app
                    .used
                    .iter()
                    .any(|used| Some(&used.id) == open.id.as_ref())
        })
    };
    apps.into_iter()
        .filter(|app| (app.form == 1 && !changes(app)) || allowed(app))
        .map(|app| app.user.clone())
        .collect()
}

/// The numbers of the users that are kept out: every user of an app in the text of `/etc/passwd`, but for those.
#[must_use]
pub fn kept_out(passwd: &str, let_through: &[String]) -> BTreeSet<u32> {
    passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let user = fields.next().filter(|user| is_app_user(user))?;
            let uid = fields.nth(1)?.parse().ok()?;
            (!let_through.iter().any(|open| open == user)).then_some(uid)
        })
        .collect()
}

/// Whether what `nft` shows has every user, port, network and line of the rule, in whatever words this version of `nft`
/// uses. It is asked right after a load: another program may have changed the rule by then, and what it left must not be
/// taken for the rule.
#[must_use]
pub fn is_whole(shown: &[u8], holds: &Holds) -> bool {
    let shown = String::from_utf8_lossy(shown);
    let words = |line: &str| line.split_whitespace().collect::<Vec<_>>().join(" ");
    let lines: Vec<String> = shown.lines().map(words).collect();
    let has = |parts: &[&str]| {
        let mut lines = lines.iter();
        lines.any(|line| parts.iter().all(|part| line.contains(part)))
    };
    // A long list goes over several lines, and ends with the first bracket. One that is empty is not shown.
    let list = |name: &str| -> BTreeSet<&str> {
        let (_, set) = shown
            .split_once(&format!("set {name} {{"))
            .unwrap_or_default();
        let (set, _) = set.split_once('}').unwrap_or_default();
        let (_, list) = set.split_once("elements = {").unwrap_or_default();
        let list = list.split(',').map(str::trim);
        list.filter(|one| !one.is_empty()).collect()
    };
    let same = |name, wanted: Vec<String>| {
        list(name) == wanted.iter().map(String::as_str).collect::<BTreeSet<_>>()
    };
    same("apps", texts(&holds.apps))
        && same("opened", texts(&holds.opened))
        && same("near", near(holds))
        && has(&["type filter hook output priority"])
        && has(&[
            "skuid @apps",
            "ct state",
            "established",
            "related",
            "accept",
        ])
        && has(&["skuid @apps", "fib daddr type local", "dport 53 accept"])
        && has(&["skuid @apps", "fib daddr type local", "reject"])
        && has(&["type filter hook input priority"])
        && has(&["iif", "lo", "accept"])
        && has(&["tcp dport @opened", "ip saddr @near", "accept"])
        && has(&["tcp dport @opened", "drop"])
}

fn texts<T: ToString>(all: &BTreeSet<T>) -> Vec<String> {
    all.iter().map(ToString::to_string).collect()
}

fn near(holds: &Holds) -> Vec<String> {
    let near = holds.near.map(|near| home::network(near).to_string());
    near.into_iter().collect()
}

/// Loads the rule when the server starts, before any app (C9 9.4). `passwd` is the text of `/etc/passwd`. When the files
/// of the apps cannot be read, every app is kept out. The address at home comes later than this: until the helper finds
/// it, the pages that open there are closed.
///
/// # Errors
/// Why there is no rule now. No app starts then.
pub fn at_start(
    layout: &Layout,
    units: &Path,
    passwd: &str,
    commands: &dyn Commands,
    log: fn(&str),
) -> Result<(), String> {
    let opened = store::opened(units).map_err(|error| format!("the units: {error}"))?;
    let apps = match store::let_through(layout, log) {
        Ok(Some(open)) => kept_out(passwd, &open),
        Ok(None) => BTreeSet::new(),
        Err(error) => {
            log(&format!(
                "the apps cannot be read, so all are kept out: {error}"
            ));
            kept_out(passwd, &[])
        }
    };
    let holds = Holds {
        apps,
        opened: opened.into_keys().collect(),
        near: None,
    };
    let within = Duration::from_secs(30);
    let loaded = commands.run_with(NFT, &LOAD, rules(&holds).as_bytes(), within);
    loaded.map(|_| ()).map_err(|failed| brief("nft", &failed))
}

/// What `nft` reads. The kernel takes it as one change, so there is no moment without the rule.
#[must_use]
pub fn rules(holds: &Holds) -> String {
    // The first line is for a kernel without the table, where the second would fail.
    let mut text = String::from("table inet starwalk\ndelete table inet starwalk\n");
    text.push_str("table inet starwalk {\n");
    for (name, of, elements) in [
        ("apps", "uid", texts(&holds.apps)),
        ("opened", "inet_service", texts(&holds.opened)),
        ("near", "ipv4_addr\n    flags interval", near(holds)),
    ] {
        let _ = write!(text, "  set {name} {{\n    type {of}\n");
        // `nft` takes no empty list.
        if !elements.is_empty() {
            let _ = writeln!(text, "    elements = {{ {} }}", elements.join(", "));
        }
        text.push_str("  }\n");
    }
    text.push_str(
        "  chain out {
    type filter hook output priority 0; policy accept;
    meta skuid @apps ct state established,related accept
    meta skuid @apps fib daddr type local meta l4proto { tcp, udp } th dport 53 accept
    meta skuid @apps fib daddr type local counter reject
  }
  chain in {
    type filter hook input priority 0; policy accept;
    iif lo accept
    tcp dport @opened ip saddr @near accept
    tcp dport @opened counter drop
  }
}
",
    );
    text
}
