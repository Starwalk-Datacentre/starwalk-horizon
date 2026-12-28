//! What a server reported, as the pages show it. A server with 0.1.0 sends version 1 of the report, and an updated
//! one sends version 2 (contract C6 6). Horizon reads both, so that no server goes missing while they are updated
//! one after another. The same holds for receipts.
//!
//! What only version 2 has is empty for a server with 0.1.0, and its apps take no click.

use std::collections::BTreeSet;

use sw_docs::v2::click::Target;
use sw_docs::v2::logs::Slot;
use sw_docs::v2::{LogPlace, wire};
use sw_docs::{ReceiptKind, reports, v2};
use sw_journal::lines;
use sw_text::Image;

use crate::session::hex;

/// A container of an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Part {
    pub name: String,
    pub state: String,
    pub since: u64,
    pub restarts: u32,
    /// In thousandths of one core.
    pub cpu: u32,
    pub memory_mb: u32,
    /// Where its image comes from, without the version.
    pub image: String,
    pub tag: Option<String>,
}

/// An app in a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct App {
    pub name: String,
    pub environment: String,
    pub generation: u32,
    /// The approval in force. An app of 0.1.0 names none.
    pub approval: Option<[u8; 32]>,
    /// The image of its main container: the one that its first port leads to, or else its first. `None` when it has no
    /// container.
    pub image: Option<Image>,
    /// The tag of that container.
    pub tag: Option<String>,
    pub state: String,
    pub since: u64,
    /// Of all its containers together.
    pub restarts: u32,
    /// Its containers. An app of 0.1.0 has one, with its own name (C6 6).
    pub containers: Vec<Part>,
    /// Its first port on the server.
    pub port: Option<u16>,
    /// What the server is doing with it now.
    pub doing: Option<v2::Action>,
    /// It is still what the rules of the server allow. If not, it can only be stopped.
    pub fits: bool,
    /// The clicks that the rules of the server allow for its environment.
    pub clicks: Vec<v2::Action>,
    /// What its data takes on the disk, in MB.
    pub data_mb: u32,
}

impl App {
    pub(crate) fn cpu(&self) -> u32 {
        self.containers
            .iter()
            .fold(0, |sum, c| sum.saturating_add(c.cpu))
    }

    pub(crate) fn memory_mb(&self) -> u32 {
        self.containers
            .iter()
            .fold(0, |sum, c| sum.saturating_add(c.memory_mb))
    }

    /// The version that its main container runs, or the start of its content's digest.
    pub(crate) fn version(&self) -> String {
        match (&self.tag, &self.image) {
            (Some(tag), _) => tag.clone(),
            (_, Some(image)) => crate::views::short_digest(&hex(&image.digest)),
            _ => String::new(),
        }
    }
}

/// The newest report of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    /// The server still has 0.1.0. Horizon sends it no work until it is updated (C5 3).
    pub outdated: bool,
    pub time: u64,
    /// The epoch and the number of the newest receipt that the server had written.
    pub newest: (u32, u32),
    pub agent_version: (u16, u16, u16),
    pub policy_version: u32,
    pub policy_digest: [u8; 32],
    pub policy_source: String,
    pub max_validity: Option<u32>,
    pub state: String,
    pub clock_synced: bool,
    pub cert_expires: u64,
    pub uptime: u32,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub runtime: String,
    pub cpu_percent: u32,
    pub memory_percent: u32,
    pub disk_percent: u32,
    /// What only version 2 says of the server.
    pub more: More,
    /// Without those whose first start failed. Nothing of them runs, and their receipts say why.
    pub apps: Vec<App>,
}

/// What only version 2 says of a server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct More {
    pub cores: u32,
    pub memory_mb: u32,
    pub disk_free_mb: u32,
    /// Since when it takes no click.
    pub locked: Option<u64>,
    /// What its policy says.
    pub rules: Option<Rules>,
}

/// What the policy of a server says, as far as it reports it. Who may approve is not in a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rules {
    pub environments: Vec<v2::policy::Environment>,
    pub registries: Vec<String>,
    /// The registries that give trouble.
    pub trouble: Vec<v2::report::RegistryTrouble>,
    /// The kinds of device, and what root named besides.
    pub devices: Vec<String>,
    pub docker: DockerRule,
}

/// Whether the server shows what runs in its Docker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DockerRule {
    /// There is none.
    None,
    Hidden,
    /// With the rules of this environment.
    Shown(String),
}

/// The fields that have the same name and the same meaning in both versions.
macro_rules! common {
    ($report:ident, $outdated:expr, $more:expr, $apps:expr) => {
        Report {
            outdated: $outdated,
            time: $report.time,
            newest: ($report.epoch, $report.rseq),
            agent_version: $report.agent_version,
            policy_version: $report.policy_version,
            policy_digest: $report.policy_digest,
            policy_source: $report.policy_source,
            max_validity: $report.max_validity,
            state: $report.state,
            clock_synced: $report.clock_synced,
            cert_expires: $report.cert_expires,
            uptime: $report.uptime,
            os: $report.os,
            kernel: $report.kernel,
            arch: $report.arch,
            runtime: $report.runtime,
            cpu_percent: $report.cpu_percent,
            memory_percent: $report.memory_percent,
            disk_percent: $report.disk_percent,
            more: $more,
            apps: $apps,
        }
    };
}

fn app_1(app: reports::ReportApp) -> App {
    App {
        containers: vec![Part {
            name: app.name.clone(),
            state: app.state.clone(),
            since: app.since,
            restarts: app.restarts,
            cpu: 0,
            memory_mb: 0,
            image: format!("{}/{}", app.image.registry, app.image.path),
            tag: None,
        }],
        name: app.name,
        environment: app.environment,
        generation: app.generation,
        approval: None,
        image: Some(app.image),
        tag: None,
        state: app.state,
        since: app.since,
        restarts: app.restarts,
        port: app.port,
        doing: None,
        fits: true,
        clicks: Vec::new(),
        data_mb: 0,
    }
}

/// The clicks of an environment as actions. Their words are the same.
fn clicks(rules: &[v2::policy::Environment], environment: &str) -> Vec<v2::Action> {
    rules
        .iter()
        .find(|rule| rule.name == environment)
        .map(|rule| {
            rule.clicks
                .iter()
                .filter_map(|click| v2::Action::from_word(click.as_str()))
                .collect()
        })
        .unwrap_or_default()
}

fn app_2(app: v2::report::App, rules: &[v2::policy::Environment]) -> App {
    let main = app
        .ports
        .first()
        .and_then(|port| app.containers.iter().find(|c| c.name == port.container))
        .or(app.containers.first());
    App {
        tag: main.and_then(|c| c.tag.clone()),
        image: main.map(|c| Image {
            registry: c.source.registry.clone(),
            path: c.source.path.clone(),
            digest: c.digest,
        }),
        restarts: app
            .containers
            .iter()
            .fold(0, |sum, c| sum.saturating_add(c.restarts)),
        doing: app.doing.map(|doing| doing.action),
        fits: app.fits,
        clicks: clicks(rules, &app.environment),
        data_mb: app
            .data
            .iter()
            .fold(0, |sum, folder| sum.saturating_add(folder.mb)),
        containers: app
            .containers
            .iter()
            .map(|c| Part {
                name: c.name.clone(),
                state: c.state.as_str().to_owned(),
                since: c.since,
                restarts: c.restarts,
                cpu: c.cpu_millis,
                memory_mb: c.memory_mb,
                image: format!("{}/{}", c.source.registry, c.source.path),
                tag: c.tag.clone(),
            })
            .collect(),
        port: app.ports.first().map(|port| port.host),
        name: app.name,
        environment: app.environment,
        generation: app.generation,
        approval: app.approval,
        state: app.state.as_str().to_owned(),
        since: app.since,
    }
}

const fn device(kind: v2::policy::DeviceKind) -> &'static str {
    match kind {
        v2::policy::DeviceKind::Graphics => "GPU",
        v2::policy::DeviceKind::Serial => "USB serial ports",
        v2::policy::DeviceKind::Tuner => "TV tuners",
    }
}

/// Whether the second line says version 1, as 0.1.0 writes it. Each parser then checks the whole document, and
/// refuses any version but its own.
fn is_version_1(document: &[u8]) -> bool {
    document.split(|b| *b == b'\n').nth(1) == Some(b"version = 1")
}

/// Reads a report as the parse process stored it. `None` for one that does not read, which it checked.
pub(crate) fn report(document: &[u8]) -> Option<Report> {
    if is_version_1(document) {
        let report = reports::Report::parse(document).ok()?;
        let apps = report.apps.into_iter().map(app_1).collect();
        Some(common!(report, true, More::default(), apps))
    } else {
        let report = v2::report::Report::parse(document).ok()?;
        let rules = report.environments;
        let devices = report.devices.unwrap_or_default();
        let named = report.more_devices.into_iter().map(|device| device.name);
        let more = More {
            cores: report.cores,
            memory_mb: report.memory_mb,
            disk_free_mb: report.disk_free_mb,
            locked: report.locked,
            rules: Some(Rules {
                environments: rules.clone(),
                registries: report.registries,
                trouble: report.trouble,
                devices: devices
                    .iter()
                    .map(|kind| device(*kind).to_owned())
                    .chain(named)
                    .collect(),
                docker: match (report.docker, report.docker_environment) {
                    (v2::report::Docker::None, _) => DockerRule::None,
                    (v2::report::Docker::Shown, Some(environment)) => {
                        DockerRule::Shown(environment)
                    }
                    _ => DockerRule::Hidden,
                },
            }),
        };
        let ran = |app: &v2::report::App| app.approval.is_some() || !app.containers.is_empty();
        let apps = report
            .apps
            .into_iter()
            .filter(ran)
            .map(|app| app_2(app, &rules))
            .collect();
        Some(common!(report, false, more, apps))
    }
}

/// The approvals that a report names: those in force, and those beside a copy. `None` for one that does not read. A
/// server with 0.1.0 names none.
pub(crate) fn approvals(document: &[u8]) -> Option<BTreeSet<[u8; 32]>> {
    if is_version_1(document) {
        return Some(BTreeSet::new());
    }
    let report = v2::report::Report::parse(document).ok()?;
    let of = |app: v2::report::App| {
        let copies = app.copies.into_iter().map(|copy| copy.approval);
        app.approval.into_iter().chain(copies)
    };
    Some(report.apps.into_iter().flat_map(of).collect())
}

/// A line of a log, as the pages show it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Line {
    /// When it was printed. A server with 0.1.0 does not say, and names no container.
    pub moment: Option<(u64, u16)>,
    pub container: Option<String>,
    pub text: String,
}

/// An answer about a log, as the pages show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Lines {
    pub list: Vec<Line>,
    /// There are older ones.
    pub more: bool,
    /// Where the next older answer begins.
    pub next: Option<LogPlace>,
    /// How far back the counts go, when that is not all of the time.
    pub counted: Option<(u64, u16)>,
    /// The counts, the oldest part first.
    pub slots: Vec<Slot>,
    /// All of it as a file.
    pub text: String,
}

/// Reads logs as the parse process stored them, as the answer to this question. `None` for some that do not read, which
/// it checked, and for some that answer something else. Those of version 1 have no times.
pub(crate) fn logs(document: &[u8], body: &[u8], asked: &wire::Lines) -> Option<Lines> {
    if is_version_1(document) {
        let header = reports::Logs::parse(document).ok()?;
        let text = String::from_utf8_lossy(body).into_owned();
        // A log with no lines is one line end (C6 7.1).
        let list = if header.lines == 0 { "" } else { &text };
        return Some(Lines {
            list: list
                .lines()
                .map(|line| Line {
                    moment: None,
                    container: None,
                    text: line.to_owned(),
                })
                .collect(),
            more: header.truncated,
            next: None,
            counted: None,
            slots: Vec::new(),
            text,
        });
    }
    let header = v2::logs::Logs::parse(document).ok()?;
    let shown = lines::check(&header, body).ok()?;
    lines::answers(&header, &shown, asked).then(|| Lines {
        list: shown
            .iter()
            .map(|line| Line {
                moment: Some(line.moment),
                container: line.container.map(str::to_owned),
                text: line.text.to_owned(),
            })
            .collect(),
        more: header.next.is_some(),
        next: header.next,
        counted: header.counted,
        text: lines::readable(&shown),
        slots: header.slots,
    })
}

/// What a receipt is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum About {
    Approval,
    Bundle,
    Click,
    /// Root did it on the server.
    Local,
    /// The server did it at night.
    Itself,
}

/// A signature that a server looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Signature {
    pub key: Option<[u8; 32]>,
    pub person: Option<String>,
    pub result: String,
}

/// A receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub time: u64,
    /// The epoch of the server's records and its number there.
    pub at: (u32, u32),
    pub about: About,
    pub reference: Option<String>,
    /// What was done. A receipt of version 1 does not say.
    pub action: Option<v2::Action>,
    /// For a click, the person that Horizon named.
    pub by: Option<String>,
    pub result: String,
    pub code: String,
    pub policy_version: u32,
    pub app: Option<String>,
    pub generation: Option<u32>,
    pub signatures: Vec<Signature>,
    /// Its place among the receipts of the server, `1.18`: the epoch of its records and the number.
    pub place: String,
    /// What runs after it: name and version, and the start of the digest.
    pub images: Vec<(String, String)>,
    /// The container that did not start.
    pub container: Option<String>,
    /// Until when it can be rolled back.
    pub undo_until: Option<u64>,
}

/// Reads a receipt as the parse process stored it. `None` for one that does not read, which it checked.
pub(crate) fn receipt(document: &[u8]) -> Option<Receipt> {
    if is_version_1(document) {
        let receipt = reports::Receipt::parse(document).ok()?;
        return Some(Receipt {
            at: (receipt.epoch, receipt.rseq),
            place: format!("{}.{}", receipt.epoch, receipt.rseq),
            images: Vec::new(),
            container: None,
            undo_until: None,
            time: receipt.time,
            about: match receipt.kind {
                ReceiptKind::Intent => About::Approval,
                ReceiptKind::Bundle => About::Bundle,
                ReceiptKind::Local => About::Local,
            },
            reference: receipt.reference,
            action: None,
            by: None,
            result: receipt.result,
            code: receipt.code,
            policy_version: receipt.policy_version,
            app: receipt.app,
            generation: receipt.generation,
            signatures: receipt
                .signatures
                .into_iter()
                .map(|s| Signature {
                    key: s.key,
                    person: s.person,
                    result: s.result,
                })
                .collect(),
        });
    }
    let receipt = v2::receipt::Receipt::parse(document).ok()?;
    Some(Receipt {
        at: (receipt.epoch, receipt.rseq),
        place: format!("{}.{}", receipt.epoch, receipt.rseq),
        images: receipt
            .images
            .iter()
            .map(|image| {
                let tag = image.tag.as_ref().map(|tag| format!(":{tag}"));
                let start: String = hex(&image.digest).chars().take(12).collect();
                (
                    format!("{}{}", image.source, tag.unwrap_or_default()),
                    format!("sha256:{start}"),
                )
            })
            .collect(),
        container: receipt.container,
        undo_until: receipt.undo_until,
        time: receipt.time,
        about: match receipt.kind {
            v2::receipt::Kind::Intent => About::Approval,
            v2::receipt::Kind::Bundle => About::Bundle,
            v2::receipt::Kind::Click => About::Click,
            v2::receipt::Kind::Local => About::Local,
            v2::receipt::Kind::SelfDone => About::Itself,
        },
        reference: receipt.reference,
        action: receipt.action,
        by: receipt.by,
        result: receipt.result,
        code: receipt.code,
        policy_version: receipt.policy_version,
        app: match receipt.target {
            Target::App(app) => Some(app),
            Target::Docker(_) | Target::Server => None,
        },
        generation: receipt.generation,
        signatures: receipt
            .signatures
            .into_iter()
            .map(|s| Signature {
                key: s.key,
                person: s.person,
                result: s.result,
            })
            .collect(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Line, Lines, Target, logs, v2};

    #[test]
    fn lines_have_their_time_and_container() {
        let body = b"1798235102.365 db ready\n1798235103.000 web <b>GET</b> /\n";
        let mut header = v2::logs::Logs {
            node: "app-1".to_owned(),
            id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
            target: Target::App("shop".to_owned()),
            container: None,
            failed: false,
            time: 1_798_235_200,
            lines: 2,
            bytes: u32::try_from(body.len()).unwrap(),
            next: Some(v2::LogPlace {
                moment: (1_798_235_102, 365),
                count: 1,
            }),
            oldest: Some((1_798_000_000, 0)),
            counted: None,
            slots: Vec::new(),
            body: sw_sig::sha256(body).unwrap(),
        };
        let line = |moment, container: &str, text: &str| Line {
            moment: Some(moment),
            container: Some(container.to_owned()),
            text: text.to_owned(),
        };
        let expected = Lines {
            list: vec![
                line((1_798_235_102, 365), "db", "ready"),
                line((1_798_235_103, 0), "web", "<b>GET</b> /"),
            ],
            more: true,
            next: header.next,
            counted: None,
            slots: Vec::new(),
            text: "2026-12-25T21:45:02.365Z db ready\n2026-12-25T21:45:03.000Z web <b>GET</b> /\n"
                .to_owned(),
        };
        let all = super::wire::Lines::default();
        let document = header.to_bytes().unwrap();
        assert_eq!(logs(&document, body, &all), Some(expected));
        // Lines that are no answer to the question are not shown either.
        let other = super::wire::Lines {
            find: Some("GET".to_owned()),
            ..all.clone()
        };
        assert_eq!(logs(&document, body, &other), None);
        // Lines that the header is not about are not shown.
        header.container = Some("web".to_owned());
        assert_eq!(logs(&header.to_bytes().unwrap(), body, &all), None);
    }
}
