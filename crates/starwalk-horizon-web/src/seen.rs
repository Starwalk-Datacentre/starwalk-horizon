//! What a server reported, as the pages show it. A server with 0.1.0 sends version 1 of the report, and an updated
//! one sends version 2 (contract C6 6). Horizon reads both, so that no server goes missing while they are updated
//! one after another. The same holds for receipts.
//!
//! These are the values that both versions have. What only version 2 has comes with the pages that show it.

use sw_docs::v2::click::Target;
use sw_docs::{ReceiptKind, reports, v2};
use sw_text::Image;

/// An app in a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct App {
    pub name: String,
    pub environment: String,
    pub generation: u32,
    /// Its first container's image. `None` when it has no container.
    pub image: Option<Image>,
    pub state: String,
    pub since: u64,
    /// Of all its containers together.
    pub restarts: u32,
    /// Its first port on the server.
    pub port: Option<u16>,
}

/// The newest report of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    /// The server still has 0.1.0. Horizon sends it no work until it is updated (C5 3).
    pub outdated: bool,
    pub time: u64,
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
    pub apps: Vec<App>,
}

/// The fields that have the same name and the same meaning in both versions.
macro_rules! common {
    ($report:ident, $outdated:expr, $apps:expr) => {
        Report {
            outdated: $outdated,
            time: $report.time,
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
            apps: $apps,
        }
    };
}

fn app_1(app: reports::ReportApp) -> App {
    App {
        name: app.name,
        environment: app.environment,
        generation: app.generation,
        image: Some(app.image),
        state: app.state,
        since: app.since,
        restarts: app.restarts,
        port: app.port,
    }
}

fn app_2(app: v2::report::App) -> App {
    App {
        restarts: app
            .containers
            .iter()
            .fold(0, |sum, c| sum.saturating_add(c.restarts)),
        image: app.containers.into_iter().next().map(|c| Image {
            registry: c.source.registry,
            path: c.source.path,
            digest: c.digest,
        }),
        port: app.ports.first().map(|port| port.host),
        name: app.name,
        environment: app.environment,
        generation: app.generation,
        state: app.state.as_str().to_owned(),
        since: app.since,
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
        Some(common!(report, true, apps))
    } else {
        let report = v2::report::Report::parse(document).ok()?;
        let apps = report.apps.into_iter().map(app_2).collect();
        Some(common!(report, false, apps))
    }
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
}

/// Reads a receipt as the parse process stored it. `None` for one that does not read, which it checked.
pub(crate) fn receipt(document: &[u8]) -> Option<Receipt> {
    if is_version_1(document) {
        let receipt = reports::Receipt::parse(document).ok()?;
        return Some(Receipt {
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
