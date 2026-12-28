//! The files the helper writes for an app (C9 9): its unit from a root owned template, and the
//! container tools' settings, which an app user's own files cannot override.

use std::fmt::Write as _;

use sw_docs::v2::policy::Mirror;
use sw_text::Image;

use crate::home::OPEN;

/// The template of an app's unit, installed as `templates/app.service`.
pub const APP_TEMPLATE: &str = include_str!("../../../packaging/node/templates/app.service");

/// The template of the first check, installed as `templates/app-canary.service`.
pub const CANARY_TEMPLATE: &str =
    include_str!("../../../packaging/node/templates/app-canary.service");

/// `registries.conf`: no name is looked up anywhere by itself, and the images of a registry with a mirror come from the
/// mirror and from nowhere else (C3 3.1). Both are values without a quote and without a backslash.
#[must_use]
pub fn registries_conf(mirrors: &[Mirror]) -> String {
    let mut text = "unqualified-search-registries = []\n".to_owned();
    for Mirror { registry, from } in mirrors {
        let _ = write!(
            text,
            "\n[[registry]]\nprefix = \"{registry}\"\nlocation = \"{from}\"\n"
        );
    }
    text
}

/// `containers.conf`, so that a user's own file is not read. A network of an app does not lead to what listens on the
/// server's `127.0.0.1` (C9 9.2). Podman 4 reads the second part, Podman 5 the third, and each leaves the other alone.
pub const CONTAINERS_CONF: &str = "[containers]\n\n\
    [engine]\nnetwork_cmd_options = [\"allow_host_loopback=false\"]\n\n\
    [network]\npasta_options = [\"--no-map-gw\"]\n";

/// The network option that keeps the node's loopback closed to a container (C9 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// Podman 5 and later.
    Pasta,
    /// Podman 4.
    Slirp4netns,
}

impl Network {
    /// The network of a Podman version.
    #[must_use]
    pub fn of(major: u32) -> Network {
        if major >= 5 {
            Network::Pasta
        } else {
            Network::Slirp4netns
        }
    }

    fn option(self) -> &'static str {
        match self {
            Network::Pasta => "pasta:--no-map-gw",
            Network::Slirp4netns => "slirp4netns:allow_host_loopback=false",
        }
    }
}

/// What a template takes. Each comes from a typed field of the intent, the policy or the state.
#[derive(Clone, Copy, Debug)]
pub struct Values<'a> {
    /// The app's name.
    pub app: &'a str,
    /// The app's user.
    pub user: &'a str,
    /// The image, by digest.
    pub image: &'a Image,
    /// The port on `127.0.0.1` of the node.
    pub port: u16,
    /// The port the app listens on in its container.
    pub container_port: u16,
    /// The memory limit in MiB.
    pub memory_mb: u32,
    /// The CPU limit in thousandths of a CPU.
    pub cpu_millis: Option<u32>,
    /// The network.
    pub network: Network,
}

/// Fills a template.
///
/// # Errors
/// A value holds a character that no unit line may take, or a brace is left over.
pub fn render(template: &str, values: &Values<'_>) -> Result<String, &'static str> {
    let image = values.image.to_string();
    // Every value is from a typed field already. This is the second fence: no space, quote,
    // `%` or line end reaches a unit.
    let plain = |text: &str| {
        !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~:/@".contains(c))
    };
    if !(plain(values.app) && plain(values.user) && plain(&image)) {
        return Err("a value that no unit line may hold");
    }
    let cpus = values.cpu_millis.map_or_else(String::new, |millis| {
        format!(" --cpus={}.{:03}", millis / 1000, millis % 1000)
    });
    let filled = [
        ("{app}", values.app.to_owned()),
        ("{user}", values.user.to_owned()),
        ("{image}", image),
        ("{port}", values.port.to_string()),
        ("{container_port}", values.container_port.to_string()),
        ("{memory}", values.memory_mb.to_string()),
        ("{cpus}", cpus),
        ("{network}", values.network.option().to_owned()),
    ]
    .iter()
    .fold(template.to_owned(), |text, (word, value)| {
        text.replace(word, value)
    });
    // The comment of a template names no word in braces, so none may be left anywhere.
    if filled.contains('{') || filled.contains('}') {
        return Err("a word of the template was not filled");
    }
    Ok(filled)
}

/// The ports of the server that a unit of either form publishes on `127.0.0.1`.
#[must_use]
pub fn ports_of(unit: &str) -> Vec<u16> {
    unit.split("127.0.0.1:")
        .skip(1)
        .filter_map(|rest| rest.split_once(':')?.0.parse().ok())
        .collect()
}

/// The port that a unit opens in the home network, and the user whose unit it is (C9 9.4). No text of an approval
/// begins a line of a unit.
#[must_use]
pub fn opens(unit: &str) -> Option<(u16, &str)> {
    let start = |line| str::strip_prefix(line, "ExecStart=")?.strip_prefix(OPEN);
    let port = unit.lines().find_map(start)?;
    let port = port.split_ascii_whitespace().next()?.parse().ok()?;
    let user = |line| str::strip_prefix(line, "ConditionUser=");
    Some((port, unit.lines().find_map(user)?))
}

/// Whether a unit on disk is one of this user's: it pins itself to the user.
#[must_use]
pub fn belongs_to(unit: &str, user: &str) -> bool {
    let condition = format!("ConditionUser={user}");
    unit.lines().any(|line| line == condition)
}

/// The image a unit runs: the last word of its `ExecStart` line.
#[must_use]
pub fn image_of(unit: &str) -> Option<Image> {
    let line = unit.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let word = line.split_ascii_whitespace().next_back()?;
    match sw_text::Scalar::Image.parse(word) {
        Ok(sw_text::Value::Image(image)) => Some(image),
        _ => None,
    }
}

/// The port inside the container that a unit of 0.1.0 publishes on `127.0.0.1`.
#[must_use]
pub fn container_port_of(unit: &str) -> Option<u16> {
    let line = unit.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let mut words = line.split_ascii_whitespace();
    words.find(|word| *word == "--publish")?;
    let (_, inner) = words.next()?.strip_prefix("127.0.0.1:")?.split_once(':')?;
    inner.parse().ok().filter(|port| *port != 0)
}

/// The limits of one container: its memory in MiB, and its CPU in thousandths when it has one.
pub type Limits = (u32, Option<u32>);

/// The limits a unit runs its container with, from its `--memory` and `--cpus` words.
#[must_use]
pub fn limits_of(unit: &str) -> Option<Limits> {
    let line = unit.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let value = |flag: &str| {
        line.split_ascii_whitespace()
            .find_map(|word| word.strip_prefix(flag))
    };
    let memory = value("--memory=")?.strip_suffix('m')?.parse().ok()?;
    // Written by `render` as whole CPUs, a point and three digits.
    let cpus = value("--cpus=").and_then(|text| {
        let (whole, thousandths) = text.split_once('.')?;
        let whole: u32 = whole.parse().ok()?;
        whole
            .checked_mul(1000)?
            .checked_add(thousandths.parse().ok()?)
    });
    Some((memory, cpus))
}

/// `containers-policy.json`: images are pulled from the registries of the node's policy and from
/// nowhere else. A registry is a `registry` value, so it holds no quote and no backslash.
#[must_use]
pub fn containers_policy(registries: &[String]) -> String {
    let listed: Vec<String> = registries
        .iter()
        .map(|registry| format!("\"{registry}\":[{{\"type\":\"insecureAcceptAnything\"}}]"))
        .collect();
    format!(
        "{{\"default\":[{{\"type\":\"reject\"}}],\"transports\":{{\"docker\":{{{}}}}}}}\n",
        listed.join(",")
    )
}
