//! No limit for one app, one for all (contract C9 9.3): the slice that all apps share, and what root sets for the
//! manager of each app's user. The app's user owns its containers and can raise their limits, but not these.

use std::fmt::Write as _;

use sw_docs::v2::approval::{Container, Deploy};
use sw_docs::v2::policy::Policy;

/// The slice of all apps.
pub const SLICE: &str = "starwalk-apps.slice";

/// What stays free for the server, at least, and on a machine that also runs Horizon.
const FREE_MB: u32 = 256;
const FREE_BESIDE_HORIZON_MB: u32 = 512;

/// The memory that Podman needs beside each container.
const BESIDE_MB: u64 = 64;

/// The unit of the slice: the server's memory, but for a tenth, and at least what the server itself needs.
#[must_use]
pub fn slice(memory_mb: u32, horizon: bool) -> String {
    let least = if horizon {
        FREE_BESIDE_HORIZON_MB
    } else {
        FREE_MB
    };
    let free = (memory_mb / 10).max(least);
    // A server this small runs no app well. Half of it is still better than an app that can never start.
    let apps = memory_mb.saturating_sub(free).max(memory_mb / 2);
    format!(
        "# Written by the StarWalk helper (contract C9 9.3). It writes it again when the server's memory changes.\n\
         [Unit]\nDescription=All apps of StarWalk on this server\n\n[Slice]\nMemoryMax={apps}M\n"
    )
}

/// The limit of a whole app, when it has one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bound {
    /// Its memory, with what Podman needs.
    pub memory_mb: Option<u64>,
    /// Thousandths of a processor.
    pub cpu_millis: Option<u64>,
}

/// The limit of an app: the lower one of the approval and the rules, or else the sum of its containers when each has
/// one. `twice` is for the time when a new version starts beside the old one (C2 3.1).
#[must_use]
pub fn of(policy: &Policy, deploy: &Deploy, twice: bool) -> Bound {
    let times = if twice { 2 } else { 1 };
    let sum = |limit: fn(&Container) -> Option<u32>| {
        let mut limits = deploy.containers.iter().map(limit);
        limits.try_fold(0u64, |sum, one| Some(sum + u64::from(one?)))
    };
    let whole = |approval: Option<u32>, rules: Option<u32>| {
        approval.into_iter().chain(rules).min().map(u64::from)
    };
    let count = u64::try_from(deploy.containers.len()).unwrap_or(u64::MAX);
    let memory =
        whole(deploy.memory_mb, policy.memory_mb_per_app).or_else(|| sum(|one| one.memory_mb));
    let cpu =
        whole(deploy.cpu_millis, policy.cpu_millis_per_app).or_else(|| sum(|one| one.cpu_millis));
    Bound {
        memory_mb: memory.map(|mb| (mb + BESIDE_MB.saturating_mul(count)).saturating_mul(times)),
        cpu_millis: cpu.map(|millis| millis.saturating_mul(times)),
    }
}

/// Where the settings of a user's manager are, in the folder of the system's units.
#[must_use]
pub fn manager_file(uid: u32) -> String {
    format!("user@{uid}.service.d/starwalk.conf")
}

/// The limits of [`manager`] as properties, for a manager that runs. Each is there, so that one that is gone goes.
#[must_use]
pub fn now(bound: Bound) -> [String; 3] {
    let (memory, swap) = bound.memory_mb.map_or_else(
        || ("infinity".to_owned(), "infinity"),
        |mb| (format!("{mb}M"), "0"),
    );
    let cpu = bound.cpu_millis.map(percent).unwrap_or_default();
    [
        format!("MemoryMax={memory}"),
        format!("MemorySwapMax={swap}"),
        format!("CPUQuota={cpu}"),
    ]
}

/// Thousandths of a processor in the words of systemd.
fn percent(millis: u64) -> String {
    format!("{}%", millis.div_ceil(10).max(1))
}

/// What root sets for the manager of an app's user. It starts after the filter (9.4) and not without it.
#[must_use]
pub fn manager(bound: Bound) -> String {
    let mut text = format!(
        "# Written by the StarWalk helper for the user of an app (contract C9 9.3).\n\
         [Unit]\nRequires=starwalk-node-filter.service\nAfter=starwalk-node-filter.service\n\n\
         [Service]\nSlice={SLICE}\nDelegate=cpu memory pids\nLimitNOFILE=1048576\n\
         LimitMEMLOCK=infinity\nLimitNPROC=infinity\nTasksMax=16384\n"
    );
    if let Some(mb) = bound.memory_mb {
        let _ = write!(text, "MemoryMax={mb}M\nMemorySwapMax=0\n");
    }
    if let Some(millis) = bound.cpu_millis {
        let _ = writeln!(text, "CPUQuota={}", percent(millis));
    }
    text
}
