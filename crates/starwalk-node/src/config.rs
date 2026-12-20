//! Where the agent's files are (C10 7), and the times of C5 3 and 10.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// The agent's paths.
#[derive(Clone, Debug)]
pub struct Paths {
    /// The agent's own folder.
    pub agent_dir: PathBuf,
    /// Where Horizon is: `node.conf`.
    pub node_conf: PathBuf,
    /// The helper's socket for the agent.
    pub helper: PathBuf,
}

impl Paths {
    /// The paths of an installed node.
    #[must_use]
    pub fn system() -> Paths {
        Paths {
            agent_dir: PathBuf::from("/var/lib/starwalk-agent"),
            node_conf: PathBuf::from("/etc/starwalk-node/node.conf"),
            helper: PathBuf::from("/run/starwalk-node/priv.sock"),
        }
    }

    /// The layout of the helper's test folders, below `base`.
    #[must_use]
    pub fn under(base: &Path) -> Paths {
        Paths {
            agent_dir: base.join("agent"),
            node_conf: base.join("etc").join("node.conf"),
            helper: base.join("run").join("priv.sock"),
        }
    }
}

/// The times of a session. The defaults are those of C5 and C10. Tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// A report this often (C5 10).
    pub report_every: Duration,
    /// How often the helper is asked for receipts while an action runs.
    pub poll: Duration,
    /// TCP and TLS, together (C5 6).
    pub connect: Duration,
    /// `WELCOME` after `HELLO`.
    pub welcome: Duration,
    /// The body of a frame after its header (C5 4).
    pub body: Duration,
    /// The first wait after a lost connection, doubled up to [`Timing::longest`].
    pub first_wait: Duration,
    /// The longest wait.
    pub longest: Duration,
    /// A session this long brings the wait back to the first.
    pub settled: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            report_every: Duration::from_secs(30),
            poll: Duration::from_secs(3),
            connect: Duration::from_secs(10),
            welcome: Duration::from_secs(10),
            body: Duration::from_secs(30),
            first_wait: Duration::from_secs(1),
            longest: Duration::from_secs(300),
            settled: Duration::from_secs(60),
        }
    }
}
