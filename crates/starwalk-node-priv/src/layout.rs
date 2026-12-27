//! Where the helper's files are (C9 9, C10 6 and 7), and who owns them.

use std::path::PathBuf;

pub use sw_files::Owner;

/// The folders of a node. The production ones are [`Layout::system`].
#[derive(Clone, Debug)]
pub struct Layout {
    /// The helper's own folder, root only: state, journal, report key, `policy.last-good`.
    pub state_dir: PathBuf,
    /// The policy, the owner file and `node.conf`.
    pub etc_dir: PathBuf,
    /// The agent's folder, where enrolment leaves the first TLS key and the root.
    pub agent_dir: PathBuf,
    /// The two sockets.
    pub run_dir: PathBuf,
    /// The folder above a file up to which every folder must be root's (C3 4): `/`.
    pub trusted_root: PathBuf,
    /// Root: the owner that the helper's files must have.
    pub root: Owner,
    /// `swn-agent`: the owner of the agent's folder.
    pub agent: Owner,
}

impl Layout {
    /// The folders of an installed node.
    #[must_use]
    pub fn system(agent: Owner) -> Layout {
        Layout {
            state_dir: PathBuf::from("/var/lib/starwalk-node"),
            etc_dir: PathBuf::from("/etc/starwalk-node"),
            agent_dir: PathBuf::from("/var/lib/starwalk-agent"),
            run_dir: PathBuf::from("/run/starwalk-node"),
            trusted_root: PathBuf::from("/"),
            root: Owner { uid: 0, gid: 0 },
            agent,
        }
    }

    /// Every folder below `base`, owned by `me`: for tests.
    #[must_use]
    pub fn under(base: &std::path::Path, me: Owner) -> Layout {
        Layout {
            state_dir: base.join("state"),
            etc_dir: base.join("etc"),
            agent_dir: base.join("agent"),
            run_dir: base.join("run"),
            trusted_root: base.to_path_buf(),
            root: me,
            agent: me,
        }
    }

    pub(crate) fn state_file(&self) -> PathBuf {
        self.state_dir.join("state")
    }

    /// The state as 0.1.0 left it, kept beside the new one (C9 10.5).
    pub(crate) fn state_of_0_1_0(&self) -> PathBuf {
        self.state_dir.join("state.0.1.0")
    }

    /// The folder with one file for each app (C10 6).
    pub(crate) fn apps(&self) -> PathBuf {
        self.state_dir.join("apps")
    }

    pub(crate) fn app(&self, name: &str) -> PathBuf {
        self.apps().join(name)
    }

    /// The folder with the approvals that apps and copies need, by their digest.
    pub(crate) fn approvals(&self) -> PathBuf {
        self.state_dir.join("approvals")
    }

    /// The folder with what this server saw of each source, by the digest of the source.
    pub(crate) fn versions(&self) -> PathBuf {
        self.state_dir.join("versions")
    }

    pub(crate) fn journal(&self) -> PathBuf {
        self.state_dir.join("journal")
    }

    pub(crate) fn report_key(&self) -> PathBuf {
        self.state_dir.join("report-key")
    }

    pub(crate) fn report_key_new(&self) -> PathBuf {
        self.state_dir.join("report-key.new")
    }

    pub(crate) fn lock(&self) -> PathBuf {
        self.state_dir.join("state.lock")
    }

    pub(crate) fn tmp(&self) -> PathBuf {
        self.state_dir.join("tmp")
    }

    pub(crate) fn last_good(&self) -> PathBuf {
        self.state_dir.join("policy.last-good")
    }

    pub(crate) fn previous_policy(&self) -> PathBuf {
        self.state_dir.join("policy.prev")
    }

    pub(crate) fn policy(&self) -> PathBuf {
        self.etc_dir.join("policy")
    }

    pub(crate) fn owner_file(&self) -> PathBuf {
        self.etc_dir.join("owner")
    }

    pub(crate) fn node_conf(&self) -> PathBuf {
        self.etc_dir.join("node.conf")
    }
}
