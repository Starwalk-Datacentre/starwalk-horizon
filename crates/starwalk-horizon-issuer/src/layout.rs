//! Where the issuer's files are (contracts C9 6 and C10 8).

use std::path::{Path, PathBuf};

/// The two listeners that the issuer makes a certificate for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listener {
    /// The people listener of the web process, under the access CA.
    People,
    /// The agent listener, under the agent CA.
    Agent,
}

/// The folders and files of the issuer. A test makes them under a folder of its own.
#[derive(Clone, Debug)]
pub struct Layout {
    /// `/var/lib/starwalk/issuer/`: the issuer's own state. `swh-issuer`, 0700.
    pub issuer: PathBuf,
    /// `/var/lib/starwalk/public/`: the two CA roots and the denylist. 0755, files 0644.
    pub public: PathBuf,
    /// `/var/lib/starwalk/issued/web/`: the people listener's key and certificate. Group `swh-web`, 0750.
    pub web: PathBuf,
    /// `/var/lib/starwalk/issued/agent/`: the agent listener's. Group `swh-agent`, 0750.
    pub agent: PathBuf,
    /// `/var/lib/starwalk/setup.done`: an empty file that root makes when setup has finished.
    pub setup_done: PathBuf,
}

impl Layout {
    /// The places on a host.
    #[must_use]
    pub fn system() -> Layout {
        Layout::under(Path::new("/var/lib/starwalk"))
    }

    /// The same places below another folder.
    #[must_use]
    pub fn under(base: &Path) -> Layout {
        Layout {
            issuer: base.join("issuer"),
            public: base.join("public"),
            web: base.join("issued/web"),
            agent: base.join("issued/agent"),
            setup_done: base.join("setup.done"),
        }
    }

    /// `issuer/state`.
    #[must_use]
    pub fn state(&self) -> PathBuf {
        self.issuer.join("state")
    }

    /// `issuer/nodes/`.
    #[must_use]
    pub fn nodes(&self) -> PathBuf {
        self.issuer.join("nodes")
    }

    /// `issuer/nodes/<node>`. The name is a `name` of C1, so it holds no slash and no dot.
    #[must_use]
    pub fn node(&self, node: &str) -> PathBuf {
        self.nodes().join(node)
    }

    /// `public/access-ca.pem`.
    #[must_use]
    pub fn access_ca(&self) -> PathBuf {
        self.public.join("access-ca.pem")
    }

    /// `public/agent-ca.pem`.
    #[must_use]
    pub fn agent_ca(&self) -> PathBuf {
        self.public.join("agent-ca.pem")
    }

    /// `public/denylist`.
    #[must_use]
    pub fn denylist(&self) -> PathBuf {
        self.public.join("denylist")
    }

    /// `issued/web/identity.pem` or `issued/agent/identity.pem`.
    #[must_use]
    pub fn identity(&self, listener: Listener) -> PathBuf {
        match listener {
            Listener::People => self.web.join("identity.pem"),
            Listener::Agent => self.agent.join("identity.pem"),
        }
    }
}
