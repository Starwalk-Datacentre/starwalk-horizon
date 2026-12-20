//! Where Horizon's files are on a host (contract C9 6).

use std::path::{Path, PathBuf};

/// The folders of one Horizon. A test makes them under a folder of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// `/var/lib/starwalk`.
    pub state: PathBuf,
    /// `/run/starwalk`, where the sockets are.
    pub run: PathBuf,
    /// `/etc/starwalk/horizon.conf`.
    pub config: PathBuf,
}

impl Layout {
    /// The places on a host.
    #[must_use]
    pub fn system() -> Layout {
        Layout {
            state: PathBuf::from("/var/lib/starwalk"),
            run: PathBuf::from("/run/starwalk"),
            config: PathBuf::from("/etc/starwalk/horizon.conf"),
        }
    }

    /// The same places below another folder: `lib/`, `run/` and `horizon.conf`.
    #[must_use]
    pub fn under(base: &Path) -> Layout {
        Layout {
            state: base.join("lib"),
            run: base.join("run"),
            config: base.join("horizon.conf"),
        }
    }

    /// `public/access-ca.pem`, the root that signs people.
    #[must_use]
    pub fn access_ca(&self) -> PathBuf {
        self.state.join("public/access-ca.pem")
    }

    /// `public/agent-ca.pem`, the root that signs nodes.
    #[must_use]
    pub fn agent_ca(&self) -> PathBuf {
        self.state.join("public/agent-ca.pem")
    }

    /// `public/denylist`.
    #[must_use]
    pub fn denylist(&self) -> PathBuf {
        self.state.join("public/denylist")
    }

    /// `issued/web/identity.pem`, the key and certificate of the people listener.
    #[must_use]
    pub fn web_identity(&self) -> PathBuf {
        self.state.join("issued/web/identity.pem")
    }

    /// `issued/agent/identity.pem`, the key and certificate of the agent listener.
    #[must_use]
    pub fn agent_identity(&self) -> PathBuf {
        self.state.join("issued/agent/identity.pem")
    }

    /// `agent/`, the node registry that the web process writes (C10 9.4).
    #[must_use]
    pub fn registry(&self) -> PathBuf {
        self.state.join("agent")
    }

    /// `listener/`, the position held for each node, for `STORED` (C10 9.3).
    #[must_use]
    pub fn positions(&self) -> PathBuf {
        self.state.join("listener")
    }

    /// `inbox/`, verified frames from nodes, waiting for the parse process (C10 9.1).
    #[must_use]
    pub fn inbox(&self) -> PathBuf {
        self.state.join("inbox")
    }

    /// `outbox/`, work and reads for nodes, one folder for each (C10 9.2).
    #[must_use]
    pub fn outbox(&self) -> PathBuf {
        self.state.join("outbox")
    }

    /// `view/view.db`, what the pages show about nodes. The parse process writes it.
    #[must_use]
    pub fn view_db(&self) -> PathBuf {
        self.state.join("view/view.db")
    }

    /// `web/app.db`, people and their certificates. Only the web process reads or writes it.
    #[must_use]
    pub fn app_db(&self) -> PathBuf {
        self.state.join("web/app.db")
    }

    /// `bootstrap/`, the hand over files of setup, until it finishes (C9 8).
    #[must_use]
    pub fn bootstrap(&self) -> PathBuf {
        self.state.join("bootstrap")
    }

    /// `setup/`, the setup program's own folder: its code and its finish.
    #[must_use]
    pub fn setup(&self) -> PathBuf {
        self.state.join("setup")
    }

    /// `setup.done`, there once setup has finished.
    #[must_use]
    pub fn setup_done(&self) -> PathBuf {
        self.state.join("setup.done")
    }

    /// `issuer-setup.sock`, the setup program's socket to the issuer, there only while setup runs.
    #[must_use]
    pub fn issuer_setup_socket(&self) -> PathBuf {
        self.run.join("issuer-setup.sock")
    }

    /// `issuer-root.sock`, root's socket to the issuer.
    #[must_use]
    pub fn issuer_root_socket(&self) -> PathBuf {
        self.run.join("issuer-root.sock")
    }

    /// `issuer.sock`, the socket of the issuer's clients.
    #[must_use]
    pub fn issuer_socket(&self) -> PathBuf {
        self.run.join("issuer.sock")
    }
}
