//! A new Horizon host in a temporary folder, with the real issuer on the setup socket and a machine that is made up.
#![allow(clippy::unwrap_used)]

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use starwalk_horizon_issuer as issuer;
use starwalk_horizon_setup::host::{Firewall, Probes};
use starwalk_horizon_setup::{Handle, Options, start};
use sw_horizon::Layout;

/// A machine that answers as the test says.
#[derive(Default)]
pub(crate) struct Machine {
    pub(crate) units: Mutex<HashSet<String>>,
    pub(crate) lacks: Mutex<Vec<String>>,
    pub(crate) busy: Mutex<Vec<u16>>,
}

impl Machine {
    /// What `swh golive` does: the request is taken and the units are up.
    pub(crate) fn go_live(&self, layout: &Layout) {
        std::fs::remove_file(layout.bootstrap().join("golive")).unwrap();
        for unit in [
            "starwalk-horizon-web.service",
            "starwalk-horizon-agent.service",
            "starwalk-horizon-parse.path",
        ] {
            self.units.lock().unwrap().insert(unit.to_owned());
        }
    }
}

impl Probes for Machine {
    fn clock_synced(&self) -> bool {
        true
    }
    fn free_bytes(&self, _path: &Path) -> Option<u64> {
        Some(41 << 30)
    }
    fn port_free(&self, port: u16) -> bool {
        !self.busy.lock().unwrap().contains(&port)
    }
    fn node_lacks(&self) -> Vec<String> {
        self.lacks.lock().unwrap().clone()
    }
    fn install_command(&self) -> &'static str {
        "sudo apt install podman uidmap dbus-user-session passt"
    }
    fn firewall(&self) -> Option<Firewall> {
        Some(Firewall::Ufw)
    }
    fn address(&self) -> Option<String> {
        Some("10.0.0.5".to_owned())
    }
    fn active(&self, unit: &str) -> bool {
        self.units.lock().unwrap().contains(unit)
    }
}

fn quiet(_: &str) {}

/// A new Horizon host: its folders and an issuer that answers setup.
pub(crate) struct Host {
    base: PathBuf,
    pub(crate) layout: Layout,
    issuer: Option<issuer::Handle>,
    pub(crate) machine: Arc<Machine>,
}

impl Host {
    pub(crate) fn new(name: &str) -> Host {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "swh-s{}-{}-{name}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout::under(&base);
        for folder in [
            "issuer",
            "public",
            "issued/web",
            "issued/agent",
            "bootstrap",
            "setup",
        ] {
            std::fs::create_dir_all(layout.state.join(folder)).unwrap();
        }
        std::fs::create_dir_all(&layout.run).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let inner = issuer::Issuer::start(issuer::StartOptions {
            layout: issuer::Layout::under(&layout.state),
            credentials: None,
            clock: Arc::new(issuer::ManualClock::new(i64::try_from(now).unwrap() - 5)),
            words: Arc::new(issuer::Words::parse(issuer::words::EMBEDDED).unwrap()),
            log: quiet,
        })
        .unwrap();
        let me = std::fs::metadata(&base).unwrap().uid();
        let users = issuer::Users {
            root: me.wrapping_add(1),
            web: me.wrapping_add(2),
            agent: me.wrapping_add(3),
            setup: me,
        };
        let socket = UnixListener::bind(layout.issuer_setup_socket()).unwrap();
        let served = issuer::serve(
            Arc::new(inner),
            users,
            Arc::new(issuer::FixedPeer::new(me)),
            vec![(issuer::Door::Setup, socket)],
            issuer::Timing::default(),
            quiet,
        )
        .unwrap();
        Host {
            base,
            layout,
            issuer: Some(served),
            machine: Arc::new(Machine::default()),
        }
    }

    /// The program on a port of the loopback, 0 for any that is free, and its code.
    pub(crate) fn setup(&self, port: u16) -> (Handle, String) {
        let handle = start(Options {
            layout: self.layout.clone(),
            address: (Ipv4Addr::LOCALHOST, port).into(),
            probes: self.machine.clone(),
            log: quiet,
        })
        .unwrap();
        let code = std::fs::read_to_string(self.layout.setup().join("code")).unwrap();
        (handle, code.trim().to_owned())
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(issuer) = self.issuer.take() {
            issuer.stop();
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}
