//! The wizard end to end over its loopback port, with the real issuer on the setup socket and a machine that
//! the test answers for: C9 `setup_code`, the setup program's half of `setup_golive`, `setup_back` and
//! `setup_finish`.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use starwalk_horizon_issuer as issuer;
use starwalk_horizon_setup::host::{Firewall, Probes};
use starwalk_horizon_setup::{Handle, Options, Outcome, start};
use sw_docs::config::Mode;
use sw_docs::{Config, Person};
use sw_horizon::Layout;

const PASSWORD: &str = "tulip-orbit-quartz-lamp";

/// A machine that answers as the test says.
#[derive(Default)]
struct Machine {
    units: Mutex<HashSet<String>>,
    lacks: Mutex<Vec<String>>,
    busy: Mutex<Vec<u16>>,
}

impl Machine {
    /// What `swh golive` does: the request is taken and the units are up.
    fn go_live(&self, layout: &Layout) {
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
struct Host {
    base: PathBuf,
    layout: Layout,
    issuer: Option<issuer::Handle>,
    machine: Arc<Machine>,
}

impl Host {
    fn new(name: &str) -> Host {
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

    fn setup(&self) -> (Handle, String) {
        let handle = start(Options {
            layout: self.layout.clone(),
            address: "127.0.0.1:0".parse().unwrap(),
            probes: self.machine.clone(),
            log: quiet,
        })
        .unwrap();
        let code = std::fs::read_to_string(self.layout.setup().join("code")).unwrap();
        (handle, code.trim().to_owned())
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.layout.bootstrap().join(name)).unwrap()
    }

    fn first_person(&self) -> Person {
        Person::parse(&self.read("first-person")).unwrap()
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

struct Answer {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Answer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn location(&self) -> &str {
        self.head
            .lines()
            .find_map(|l| l.strip_prefix("location: "))
            .unwrap_or_else(|| panic!("no location: {}", self.head))
    }
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn ask_as(address: SocketAddr, host: &str, method: &str, path: &str, body: Option<&str>) -> Answer {
    let mut socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    match body {
        Some(body) => request.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )),
        None => request.push_str("\r\n"),
    }
    socket.write_all(request.as_bytes()).unwrap();
    let mut got = Vec::new();
    socket.read_to_end(&mut got).unwrap();
    let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&got[..at]).into_owned();
    Answer {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        head,
        body: got[at + 4..].to_vec(),
    }
}

/// One browser on the tunnel, under its session's path.
struct Wizard {
    address: SocketAddr,
    base: String,
}

impl Wizard {
    fn open(handle: &Handle, code: &str) -> Wizard {
        let opened = ask_as(
            handle.address(),
            "localhost:7443",
            "GET",
            &format!("/setup?code={code}"),
            None,
        );
        assert_eq!(opened.status, 303, "{}", opened.text());
        let base = opened.location().strip_suffix("/1").unwrap().to_owned();
        Wizard {
            address: handle.address(),
            base,
        }
    }

    fn get(&self, step: &str) -> Answer {
        ask_as(
            self.address,
            "localhost:7443",
            "GET",
            &format!("{}/{step}", self.base),
            None,
        )
    }

    fn post(&self, step: &str, fields: &[(&str, &str)]) -> Answer {
        let body = fields
            .iter()
            .map(|(name, value)| format!("{name}={}", encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        ask_as(
            self.address,
            "localhost:7443",
            "POST",
            &format!("{}/{step}", self.base),
            Some(&body),
        )
    }

    /// Goes on to step `next`.
    fn onward(&self, answer: &Answer, next: &str) {
        assert_eq!(answer.status, 303, "{}", answer.text());
        assert_eq!(answer.location(), format!("{}/{next}", self.base));
    }

    /// Steps 1 to 4, as a person would fill them in.
    fn fill(&self) {
        self.onward(&self.post("1", &[("org", "example-org")]), "2");
        self.onward(
            &self.post(
                "2",
                &[
                    ("name", "admin-ops"),
                    ("password", PASSWORD),
                    ("confirm", PASSWORD),
                ],
            ),
            "3",
        );
        self.onward(
            &self.post(
                "3",
                &[
                    ("address", "10.0.0.5"),
                    ("people_port", "8443"),
                    ("agent_port", "9443"),
                    ("do", "continue"),
                ],
            ),
            "4",
        );
        self.onward(
            &self.post(
                "4",
                &[("mode", "single"), ("node", "this-machine"), ("key", "")],
            ),
            "5",
        );
    }
}

fn ended_within(handle: Handle, within: Duration) -> Outcome {
    let started = Instant::now();
    while !handle.ended() {
        assert!(started.elapsed() < within, "still running");
        std::thread::sleep(Duration::from_millis(20));
    }
    handle.wait()
}

#[test]
fn setup_code() {
    let host = Host::new("code");
    let (handle, code) = host.setup();
    let at = handle.address();
    assert_eq!(code.len(), 8);
    let page = ask_as(at, "localhost:7443", "GET", "/setup", None);
    assert_eq!(page.status, 200);
    assert!(page.text().contains("Setup code"));
    // Another name that resolves to the loopback gets nothing.
    let other = ask_as(
        at,
        "setup.example.com:7443",
        "GET",
        &format!("/setup?code={code}"),
        None,
    );
    assert_eq!(other.status, 421);

    let wrong = ask_as(at, "127.0.0.1:7443", "GET", "/setup?code=00000000", None);
    assert_eq!(wrong.status, 403);
    assert!(wrong.text().contains("4 tries left"), "{}", wrong.text());

    let wizard = Wizard::open(&handle, &code.to_lowercase());
    assert!(wizard.get("1").text().contains("Name your organisation"));
    // The code opens one session, and a step opens when the ones before are done.
    let again = ask_as(
        at,
        "localhost:7443",
        "GET",
        &format!("/setup?code={code}"),
        None,
    );
    assert_eq!(again.status, 403);
    assert!(again.text().contains("used already"));
    wizard.onward(&wizard.get("4"), "1");
    let stranger = ask_as(
        at,
        "localhost:7443",
        "GET",
        &format!("/setup/{}/1", "0".repeat(32)),
        None,
    );
    assert_eq!(stranger.status, 404);

    // The fifth wrong code stops the program, which finishes nothing.
    for left in [3, 2, 1] {
        let wrong = ask_as(at, "localhost:7443", "GET", "/setup?code=00000000", None);
        assert!(wrong.text().contains(&format!("{left} tries left")));
    }
    let fifth = ask_as(at, "localhost:7443", "GET", "/setup?code=00000000", None);
    assert!(fifth.text().contains("Setup stopped"));
    assert_eq!(
        ended_within(handle, Duration::from_secs(5)),
        Outcome::Refused
    );
    assert!(!host.layout.setup().join("finish").exists());

    // Started again: a new code, and the old session's pages are gone.
    let (handle, next) = host.setup();
    assert_ne!(next, code);
    let old = Wizard {
        address: handle.address(),
        base: wizard.base.clone(),
    };
    assert_eq!(old.get("1").status, 404);
    assert_eq!(handle.stop(), Outcome::Stopped);
}

#[test]
fn setup_golive() {
    let host = Host::new("golive");
    let (handle, code) = host.setup();
    let wizard = Wizard::open(&handle, &code);
    wizard.onward(&wizard.post("1", &[("org", "  example-org ")]), "2");
    let mismatch = wizard.post(
        "2",
        &[
            ("name", "admin-ops"),
            ("password", PASSWORD),
            ("confirm", "tulip-orbit-quartz-lump"),
        ],
    );
    assert_eq!(mismatch.status, 422);
    assert!(mismatch.text().contains("not the same"));
    let short = wizard.post(
        "2",
        &[
            ("name", "admin-ops"),
            ("password", "nine char"),
            ("confirm", "nine char"),
        ],
    );
    assert!(short.text().contains("This one has 9"), "{}", short.text());
    wizard.onward(
        &wizard.post(
            "2",
            &[
                ("name", "admin-ops"),
                ("password", PASSWORD),
                ("confirm", PASSWORD),
            ],
        ),
        "3",
    );

    let reach = wizard.get("3").text();
    assert!(reach.contains("value=\"10.0.0.5\""), "{reach}");
    assert!(reach.contains("sudo ufw allow 8443/tcp"));
    host.machine.busy.lock().unwrap().push(8443);
    let busy = wizard.post(
        "3",
        &[
            ("address", "10.0.0.5"),
            ("people_port", "8443"),
            ("agent_port", "9443"),
            ("do", "continue"),
        ],
    );
    assert_eq!(busy.status, 422);
    assert!(busy.text().contains("Another program uses this port"));
    host.machine.busy.lock().unwrap().clear();
    for (address, people, agent, why) in [
        ("127.0.0.1", "8443", "9443", "Other machines cannot reach"),
        ("10.0.0.5", "443", "9443", "Ports below 1024"),
        ("10.0.0.5", "8443", "8443", "other than the one for people"),
        ("10.0.0.5", "7443", "9443", "Setup itself uses 7443"),
    ] {
        let refused = wizard.post(
            "3",
            &[
                ("address", address),
                ("people_port", people),
                ("agent_port", agent),
                ("do", "continue"),
            ],
        );
        assert_eq!(refused.status, 422, "{why}");
        assert!(refused.text().contains(why), "{why}: {}", refused.text());
    }
    wizard.onward(
        &wizard.post(
            "3",
            &[
                ("address", "10.0.0.5"),
                ("people_port", "8443"),
                ("agent_port", "9443"),
                ("do", "continue"),
            ],
        ),
        "4",
    );
    let software = wizard.post(
        "4",
        &[
            ("mode", "single"),
            ("node", "this-machine"),
            (
                "key",
                &sw_sig::Signer::from_seed(&[3; 32])
                    .unwrap()
                    .public()
                    .to_string(),
            ),
        ],
    );
    assert!(software.text().contains("This is a software key"));
    assert!(!host.layout.bootstrap().join("golive").exists());
    wizard.onward(
        &wizard.post(
            "4",
            &[("mode", "single"), ("node", "this-machine"), ("key", "")],
        ),
        "5",
    );

    // What root and the web process get.
    let config = Config::parse(&host.read("config")).unwrap();
    assert_eq!(
        (config.org.as_str(), config.address.as_str()),
        ("example-org", "10.0.0.5")
    );
    assert_eq!(
        (config.people_port, config.agent_port, config.mode),
        (8443, 9443, Mode::Single)
    );
    assert_eq!(config.node.as_deref(), Some("this-machine"));
    let first = host.first_person();
    assert_eq!(
        (first.name.as_str(), first.role.as_str()),
        ("admin-ops", "admin")
    );
    assert!(sw_password::verify(PASSWORD, &first.hash));
    assert!(host.layout.bootstrap().join("golive").exists());

    let progress = wizard.get("5");
    assert!(progress.text().contains("Making your access package"));
    assert!(progress.text().contains("http-equiv=\"refresh\""));
    host.machine.go_live(&host.layout);
    let page = wizard.get("5").text();
    assert!(page.contains("Passphrase, shown once"), "{page}");
    let passphrase = page
        .split("class=\"secret all\">")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap()
        .to_owned();
    let file = wizard.get("package");
    assert_eq!(file.status, 200);
    assert!(file.head.contains("starwalk-access-admin-ops.p12"));
    let opened = sw_pkcs12::read(&file.body, &passphrase).unwrap();
    let certificate = sw_pki::read_client(&opened.leaf_cert).unwrap();
    assert_eq!(certificate.serial.to_hex(), first.serial);
    assert_eq!(certificate.digest, first.digest);
    // Offered once, and the passphrase shown once.
    assert_eq!(wizard.get("package").status, 404);
    assert!(wizard.get("5").text().contains("offered once"));
    handle.stop();
}

#[test]
fn setup_back() {
    let host = Host::new("back");
    let (handle, code) = host.setup();
    let wizard = Wizard::open(&handle, &code);
    wizard.fill();
    host.machine.go_live(&host.layout);
    let first = host.first_person();
    let root = std::fs::read(host.layout.access_ca()).unwrap();
    // Going on without a change keeps the package.
    wizard.onward(
        &wizard.post(
            "4",
            &[("mode", "single"), ("node", "this-machine"), ("key", "")],
        ),
        "5",
    );
    assert!(!host.layout.bootstrap().join("golive").exists());
    assert_eq!(host.first_person().serial, first.serial);

    std::fs::write(host.layout.bootstrap().join("first-signin"), b"").unwrap();
    assert!(
        wizard
            .get("back")
            .text()
            .contains("Go back and change an answer?")
    );
    // A new address: new CAs, a new package, and going live again.
    wizard.onward(
        &wizard.post(
            "3",
            &[
                ("address", "horizon.example.com"),
                ("people_port", "8443"),
                ("agent_port", "9443"),
                ("do", "continue"),
            ],
        ),
        "4",
    );
    wizard.onward(&wizard.get("6"), "4");
    wizard.onward(
        &wizard.post(
            "4",
            &[("mode", "single"), ("node", "this-machine"), ("key", "")],
        ),
        "5",
    );
    assert_eq!(
        Config::parse(&host.read("config")).unwrap().address,
        "horizon.example.com"
    );
    assert_ne!(host.first_person().serial, first.serial);
    assert_ne!(std::fs::read(host.layout.access_ca()).unwrap(), root);
    assert!(host.layout.bootstrap().join("golive").exists());
    assert!(!host.layout.bootstrap().join("first-signin").exists());
    handle.stop();
}

#[test]
fn setup_finish() {
    let host = Host::new("finish");
    let (handle, code) = host.setup();
    let wizard = Wizard::open(&handle, &code);
    wizard.fill();
    // Not up yet: nothing to finish.
    wizard.onward(&wizard.post("6", &[]), "5");
    host.machine.go_live(&host.layout);
    let waiting = wizard.get("6").text();
    assert!(
        waiting.contains("Waiting for your first sign in")
            && waiting.contains("https://10.0.0.5:8443"),
        "{waiting}"
    );
    std::fs::write(host.layout.bootstrap().join("first-signin"), b"").unwrap();
    assert!(wizard.get("6").text().contains("admin-ops signed in"));
    assert!(!host.layout.setup().join("finish").exists());

    let done = wizard.post("6", &[]);
    assert_eq!(done.status, 200);
    assert!(done.text().contains("Setup is finished and closed"));
    let at = handle.address();
    assert_eq!(
        ended_within(handle, Duration::from_secs(5)),
        Outcome::Finished
    );
    assert!(host.layout.setup().join("finish").exists());
    assert!(TcpStream::connect(at).is_err(), "setup still listens");

    // A lack of container tools leaves only the other server.
    let host = Host::new("lacking");
    host.machine
        .lacks
        .lock()
        .unwrap()
        .push("Podman: the package podman".to_owned());
    let (handle, code) = host.setup();
    let wizard = Wizard::open(&handle, &code);
    wizard.onward(&wizard.post("1", &[("org", "example-org")]), "2");
    wizard.onward(
        &wizard.post(
            "2",
            &[
                ("name", "admin-ops"),
                ("password", PASSWORD),
                ("confirm", PASSWORD),
            ],
        ),
        "3",
    );
    wizard.onward(
        &wizard.post(
            "3",
            &[
                ("address", "10.0.0.5"),
                ("people_port", "8443"),
                ("agent_port", "9443"),
                ("do", "continue"),
            ],
        ),
        "4",
    );
    let apps = wizard.get("4").text();
    assert!(
        apps.contains("Podman: the package podman") && apps.contains("sudo apt install podman")
    );
    wizard.onward(
        &wizard.post("4", &[("mode", "single"), ("node", "this-machine")]),
        "5",
    );
    let config = Config::parse(&host.read("config")).unwrap();
    assert_eq!((config.mode, config.node), (Mode::Separate, None));
    assert_eq!(handle.stop(), Outcome::Stopped);
    assert!(!host.layout.setup().join("finish").exists());
}
