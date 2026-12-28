//! The tests' Horizon: the real issuer makes the certificates, and a scripted TLS client stands for a browser.
//! Each test file uses the parts it needs.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub(crate) mod desk;
pub(crate) mod visitor;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use starwalk_horizon_issuer as issuer;
use starwalk_horizon_web::{Clock, Options, Timing, start};
use sw_docs::config::Mode;
use sw_docs::{Config, Icall, Logs, Op, Read, v2};
use sw_horizon::{Layout, outbox};
use sw_journal::lines;
use sw_sig::Namespace;
use sw_store::{Beside, NewProposal, People, Role, State};
use sw_testkit::TestKey;

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(crate) fn quiet(_: &str) {}

pub(crate) fn config() -> Config {
    Config {
        org: "example-org".to_owned(),
        address: "127.0.0.1".to_owned(),
        people_port: 8443,
        agent_port: 9443,
        mode: Mode::Separate,
        node: None,
        software_keys: false,
        created: 1_796_000_000,
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    sw_sig::sha256(bytes).unwrap()
}

/// The deploy of an app with one container, as `sw` writes it.
#[derive(Clone, Copy)]
pub(crate) struct Wanted<'a> {
    pub(crate) id: &'a str,
    pub(crate) node: &'a str,
    pub(crate) app: &'a str,
    pub(crate) environment: &'a str,
    pub(crate) generation: u32,
    pub(crate) created: u64,
    pub(crate) lasts: u64,
    pub(crate) proposer: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) image: &'a str,
    /// What is in its one file.
    pub(crate) file: Option<&'a [u8]>,
}

impl Wanted<'_> {
    pub(crate) fn text(&self) -> Vec<u8> {
        let hex =
            |bytes: &[u8]| -> String { sha256(bytes).iter().map(|b| format!("{b:02x}")).collect() };
        let (mount, file) = self.file.map_or_else(Default::default, |file| {
            let digest = hex(file);
            (
                "mount = file conf read /etc/app.conf\n",
                format!(
                    "\n[file conf]\ndigest = sha256:{digest}\nbytes = {}\n",
                    file.len()
                ),
            )
        });
        let text = format!(
            "format = starwalk-intent\nversion = 2\nid = {}\nnode = {}\napp = {}\nenvironment = {}\ngeneration = {}\n\
             created = {}\nexpires = {}\nproposer = {}\naction = deploy\nreason = {}\nwait_days = 3\nupdates = show\n\
             page = web 8080\n\n[container web]\nimage = {}\nline = 1.*.*\nversion = 1.2.3\ndigest = sha256:{}\n\
             rights = usual\nport = 8080\nhealth = tcp 8080\n{mount}{file}",
            self.id,
            self.node,
            self.app,
            self.environment,
            self.generation,
            self.created,
            self.created + self.lasts,
            self.proposer,
            self.reason,
            self.image,
            hex(self.image.as_bytes()),
        );
        let read = v2::approval::Approval::parse(text.as_bytes()).unwrap();
        assert_eq!(read.to_bytes().unwrap(), text.as_bytes());
        text.into_bytes()
    }

    /// Puts it where Horizon keeps the requests, as it is after somebody sent it without a signature.
    pub(crate) fn hold(&self, world: &World) -> Vec<u8> {
        let text = self.text();
        world
            .people()
            .add_proposals(
                &[NewProposal {
                    id: self.id,
                    node: self.node,
                    app: Some(self.app),
                    docker: None,
                    environment: Some(self.environment),
                    action: "deploy",
                    proposer: self.proposer,
                    created: self.created,
                    expires: self.created + self.lasts,
                    intent: &text,
                    digest: &sha256(&text),
                    generation: self.generation,
                    files: self.file,
                }],
                &Beside::default(),
                self.created,
            )
            .unwrap();
        text
    }
}

pub(crate) struct World {
    pub(crate) base: PathBuf,
    pub(crate) layout: Layout,
    pub(crate) issuer: Arc<issuer::Issuer>,
    pub(crate) clock: Arc<issuer::ManualClock>,
    pub(crate) server: Option<issuer::Handle>,
}

pub(crate) struct Person {
    pub(crate) certificate: Vec<u8>,
    pub(crate) key: Vec<u8>,
    pub(crate) serial: String,
}

impl World {
    /// A Horizon whose CAs are made at `made`.
    pub(crate) fn at(name: &str, made: u64) -> World {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!(
            "swh-w{}-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst),
            &name[..name.len().min(8)]
        ));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout::under(&base);
        for folder in [
            "issuer",
            "public",
            "issued/web",
            "issued/agent",
            "agent",
            "outbox",
            "web",
            "view",
            "bootstrap",
        ] {
            std::fs::create_dir_all(layout.state.join(folder)).unwrap();
        }
        std::fs::create_dir_all(&layout.run).unwrap();
        let clock = Arc::new(issuer::ManualClock::new(i64::try_from(made).unwrap()));
        let issuer = Arc::new(
            issuer::Issuer::start(issuer::StartOptions {
                layout: issuer::Layout::under(&layout.state),
                credentials: None,
                clock: clock.clone(),
                words: Arc::new(issuer::Words::parse(issuer::words::EMBEDDED).unwrap()),
                log: quiet,
            })
            .unwrap(),
        );
        let world = World {
            base,
            layout,
            issuer,
            clock,
            server: None,
        };
        world.root(
            issuer::Door::Setup,
            issuer::Who::Setup,
            Op::Init,
            &Icall {
                org: Some("example-org".to_owned()),
                address: Some("127.0.0.1".to_owned()),
                ..Icall::default()
            },
        );
        world
    }

    pub(crate) fn new(name: &str) -> World {
        World::at(name, now() - 5)
    }

    pub(crate) fn root(
        &self,
        door: issuer::Door,
        who: issuer::Who,
        op: Op,
        call: &Icall,
    ) -> issuer::Reply {
        self.issuer.handle(door, who, op, call).unwrap()
    }

    /// A package for a person, opened; with `record`, its certificate is recorded for them.
    pub(crate) fn person(&self, name: &str, record: bool) -> Person {
        let reply = self.root(
            issuer::Door::Root,
            issuer::Who::Root,
            Op::IssuePerson,
            &Icall {
                name: Some(name.to_owned()),
                ..Icall::default()
            },
        );
        let passphrase = reply
            .call
            .passphrase
            .as_ref()
            .unwrap()
            .expose_str()
            .unwrap();
        let opened = sw_pkcs12::read(&reply.parts[0], passphrase).unwrap();
        let person = Person {
            certificate: opened.leaf_cert.clone(),
            key: opened.key_pkcs8.to_vec(),
            serial: reply.call.serial.clone().unwrap(),
        };
        if record {
            let mut people = self.people();
            if people.certificate(&person.serial).unwrap().is_none() {
                let _ = people.add(name, Role::Admin, State::Active, now());
                people
                    .record(
                        &person.serial,
                        &sha256(&person.certificate),
                        name,
                        None,
                        now(),
                    )
                    .unwrap();
            }
        }
        person
    }

    pub(crate) fn people(&self) -> People {
        People::open(&self.layout.app_db()).unwrap()
    }

    pub(crate) fn revoke_serial(&self, serial: &str, who: &str) {
        self.root(
            issuer::Door::Root,
            issuer::Who::Root,
            Op::Revoke,
            &Icall {
                kind: Some("person".to_owned()),
                who: Some(who.to_owned()),
                serial: Some(serial.to_owned()),
                reason: Some("revoked".to_owned()),
                ..Icall::default()
            },
        );
    }

    pub(crate) fn web(&self, timing: Timing) -> starwalk_horizon_web::Handle {
        self.web_at(timing, Clock::default())
    }

    pub(crate) fn web_at(&self, timing: Timing, clock: Clock) -> starwalk_horizon_web::Handle {
        self.web_with(timing, clock, config())
    }

    pub(crate) fn web_with(
        &self,
        timing: Timing,
        clock: Clock,
        config: Config,
    ) -> starwalk_horizon_web::Handle {
        // Horizon reads the log of an app that fails by itself. Only a test that names a time for it wants that.
        let mut timing = timing;
        if timing.trouble == Timing::default().trouble {
            timing.trouble = Duration::from_secs(3600);
        }
        start(Options {
            layout: self.layout.clone(),
            config,
            address: "127.0.0.1:0".parse().unwrap(),
            timing,
            clock,
            log: quiet,
        })
        .unwrap()
    }

    pub(crate) fn serve_issuer(&mut self) {
        let me = rustix_uid(&self.base);
        let users = issuer::Users {
            root: me.wrapping_add(1),
            web: me,
            agent: me.wrapping_add(2),
            setup: me.wrapping_add(3),
        };
        let socket = UnixListener::bind(self.layout.issuer_socket()).unwrap();
        self.server = Some(
            issuer::serve(
                self.issuer.clone(),
                users,
                Arc::new(issuer::FixedPeer::new(me)),
                vec![(issuer::Door::Clients, socket)],
                issuer::Timing::default(),
                quiet,
            )
            .unwrap(),
        );
    }

    pub(crate) fn client(
        &self,
        person: Option<&Person>,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let ca = std::fs::read_to_string(self.layout.access_ca()).unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(sw_pki::pem_decode(&ca, "CERTIFICATE").unwrap().into())
            .unwrap();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match person {
            Some(person) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from(person.certificate.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(person.key.clone())),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }
}

pub(crate) fn rustix_uid(folder: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(folder).unwrap().uid()
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.stop();
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

pub(crate) const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Whether the body of this answer comes in pieces.
pub(crate) fn chunked(head: &[u8]) -> bool {
    String::from_utf8_lossy(head)
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
}

fn pieces(mut body: &[u8]) -> Vec<u8> {
    let mut whole = Vec::new();
    while let Some(at) = body.windows(2).position(|w| w == b"\r\n") {
        let length = std::str::from_utf8(&body[..at]).unwrap();
        let length = usize::from_str_radix(length, 16).unwrap();
        if length == 0 {
            break;
        }
        whole.extend_from_slice(&body[at + 2..at + 2 + length]);
        body = &body[at + 4 + length..];
    }
    whole
}

/// One connection of a browser.
pub(crate) struct Browser {
    pub(crate) stream: StreamOwned<ClientConnection, TcpStream>,
}

impl Browser {
    pub(crate) fn connect(address: SocketAddr, config: Arc<ClientConfig>) -> Option<Browser> {
        let mut socket = TcpStream::connect(address).unwrap();
        // Longer than any password hash, also while several tests hash at once on a slow runner.
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut connection = ClientConnection::new(config, ServerName::from(address.ip())).unwrap();
        while connection.is_handshaking() {
            connection.complete_io(&mut socket).ok()?;
        }
        Some(Browser {
            stream: StreamOwned::new(connection, socket),
        })
    }

    /// Sends a request and reads one response: its head and body. `None` when the server sent nothing
    /// and closed.
    pub(crate) fn ask(&mut self, request: &str) -> Option<String> {
        self.ask_bytes(request.as_bytes())
            .map(|got| String::from_utf8_lossy(&got).into_owned())
    }

    pub(crate) fn ask_bytes(&mut self, request: &[u8]) -> Option<Vec<u8>> {
        self.stream.write_all(request).ok()?;
        self.stream.flush().ok()?;
        let mut got = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match self.stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buffer[..n]),
            }
            // Counted in bytes: a font or a package is no text.
            if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                // A page that is kept open comes in pieces.
                if chunked(&got[..at]) {
                    if got.ends_with(b"\r\n0\r\n\r\n") {
                        let body = pieces(&got[at + 4..]);
                        got.truncate(at + 4);
                        got.extend(body);
                        break;
                    }
                    continue;
                }
                let length: usize = String::from_utf8_lossy(&got[..at])
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(str::to_owned)
                    })
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if got.len() - at - 4 >= length {
                    break;
                }
            }
        }
        (!got.is_empty()).then_some(got)
    }

    pub(crate) fn get(&mut self) -> Option<String> {
        self.ask("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    }
}

/// The door lets this client in and answers it.
pub(crate) fn let_in(address: SocketAddr, config: Arc<ClientConfig>) -> bool {
    Browser::connect(address, config)
        .and_then(|mut b| b.get())
        .is_some_and(|r| r.starts_with("HTTP/1.1 200"))
}

/// Not one byte of HTTP comes back.
pub(crate) fn kept_out(address: SocketAddr, config: Arc<ClientConfig>) -> bool {
    Browser::connect(address, config)
        .and_then(|mut b| b.get())
        .is_none()
}

/// Waits for the click that is on its way to a server, and answers it as the server's `WORKACK` does: taken, or refused
/// with a code.
pub(crate) fn answer_click(layout: &Layout, node: &str, code: Option<&str>) -> v2::click::Click {
    let until = std::time::Instant::now() + Duration::from_secs(20);
    let name = loop {
        let names = outbox::list(layout, node).unwrap();
        if let Some(name) = names.into_iter().find(|n| n.asks == outbox::Asks::Click) {
            break name;
        }
        assert!(std::time::Instant::now() < until, "no click came");
        std::thread::sleep(Duration::from_millis(10));
    };
    let frame = outbox::read(layout, node, &name).unwrap().unwrap();
    let click = v2::click::Click::parse(&frame.parts[0]).unwrap();
    assert_eq!(click.id, name.id);
    let said = sw_store::Answered {
        status: if code.is_some() {
            "refused"
        } else {
            "received"
        }
        .to_owned(),
        code: code.map(str::to_owned),
    };
    sw_store::View::open(&layout.view_db())
        .unwrap()
        .put_answer(node, &click.id, now(), &said)
        .unwrap();
    click
}

/// The question that waits for this server, which nobody else gets then.
pub(crate) fn next_question(layout: &Layout, node: &str) -> Option<v2::wire::Read> {
    let names = outbox::list(layout, node).unwrap();
    let name = names.into_iter().find(|n| n.asks == outbox::Asks::Read)?;
    let frame = outbox::read(layout, node, &name).ok()??;
    let question = v2::wire::Read::parse(&frame.parts[0]).ok()?;
    outbox::remove(layout, node, &name).unwrap();
    Some(question)
}

/// What an updated server answers to a question about a log: the lines of this file that it asks for, read as the server
/// reads them. `change` may change the question before, and the body after it was signed.
pub(crate) fn answer_logs_2(
    layout: &Layout,
    node: &str,
    key: &TestKey,
    file: &str,
    change: &dyn Fn(&mut v2::wire::Read, &mut Vec<u8>),
) {
    let until = std::time::Instant::now() + Duration::from_secs(20);
    let (name, mut read) = loop {
        let found = outbox::list(layout, node)
            .unwrap()
            .into_iter()
            .find(|name| name.asks == outbox::Asks::Read)
            .and_then(|name| {
                let frame = outbox::read(layout, node, &name).ok()??;
                let read = v2::wire::Read::parse(&frame.parts[0]).ok()?;
                Some((name, read))
            });
        if let Some(found) = found {
            break found;
        }
        assert!(std::time::Instant::now() < until, "no read came");
        std::thread::sleep(Duration::from_millis(20));
    };
    outbox::remove(layout, node, &name).unwrap();
    change(&mut read, &mut Vec::new());
    let app = read.app.clone().unwrap();
    let files = vec![lines::Files {
        container: read.container.clone().unwrap_or_else(|| app.clone()),
        files: vec![std::io::Cursor::new(file.as_bytes())],
    }];
    let found = lines::read(files, &read.lines, (now(), 0), until, lines::LEAP_FROM).unwrap();
    let header = v2::logs::Logs {
        node: node.to_owned(),
        id: read.id.clone(),
        target: v2::click::Target::App(app.clone()),
        container: read.container.clone(),
        failed: read.lines.failed,
        time: now(),
        lines: found.lines,
        bytes: u32::try_from(found.body.len()).unwrap(),
        next: found.next,
        oldest: found.oldest,
        counted: found.counted,
        slots: found.slots,
        body: sha256(&found.body),
    }
    .to_bytes()
    .unwrap();
    let signature = key.sign_software(Namespace::Report, &header).unwrap();
    let mut body = found.body;
    change(&mut read, &mut body);
    sw_store::View::open(&layout.view_db())
        .unwrap()
        .put_logs(node, &app, &read.id, now(), &header, &signature, &body)
        .unwrap();
}

/// What a server answers to the read that waits for it: a header signed with `key`, which gives the length
/// and digest of `said`, and the lines `sent`. `age` is how long ago the header says it was signed.
pub(crate) fn answer_read(
    layout: &Layout,
    node: &str,
    key: &TestKey,
    said: &[u8],
    sent: &[u8],
    age: u64,
) {
    let until = std::time::Instant::now() + Duration::from_secs(20);
    let (name, read) = loop {
        let found = outbox::list(layout, node)
            .unwrap()
            .into_iter()
            .find(|name| name.asks == outbox::Asks::Read)
            .and_then(|name| {
                let frame = outbox::read(layout, node, &name).ok()??;
                Read::parse(&frame.parts[0]).ok().map(|read| (name, read))
            });
        if let Some(found) = found {
            break found;
        }
        assert!(std::time::Instant::now() < until, "no read came");
        std::thread::sleep(Duration::from_millis(20));
    };
    // As the listener does once a read is answered.
    outbox::remove(layout, node, &name).unwrap();
    let app = read.app.clone().unwrap();
    let header = Logs {
        node: node.to_owned(),
        id: read.id.clone(),
        app: app.clone(),
        time: now() - age,
        lines: 2,
        bytes: u32::try_from(said.len()).unwrap(),
        truncated: false,
        body: sha256(said),
    }
    .to_bytes()
    .unwrap();
    let signature = key.sign_software(Namespace::Report, &header).unwrap();
    sw_store::View::open(&layout.view_db())
        .unwrap()
        .put_logs(node, &app, &read.id, now(), &header, &signature, sent)
        .unwrap();
}
