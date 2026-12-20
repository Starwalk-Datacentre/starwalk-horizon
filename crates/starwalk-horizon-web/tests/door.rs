//! The people door against a scripted TLS client (plan section 5, step 1.4): C7 `serials` and the person half
//! of `denylist_timing`, and the web process's side of C10 `registry_flow` and `outbox_flow`. The certificates
//! and packages come from the real issuer.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use starwalk_horizon_issuer as issuer;
use starwalk_horizon_web::{Options, Timing, nodes, queue, start};
use sw_docs::{Action, Deploy, Icall, Intent, Op, Read};
use sw_frame::{Frame, Kind};
use sw_horizon::outbox::{self, Asks};
use sw_horizon::{Layout, registry};
use sw_store::{People, ReceiptRow, Role, State, View};
use sw_testkit::TestKey;
use sw_text::{Health, Image};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn quiet(_: &str) {}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    sw_sig::sha256(bytes).unwrap()
}

struct World {
    base: PathBuf,
    layout: Layout,
    issuer: Arc<issuer::Issuer>,
    clock: Arc<issuer::ManualClock>,
    server: Option<issuer::Handle>,
}

struct Person {
    certificate: Vec<u8>,
    key: Vec<u8>,
    serial: String,
}

impl World {
    /// A Horizon whose CAs are made at `made`.
    fn at(name: &str, made: u64) -> World {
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

    fn new(name: &str) -> World {
        World::at(name, now() - 5)
    }

    fn root(&self, door: issuer::Door, who: issuer::Who, op: Op, call: &Icall) -> issuer::Reply {
        self.issuer.handle(door, who, op, call).unwrap()
    }

    /// A package for a person, opened; with `record`, its certificate is recorded for them.
    fn person(&self, name: &str, record: bool) -> Person {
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
                    .record(&person.serial, &sha256(&person.certificate), name, now())
                    .unwrap();
            }
        }
        person
    }

    fn people(&self) -> People {
        People::open(&self.layout.app_db()).unwrap()
    }

    fn revoke_serial(&self, serial: &str, who: &str) {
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

    fn web(&self, timing: Timing) -> starwalk_horizon_web::Handle {
        start(Options {
            layout: self.layout.clone(),
            address: "127.0.0.1:0".parse().unwrap(),
            timing,
            log: quiet,
        })
        .unwrap()
    }

    fn serve_issuer(&mut self) {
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

    fn client(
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

fn rustix_uid(folder: &std::path::Path) -> u32 {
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

const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// One connection of a browser.
struct Browser {
    stream: StreamOwned<ClientConnection, TcpStream>,
}

impl Browser {
    fn connect(address: SocketAddr, config: Arc<ClientConfig>) -> Option<Browser> {
        let mut socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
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
    fn ask(&mut self, request: &str) -> Option<String> {
        self.stream.write_all(request.as_bytes()).ok()?;
        self.stream.flush().ok()?;
        let mut got = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match self.stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buffer[..n]),
            }
            let text = String::from_utf8_lossy(&got);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(str::to_owned)
                    })
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if body.len() >= length {
                    break;
                }
            }
        }
        (!got.is_empty()).then(|| String::from_utf8_lossy(&got).into_owned())
    }

    fn get(&mut self) -> Option<String> {
        self.ask("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    }
}

/// The door lets this client in and answers it.
fn let_in(address: SocketAddr, config: Arc<ClientConfig>) -> bool {
    Browser::connect(address, config)
        .and_then(|mut b| b.get())
        .is_some_and(|r| r.starts_with("HTTP/1.1 200"))
}

/// Not one byte of HTTP comes back.
fn kept_out(address: SocketAddr, config: Arc<ClientConfig>) -> bool {
    Browser::connect(address, config)
        .and_then(|mut b| b.get())
        .is_none()
}

#[test]
fn serials() {
    let world = World::at("serials", now() - 400 * 86_400);
    let ended = world.person("admin-old", true);
    world.clock.set_unix(i64::try_from(now()).unwrap() - 5);
    world.root(
        issuer::Door::Root,
        issuer::Who::Root,
        Op::ServerCerts,
        &Icall::default(),
    );
    let ops = world.person("admin-ops", true);
    let unrecorded = world.person("admin-dev", false);
    let gone = world.person("admin-lead", true);
    world
        .people()
        .set_state("admin-lead", State::Revoked, now())
        .unwrap();
    let listed = world.person("admin-two", true);
    world.revoke_serial(&listed.serial, "admin-two");
    // A serial recorded for another certificate: what a thief with the CA key would make, copying it.
    let copied = world.person("admin-six", false);
    let other = world.person("admin-ten", false);
    {
        let mut people = world.people();
        people
            .add("admin-six", Role::Viewer, State::Active, now())
            .unwrap();
        people
            .record(
                &copied.serial,
                &sha256(&other.certificate),
                "admin-six",
                now(),
            )
            .unwrap();
    }
    let web = world.web(Timing::default());
    let at = web.address();

    assert!(let_in(at, world.client(Some(&ops), TLS13)));
    for (why, person) in [
        ("never recorded", &unrecorded),
        ("a revoked person", &gone),
        ("on the denylist", &listed),
        ("a copied serial", &copied),
        ("an ended certificate", &ended),
    ] {
        assert!(kept_out(at, world.client(Some(person), TLS13)), "{why}");
    }
    assert!(kept_out(at, world.client(None, TLS13)), "no certificate");
    assert!(
        Browser::connect(at, world.client(Some(&ops), &[&rustls::version::TLS12])).is_none(),
        "TLS 1.2"
    );
    // A node's certificate is of the other tree.
    let node_key = sw_sig::Signer::from_seed(&[7; 32]).unwrap();
    let node = world.root(
        issuer::Door::Root,
        issuer::Who::Root,
        Op::IssueNode,
        &Icall {
            node: Some("web-1".to_owned()),
            public_key: Some(node_key.public().clone()),
            ..Icall::default()
        },
    );
    let pem = String::from_utf8(node.parts[0].clone()).unwrap();
    let node = Person {
        certificate: sw_pki::pem_decode(&pem, "CERTIFICATE").unwrap(),
        key: sw_pki::pem_decode(
            &String::from_utf8(sw_sig::private_key_pem(&[7; 32])).unwrap(),
            "PRIVATE KEY",
        )
        .unwrap(),
        serial: node.call.serial.clone().unwrap(),
    };
    assert!(
        kept_out(at, world.client(Some(&node), TLS13)),
        "the wrong tree"
    );

    // The request checks that hyper does not make, and the headers.
    let mut browser = Browser::connect(at, world.client(Some(&ops), TLS13)).unwrap();
    let page = browser.get().unwrap();
    for header in [
        "content-security-policy: default-src 'none'",
        "frame-ancestors 'none'",
        "x-content-type-options: nosniff",
        "cache-control: no-store",
        "strict-transport-security",
    ] {
        assert!(
            page.to_ascii_lowercase().contains(header),
            "{header}: {page}"
        );
    }
    let missing = browser
        .ask("GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    let chunked = browser
        .ask("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        .unwrap();
    assert!(chunked.starts_with("HTTP/1.1 400"), "{chunked}");
    let mut browser = Browser::connect(at, world.client(Some(&ops), TLS13)).unwrap();
    let unsized_post = browser
        .ask("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    assert!(unsized_post.starts_with("HTTP/1.1 411"), "{unsized_post}");
    web.stop();
}

/// C7 `denylist_timing`, the person half: cut off within 5 seconds, on a kept connection and on a new one.
#[test]
fn denylist_timing() {
    let timing = Timing::default();
    assert!(timing.reload < Duration::from_secs(5), "C7 10");
    let world = World::new("timing");
    let ops = world.person("admin-ops", true);
    let dev = world.person("admin-dev", true);
    let web = world.web(timing);
    let at = web.address();
    let mut kept = Browser::connect(at, world.client(Some(&ops), TLS13)).unwrap();
    assert!(kept.get().is_some());
    let mut other = Browser::connect(at, world.client(Some(&dev), TLS13)).unwrap();
    assert!(other.get().is_some());

    // As the web process revokes: the person, then their serial. And the denylist alone for the other.
    world
        .people()
        .set_state("admin-ops", State::Revoked, now())
        .unwrap();
    let revoked = Instant::now();
    world.revoke_serial(&dev.serial, "admin-dev");
    assert!(kept.get().is_none(), "the state is read on every request");
    while other.get().is_some() {
        assert!(
            revoked.elapsed() < Duration::from_secs(5),
            "still in after 5 seconds"
        );
        std::thread::sleep(Duration::from_millis(200));
        other = match Browser::connect(at, world.client(Some(&dev), TLS13)) {
            Some(browser) => browser,
            None => break,
        };
    }
    assert!(revoked.elapsed() < Duration::from_secs(5));
    assert!(kept_out(at, world.client(Some(&ops), TLS13)));
    assert!(kept_out(at, world.client(Some(&dev), TLS13)));
    web.stop();
}

/// C10 `registry_flow`, the web process's side: a node enrolled, enrolled again and cut off.
#[test]
fn registry_flow() {
    let mut world = World::new("nodes");
    world.serve_issuer();
    let first = TestKey::new(1).unwrap().software().unwrap();
    let second = TestKey::new(2).unwrap().software().unwrap();
    nodes::enrol(&world.layout, "web-1", first.clone(), "admin-ops", 100).unwrap();
    let registry::Lookup::Active(record) = registry::look(&world.layout, "web-1") else {
        panic!("not enrolled");
    };
    assert_eq!((record.report_key.clone(), record.enrolled), (first, 100));
    nodes::enrol(&world.layout, "web-1", second.clone(), "admin-dev", 200).unwrap();
    let registry::Lookup::Active(record) = registry::look(&world.layout, "web-1") else {
        panic!("not enrolled");
    };
    assert_eq!(
        (record.report_key.clone(), record.enrolled, record.changed),
        (second, 100, 200)
    );
    // The node has a certificate, so that cutting it off lists it.
    let key = sw_sig::Signer::from_seed(&[5; 32]).unwrap();
    let issued = world.root(
        issuer::Door::Root,
        issuer::Who::Root,
        Op::IssueNode,
        &Icall {
            node: Some("web-1".to_owned()),
            public_key: Some(key.public().clone()),
            ..Icall::default()
        },
    );
    nodes::revoke(&world.layout, "web-1", now()).unwrap();
    assert!(matches!(
        registry::look(&world.layout, "web-1"),
        registry::Lookup::Revoked(_)
    ));
    let list = std::fs::read_to_string(world.layout.denylist()).unwrap();
    assert!(
        list.contains(&issued.call.serial.clone().unwrap()),
        "{list}"
    );
    assert!(nodes::revoke(&world.layout, "edge-1", now()).is_err());
}

fn work_frame(id: &str, kind: &str, item: &[u8]) -> Vec<u8> {
    let digest: String = sha256(item).iter().map(|b| format!("{b:02x}")).collect();
    let header = format!(
        "format = starwalk-work\nversion = 1\nkind = {kind}\nid = {id}\ndigest = sha256:{digest}\nsignatures = 1\n"
    );
    Frame::new(
        Kind::Work.byte(),
        vec![header.into_bytes(), item.to_vec(), b"signature".to_vec()],
    )
    .to_bytes()
    .unwrap()
}

fn intent(id: &str, expires: u64) -> Vec<u8> {
    Intent {
        id: id.to_owned(),
        node: "web-1".to_owned(),
        app: "shop".to_owned(),
        environment: "staging".to_owned(),
        generation: 1,
        created: expires - 600,
        expires,
        proposer: "admin-ops".to_owned(),
        action: Action::Deploy(Deploy {
            image: Image {
                registry: "registry.example.com".to_owned(),
                path: "shop".to_owned(),
                digest: [7; 32],
            },
            port: 8080,
            health: Health::Tcp,
            health_wait: None,
            memory_mb: None,
            cpu_millis: None,
        }),
        reason: "A test".to_owned(),
    }
    .to_bytes()
    .unwrap()
}

/// C10 `outbox_flow`, the web process's side: the removal rules of 9.2.
#[test]
fn outbox_flow() {
    let world = World::new("outbox");
    let layout = &world.layout;
    let at = 1_797_600_000;
    let answered = "1k2f9qxm4a8b6c3d5e1g0h2j4n";
    let waiting = "2k2f9qxm4a8b6c3d5e1g0h2j4n";
    let ended = "3k2f9qxm4a8b6c3d5e1g0h2j4n";
    let bundle = "4k2f9qxm4a8b6c3d5e1g0h2j4n";
    let report = "5k2f9qxm4a8b6c3d5e1g0h2j4n";
    let item = intent(answered, at + 1000);
    for (id, item) in [
        (answered, item.clone()),
        (waiting, intent(waiting, at + 1000)),
        (ended, intent(ended, at - 61)),
    ] {
        outbox::queue(
            layout,
            "web-1",
            id,
            Asks::Work,
            &work_frame(id, "intent", &item),
            at,
        )
        .unwrap();
    }
    outbox::queue(
        layout,
        "web-1",
        bundle,
        Asks::Work,
        &work_frame(bundle, "bundle", b"bundle"),
        at,
    )
    .unwrap();
    let read = Read {
        id: report.to_owned(),
        logs: false,
        app: None,
        lines: None,
        since: None,
    }
    .to_bytes()
    .unwrap();
    let read = Frame::new(Kind::Read.byte(), vec![read])
        .to_bytes()
        .unwrap();
    outbox::queue(layout, "web-1", report, Asks::Read, &read, at).unwrap();
    std::fs::write(
        layout
            .outbox()
            .join("web-1")
            .join(format!("{at:011}-6k2f9qxm4a8b6c3d5e1g0h2j4n.work")),
        b"junk",
    )
    .unwrap();

    let mut view = View::open(&layout.view_db()).unwrap();
    let row = |rseq: u32, reference, item: &[u8; 32], received| {
        view.put_receipt(&ReceiptRow {
            node: "web-1",
            epoch: 1,
            rseq,
            received,
            kind: "intent",
            reference,
            app: None,
            item,
            document: rseq.to_string().as_bytes(),
            signature: b"s",
        })
        .unwrap();
    };
    let mut row = row;
    row(1, Some(answered), &sha256(&item), at + 1);
    let bundle_digest = sha256(b"bundle");
    row(2, None, &bundle_digest, at + 2);
    let queued = |layout: &Layout| -> Vec<String> {
        outbox::list(layout, "web-1")
            .unwrap()
            .into_iter()
            .map(|n| n.id)
            .collect()
    };
    assert_eq!(queue::clean(layout, &view, at + 30).unwrap(), 4);
    assert_eq!(queued(layout), [waiting, report]);
    // A read without an answer goes after 60 seconds.
    assert_eq!(queue::clean(layout, &view, at + 61).unwrap(), 1);
    assert_eq!(queued(layout), [waiting]);
    // A receipt from before the file was queued does not answer it.
    let again = intent(answered, at + 1000);
    outbox::queue(
        layout,
        "web-1",
        answered,
        Asks::Work,
        &work_frame(answered, "intent", &again),
        at + 100,
    )
    .unwrap();
    assert_eq!(queue::clean(layout, &view, at + 101).unwrap(), 0);
    assert_eq!(queued(layout), [waiting, answered]);
}
