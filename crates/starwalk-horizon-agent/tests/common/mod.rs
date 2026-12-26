//! A Horizon on the loopback for the listener's tests: the real issuer makes the certificates and serves its
//! socket, a stand-in node connects, and the test keeps the registry and the outbox as the web process would.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    dead_code,
    unreachable_pub
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use starwalk_horizon_agent::{Handle, Options, Timing, start};
use starwalk_horizon_issuer as issuer;
use sw_docs::{Icall, NodeRecord, Op, RecordState, Welcome};
use sw_frame::Kind;
use sw_horizon::{Layout, registry};
use sw_sig::{Namespace, Signer};
use sw_testkit::TestKey;
use sw_testkit::horizon::Came;
use sw_testkit::node::{Connect, Node, client_config};

/// How long a test waits for something that should happen.
pub const SOON: Duration = Duration::from_secs(10);

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn quiet(_: &str) {}

/// Short waits, so that a test does not take minutes. The order of the values is as in C5 10.
pub fn quick() -> Timing {
    let ms = Duration::from_millis;
    Timing {
        hello: ms(1500),
        body: ms(1500),
        ping: ms(1500),
        idle: ms(3000),
        tick: ms(20),
        outbox: ms(100),
        registry: ms(200),
        denylist: ms(200),
        reload: ms(100),
        identity: ms(200),
        retry: ms(500),
        ..Timing::default()
    }
}

pub struct World {
    pub base: PathBuf,
    pub layout: Layout,
    pub issuer: Arc<issuer::Issuer>,
    pub clock: Arc<issuer::ManualClock>,
    server: Option<issuer::Handle>,
    peer: Option<Arc<issuer::FixedPeer>>,
}

impl World {
    pub fn new(name: &str) -> World {
        World::at(name, now() - 5)
    }

    /// A world whose CAs are made at `made`, so that a test can issue a certificate that has ended since.
    pub fn at(name: &str, made: u64) -> World {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        // A short path: a socket's path is at most about 100 bytes.
        let base = std::env::temp_dir().join(format!(
            "swh-a{}-{}-{}",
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
            "listener",
            "inbox",
            "outbox",
        ] {
            std::fs::create_dir_all(layout.state.join(folder)).unwrap();
        }
        std::fs::create_dir_all(&layout.run).unwrap();
        let clock = Arc::new(issuer::ManualClock::new(i64::try_from(made).unwrap()));
        let words = Arc::new(issuer::Words::parse(issuer::words::EMBEDDED).unwrap());
        let issuer = Arc::new(
            issuer::Issuer::start(issuer::StartOptions {
                layout: issuer::Layout::under(&layout.state),
                credentials: None,
                clock: clock.clone(),
                words,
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
            peer: None,
        };
        let init = Icall {
            org: Some("example-org".to_owned()),
            address: Some("127.0.0.1".to_owned()),
            ..Icall::default()
        };
        world.ask(issuer::Door::Setup, issuer::Who::Setup, Op::Init, &init);
        world
    }

    /// Serves the issuer's clients' socket, as the listener reaches it.
    pub fn serve_issuer(&mut self) {
        use std::os::unix::net::UnixListener;
        let me = rustix::process::geteuid().as_raw();
        let users = issuer::Users {
            root: me.wrapping_add(1),
            web: me.wrapping_add(2),
            agent: me,
            setup: me.wrapping_add(3),
        };
        let socket = UnixListener::bind(self.layout.issuer_socket()).unwrap();
        let handle = issuer::serve(
            self.issuer.clone(),
            users,
            {
                let peer = Arc::new(issuer::FixedPeer::new(me));
                self.peer = Some(peer.clone());
                peer
            },
            vec![(issuer::Door::Clients, socket)],
            issuer::Timing::default(),
            quiet,
        )
        .unwrap();
        self.server = Some(handle);
    }

    /// From now on the issuer's socket sees the web process's user, not the listener's.
    pub fn as_web(&self) {
        let me = rustix::process::geteuid().as_raw();
        self.peer.as_ref().unwrap().set(me.wrapping_add(2));
    }

    pub fn ask(&self, door: issuer::Door, who: issuer::Who, op: Op, call: &Icall) -> issuer::Reply {
        self.issuer.handle(door, who, op, call).unwrap()
    }

    pub fn agent_ca(&self) -> String {
        std::fs::read_to_string(self.layout.agent_ca()).unwrap()
    }

    /// Enrols a node: a TLS key and certificate, and its report key in the registry.
    pub fn enrol(&self, name: &str, seed: u8) -> Identity {
        let identity = self.certificate(name, seed);
        self.record(name, &identity.report, RecordState::Active);
        identity
    }

    /// A certificate for a node, without the registry.
    pub fn certificate(&self, name: &str, seed: u8) -> Identity {
        let tls = [seed; 32];
        let public = Signer::from_seed(&tls).unwrap().public().clone();
        let call = Icall {
            node: Some(name.to_owned()),
            public_key: Some(public),
            ..Icall::default()
        };
        let reply = self.ask(
            issuer::Door::Clients,
            issuer::Who::Web,
            Op::IssueNode,
            &call,
        );
        Identity {
            name: name.to_owned(),
            certificate: String::from_utf8(reply.parts[0].clone()).unwrap(),
            serial: reply.call.serial.clone().unwrap(),
            key: sw_sig::private_key_pem(&tls),
            report: TestKey::new(seed.wrapping_add(100)).unwrap(),
        }
    }

    pub fn record(&self, name: &str, report: &TestKey, state: RecordState) {
        let time = u64::try_from(issuer::Clock::unix(&*self.clock)).unwrap();
        registry::write(
            &self.layout,
            &NodeRecord {
                node: name.to_owned(),
                report_key: report.software().unwrap(),
                state,
                enrolled: time,
                by: "admin-ops".to_owned(),
                changed: time,
            },
        )
        .unwrap();
    }

    pub fn listener(&self, timing: Timing) -> Handle {
        let mut options = Options::new(self.layout.clone(), "127.0.0.1:0".parse().unwrap(), quiet);
        options.timing = timing;
        start(options).unwrap()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.stop();
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

pub struct Identity {
    pub name: String,
    pub certificate: String,
    pub serial: String,
    pub key: Vec<u8>,
    pub report: TestKey,
}

impl Identity {
    pub fn config(&self, world: &World) -> Arc<rustls::ClientConfig> {
        client_config(&Connect::node(
            &world.agent_ca(),
            &self.certificate,
            &self.key,
        ))
        .unwrap()
    }

    pub fn connect(&self, world: &World, listener: &Handle) -> Node {
        Node::connect(listener.address(), self.config(world)).unwrap()
    }

    /// Connects and says hello, and gives the session once `WELCOME` came. The server has version 2.
    pub fn session(&self, world: &World, listener: &Handle) -> Node {
        self.session_of(world, listener, 2)
    }

    /// The same, for a server that speaks only this version of the protocol.
    pub fn session_of(&self, world: &World, listener: &Handle, protocol: u32) -> Node {
        let mut node = self.connect(world, listener);
        let hello = hello_text(&self.name, &protocol.to_string());
        node.send(Kind::Hello, vec![hello]).unwrap();
        let welcome = node.expect(Kind::Welcome, SOON).unwrap();
        let welcome = Welcome::parse(&welcome.parts[0]).unwrap();
        assert_eq!(welcome.protocol, protocol);
        node
    }

    pub fn signed(&self, namespace: Namespace, document: &[u8]) -> Vec<u8> {
        self.report.sign_software(namespace, document).unwrap()
    }

    /// Sends a receipt of this position, signed with the report key.
    pub fn receipt(&self, node: &mut Node, epoch: u32, rseq: u32) -> Vec<u8> {
        let document = receipt_text(&self.name, epoch, rseq);
        let signature = self.signed(Namespace::Report, &document);
        node.send(Kind::Receipt, vec![document.clone(), signature])
            .unwrap();
        document
    }
}

pub fn receipt_text(node: &str, epoch: u32, rseq: u32) -> Vec<u8> {
    format!(
        "format = starwalk-receipt\nversion = 1\nnode = {node}\nepoch = {epoch}\nrseq = {rseq}\nkind = bundle\n"
    )
    .into_bytes()
}

pub fn hello(node: &mut Node, name: &str) {
    node.send(Kind::Hello, vec![hello_text(name, "2")]).unwrap();
}

pub fn hello_text(name: &str, protocols: &str) -> Vec<u8> {
    format!(
        "format = starwalk-hello\nversion = 1\nnode = {name}\nagent_version = 0.1.0\nprotocols = {protocols}\ntime = {}\nepoch = 1\nrseq = 0\nstored = 0\n",
        now()
    )
    .into_bytes()
}

/// The `code` of the `BYE` that ends a session, and the end of the connection.
pub fn bye(node: &mut Node) -> String {
    let frames = node.closed(SOON).unwrap();
    let frame = frames
        .iter()
        .find(|f| f.ftype == Kind::Bye.byte())
        .unwrap_or_else(|| panic!("no BYE in {} frames", frames.len()));
    sw_docs::Bye::parse(&frame.parts[0]).unwrap().code
}

/// The listener closed with nothing said: a refusal of the handshake.
pub fn refused(node: Result<Node, sw_testkit::Fault>) {
    match node {
        Err(_) => {}
        Ok(mut node) => {
            // TLS 1.3 refuses a client's certificate after the client has finished.
            let _ = node.send(Kind::Ping, Vec::new());
            assert!(node.closed(SOON).unwrap().is_empty(), "the listener spoke");
        }
    }
}

pub fn nothing_yet(node: &mut Node, wait: Duration) {
    assert_eq!(node.next(wait).unwrap(), Came::Nothing);
}
