//! What the tests of the issuer share: a folder of its own for each test, a clock that only moves when told, a
//! word list that is made up, and the calls of the six operations.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use starwalk_horizon_issuer::{
    Door, Fail, Issuer, Layout, ManualClock, Reply, StartOptions, Who, Words,
};
use sw_docs::{Icall, Op};
use sw_text::PublicKey;

/// 2026-12-18, a Friday, a little after noon UTC.
pub const START: i64 = 1_797_600_000;
pub const ADDRESS: &str = "horizon.example.com";
pub const ORG: &str = "example-org";

static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The log of the issuers of this test program. A test looks for what it made, since the tests run together.
pub fn log(line: &str) {
    if let Ok(mut lines) = LOG.lock() {
        lines.push(line.to_owned());
    }
}

pub fn logged() -> String {
    LOG.lock().map(|l| l.join("\n")).unwrap_or_default()
}

/// A list of 7776 made up words in the form of the real one: `aaa`, `aab`, and so on.
pub fn words() -> Arc<Words> {
    let letters = |n: usize| -> String {
        [n / 676, (n / 26) % 26, n % 26]
            .into_iter()
            .map(|x| char::from(b'a' + u8::try_from(x).unwrap()))
            .collect()
    };
    let dice = |n: usize| -> String {
        let mut rest = n;
        let mut digits = [b'1'; 5];
        for slot in digits.iter_mut().rev() {
            *slot = b'1' + u8::try_from(rest % 6).unwrap();
            rest /= 6;
        }
        digits.iter().map(|d| char::from(*d)).collect()
    };
    let text: String = (0..7776)
        .map(|n| format!("{}\t{}\n", dice(n), letters(n)))
        .collect();
    Arc::new(Words::parse(&text).unwrap())
}

/// A folder for one test, with the folders that the installer makes, and everything the issuer needs.
pub struct Fixture {
    pub base: PathBuf,
    pub layout: Layout,
    pub clock: Arc<ManualClock>,
    pub words: Arc<Words>,
}

impl Fixture {
    pub fn new(name: &str) -> Fixture {
        let base = std::env::temp_dir().join(format!("swh-issuer-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout::under(&base);
        for dir in [&layout.issuer, &layout.public, &layout.web, &layout.agent] {
            std::fs::create_dir_all(dir).unwrap();
        }
        Fixture {
            base,
            layout,
            clock: Arc::new(ManualClock::new(START)),
            words: words(),
        }
    }

    pub fn credentials(&self) -> PathBuf {
        self.base.join("credentials")
    }

    pub fn clock_unix(&self) -> i64 {
        use starwalk_horizon_issuer::Clock;
        self.clock.unix()
    }

    /// An issuer with no keys: it waits for `init`.
    pub fn start(&self) -> Issuer {
        self.start_with(None).unwrap()
    }

    pub fn start_with(&self, credentials: Option<PathBuf>) -> Result<Issuer, String> {
        Issuer::start(StartOptions {
            layout: self.layout.clone(),
            credentials,
            clock: self.clock.clone(),
            words: self.words.clone(),
            log,
        })
    }

    /// An issuer after `init`, as setup leaves it.
    pub fn ready(&self) -> Issuer {
        let issuer = self.start();
        ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
        issuer
    }

    /// Takes the two keys out as root does at golive, puts them in the credentials folder, and starts a
    /// second issuer that reads them there.
    pub fn restart_with_credentials(&self, first: &Issuer) -> Issuer {
        let keys = ask(
            first,
            Door::Root,
            Who::Root,
            Op::ExportKeys,
            &export_call("seal"),
        )
        .unwrap();
        let dir = self.credentials();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("access-ca-key"), &keys.parts[0]).unwrap();
        std::fs::write(dir.join("agent-ca-key"), &keys.parts[1]).unwrap();
        self.start_with(Some(dir)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

pub fn ask(issuer: &Issuer, door: Door, who: Who, op: Op, call: &Icall) -> Result<Reply, Fail> {
    issuer.handle(door, who, op, call)
}

pub fn init_call() -> Icall {
    Icall {
        org: Some(ORG.to_owned()),
        address: Some(ADDRESS.to_owned()),
        ..Icall::default()
    }
}

pub fn person_call(name: &str) -> Icall {
    Icall {
        name: Some(name.to_owned()),
        ..Icall::default()
    }
}

pub fn node_key(seed: u8) -> PublicKey {
    PublicKey::software([seed; 32]).unwrap()
}

pub fn node_call(node: &str, seed: u8) -> Icall {
    Icall {
        node: Some(node.to_owned()),
        public_key: Some(node_key(seed)),
        ..Icall::default()
    }
}

/// The listener's call: a renewal, asked for with the certificate of this serial.
pub fn renew_call(node: &str, seed: u8, asks: &str) -> Icall {
    Icall {
        serial: Some(asks.to_owned()),
        ..node_call(node, seed)
    }
}

pub fn revoke_person_call(serial: &str, who: &str, reason: &str) -> Icall {
    Icall {
        kind: Some("person".to_owned()),
        who: Some(who.to_owned()),
        reason: Some(reason.to_owned()),
        serial: Some(serial.to_owned()),
        ..Icall::default()
    }
}

pub fn revoke_node_call(who: &str, reason: &str) -> Icall {
    Icall {
        kind: Some("node".to_owned()),
        who: Some(who.to_owned()),
        reason: Some(reason.to_owned()),
        ..Icall::default()
    }
}

pub fn export_call(reason: &str) -> Icall {
    Icall {
        reason: Some(reason.to_owned()),
        ..Icall::default()
    }
}

/// The call of an operation that takes none of the keys of the others: what a right call looks like.
pub fn call_for(op: Op) -> Icall {
    match op {
        Op::Init => init_call(),
        Op::IssuePerson => person_call("admin-ops"),
        Op::IssueNode => node_call("web-1", 7),
        Op::Revoke => revoke_person_call(&"ab".repeat(16), "admin-old", "revoked"),
        Op::ServerCerts => Icall::default(),
        Op::ExportKeys => export_call("seal"),
    }
}

/// The line that opens a key in PEM. It is made here in two parts so that no file of the tree has that line, which
/// is what `cargo xtask no-secrets` looks for.
pub fn key_open() -> String {
    format!("-----BEGIN {}-----\n", "PRIVATE KEY")
}

pub fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

pub fn read_text(path: &Path) -> String {
    String::from_utf8(read(path)).unwrap()
}

/// The certificate in a PEM file that may hold a key before it.
pub fn certificate_of(text: &str) -> Vec<u8> {
    let (_, from) = text.split_once("-----BEGIN CERTIFICATE-----").unwrap();
    sw_pki::pem_decode(&format!("-----BEGIN CERTIFICATE-----{from}"), "CERTIFICATE").unwrap()
}

/// The denylist as it is on disk, read as a reader reads it.
pub fn denylist(layout: &Layout) -> sw_docs::Denylist {
    sw_docs::Denylist::parse(&read(&layout.denylist())).unwrap()
}
