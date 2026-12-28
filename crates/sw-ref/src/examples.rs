//! The worked examples of `docs/contracts/examples/`, made again in memory, byte for byte.
//!
//! This is the port of the phase 0 scripts `build_examples.py`, `batchb.py`, `batchc.py` and
//! `batchd.py`. Every key that makes a signature here is a fixed test seed. Some files cannot be
//! made again from the recipe, because they hold a key or a signature of a real OpenSSH key or a
//! certificate of OpenSSL, and the private halves were thrown away. They are fixed data: this
//! module reads them from the committed folder, uses their public parts, and checks them, but
//! never writes them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::b64;
use crate::frames::{AGENT_DOOR, ANSWER, Sender, pack, unpack_local, unpack_wire, unpack_wire_2};
use crate::prim::{digest_text, ed25519_public, hex, sha256};
use crate::schemas;
use crate::sshsig::{
    self, allowed_signers_key, authorized_line, ed25519_blob, fingerprint, make_sk_signature,
};
use crate::text::{self, Schema};

/// What can go wrong while making the examples. The paths are ours, never the sender's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// A fixed file that the recipe needs is not there.
    MissingFixed(&'static str),
    /// A fixed file is there but is not what the recipe needs.
    BadFixed(&'static str),
    /// A document made here is not canonical under its own schema.
    NotCanonical(&'static str),
    /// A key or a signature could not be made.
    Crypto,
}

/// The files that cannot be made again, in the examples folder. They are read, used and
/// checked, never written.
pub const FIXED: [&str; 22] = [
    "access/access-ca.cnf",
    "access/access-ca.pem",
    "access/access-server.ext",
    "access/access-server.pem",
    "access/agent-ca.cnf",
    "access/agent-ca.pem",
    "access/agent-server.ext",
    "access/agent-server.pem",
    "access/node.ext",
    "access/node.pem",
    "access/person.ext",
    "access/person.pem",
    "api/allowed_signers_enrol",
    "api/enrol",
    "api/enrol.sig",
    "wire/allowed_signers_csr",
    "wire/allowed_signers_node",
    "wire/csr.sig",
    "wire/logs.sig",
    "wire/receipt1.sig",
    "wire/receipt2.sig",
    "wire/report.sig",
];

/// The fixed files, as they were read from the committed folder.
#[derive(Debug, Clone, Default)]
pub struct Fixed {
    files: BTreeMap<&'static str, Vec<u8>>,
}

impl Fixed {
    /// Reads the fixed files from `dir`. The ones that are not there are left out, and the
    /// builder then says which it needs.
    #[must_use]
    pub fn read(dir: &Path) -> Self {
        let mut files = BTreeMap::new();
        for path in FIXED {
            if let Ok(bytes) = std::fs::read(dir.join(path)) {
                files.insert(path, bytes);
            }
        }
        Self { files }
    }

    /// One fixed file.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }

    fn need(&self, path: &'static str) -> Result<&[u8], BuildError> {
        self.get(path).ok_or(BuildError::MissingFixed(path))
    }

    fn text(&self, path: &'static str) -> Result<&str, BuildError> {
        std::str::from_utf8(self.need(path)?).map_err(|_| BuildError::BadFixed(path))
    }

    /// The `type base64` key of an `allowed_signers` file of one line.
    fn signers_key(&self, path: &'static str) -> Result<String, BuildError> {
        let key = allowed_signers_key(self.text(path)?.trim_end_matches('\n'))
            .ok_or(BuildError::BadFixed(path))?;
        if crate::types::check(crate::types::Ty::PubkeySw, &key) {
            Ok(key)
        } else {
            Err(BuildError::BadFixed(path))
        }
    }

    /// The SHA-256 digest of the DER of the certificate in a PEM file.
    fn certificate_digest(&self, path: &'static str) -> Result<String, BuildError> {
        let text = self.text(path)?;
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = b64::decode(body.as_bytes()).ok_or(BuildError::BadFixed(path))?;
        if der.first() != Some(&0x30) {
            return Err(BuildError::BadFixed(path));
        }
        Ok(digest_text(&der))
    }
}

/// A software stand-in for a security key, made from a fixed test seed.
pub(crate) struct Stand {
    pub(crate) seed: [u8; 32],
    pub(crate) line: String,
    pub(crate) fingerprint: String,
}

impl Stand {
    /// The seed is `fill` repeated, with `last` as its last byte. Test values only.
    pub(crate) fn new(fill: u8, last: u8) -> Result<Self, BuildError> {
        let mut seed = [fill; 32];
        if let Some(b) = seed.last_mut() {
            *b = last;
        }
        let public = ed25519_public(&seed).ok_or(BuildError::Crypto)?;
        let blob = sshsig::sk_blob(&public, b"ssh:");
        let line = authorized_line(&blob).ok_or(BuildError::Crypto)?;
        Ok(Self {
            seed,
            fingerprint: fingerprint(&blob),
            line,
        })
    }

    /// A signature with the touch flag set, as the stand-in makes it.
    pub(crate) fn sign(
        &self,
        message: &[u8],
        namespace: &[u8],
        counter: u32,
    ) -> Result<Vec<u8>, BuildError> {
        make_sk_signature(&self.seed, message, namespace, b"ssh:", 0x01, counter)
            .map(|(file, _)| file)
            .ok_or(BuildError::Crypto)
    }
}

/// The four stand-in keys of batch A. Their seeds are fixed test values.
pub(crate) struct Keys {
    pub(crate) lead: Stand,
    pub(crate) dev: Stand,
    pub(crate) ops: Stand,
    pub(crate) owner: Stand,
}

impl Keys {
    pub(crate) fn new() -> Result<Self, BuildError> {
        Ok(Self {
            lead: Stand::new(0x11, 0x01)?,
            dev: Stand::new(0x22, 0x02)?,
            ops: Stand::new(0x33, 0x03)?,
            owner: Stand::new(0x44, 0x04)?,
        })
    }
}

/// The lines of a document, joined with LF and ending in LF. An empty line is an empty string.
fn doc(lines: &[String]) -> Vec<u8> {
    let mut text = lines.join("\n");
    text.push('\n');
    text.into_bytes()
}

fn lines(items: &[&str]) -> Vec<u8> {
    doc(&items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
}

/// The files made so far, in the order they were made.
#[derive(Debug, Clone, Default)]
pub struct Built {
    files: Vec<(&'static str, Vec<u8>)>,
}

impl Built {
    /// Every file made, as (path, bytes), in the order of making.
    #[must_use]
    pub fn files(&self) -> &[(&'static str, Vec<u8>)] {
        &self.files
    }

    /// One file by its path.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, b)| b.as_slice())
    }

    fn put(&mut self, path: &'static str, bytes: Vec<u8>) {
        self.files.push((path, bytes));
    }

    fn doc(
        &mut self,
        path: &'static str,
        bytes: Vec<u8>,
        schema: &Schema,
    ) -> Result<(), BuildError> {
        text::check(&bytes, schema).map_err(|_| BuildError::NotCanonical(path))?;
        self.put(path, bytes);
        Ok(())
    }

    fn need(&self, path: &'static str) -> Result<&[u8], BuildError> {
        self.get(path).ok_or(BuildError::MissingFixed(path))
    }
}

/// The paths of all the files that are made, in the order of the folder.
pub const GENERATED: [&str; 81] = [
    "allowed_signers_intent",
    "allowed_signers_list",
    "allowed_signers_owner",
    "api/allowed",
    "api/allowed_signers_request",
    "api/answer",
    "api/ask",
    "api/challenge",
    "api/challenge.sig",
    "api/changes",
    "api/error",
    "api/held",
    "api/keys",
    "api/nodeconf",
    "api/open",
    "api/proposals",
    "api/sending",
    "api/session",
    "api/session-link",
    "api/sw.conf",
    "api/swnode",
    "install/config",
    "install/denylist",
    "install/first-person",
    "intent",
    "intent-2",
    "intent-2-photos",
    "intent-2-photos.admin-lead.sig",
    "intent-2.admin-lead.sig",
    "intent.admin-dev.sig",
    "intent.admin-lead.sig",
    "internal/frame-accepted.bin",
    "internal/frame-busy.bin",
    "internal/frame-ok.bin",
    "internal/frame-report.bin",
    "internal/hcall-decide",
    "internal/hcall-logs",
    "internal/hcall-position",
    "internal/hcall-report",
    "internal/icall-export",
    "internal/icall-init",
    "internal/icall-issued",
    "internal/icall-node",
    "internal/icall-person",
    "internal/icall-revoke",
    "internal/icall-revoke-node",
    "internal/issuerstate",
    "internal/journal.bin",
    "internal/nodekey",
    "internal/noderecord",
    "internal/nodeserials",
    "internal/nodestate",
    "internal/window",
    "list",
    "list.admin-lead.sig",
    "owner",
    "policy",
    "policy-2",
    "policy.sig",
    "wire/bye",
    "wire/click",
    "wire/csr",
    "wire/frame-click.bin",
    "wire/frame-hello-2.bin",
    "wire/frame-hello.bin",
    "wire/frame-work.bin",
    "wire/frame-workack.bin",
    "wire/hello",
    "wire/hello-2",
    "wire/logs",
    "wire/logs.body",
    "wire/read",
    "wire/receipt-click",
    "wire/receipt1",
    "wire/receipt2",
    "wire/report",
    "wire/stored",
    "wire/welcome",
    "wire/work",
    "wire/workack",
    "wire/workack-2",
];

/// The name of the schema that reads a document file of the examples, if it is a document.
#[must_use]
pub fn schema_of(path: &str) -> Option<&'static str> {
    let not_a_document = path.starts_with("access/")
        || path.contains("allowed_signers")
        || path.ends_with(".sig")
        || path.ends_with(".bin")
        || path.ends_with(".body");
    if not_a_document {
        return None;
    }
    let name = path.rsplit('/').next()?;
    let schema = match name {
        "receipt1" | "receipt2" => "receipt",
        "receipt-click" => return Some("receipt-2"),
        "click" => return Some("click"),
        "ask" => return Some("ask"),
        "answer" => return Some("answer"),
        "open" => return Some("open"),
        "window" => return Some("window"),
        "allowed" => return Some("allowed"),
        "sending" => return Some("sending"),
        "changes" => return Some("changes"),
        "proposals" => return Some("proposals"),
        "held" => return Some("held"),
        "session" | "session-link" => return Some("session"),
        "hello-2" => "hello",
        "workack-2" => return Some("workack-2"),
        "policy-2" => return Some("policy-2"),
        "intent-2" | "intent-2-photos" => return Some("intent-2"),
        "list" => return Some("list"),
        "first-person" => "person",
        n if n.starts_with("hcall-") => "hcall",
        n if n.starts_with("icall-") => "icall",
        n => n,
    };
    schemas::ALL
        .iter()
        .find(|n| n.name == schema)
        .map(|n| n.name)
}

/// The two approvals of C2 8.
const WEB: &str = "format = starwalk-intent
version = 2
id = 3m8v1x7c5n2b9k4j6h0g8f3d2s
node = app-1
app = web
environment = production
generation = 1
created = 1798106400
expires = 1798110000
proposer = admin-lead
action = deploy
wait_days = 3
updates = show
page = web 80

[container web]
image = docker.io/library/nginx
line = 1.*.*
version = 1.29.4
digest = sha256:1874c261eea6610b39a99058422701c857c2abe1d7b8f197b927a72a0f7b5409
rights = usual
port = 80
health = tcp 80
";
const PHOTOS: &str = "format = starwalk-intent
version = 2
id = 5q2w8r4t6y1p9a3s7d0f5g2h4j
node = app-1
app = photos
environment = production
generation = 1
created = 1798106460
expires = 1798110060
proposer = admin-lead
action = deploy
wait_days = 3
updates = show
page = server 3001
left_out = server: extra_hosts, the server itself

[container database]
image = docker.io/library/postgres
line = 16.*-alpine
version = 16.9-alpine
digest = sha256:26575987c12f53b1a42af45aaf6b0989d725ac88ee780cd15e509a33600a78a0
from_docker = ea34ce586a0ec7bff9eddd73f20efac3b6472abf9173d37998940e2cd833ebe3
rights = usual
health = run
health_arg = pg_isready
health_arg = -U
health_arg = photos
health_wait = 60
shm_mb = 128
stop_wait = 30
setting = POSTGRES_DB=photos
setting = POSTGRES_USER=photos
kept = POSTGRES_PASSWORD
mount = data database write /var/lib/postgresql/data

[container server]
image = registry.example.com/photos/server
line = 2.*.*
version = 2.4.1
digest = sha256:9b2bdb5cd8864054b35867b1dc7409e8a7c3419d312a04e0525819eeb0576e6f
from_docker = 3fd14685773d8cf6e2358372771d5c189f39b91b3de5895a0a142a6339f08ef3
called = photos_server
rights = usual
access = device graphics /dev/dri /dev/dri
port = 3001
health = http 3001 /api/ping
needs = database healthy
setting = DB_HOST=database
setting = GREETING=Sch\\u{f6}ne Fotos
setting = TZ=Europe/Berlin
kept = DB_PASSWORD
mount = file photos-yml read /etc/photos.yml
mount = lent photos write /photos
mount = data thumbs write /thumbs

[data database]
copy = yes
from_docker = photos_db

[data thumbs]
copy = no
from_docker = /srv/photos/thumbs

[file photos-yml]
digest = sha256:2677bf1ddabc1c4f2ab96e472d87a537b844f5f588f74f0520d914937e211e53
bytes = 10

[lent photos]
path = /mnt/photos
user = 1000:1000
";

/// The two approvals and the list that signs both with one touch, each signed.
fn approvals(out: &mut Built, k: &Keys) -> Result<(), BuildError> {
    let list = format!(
        "format = starwalk-list\nversion = 1\napproval = {}\napproval = {}\n",
        digest_text(PHOTOS.as_bytes()),
        digest_text(WEB.as_bytes())
    );
    for (path, signed, group, text, namespace, counter) in [
        (
            "intent-2",
            "intent-2.admin-lead.sig",
            "intent-2",
            WEB,
            "starwalk-intent",
            21,
        ),
        (
            "intent-2-photos",
            "intent-2-photos.admin-lead.sig",
            "intent-2",
            PHOTOS,
            "starwalk-intent",
            22,
        ),
        (
            "list",
            "list.admin-lead.sig",
            "list",
            list.as_str(),
            "starwalk-list",
            23,
        ),
    ] {
        crate::v2::check(group, text.as_bytes(), None)
            .map_err(|_| BuildError::NotCanonical(path))?;
        out.put(path, text.as_bytes().to_vec());
        out.put(
            signed,
            k.lead
                .sign(text.as_bytes(), namespace.as_bytes(), counter)?,
        );
    }
    Ok(())
}

/// The files of version 2: the policy of a new server (C3 9), a click (C2 9.1), its receipt (C6 10), what `sw` asks and hears (C8 5), and three frames
/// of the agent protocol (C5 12).
fn version_2(out: &mut Built, k: &Keys) -> Result<(), BuildError> {
    let environment = |name: &str| {
        format!(
            "\n[environment {name}]\nsigners = 1\nverify_required = no\n\
             clicks = backup,restart,start,stop,undo,update\n\
             accesses = all-rights,containers,device,docker,home,open,vpn\nrights = usual\n\
             lend = /media,/mnt,/srv\nwait_days_min = 0\nmemory_named = no\n"
        )
    };
    let policy = format!(
        "format = starwalk-policy\nversion = 2\npolicy_version = 1\napplies_to = app-1\nmax_validity = 3600\n\
         registries = codeberg.org,data.forgejo.org,docker.elastic.co,docker.io,gcr.io,ghcr.io,lscr.io,\
         mcr.microsoft.com,public.ecr.aws,quay.io,registry.gitlab.com,registry.k8s.io\n\
         docker = production\ndevices = graphics,serial,tuner\npower_config = no\npower_self_update = no\n\
         power_server_docker = no\npower_server_network = no\npower_software_keys = no\n{}{}\n\
         [signer admin-lead]\nkey_1 = {}\napps = *\nactions = deploy,remove\n",
        environment("production"),
        environment("staging"),
        k.lead.line
    );
    let click = "format = starwalk-click\nversion = 1\nid = 7a4c2e9g1j5m8p3r6t0v4x7z2b\nnode = app-1\n\
                 created = 1799006400\nverb = update\napp = photos\nby = admin-lead\n";
    let receipt = format!(
        "format = starwalk-receipt\nversion = 2\nnode = app-1\nepoch = 1798100000\nrseq = 18\n\
         prev = sha256:2ff37b534631f53c5ed01216b1527f2af8bb817e1d70ea919a2862b3504d097d\ntime = 1799006442\n\
         kind = click\ndigest = {}\nref = 7a4c2e9g1j5m8p3r6t0v4x7z2b\naction = update\nby = admin-lead\n\
         result = applied\ncode = ok\npolicy_version = 1\napp = photos\n\
         approval = sha256:208f5f1a44efd85c97c93f0f152c7b4883766c9b73183adfa9edcb9087bd9d80\n\
         image = database docker.io/library/postgres 16.9-alpine \
         sha256:26575987c12f53b1a42af45aaf6b0989d725ac88ee780cd15e509a33600a78a0 1798106471\n\
         image = server registry.example.com/photos/server 2.5.0 \
         sha256:095f3557afc03987999c889c507e9385ef36dc4afd743fe0c4eec13455cdbbc5 1798706400\n\
         copy = 1799006412\nundo_until = 1799611242\n",
        digest_text(click.as_bytes())
    );
    // C8 5: the two approvals of C2 8 in their list, signed once, and one more that nobody signed.
    let list = digest_text(out.need("list")?);
    let photos = digest_text(PHOTOS.as_bytes());
    let waits = |id: &str, app: &str, created: u64, digest: &str| {
        let short = id.get(..8).unwrap_or(id);
        format!(
            "\n[proposal {short}]\nid = {id}\nnode = app-1\napp = {app}\nenvironment = production\naction = deploy\n\
             proposer = admin-lead\ncreated = {created}\nexpires = {}\ndigest = {digest}\nlist = {list}\nsignatures = 1\n",
            created + 3600
        )
    };
    let proposals = format!(
        "format = starwalk-proposals\nversion = 2\ntime = 1798106520\n{}{}\
         \n[proposal 7d4g7j0m]\nid = 7d4g7j0m3q6t9w2z5b8e1h4n8k\nnode = app-2\naction = unlock\nproposer = admin-dev\n\
         created = 1798106490\nexpires = 1798110090\n\
         digest = sha256:2ff37b534631f53c5ed01216b1527f2af8bb817e1d70ea919a2862b3504d097d\nsignatures = 0\n",
        waits(
            "3m8v1x7c5n2b9k4j6h0g8f3d2s",
            "web",
            1_798_106_400,
            &digest_text(WEB.as_bytes())
        ),
        waits(
            "5q2w8r4t6y1p9a3s7d0f5g2h4j",
            "photos",
            1_798_106_460,
            &photos
        ),
    );
    let held = format!(
        "format = starwalk-work\nversion = 2\nkind = intent\nid = 5q2w8r4t6y1p9a3s7d0f5g2h4j\ndigest = {photos}\n\
         files = 10\nlist = {list}\nsignatures = 0\nlist_signatures = 1\n"
    );
    // C8 5: what a person chose for the second of them on a page.
    let changes = format!(
        "format = starwalk-changes\nversion = 1\nnode = app-1\napp = photos\napproval = {photos}\nby = admin-lead\n\
         time = 1798107000\nchange = set - updates self\nchange = set - memory_mb 2048\n\
         change = set server setting LOG_LEVEL=only errors\nchange = drop server setting TZ\n\
         change = set server access home\n"
    );
    let workack = "format = starwalk-workack\nversion = 2\nid = 7a4c2e9g1j5m8p3r6t0v4x7z2b\nstatus = received\n";
    out.doc(
        "wire/hello-2",
        lines(&[
            "format = starwalk-hello",
            "version = 1",
            "node = app-1",
            "agent_version = 0.2.0",
            "protocols = 2",
            "time = 1799006390",
            "epoch = 1798100000",
            "rseq = 17",
            "stored = 17",
        ]),
        &schemas::HELLO,
    )?;
    for (path, text, group) in [
        ("policy-2", policy.as_str(), "policy-2"),
        ("wire/click", click, "click"),
        (
            "api/ask",
            "format = starwalk-ask\nversion = 1\nverb = stop\napp = photos\n",
            "ask",
        ),
        (
            "api/answer",
            "format = starwalk-answer\nversion = 1\nid = 7a4c2e9g1j5m8p3r6t0v4x7z2b\nstatus = received\n",
            "answer",
        ),
        (
            "api/session",
            "format = starwalk-session\nversion = 2\nperson = admin-ops\ntoken = 2m9x4k7c1v8b3n6q0r5s9t2w4y\nexpires = 1797607400\n",
            "session",
        ),
        (
            "api/open",
            "format = starwalk-open\nversion = 1\ncode = 4c7n0w3z6r9t2y5b8d1f4h7k0m\n",
            "open",
        ),
        (
            "api/allowed",
            "format = starwalk-allowed\nversion = 1\npublisher = docker.io/example\npublisher = registry.example.com/photos\n",
            "allowed",
        ),
        (
            "internal/window",
            "format = starwalk-window\nversion = 1\nrelease = 0.2.0\n",
            "window",
        ),
        (
            "api/session-link",
            "format = starwalk-session\nversion = 2\nperson = admin-ops\ntoken = 6t9y2b5d8f1h4k7n0q3s6v9x2z\nexpires = 1797604700\nabout = deploy app-1 photos\n",
            "session",
        ),
        (
            "api/sending",
            "format = starwalk-sending\nversion = 1\napprovals = 2\nfiles = yes\nlist = yes\nsignature = yes\n",
            "sending",
        ),
        ("api/proposals", proposals.as_str(), "proposals"),
        ("api/changes", changes.as_str(), "changes"),
        ("api/held", held.as_str(), "held"),
        ("wire/receipt-click", receipt.as_str(), "receipt-2"),
        ("wire/workack-2", workack, "workack-2"),
    ] {
        crate::v2::check(group, text.as_bytes(), None)
            .map_err(|_| BuildError::NotCanonical(path))?;
        out.put(path, text.as_bytes().to_vec());
    }
    for (path, ftype, part, sender) in [
        ("wire/frame-hello-2.bin", 0x01, "wire/hello-2", Sender::Node),
        ("wire/frame-click.bin", 0x13, "wire/click", Sender::Horizon),
        (
            "wire/frame-workack.bin",
            0x12,
            "wire/workack-2",
            Sender::Node,
        ),
    ] {
        let frame = pack(ftype, &[out.need(part)?]).ok_or(BuildError::Crypto)?;
        unpack_wire_2(&frame, sender).map_err(|_| BuildError::NotCanonical(path))?;
        out.put(path, frame);
    }
    Ok(())
}

/// Makes every file that can be made again.
///
/// # Errors
///
/// A [`BuildError`] when a fixed file is missing or wrong, or a document is not canonical.
pub fn build(fixed: &Fixed) -> Result<Built, BuildError> {
    let k = Keys::new()?;
    let mut out = Built::default();

    // ---------------------------------------------------------------- batch A
    let policy = doc(&[
        "format = starwalk-policy".into(),
        "version = 1".into(),
        "policy_version = 7".into(),
        "applies_to = app-1".into(),
        "max_validity = 3600".into(),
        "registries = registry.example.com".into(),
        "memory_mb_per_app = 512".into(),
        "cpu_millis_per_app = 2000".into(),
        "apps_max = 20".into(),
        "power_config = no".into(),
        "power_self_update = no".into(),
        "power_software_keys = no".into(),
        String::new(),
        "[environment production]".into(),
        "signers = 2".into(),
        String::new(),
        "[environment staging]".into(),
        "signers = 1".into(),
        String::new(),
        "[app shop]".into(),
        "environment = production".into(),
        String::new(),
        "[signer admin-dev]".into(),
        format!("key_1 = {}", k.dev.line),
        "apps = shop".into(),
        "actions = deploy,remove".into(),
        String::new(),
        "[signer admin-lead]".into(),
        format!("key_1 = {}", k.lead.line),
        "apps = *".into(),
        "actions = deploy,remove".into(),
        String::new(),
        "[signer admin-ops]".into(),
        format!("key_1 = {}", k.ops.line),
        "apps = *".into(),
        "actions = deploy,remove".into(),
    ]);
    let created: u64 = 1_797_603_410;
    let intent = doc(&[
        "format = starwalk-intent".into(),
        "version = 1".into(),
        "id = 7k2f9qxm4a8b6c3d5e1g0h2j4n".into(),
        "node = app-1".into(),
        "app = shop".into(),
        "environment = production".into(),
        "generation = 42".into(),
        format!("created = {created}"),
        format!("expires = {}", created + 3600),
        "proposer = admin-dev".into(),
        "action = deploy".into(),
        "reason = Release 2026.12.3: checkout fix".into(),
        "image = registry.example.com/shop@sha256:3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3".into(),
        "port = 8080".into(),
        "health = http:/healthz".into(),
        "health_wait = 30".into(),
        "memory_mb = 256".into(),
    ]);
    let owner = doc(&[
        "format = starwalk-owner".into(),
        "version = 1".into(),
        "required = 1".into(),
        format!("key_1 = {}", k.owner.line),
    ]);
    out.doc("policy", policy.clone(), &schemas::POLICY)?;
    out.doc("intent", intent.clone(), &schemas::INTENT)?;
    out.doc("owner", owner, &schemas::OWNER)?;
    let sig_lead = k.lead.sign(&intent, b"starwalk-intent", 12)?;
    let sig_dev = k.dev.sign(&intent, b"starwalk-intent", 3)?;
    out.put("intent.admin-lead.sig", sig_lead.clone());
    out.put("intent.admin-dev.sig", sig_dev.clone());
    out.put("policy.sig", k.owner.sign(&policy, b"starwalk-policy", 5)?);
    let signers = |ns: &str, who: &[(&str, &Stand)]| -> Vec<u8> {
        let text: String = who
            .iter()
            .map(|(n, s)| format!("{n} namespaces=\"{ns}\" {}\n", s.line))
            .collect();
        text.into_bytes()
    };
    out.put(
        "allowed_signers_intent",
        signers(
            "starwalk-intent",
            &[
                ("admin-dev", &k.dev),
                ("admin-lead", &k.lead),
                ("admin-ops", &k.ops),
            ],
        ),
    );
    out.put(
        "allowed_signers_list",
        signers("starwalk-list", &[("admin-lead", &k.lead)]),
    );
    out.put(
        "allowed_signers_owner",
        signers("starwalk-policy", &[("owner", &k.owner)]),
    );

    // ---------------------------------------------------------------- batch B
    let tls_line = fixed.signers_key("wire/allowed_signers_csr")?;
    let epoch: u64 = 1_797_599_000;
    let zero = format!("sha256:{}", "0".repeat(64));
    out.doc(
        "wire/hello",
        doc(&[
            "format = starwalk-hello".into(),
            "version = 1".into(),
            "node = app-1".into(),
            "agent_version = 0.1.0".into(),
            "protocols = 1".into(),
            "time = 1797603700".into(),
            format!("epoch = {epoch}"),
            "rseq = 2".into(),
            "stored = 1".into(),
        ]),
        &schemas::HELLO,
    )?;
    out.doc(
        "wire/welcome",
        lines(&[
            "format = starwalk-welcome",
            "version = 1",
            "protocol = 1",
            "time = 1797603701",
            "ping = 30",
            "idle = 90",
        ]),
        &schemas::WELCOME,
    )?;
    out.doc(
        "wire/bye",
        lines(&["format = starwalk-bye", "version = 1", "code = replaced"]),
        &schemas::BYE,
    )?;
    out.doc(
        "wire/work",
        doc(&[
            "format = starwalk-work".into(),
            "version = 1".into(),
            "kind = intent".into(),
            "id = 7k2f9qxm4a8b6c3d5e1g0h2j4n".into(),
            format!("digest = {}", digest_text(&intent)),
            "signatures = 2".into(),
        ]),
        &schemas::WORK,
    )?;
    out.doc(
        "wire/workack",
        lines(&[
            "format = starwalk-workack",
            "version = 1",
            "id = 7k2f9qxm4a8b6c3d5e1g0h2j4n",
            "status = received",
        ]),
        &schemas::WORKACK,
    )?;
    out.doc(
        "wire/read",
        lines(&[
            "format = starwalk-read",
            "version = 1",
            "id = 3q8d5n1w7r2t4y6b9c0e2f4g6h",
            "kind = logs",
            "app = shop",
            "lines = 3",
            "since = 1797603400",
        ]),
        &schemas::READ,
    )?;
    out.doc(
        "wire/stored",
        doc(&[
            "format = starwalk-stored".into(),
            "version = 1".into(),
            format!("epoch = {epoch}"),
            "rseq = 2".into(),
        ]),
        &schemas::STORED,
    )?;
    out.doc(
        "wire/csr",
        doc(&[
            "format = starwalk-csr".into(),
            "version = 1".into(),
            "node = app-1".into(),
            "purpose = renew".into(),
            format!("public_key = {tls_line}"),
            "time = 1797603700".into(),
        ]),
        &schemas::CSR,
    )?;
    let receipt1 = doc(&[
        "format = starwalk-receipt".into(),
        "version = 1".into(),
        "node = app-1".into(),
        format!("epoch = {epoch}"),
        "rseq = 1".into(),
        format!("prev = {zero}"),
        "time = 1797600000".into(),
        "kind = bundle".into(),
        format!("digest = {}", digest_text(&policy)),
        "result = installed".into(),
        "code = ok".into(),
        "policy_version = 7".into(),
        String::new(),
        "[signature 1]".into(),
        format!("key = {}", k.owner.fingerprint),
        "flags = 1".into(),
        "counter = 5".into(),
        "result = counted".into(),
    ]);
    let receipt2 = doc(&[
        "format = starwalk-receipt".into(),
        "version = 1".into(),
        "node = app-1".into(),
        format!("epoch = {epoch}"),
        "rseq = 2".into(),
        format!("prev = {}", digest_text(&receipt1)),
        "time = 1797603527".into(),
        "kind = intent".into(),
        format!("digest = {}", digest_text(&intent)),
        "ref = 7k2f9qxm4a8b6c3d5e1g0h2j4n".into(),
        "result = applied".into(),
        "code = ok".into(),
        "policy_version = 7".into(),
        "app = shop".into(),
        "generation = 42".into(),
        String::new(),
        "[signature 1]".into(),
        format!("key = {}", k.dev.fingerprint),
        "person = admin-dev".into(),
        "flags = 1".into(),
        "counter = 3".into(),
        "result = counted".into(),
        String::new(),
        "[signature 2]".into(),
        format!("key = {}", k.lead.fingerprint),
        "person = admin-lead".into(),
        "flags = 1".into(),
        "counter = 12".into(),
        "result = counted".into(),
    ]);
    out.doc("wire/receipt1", receipt1.clone(), &schemas::RECEIPT)?;
    out.doc("wire/receipt2", receipt2.clone(), &schemas::RECEIPT)?;
    let report = doc(&[
        "format = starwalk-report".into(),
        "version = 1".into(),
        "node = app-1".into(),
        format!("epoch = {epoch}"),
        "seq = 1520".into(),
        "time = 1797603600".into(),
        "rseq = 2".into(),
        format!("rdigest = {}", digest_text(&receipt2)),
        "agent_version = 0.1.0".into(),
        "policy_version = 7".into(),
        format!("policy_digest = {}", digest_text(&policy)),
        "policy_source = bundle".into(),
        "state = ok".into(),
        "clock_synced = yes".into(),
        "cert_expires = 1800195000".into(),
        "uptime = 1209600".into(),
        "os = Debian GNU/Linux 13 (trixie)".into(),
        "kernel = 6.12.48-amd64".into(),
        "arch = x86_64".into(),
        "runtime = Podman 5.4.0, rootless".into(),
        "cpu_percent = 22".into(),
        "memory_percent = 63".into(),
        "disk_percent = 38".into(),
        String::new(),
        "[app shop]".into(),
        "environment = production".into(),
        "generation = 42".into(),
        "image = registry.example.com/shop@sha256:3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3".into(),
        "state = running".into(),
        "since = 1797603527".into(),
        "restarts = 0".into(),
    ]);
    out.doc("wire/report", report.clone(), &schemas::REPORT)?;
    let logs_body: &[u8] = b"2026-12-18T14:18:47Z shop listening on :8080\n2026-12-18T14:18:49Z GET /healthz 200 1ms\n2026-12-18T14:19:20Z GET /cart 200 14ms\n";
    out.doc(
        "wire/logs",
        doc(&[
            "format = starwalk-logs".into(),
            "version = 1".into(),
            "node = app-1".into(),
            "id = 3q8d5n1w7r2t4y6b9c0e2f4g6h".into(),
            "app = shop".into(),
            "time = 1797603620".into(),
            "lines = 3".into(),
            format!("bytes = {}", logs_body.len()),
            "truncated = no".into(),
            format!("body = {}", digest_text(logs_body)),
        ]),
        &schemas::LOGS,
    )?;
    out.put("wire/logs.body", logs_body.to_vec());
    let hello_frame = pack(0x01, &[out.need("wire/hello")?]).ok_or(BuildError::Crypto)?;
    let work_frame = pack(
        0x10,
        &[out.need("wire/work")?, &intent, &sig_lead, &sig_dev],
    )
    .ok_or(BuildError::Crypto)?;
    out.put("wire/frame-hello.bin", hello_frame);
    out.put("wire/frame-work.bin", work_frame);

    // ---------------------------------------------------------------- batch C
    let person_digest = fixed.certificate_digest("access/person.pem")?;
    out.doc(
        "api/challenge",
        doc(&[
            "format = starwalk-challenge".into(),
            "version = 1".into(),
            "person = admin-ops".into(),
            "nonce = 5h1c8e3z7p0w2d4r6t9y1a3b5c".into(),
            "time = 1797603800".into(),
            format!("cert = {person_digest}"),
        ]),
        &schemas::CHALLENGE,
    )?;
    out.doc(
        "api/error",
        lines(&[
            "format = starwalk-error",
            "version = 1",
            "code = rate",
            "retry = 60",
        ]),
        &schemas::ERROR,
    )?;
    out.doc(
        "api/nodeconf",
        lines(&[
            "format = starwalk-nodeconf",
            "version = 1",
            "node = app-3",
            "horizon = 10.0.0.5",
            "agent_port = 9443",
        ]),
        &schemas::NODECONF,
    )?;
    out.doc(
        "api/sw.conf",
        doc(&[
            "format = starwalk-swconf".into(),
            "version = 1".into(),
            "horizon = 10.0.0.5".into(),
            "people_port = 8443".into(),
            "person = admin-ops".into(),
            "key = /Users/admin-ops/.ssh/id_ed25519_sk".into(),
        ]),
        &schemas::SWCONF,
    )?;
    // What `sw` keeps about app-3 once it has pinned it, with the report key of its enrolment.
    let app3_report = fixed
        .text("api/enrol")?
        .lines()
        .find_map(|l| l.strip_prefix("report_key = "))
        .ok_or(BuildError::BadFixed("api/enrol"))?
        .to_string();
    out.doc(
        "api/swnode",
        doc(&[
            "format = starwalk-swnode".into(),
            "version = 1".into(),
            "node = app-3".into(),
            format!("report_key = {app3_report}"),
            "pinned = 1797604020".into(),
            "epoch = 1797604000".into(),
            "rseq = 1".into(),
            format!(
                "rdigest = {}",
                digest_text(b"the first receipt of app-3, example bytes")
            ),
            "seq = 1".into(),
        ]),
        &schemas::SWNODE,
    )?;
    out.doc(
        "api/keys",
        doc(&[
            "format = starwalk-keys".into(),
            "version = 1".into(),
            "person = admin-ops".into(),
            format!("key_1 = {}", k.ops.line),
        ]),
        &schemas::KEYS,
    )?;
    // the hash is random bytes in the example, and the two strings below are what the phase 0
    // script drew from Python's Mersenne twister seeded with 1218. This crate keeps them as data.
    out.doc(
        "install/first-person",
        doc(&[
            "format = starwalk-person".into(),
            "version = 1".into(),
            "name = admin-ops".into(),
            "role = admin".into(),
            "hash = $argon2id$v=19$m=65536,t=3,p=1$SDgGvyIbYk/G9claBBjJBA$hvTKS2f8/svhV0RxYA8QIyuwRcOjTmLm+nhNEpgudBo".into(),
            "serial = 5c1e7b4d0a93f2e86d1b3c5a7f409a02".into(),
            "digest = sha256:280a7655f3abe9e60f977153e9f5509102e8c958a94e649fa29bd54c58ec3c5e".into(),
            format!("key_1 = {}", k.ops.line),
            "created = 1797603000".into(),
        ]),
        &schemas::PERSON,
    )?;
    out.doc(
        "install/denylist",
        lines(&[
            "format = starwalk-denylist",
            "version = 1",
            "updated = 1797603000",
            "",
            "[serial 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053]",
            "kind = person",
            "who = admin-old",
            "time = 1797000000",
            "reason = revoked",
            "",
            "[serial 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e]",
            "kind = node",
            "who = app-2",
            "time = 1797500000",
            "reason = replaced",
        ]),
        &schemas::DENYLIST,
    )?;
    out.doc(
        "install/config",
        lines(&[
            "format = starwalk-config",
            "version = 1",
            "org = example-org",
            "address = 10.0.0.5",
            "people_port = 8443",
            "agent_port = 9443",
            "mode = single",
            "node = this-machine",
            "software_keys = no",
            "created = 1797603000",
        ]),
        &schemas::CONFIG,
    )?;
    let challenge = out.need("api/challenge")?.to_vec();
    out.put(
        "api/challenge.sig",
        k.ops.sign(&challenge, b"starwalk-request", 21)?,
    );
    out.put(
        "api/allowed_signers_request",
        signers("starwalk-request", &[("admin-ops", &k.ops)]),
    );

    // ---------------------------------------------------------------- batch D
    let report_seed = sha256(b"starwalk-example-report-key");
    let report_public = ed25519_public(&report_seed).ok_or(BuildError::Crypto)?;
    let report_line = authorized_line(&ed25519_blob(&report_public)).ok_or(BuildError::Crypto)?;
    let app1_report = fixed.signers_key("wire/allowed_signers_node")?;
    let enrol_text = fixed.text("api/enrol")?;
    let app3_tls = enrol_text
        .lines()
        .find_map(|l| l.strip_prefix("public_key = "))
        .ok_or(BuildError::BadFixed("api/enrol"))?
        .to_string();
    let policy_digest = digest_text(&policy);
    let open_digest = digest_text(b"the second deploy of shop, example bytes");
    let user = crate::internal::user_of;
    let hcall = |tail: &[&str]| -> Vec<u8> {
        let mut items = vec!["format = starwalk-hcall", "version = 1"];
        items.extend_from_slice(tail);
        lines(&items)
    };
    let icall = |tail: &[String]| -> Vec<u8> {
        let mut items = vec![
            "format = starwalk-icall".to_string(),
            "version = 1".to_string(),
        ];
        items.extend_from_slice(tail);
        doc(&items)
    };
    out.doc(
        "internal/hcall-decide",
        hcall(&["kind = intent"]),
        &schemas::HCALL,
    )?;
    out.doc(
        "internal/hcall-logs",
        hcall(&[
            "id = 3q8d5n1w7r2t4y6b9c0e2f4g6h",
            "app = shop",
            "lines = 3",
            "since = 1797603400",
        ]),
        &schemas::HCALL,
    )?;
    out.doc(
        "internal/hcall-position",
        hcall(&["epoch = 1797599000", "rseq = 2"]),
        &schemas::HCALL,
    )?;
    out.doc(
        "internal/hcall-report",
        hcall(&["cert_expires = 1800195000"]),
        &schemas::HCALL,
    )?;
    out.doc(
        "internal/icall-init",
        icall(&["org = example-org".into(), "address = 10.0.0.5".into()]),
        &schemas::ICALL,
    )?;
    out.doc(
        "internal/icall-person",
        icall(&["name = admin-ops".into()]),
        &schemas::ICALL,
    )?;
    out.doc(
        "internal/icall-node",
        icall(&["node = app-3".into(), format!("public_key = {app3_tls}")]),
        &schemas::ICALL,
    )?;
    out.doc(
        "internal/icall-revoke",
        icall(&[
            "serial = 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053".into(),
            "kind = person".into(),
            "who = admin-old".into(),
            "reason = revoked".into(),
        ]),
        &schemas::ICALL,
    )?;
    out.doc(
        "internal/icall-export",
        icall(&["reason = seal".into()]),
        &schemas::ICALL,
    )?;
    out.doc(
        "internal/icall-issued",
        icall(&[
            "serial = 5c1e7b4d0a93f2e86d1b3c5a7f409a02".into(),
            format!("digest = {person_digest}"),
            "passphrase = lantern-copper-meadow-quartz-harbor".into(),
        ]),
        &schemas::ICALL,
    )?;
    out.doc(
        "internal/nodestate",
        doc(&[
            "format = starwalk-nodestate".into(),
            "version = 1".into(),
            "node = app-1".into(),
            "epoch = 1797599000".into(),
            "seq = 1600".into(),
            "bundle_version = 7".into(),
            format!("bundle_digest = {policy_digest}"),
            "created = 1797599000".into(),
            String::new(),
            "[app blog]".into(),
            "environment = staging".into(),
            "generation = 9".into(),
            format!("user = {}", user("blog")),
            "removed = 1797600100".into(),
            String::new(),
            "[app shop]".into(),
            "environment = production".into(),
            "generation = 43".into(),
            "port = 20000".into(),
            format!("user = {}", user("shop")),
            "open_id = 4m3k5p7r9t2v4x6z1a3c5e7g9j".into(),
            format!("open_digest = {open_digest}"),
            "open_action = deploy".into(),
            String::new(),
            "[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]".into(),
            "expires = 1797607900".into(),
            String::new(),
            "[seen 7k2f9qxm4a8b6c3d5e1g0h2j4n]".into(),
            "expires = 1797607010".into(),
        ]),
        &schemas::NODESTATE,
    )?;
    out.doc(
        "internal/nodekey",
        doc(&[
            "format = starwalk-nodekey".into(),
            "version = 1".into(),
            format!("public = {report_line}"),
            format!("seed = {}", hex(&report_seed)),
        ]),
        &schemas::NODEKEY,
    )?;
    out.doc(
        "internal/issuerstate",
        lines(&[
            "format = starwalk-issuerstate",
            "version = 1",
            "org = example-org",
            "address = 10.0.0.5",
            "created = 1797603000",
        ]),
        &schemas::ISSUERSTATE,
    )?;
    out.doc(
        "internal/noderecord",
        doc(&[
            "format = starwalk-noderecord".into(),
            "version = 1".into(),
            "node = app-1".into(),
            format!("report_key = {app1_report}"),
            "state = active".into(),
            "enrolled = 1797599000".into(),
            "by = admin-ops".into(),
            "changed = 1797599000".into(),
        ]),
        &schemas::NODERECORD,
    )?;
    out.doc(
        "internal/nodeserials",
        lines(&[
            "format = starwalk-nodeserials",
            "version = 1",
            "node = app-2",
            "serial = 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e",
            "issued = 1797500000",
            "previous = 5c1e7b4d0a93f2e86d1b3c5a7f409a02",
            "previous_issued = 1793700000",
        ]),
        &schemas::NODESERIALS,
    )?;
    out.doc(
        "internal/icall-revoke-node",
        icall(&[
            "kind = node".into(),
            "who = app-2".into(),
            "reason = revoked".into(),
        ]),
        &schemas::ICALL,
    )?;

    let empty_call = lines(&["format = starwalk-hcall", "version = 1"]);
    let report_sig = fixed.need("wire/report.sig")?;
    let (r1, r1_sig) = (out.need("wire/receipt1")?, fixed.need("wire/receipt1.sig")?);
    let (r2, r2_sig) = (out.need("wire/receipt2")?, fixed.need("wire/receipt2.sig")?);
    let frame_report =
        pack(0x04, &[out.need("internal/hcall-report")?]).ok_or(BuildError::Crypto)?;
    let frame_ok = pack(0x80, &[&empty_call, &report, report_sig]).ok_or(BuildError::Crypto)?;
    let busy = lines(&["format = starwalk-error", "version = 1", "code = busy"]);
    let frame_busy = pack(0x81, &[&busy]).ok_or(BuildError::Crypto)?;
    let frame_accepted = pack(0x80, &[&empty_call]).ok_or(BuildError::Crypto)?;
    let journal = [
        pack(0x21, &[r1, r1_sig]).ok_or(BuildError::Crypto)?,
        pack(0x21, &[r2, r2_sig]).ok_or(BuildError::Crypto)?,
    ]
    .concat();
    out.put("internal/frame-report.bin", frame_report);
    out.put("internal/frame-ok.bin", frame_ok);
    out.put("internal/frame-busy.bin", frame_busy);
    out.put("internal/frame-accepted.bin", frame_accepted);
    out.put("internal/journal.bin", journal);

    // the frames that were made read back, so a mistake here shows at once
    for (path, table) in [
        ("internal/frame-report.bin", &AGENT_DOOR[..]),
        ("internal/frame-ok.bin", &ANSWER[..]),
        ("internal/frame-busy.bin", &ANSWER[..]),
        ("internal/frame-accepted.bin", &ANSWER[..]),
    ] {
        unpack_local(out.need(path)?, table, None).map_err(|_| BuildError::NotCanonical(path))?;
    }
    unpack_wire(out.need("wire/frame-hello.bin")?, Sender::Node)
        .map_err(|_| BuildError::NotCanonical("wire/frame-hello.bin"))?;
    unpack_wire(out.need("wire/frame-work.bin")?, Sender::Horizon)
        .map_err(|_| BuildError::NotCanonical("wire/frame-work.bin"))?;

    approvals(&mut out, &k)?;
    version_2(&mut out, &k)?;

    let mut paths: Vec<&str> = out.files.iter().map(|(p, _)| *p).collect();
    paths.sort_unstable();
    if paths != GENERATED {
        return Err(BuildError::NotCanonical("the list of generated files"));
    }
    out.files.sort_by_key(|(p, _)| *p);
    Ok(out)
}

/// The result of comparing the made files with the committed folder.
#[derive(Debug, Clone, Default)]
pub struct Comparison {
    /// Made again, and byte for byte what is committed.
    pub same: Vec<String>,
    /// Made again, and different from what is committed.
    pub differ: Vec<String>,
    /// Made again, and not in the committed folder.
    pub missing: Vec<String>,
    /// In the committed folder, and made by nothing here and not listed as fixed data.
    pub unknown: Vec<String>,
    /// Fixed files that passed their checks.
    pub fixed_ok: Vec<String>,
    /// Fixed files that are missing or failed a check, and why.
    pub fixed_bad: Vec<(String, &'static str)>,
    /// The builder could not run.
    pub build_error: Option<BuildError>,
}

impl Comparison {
    /// Everything matches.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.differ.is_empty()
            && self.missing.is_empty()
            && self.unknown.is_empty()
            && self.fixed_bad.is_empty()
            && self.build_error.is_none()
    }
}

/// Every file below `dir`, as paths with `/`, sorted. Names that start with a dot are skipped.
fn list_files(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, rel: &str, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(base) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let path = format!("{rel}{name}");
            match entry.file_type() {
                Ok(t) if t.is_dir() => walk(&entry.path(), &format!("{path}/"), out),
                Ok(t) if t.is_file() => out.push(path),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, "", &mut out);
    out.sort();
    out
}

/// Checks that the fixed files are what the examples need, and that every signature of a real
/// key verifies over the document that was made here. Returns the paths that passed, and the
/// path and the reason for each file that fails.
fn check_fixed(fixed: &Fixed, built: &Built) -> (Vec<String>, Vec<(String, &'static str)>) {
    let mut results: BTreeMap<&'static str, Result<(), &'static str>> = BTreeMap::new();
    for path in FIXED {
        let Some(bytes) = fixed.get(path) else {
            results.insert(path, Err("the file is missing"));
            continue;
        };
        let result = if path.ends_with(".pem") {
            fixed
                .certificate_digest(path)
                .map(|_| ())
                .map_err(|_| "not a PEM certificate")
        } else if path.ends_with(".cnf") || path.ends_with(".ext") {
            if !bytes.is_empty()
                && bytes
                    .iter()
                    .all(|b| *b == b'\n' || (0x20..0x7f).contains(b))
            {
                Ok(())
            } else {
                Err("not plain text")
            }
        } else if path.contains("allowed_signers") {
            fixed
                .signers_key(path)
                .map(|_| ())
                .map_err(|_| "not an allowed_signers line of one key")
        } else {
            Ok(())
        };
        results.insert(path, result);
    }
    // the signatures of real keys: each must verify over the bytes that were made here
    let check_sig = |sig: &str, doc: Option<&[u8]>, keys: &'static str, ns: &[u8]| {
        let (Some(file), Some(doc)) = (fixed.get(sig), doc) else {
            return Err("a file the check needs is missing");
        };
        let key = fixed
            .signers_key(keys)
            .ok()
            .and_then(|k| sshsig::key_from_line(&k))
            .ok_or("the public key is not readable")?;
        sshsig::verify(file, doc, ns, std::slice::from_ref(&key))
            .map(|_| ())
            .map_err(|_| "the signature does not verify over the document")?;
        // the namespace is part of what is signed: another one must be refused
        match sshsig::verify(file, doc, b"starwalk-intent", std::slice::from_ref(&key)) {
            Err(_) => Ok(()),
            Ok(_) => Err("the signature also verifies under another namespace"),
        }
    };
    let enrol = fixed.get("api/enrol");
    let node = "wire/allowed_signers_node";
    let signatures = [
        (
            "wire/receipt1.sig",
            built.get("wire/receipt1"),
            node,
            &b"starwalk-report"[..],
        ),
        (
            "wire/receipt2.sig",
            built.get("wire/receipt2"),
            node,
            b"starwalk-report",
        ),
        (
            "wire/report.sig",
            built.get("wire/report"),
            node,
            b"starwalk-report",
        ),
        (
            "wire/logs.sig",
            built.get("wire/logs"),
            node,
            b"starwalk-report",
        ),
        (
            "wire/csr.sig",
            built.get("wire/csr"),
            "wire/allowed_signers_csr",
            b"starwalk-csr",
        ),
        (
            "api/enrol.sig",
            enrol,
            "api/allowed_signers_enrol",
            b"starwalk-csr",
        ),
    ];
    for (path, doc, keys, ns) in signatures {
        let result = check_sig(path, doc, keys, ns);
        // a file that is already marked bad, for being missing, keeps that reason
        if results.get(path) == Some(&Ok(())) {
            results.insert(path, result);
        }
    }
    // api/enrol is a document, and its public key is the key of its allowed_signers file
    let enrol_ok = enrol
        .and_then(|raw| text::check(raw, &schemas::ENROL).ok())
        .and_then(|d| d.get("public_key").map(str::to_string))
        .zip(fixed.signers_key("api/allowed_signers_enrol").ok())
        .is_some_and(|(a, b)| a == b);
    if !enrol_ok && results.get("api/enrol") == Some(&Ok(())) {
        results.insert(
            "api/enrol",
            Err("not a starwalk-enrol document with the key of its signers file"),
        );
    }
    let mut good = Vec::new();
    let mut bad = Vec::new();
    for (path, result) in results {
        match result {
            Ok(()) => good.push(path.to_string()),
            Err(why) => bad.push((path.to_string(), why)),
        }
    }
    (good, bad)
}

/// Makes the examples and compares them with the committed folder `dir`.
#[must_use]
pub fn compare(dir: &Path) -> Comparison {
    let fixed = Fixed::read(dir);
    let mut result = Comparison::default();
    let built = match build(&fixed) {
        Ok(b) => b,
        Err(e) => {
            result.build_error = Some(e);
            return result;
        }
    };
    for (path, bytes) in built.files() {
        match std::fs::read(dir.join(path)) {
            Ok(committed) if committed == *bytes => result.same.push((*path).to_string()),
            Ok(_) => result.differ.push((*path).to_string()),
            Err(_) => result.missing.push((*path).to_string()),
        }
    }
    let (ok, bad) = check_fixed(&fixed, &built);
    result.fixed_ok = ok;
    result.fixed_bad = bad;
    for path in list_files(dir) {
        if !GENERATED.contains(&path.as_str()) && !FIXED.contains(&path.as_str()) {
            result.unknown.push(path);
        }
    }
    result
}

/// Writes every example, the fixed files too, into `target`. Folders are made as needed and an
/// existing file is replaced. It writes nothing if the examples cannot be made.
///
/// # Errors
///
/// A [`BuildError`] if they cannot be made, or `None` inside `Err` for a failed write.
pub fn write_all(from: &Path, target: &Path) -> Result<usize, Option<BuildError>> {
    let fixed = Fixed::read(from);
    let built = build(&fixed).map_err(Some)?;
    let mut count = 0usize;
    let mut all: Vec<(&str, &[u8])> = built
        .files()
        .iter()
        .map(|(p, b)| (*p, b.as_slice()))
        .collect();
    for path in FIXED {
        if let Some(bytes) = fixed.get(path) {
            all.push((path, bytes));
        }
    }
    for (path, bytes) in all {
        let file = target.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).map_err(|_| None)?;
        }
        std::fs::write(&file, bytes).map_err(|_| None)?;
        count += 1;
    }
    Ok(count)
}

/// Where the committed examples are: below the current folder or one of its parents, or next to
/// this crate.
#[must_use]
pub fn locate() -> Option<PathBuf> {
    let relative = Path::new("docs").join("contracts").join("examples");
    let mut here = std::env::current_dir().ok();
    while let Some(dir) = here {
        let candidate = dir.join(&relative);
        if candidate.is_dir() {
            return Some(candidate);
        }
        here = dir.parent().map(Path::to_path_buf);
    }
    let from_crate = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(&relative);
    from_crate.is_dir().then_some(from_crate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn committed() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("docs")
            .join("contracts")
            .join("examples")
    }

    #[test]
    fn the_lists_cover_the_folder() {
        let mut all: Vec<String> = GENERATED
            .iter()
            .chain(FIXED.iter())
            .map(|s| (*s).to_string())
            .collect();
        all.sort();
        let mut dup = all.clone();
        dup.dedup();
        assert_eq!(dup.len(), all.len(), "a path is in both lists");
        assert_eq!(all, list_files(&committed()));
    }

    #[test]
    fn every_example_is_made_again_byte_for_byte() {
        let result = compare(&committed());
        assert_eq!(result.build_error, None);
        assert_eq!(result.differ, Vec::<String>::new());
        assert_eq!(result.missing, Vec::<String>::new());
        assert_eq!(result.unknown, Vec::<String>::new());
        assert_eq!(result.fixed_bad, Vec::<(String, &str)>::new());
        assert_eq!(result.same.len(), GENERATED.len());
        assert_eq!(result.fixed_ok.len(), FIXED.len());
        assert!(result.is_clean());
    }

    #[test]
    fn the_documents_have_a_schema() {
        assert_eq!(schema_of("intent"), Some("intent"));
        assert_eq!(schema_of("wire/receipt2"), Some("receipt"));
        assert_eq!(schema_of("internal/hcall-logs"), Some("hcall"));
        assert_eq!(schema_of("install/first-person"), Some("person"));
        assert_eq!(schema_of("install/config"), Some("config"));
        assert_eq!(schema_of("wire/report.sig"), None);
        assert_eq!(schema_of("wire/frame-hello.bin"), None);
        assert_eq!(schema_of("allowed_signers_intent"), None);
        assert_eq!(schema_of("access/person.pem"), None);
    }
}
