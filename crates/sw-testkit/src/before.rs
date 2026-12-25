//! A server as 0.1.0 leaves it, for the tests of the update.
//!
//! The programs of 0.1.0 are not here any more, so this writes what they wrote: one state file for everything, and
//! receipts of version 1, signed with the server's own report key. Files that the helper of 0.1.0 wrote itself are in
//! `crates/starwalk-node-priv/tests/of-0.1.0`, and a test there compares the two.

use std::path::Path;

use sw_docs::nodestate::{Open, app_user};
use sw_docs::{
    Action, AppRecord, Deploy, Intent, NodeKey, NodeState, Receipt, ReceiptKind, ReceiptSignature,
    Seen,
};
use sw_journal::journal;
use sw_sig::{Namespace, Signer, fingerprint, sha256};
use sw_text::{Health, Image};

use crate::{Fault, TestKey};

/// The first port of an app, as the policy of the tests has it.
const FIRST_PORT: u16 = 20_000;

fn fault<E>(what: &'static str) -> impl Fn(E) -> Fault {
    move |_| Fault(what)
}

/// The report key of an enrolled server, which signs its receipts.
///
/// # Errors
/// No enrolled server in this folder.
pub fn report_key(state_dir: &Path) -> Result<Signer, Fault> {
    let bytes = std::fs::read(state_dir.join("report-key")).map_err(fault("read"))?;
    let key = NodeKey::parse(&bytes).map_err(fault("report key"))?;
    let seed = key.seed().expose().try_into();
    Signer::from_seed(&seed.map_err(fault("report key"))?).map_err(fault("report key"))
}

/// One app that 0.1.0 was asked to deploy.
#[derive(Clone, Copy, Debug)]
pub struct App<'a> {
    /// Its name.
    pub name: &'a str,
    /// Each byte of its image's digest, and the end of its intent's id. Every app has its own.
    pub number: u8,
    /// Whether the deploy ended. One that did not was cut off by the update.
    pub ended: bool,
}

impl<'a> App<'a> {
    /// An app that runs.
    #[must_use]
    pub const fn running(name: &'a str, number: u8) -> App<'a> {
        App {
            name,
            number,
            ended: true,
        }
    }

    /// Its image.
    #[must_use]
    pub fn image(&self) -> Image {
        Image {
            registry: "registry.example.com".to_owned(),
            path: format!("team/{}", self.name),
            digest: [self.number; 32],
        }
    }

    /// The id of its intent.
    #[must_use]
    pub fn id(&self) -> String {
        format!("7k2f9qxm4a8b6c3d5e1g0h2{:03}", self.number)
    }
}

/// What the server was when 0.1.0 stopped.
#[derive(Clone, Copy, Debug)]
pub struct Before<'a> {
    /// Its name.
    pub node: &'a str,
    /// The Unix time of everything that is written.
    pub time: u64,
    /// The bytes of its policy file, of version 1.
    pub policy: &'a [u8],
    /// The signer of every app, and the key.
    pub signer: (&'a str, &'a TestKey),
    /// The apps, by name. The first one has the port 20000, and so on.
    pub apps: &'a [App<'a>],
}

impl Before<'_> {
    /// The intent that deployed an app.
    ///
    /// # Errors
    /// A name that is none.
    pub fn intent(&self, app: &App<'_>) -> Result<Vec<u8>, Fault> {
        Intent {
            id: app.id(),
            node: self.node.to_owned(),
            app: app.name.to_owned(),
            environment: "production".to_owned(),
            generation: 1,
            created: self.time - 10,
            expires: self.time + 3590,
            proposer: self.signer.0.to_owned(),
            action: Action::Deploy(Deploy {
                image: app.image(),
                port: 8080,
                health: Health::Tcp,
                health_wait: None,
                memory_mb: None,
                cpu_millis: None,
            }),
            reason: "A test".to_owned(),
        }
        .to_bytes()
        .map_err(fault("intent"))
    }

    /// The state file and the journal, of this epoch and signed with this key.
    ///
    /// # Errors
    /// A value that the formats do not take.
    pub fn files(&self, epoch: u32, key: &Signer) -> Result<(Vec<u8>, Vec<u8>), Fault> {
        let mut journal = Vec::new();
        let mut last = [0; 32];
        let mut rseq = 0;
        let mut write = |mut receipt: Receipt| -> Result<(), Fault> {
            rseq += 1;
            receipt.rseq = rseq;
            receipt.prev = last;
            let bytes = receipt.to_bytes().map_err(fault("receipt"))?;
            last = sha256(&bytes).map_err(fault("receipt"))?;
            let signature = key.sign(Namespace::Report, &bytes);
            let signature = signature.map_err(fault("signature"))?;
            journal.extend(journal::record(&bytes, &signature).map_err(fault("record"))?);
            Ok(())
        };
        let local = Receipt {
            node: self.node.to_owned(),
            epoch,
            rseq: 0,
            prev: [0; 32],
            time: self.time,
            kind: ReceiptKind::Local,
            digest: sha256(self.policy).map_err(fault("policy"))?,
            reference: None,
            result: "changed".to_owned(),
            code: "policy_changed".to_owned(),
            policy_version: 1,
            app: None,
            generation: None,
            signatures: Vec::new(),
        };
        write(local.clone())?;
        let (person, signer) = self.signer;
        let signer = signer.hardware()?;
        let mut state = NodeState {
            node: self.node.to_owned(),
            epoch,
            seq: 1,
            bundle: None,
            quarantine_until: None,
            created: self.time,
            apps: Vec::new(),
            seen: Vec::new(),
        };
        for (port, app) in (FIRST_PORT..).zip(self.apps) {
            let digest = sha256(&self.intent(app)?).map_err(fault("intent"))?;
            if app.ended {
                write(Receipt {
                    kind: ReceiptKind::Intent,
                    digest,
                    reference: Some(app.id()),
                    result: "applied".to_owned(),
                    code: "ok".to_owned(),
                    app: Some(app.name.to_owned()),
                    generation: Some(1),
                    signatures: vec![ReceiptSignature {
                        key: Some(fingerprint(signer.blob()).map_err(fault("fingerprint"))?),
                        person: Some(person.to_owned()),
                        flags: Some(1),
                        counter: Some(1),
                        result: "counted".to_owned(),
                    }],
                    ..local.clone()
                })?;
            }
            let hash = sha256(app.name.as_bytes()).map_err(fault("name"))?;
            state.apps.push(AppRecord {
                name: app.name.to_owned(),
                environment: "production".to_owned(),
                generation: 1,
                port: Some(port),
                user: app_user(&hash),
                removed: None,
                open: (!app.ended).then(|| Open {
                    id: app.id(),
                    digest,
                    action: "deploy".to_owned(),
                }),
            });
            state.seen.push(Seen {
                id: app.id(),
                expires: self.time + 3590,
            });
        }
        Ok((state.to_bytes().map_err(fault("state"))?, journal))
    }

    /// Writes the files over those of a server that the helper of today has just enrolled, with the same report key
    /// and the same epoch, and takes away what 0.1.0 did not have. The helper must not run.
    ///
    /// # Errors
    /// No enrolled server in this folder, or a file that cannot be written.
    pub fn leave(&self, state_dir: &Path) -> Result<(), Fault> {
        let key = report_key(state_dir)?;
        let state = std::fs::read(state_dir.join("state")).map_err(fault("read"))?;
        let now = sw_docs::v2::nodestate::NodeState::parse(&state);
        let (state, journal) = self.files(now.map_err(fault("state"))?.epoch, &key)?;
        // Written in place, so that both keep the mode that the helper gave them.
        std::fs::write(state_dir.join("state"), state).map_err(fault("write"))?;
        std::fs::write(state_dir.join("journal"), journal).map_err(fault("write"))?;
        match std::fs::remove_dir_all(state_dir.join("apps")) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(Fault("apps")),
            _ => Ok(()),
        }
    }
}
