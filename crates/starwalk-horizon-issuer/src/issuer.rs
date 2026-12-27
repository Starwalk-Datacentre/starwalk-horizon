//! The issuer itself: the two CA keys in memory, the files on disk, and the six operations of contract C10 8.
//!
//! What it holds is one of three things. With no keys it waits for `init` (setup in progress, or a fresh
//! start). With keys that came from `$CREDENTIALS_DIRECTORY` and files that agree with them it is ready. With
//! keys and files that do not agree, which is a damaged `state` or a changed certificate, it answers
//! `not_ready` to everything but `export-keys`, so that root can still take a backup (C10 8).
//!
//! Every operation runs under one lock. The rates are low and the work is short, and one writer keeps the
//! files and the denylist from ever being written by two calls at once.

use std::path::Path;
use std::sync::{Arc, Mutex};

use sw_docs::icall::Direction;
use sw_docs::internal::IssuedSerial;
use sw_docs::{
    Denylist, DenylistEntry, EntryKind, Icall, IssuerState, NodeSerials, Op, Reason, Secret,
};
use sw_pkcs12::Material;
use sw_pki::{
    Address, Authority, Issued, Kind, check_key, pem_decode, pem_decode_secret, pem_encode, sha256,
};
use zeroize::{Zeroize, Zeroizing};

use crate::clock::Clock;
use crate::doors::{Door, Who};
use crate::layout::{Layout, Listener};
use crate::rates::Rates;
use crate::store;
use crate::words::Words;

/// A certificate with this many days left or fewer is renewed (C7 9).
const RENEW_DAYS: i64 = 30;
const DAY: i64 = 86_400;
/// How long a node's certificate lasts, and a little more: an older serial has ended (C10 8).
const NODE_KEPT: u64 = 91 * 86_400;
/// How long a node's certificate lasts (C7 4).
const NODE_LIFE: u64 = 90 * 86_400;
/// A node's certificate that is younger than this renews nothing. A node asks after 45 days (C5 9).
const NODE_YOUNG: u64 = 30 * 86_400;
/// The least time between two renewals of one node, so that a copied certificate cannot fill the denylist.
const NODE_AGAIN: u64 = 86_400;

/// What went wrong, as the code of the `ERROR` answer (C10 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fail {
    /// `bad_format`, `denied`, `not_ready`, `rate`, `denylist_full`, `internal` and the others of C10 8.
    pub code: &'static str,
    /// For `rate`: the seconds after which the call is let through.
    pub retry: Option<u32>,
}

impl Fail {
    /// A key that is missing, one that is extra, or a value that the operation does not take.
    pub const BAD_FORMAT: Fail = Fail::new("bad_format");
    /// This user may not ask this here, or `init` after setup, a second `seal`, or a `backup` too early.
    pub const DENIED: Fail = Fail::new("denied");
    /// No keys yet, or a `state` that is damaged.
    pub const NOT_READY: Fail = Fail::new("not_ready");
    /// The denylist is full of entries that are not old enough to drop.
    pub const DENYLIST_FULL: Fail = Fail::new("denylist_full");
    /// The issuer broke, or its disk did.
    pub const INTERNAL: Fail = Fail::new("internal");

    const fn new(code: &'static str) -> Fail {
        Fail { code, retry: None }
    }

    const fn rate(retry: u32) -> Fail {
        Fail {
            code: "rate",
            retry: Some(retry),
        }
    }
}

/// What an operation answers: the call document, then the parts after it. The parts may hold a key, so they
/// are wiped when this is dropped.
pub struct Reply {
    /// The first part of the `OK` answer.
    pub call: Icall,
    /// The parts after it.
    pub parts: Vec<Vec<u8>>,
}

impl Drop for Reply {
    fn drop(&mut self) {
        for part in &mut self.parts {
            part.zeroize();
        }
    }
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("call", &self.call.keys_set())
            .field(
                "parts",
                &self.parts.iter().map(Vec::len).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// What the issuer needs to start.
pub struct StartOptions {
    /// Where the files are.
    pub layout: Layout,
    /// `$CREDENTIALS_DIRECTORY`, where systemd puts the CA keys. `None` when there is none.
    pub credentials: Option<std::path::PathBuf>,
    /// The clocks.
    pub clock: Arc<dyn Clock>,
    /// The word list for passphrases.
    pub words: Arc<Words>,
    /// Where log lines go. Never a key, a passphrase or a package.
    pub log: fn(&str),
}

impl std::fmt::Debug for StartOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartOptions")
            .field("layout", &self.layout)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

/// The CA keys as they came from the credentials: PKCS#8, wiped when dropped.
struct Sealed {
    access: Zeroizing<Vec<u8>>,
    agent: Zeroizing<Vec<u8>>,
}

struct Ready {
    access: Authority,
    agent: Authority,
    state: IssuerState,
    address: Address,
    /// The keys were read from the credentials. Then `init` and `seal` are over.
    from_credentials: bool,
}

enum Keys {
    /// Waiting for `init`.
    None,
    /// Everything agrees.
    Ready(Box<Ready>),
    /// Keys from the credentials, and files that do not agree with them.
    Damaged(Box<Sealed>),
}

struct Inner {
    keys: Keys,
    denylist: Denylist,
    rates: Rates,
    /// A `seal` is allowed once for each `init`.
    seal_open: bool,
}

/// The issuer.
pub struct Issuer {
    layout: Layout,
    clock: Arc<dyn Clock>,
    words: Arc<Words>,
    log: fn(&str),
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

fn io_fail(log: fn(&str), what: &str, error: &std::io::Error) -> Fail {
    log(&format!("{what}: {error}"));
    Fail::INTERNAL
}

fn pki_fail(error: sw_pki::Error) -> Fail {
    match error {
        sw_pki::Error::Name(_) | sw_pki::Error::Address(_) => Fail::BAD_FORMAT,
        _ => Fail::INTERNAL,
    }
}

/// The text of the time as the unsigned number the documents hold.
fn unsigned(seconds: i64) -> u64 {
    u64::try_from(seconds).unwrap_or(0)
}

/// A PKCS#8 key as PEM, in a buffer that is wiped when dropped.
fn key_pem(pkcs8: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(pem_encode("PRIVATE KEY", pkcs8).into_bytes())
}

/// The friendly name of a package: `StarWalk <organisation> <name>`, in printable ASCII.
fn friendly_name(org: &str, name: &str) -> String {
    format!("StarWalk {org} {name}")
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .take(100)
        .collect()
}

fn read_credentials(dir: &Path) -> Result<Option<Sealed>, String> {
    let read = |name: &str| -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match sw_files::read(&dir.join(name), 4096) {
            Ok(found) => Ok(found.map(Zeroizing::new)),
            Err(error) => Err(format!("the credential {name}: {error}")),
        }
    };
    let decode = |name: &str, bytes: &[u8]| -> Result<Zeroizing<Vec<u8>>, String> {
        let text =
            std::str::from_utf8(bytes).map_err(|_| format!("the credential {name} is not text"))?;
        pem_decode_secret(text, "PRIVATE KEY")
            .map_err(|e| format!("the credential {name} is not a PKCS#8 key in PEM: {e}"))
    };
    match (read("access-ca-key")?, read("agent-ca-key")?) {
        (None, None) => Ok(None),
        (Some(access), Some(agent)) => {
            let (access, agent) = (
                decode("access-ca-key", &access)?,
                decode("agent-ca-key", &agent)?,
            );
            // A credential that is not a key of its kind is a changed credential: the issuer stops.
            check_key(Kind::Access, &access)
                .map_err(|e| format!("the credential access-ca-key: {e}"))?;
            check_key(Kind::Agent, &agent)
                .map_err(|e| format!("the credential agent-ca-key: {e}"))?;
            Ok(Some(Sealed { access, agent }))
        }
        _ => Err("only one of the two CA keys is in the credentials".to_owned()),
    }
}

fn read_text(path: &Path, max: u64, what: &str) -> Result<String, String> {
    let bytes = sw_files::read(path, max)
        .map_err(|e| format!("{what}: {e}"))?
        .ok_or_else(|| format!("{what} is missing"))?;
    String::from_utf8(bytes).map_err(|_| format!("{what} is not text"))
}

/// Checks the files against the keys that the credentials gave. Any disagreement is a reason to say so and
/// answer `not_ready`.
fn assemble(layout: &Layout, sealed: &Sealed) -> Result<(Ready, Denylist), String> {
    let state_bytes = sw_files::read(&layout.state(), 1024)
        .map_err(|e| format!("the state: {e}"))?
        .ok_or("the state is missing")?;
    let state = IssuerState::parse(&state_bytes).map_err(|_| "the state is damaged".to_owned())?;
    let address = Address::parse(&state.address).map_err(|e| format!("the state: {e}"))?;
    let access_cert = pem_decode(
        &read_text(&layout.access_ca(), 16_384, "the access CA file")?,
        "CERTIFICATE",
    )
    .map_err(|e| format!("the access CA file: {e}"))?;
    let agent_cert = pem_decode(
        &read_text(&layout.agent_ca(), 16_384, "the agent CA file")?,
        "CERTIFICATE",
    )
    .map_err(|e| format!("the agent CA file: {e}"))?;
    let access = Authority::load(
        Kind::Access,
        &state.org,
        Some(&address),
        &access_cert,
        &sealed.access,
    )
    .map_err(|e| format!("the access CA: {e}"))?;
    let agent = Authority::load(Kind::Agent, &state.org, None, &agent_cert, &sealed.agent)
        .map_err(|e| format!("the agent CA: {e}"))?;
    let max = u64::try_from(sw_docs::denylist::SCHEMA.max_bytes).unwrap_or(u64::MAX);
    let list = sw_files::read(&layout.denylist(), max)
        .map_err(|e| format!("the denylist: {e}"))?
        .ok_or("the denylist is missing")?;
    let denylist = Denylist::parse(&list).map_err(|_| "the denylist is damaged".to_owned())?;
    Ok((
        Ready {
            access,
            agent,
            state,
            address,
            from_credentials: true,
        },
        denylist,
    ))
}

impl Issuer {
    /// Starts the issuer: reads the keys from the credentials, if there are any, and checks the files against
    /// them.
    ///
    /// # Errors
    /// The credentials are not usable: one key without the other, or a file that is not a PKCS#8 key in PEM.
    /// The issuer then stops, so that a missing or changed sealed file is seen (C9 `issuer_keys`).
    pub fn start(options: StartOptions) -> Result<Issuer, String> {
        let StartOptions {
            layout,
            credentials,
            clock,
            words,
            log,
        } = options;
        let sealed = match &credentials {
            Some(dir) => read_credentials(dir)?,
            None => None,
        };
        let (keys, denylist) = match sealed {
            None => {
                log("no CA keys in the credentials: waiting for init");
                (Keys::None, Denylist::new(0))
            }
            Some(sealed) => match assemble(&layout, &sealed) {
                Ok((ready, denylist)) => {
                    log("the CA keys are loaded");
                    (Keys::Ready(Box::new(ready)), denylist)
                }
                Err(why) => {
                    log(&format!("not ready, only export-keys is answered: {why}"));
                    (Keys::Damaged(Box::new(sealed)), Denylist::new(0))
                }
            },
        };
        Ok(Issuer {
            layout,
            clock,
            words,
            log,
            inner: Mutex::new(Inner {
                keys,
                denylist,
                rates: Rates::default(),
                seal_open: false,
            }),
        })
    }

    /// Whether the issuer has keys and files that agree: it will answer the operations of its sockets.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.inner
            .lock()
            .is_ok_and(|inner| matches!(inner.keys, Keys::Ready(_)))
    }

    /// Answers one request of a caller that the socket serves.
    ///
    /// The order is the one of C10 3.2: the keys of the call, then who may ask, then the verb's own checks, the
    /// rate, and the work.
    ///
    /// # Errors
    /// A [`Fail`], whose code is the `ERROR` answer.
    pub fn handle(&self, door: Door, who: Who, op: Op, call: &Icall) -> Result<Reply, Fail> {
        call.check(op, Direction::Request)
            .map_err(|_| Fail::BAD_FORMAT)?;
        if !door.may(who, op) {
            return Err(Fail::DENIED);
        }
        let now = self.clock.unix();
        let mono = self.clock.mono();
        let mut inner = self.inner.lock().map_err(|_| Fail::INTERNAL)?;
        let reply = match op {
            Op::Init => self.init(&mut inner, call, now, mono),
            Op::IssuePerson => self.issue_person(&mut inner, call, now, mono),
            Op::IssueNode => self.issue_node(&mut inner, who, call, now, mono),
            Op::Revoke => self.revoke(&mut inner, call, now, mono),
            Op::ServerCerts => self.server_certs(&inner, now),
            Op::ExportKeys => self.export_keys(&mut inner, call, mono),
        }?;
        reply
            .call
            .check(op, Direction::Answer)
            .map_err(|_| Fail::INTERNAL)?;
        Ok(reply)
    }

    /// The hourly work: renew a listener's certificate at 30 days left, and drop the denylist entries that
    /// are old enough. A failure is logged, and tried again the next time.
    pub fn maintain(&self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let now = self.clock.unix();
        let Inner { keys, denylist, .. } = &mut *inner;
        let Keys::Ready(ready) = keys else {
            return;
        };
        for listener in [Listener::People, Listener::Agent] {
            if self.needs_renewal(listener, now) {
                match self.renew(ready, listener, now) {
                    Ok(()) => (self.log)(&format!(
                        "renewed the certificate of the {listener:?} listener"
                    )),
                    Err(why) => {
                        (self.log)(&format!("cannot renew the {listener:?} listener: {why}"))
                    }
                }
            }
        }
        let mut next = denylist.clone();
        next.drop_old(unsigned(now));
        if next.entries.len() != denylist.entries.len() {
            next.updated = unsigned(now);
            match self.write_denylist(&next) {
                Ok(()) => *denylist = next,
                Err(why) => (self.log)(&format!("cannot write the denylist: {why}")),
            }
        }
    }

    // ---- the listeners' certificates -------------------------------------------------------

    /// True when the file is missing, damaged, or the certificate in it has 30 days or fewer left.
    fn needs_renewal(&self, listener: Listener, now: i64) -> bool {
        let Ok(Some(bytes)) = sw_files::read(&self.layout.identity(listener), 16_384) else {
            return true;
        };
        // The file holds the listener's key as well.
        let bytes = Zeroizing::new(bytes);
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return true;
        };
        let Some((_, certificate)) = text.split_once("-----BEGIN CERTIFICATE-----") else {
            return true;
        };
        let block = format!("-----BEGIN CERTIFICATE-----{certificate}");
        let Ok(der) = pem_decode(&block, "CERTIFICATE") else {
            return true;
        };
        match sw_pki::inspect(&der) {
            Ok(seen) => seen.not_after.saturating_sub(now) <= RENEW_DAYS * DAY,
            Err(_) => true,
        }
    }

    /// Makes a new certificate and key for a listener and writes them as one file.
    fn renew(&self, ready: &Ready, listener: Listener, now: i64) -> Result<(), String> {
        let issued = match listener {
            Listener::People => ready.access.people_listener(now),
            Listener::Agent => ready.agent.agent_listener(&ready.address, now),
        }
        .map_err(|e| e.to_string())?;
        self.write_identity(listener, &issued)
            .map_err(|e| e.to_string())
    }

    fn write_identity(&self, listener: Listener, issued: &Issued) -> std::io::Result<()> {
        let key = issued
            .key_pkcs8
            .as_ref()
            .ok_or_else(|| std::io::Error::other("a listener certificate with no key"))?;
        let key = key_pem(key);
        let certificate = pem_encode("CERTIFICATE", &issued.cert_der);
        // Asked for once at its full size: a buffer that grew would leave a copy of the key behind.
        let mut text = Zeroizing::new(Vec::with_capacity(key.len() + certificate.len()));
        text.extend_from_slice(&key);
        text.extend_from_slice(certificate.as_bytes());
        store::put(&self.layout.identity(listener), &text, 0o640)
    }

    fn write_denylist(&self, list: &Denylist) -> std::io::Result<()> {
        let bytes = list
            .to_bytes()
            .map_err(|_| std::io::Error::other("a denylist that does not fit its format"))?;
        store::put(&self.layout.denylist(), &bytes, 0o644)
    }

    // ---- the operations ---------------------------------------------------------------------

    fn init(&self, inner: &mut Inner, call: &Icall, now: i64, mono: u64) -> Result<Reply, Fail> {
        // Repeatable until setup has finished (C7 12, C10 8), also after a first going live has sealed the keys:
        // going back in the wizard makes new authorities, and the next going live seals those.
        if store::there(&self.layout.setup_done) {
            return Err(Fail::DENIED);
        }
        let org = call.org.as_deref().ok_or(Fail::BAD_FORMAT)?;
        let address =
            Address::parse(call.address.as_deref().ok_or(Fail::BAD_FORMAT)?).map_err(pki_fail)?;
        inner.rates.take("init", 10, mono).map_err(Fail::rate)?;

        let access = Authority::create_access(org, &address, now).map_err(pki_fail)?;
        let agent = Authority::create_agent(org, now).map_err(pki_fail)?;
        let ready = Ready {
            access,
            agent,
            state: IssuerState {
                org: org.to_owned(),
                address: address.text(),
                created: unsigned(now),
            },
            address,
            from_credentials: false,
        };
        if let Err(error) = self.write_everything(&ready, now) {
            // The files may now be partly the old ones and partly the new. Nothing is signed until an
            // init has written them whole.
            inner.keys = Keys::None;
            inner.seal_open = false;
            return Err(io_fail(self.log, "init", &error));
        }
        let log = self.log;
        inner.denylist = Denylist::new(unsigned(now));
        inner.keys = Keys::Ready(Box::new(ready));
        inner.seal_open = true;
        log("init: both CAs and the listeners' certificates are made");
        Ok(Reply {
            call: Icall::default(),
            parts: Vec::new(),
        })
    }

    /// Everything that `init` writes. The `state` goes last: until it is there the issuer is not ready after a
    /// restart, so a crash in the middle leaves nothing that looks whole.
    fn write_everything(&self, ready: &Ready, now: i64) -> std::io::Result<()> {
        let layout = &self.layout;
        store::put(
            &layout.access_ca(),
            ready.access.cert_pem().as_bytes(),
            0o644,
        )?;
        store::put(&layout.agent_ca(), ready.agent.cert_pem().as_bytes(), 0o644)?;
        let error = |e: sw_pki::Error| std::io::Error::other(e.to_string());
        let people = ready.access.people_listener(now).map_err(error)?;
        self.write_identity(Listener::People, &people)?;
        let agent = ready
            .agent
            .agent_listener(&ready.address, now)
            .map_err(error)?;
        self.write_identity(Listener::Agent, &agent)?;
        self.write_denylist(&Denylist::new(unsigned(now)))?;
        // What was made before belongs to the old authorities.
        store::make_private_dir(&layout.nodes())?;
        store::empty_dir(&layout.nodes())?;
        let state = ready
            .state
            .to_bytes()
            .map_err(|_| std::io::Error::other("a state that does not fit its format"))?;
        store::put(&layout.state(), &state, 0o600)
    }

    fn issue_person(
        &self,
        inner: &mut Inner,
        call: &Icall,
        now: i64,
        mono: u64,
    ) -> Result<Reply, Fail> {
        let Inner { keys, rates, .. } = inner;
        let ready = ready_of(keys)?;
        rates.take("issue-person", 10, mono).map_err(Fail::rate)?;
        let name = call.name.as_deref().ok_or(Fail::BAD_FORMAT)?;
        let issued = ready.access.person(name, now).map_err(pki_fail)?;
        let key = issued.key_pkcs8.as_ref().ok_or(Fail::INTERNAL)?;
        let passphrase = self.words.passphrase().map_err(|_| Fail::INTERNAL)?;
        let friendly = friendly_name(&ready.state.org, name);
        // Made in memory. It is never written (C7 5).
        let package = sw_pkcs12::write(
            &passphrase,
            &Material {
                key_pkcs8: key,
                leaf_cert: &issued.cert_der,
                ca_cert: ready.access.cert_der(),
                friendly_name: &friendly,
            },
        )
        .map_err(|_| Fail::INTERNAL)?;
        (self.log)(&format!("issue-person: a package for {name}"));
        Ok(Reply {
            call: Icall {
                serial: Some(issued.serial.to_hex()),
                digest: Some(sha256(&issued.cert_der)),
                passphrase: Some(Secret::new(passphrase.as_bytes().to_vec())),
                ..Icall::default()
            },
            parts: vec![package],
        })
    }

    fn issue_node(
        &self,
        inner: &mut Inner,
        who: Who,
        call: &Icall,
        now: i64,
        mono: u64,
    ) -> Result<Reply, Fail> {
        let Inner {
            keys,
            rates,
            denylist,
            ..
        } = inner;
        let ready = ready_of(keys)?;
        let node = call.node.as_deref().ok_or(Fail::BAD_FORMAT)?;
        let public = call
            .public_key
            .as_ref()
            .and_then(sw_text::PublicKey::ed25519)
            .ok_or(Fail::BAD_FORMAT)?;
        let time = unsigned(now);
        let known = self.known_serials(node);
        // The listener renews for the certificate of a session and names it. The others enrol, and name none.
        let previous = match (who, call.serial.as_deref()) {
            (Who::Agent, Some(asks)) => Some(renewable(known.as_ref(), denylist, asks, time)?),
            (Who::Agent, None) | (_, Some(_)) => return Err(Fail::BAD_FORMAT),
            (_, None) => known.as_ref().map(|record| record.current.clone()),
        };
        rates.take("issue-node", 60, mono).map_err(Fail::rate)?;
        // Built from these two values and nothing else (C5 9).
        let issued = ready.agent.node(node, public, now).map_err(pki_fail)?;
        let serial = issued.serial.to_hex();
        // What falls out of the record can no longer be revoked by name, so it is cut off now: a node never has
        // more than two certificates that open anything.
        let forgotten = known
            .into_iter()
            .flat_map(|record| [Some(record.current), record.previous])
            .flatten()
            .filter(|old| {
                previous
                    .as_ref()
                    .is_none_or(|kept| kept.serial != old.serial)
            })
            .filter(|old| time.saturating_sub(old.issued) < NODE_LIFE)
            .map(|old| old.serial)
            .collect();
        self.deny(
            denylist,
            forgotten,
            EntryKind::Node,
            node,
            Reason::Replaced,
            time,
        )?;
        // The record first: a certificate that cannot be revoked by name must not leave.
        self.record_node(node, &serial, previous, time)?;
        (self.log)(&format!("issue-node: a certificate for {node}"));
        Ok(Reply {
            call: Icall {
                serial: Some(serial),
                ..Icall::default()
            },
            parts: vec![pem_encode("CERTIFICATE", &issued.cert_der).into_bytes()],
        })
    }

    /// The record of a node's serials. One that cannot be read counts as none, because the node must be able to
    /// renew: it is replaced by the next certificate, and that is logged.
    fn known_serials(&self, node: &str) -> Option<NodeSerials> {
        match sw_files::read(&self.layout.node(node), 512) {
            Ok(Some(bytes)) => match NodeSerials::parse(&bytes) {
                Ok(old) if old.check_file_name(node).is_ok() => Some(old),
                _ => {
                    (self.log)(&format!("the record of {node} was damaged and is replaced"));
                    None
                }
            },
            Ok(None) => None,
            Err(error) => {
                (self.log)(&format!(
                    "the record of {node} was unreadable and is replaced: {error}"
                ));
                None
            }
        }
    }

    /// Writes `nodes/<node>`: the new serial, and as `previous` the certificate that asked for it, or for an
    /// enrolment the one that was the newest.
    fn record_node(
        &self,
        node: &str,
        serial: &str,
        previous: Option<IssuedSerial>,
        time: u64,
    ) -> Result<(), Fail> {
        let path = self.layout.node(node);
        let record = NodeSerials {
            node: node.to_owned(),
            current: IssuedSerial {
                serial: serial.to_owned(),
                issued: time,
            },
            previous,
        };
        let bytes = record.to_bytes().map_err(|_| Fail::INTERNAL)?;
        store::make_private_dir(&self.layout.nodes())
            .map_err(|e| io_fail(self.log, "nodes", &e))?;
        store::put(&path, &bytes, 0o600).map_err(|e| io_fail(self.log, "the record of a node", &e))
    }

    fn revoke(&self, inner: &mut Inner, call: &Icall, now: i64, mono: u64) -> Result<Reply, Fail> {
        let Inner {
            keys,
            rates,
            denylist,
            ..
        } = inner;
        ready_of(keys)?;
        rates.take("revoke", 60, mono).map_err(Fail::rate)?;
        let kind = EntryKind::from_word(call.kind.as_deref().ok_or(Fail::BAD_FORMAT)?)
            .ok_or(Fail::BAD_FORMAT)?;
        let who = call.who.as_deref().ok_or(Fail::BAD_FORMAT)?;
        let reason = Reason::from_word(call.reason.as_deref().ok_or(Fail::BAD_FORMAT)?)
            .ok_or(Fail::BAD_FORMAT)?;
        let time = unsigned(now);
        let serials: Vec<String> = match kind {
            EntryKind::Person => vec![call.serial.clone().ok_or(Fail::BAD_FORMAT)?],
            EntryKind::Node => {
                // The issuer's own record: the caller names the node and nothing else (C10 8).
                let record = self.node_serials(who)?;
                [Some(record.current), record.previous]
                    .into_iter()
                    .flatten()
                    .filter(|issued| time.saturating_sub(issued.issued) <= NODE_KEPT)
                    .map(|issued| issued.serial)
                    .collect()
            }
        };
        self.deny(denylist, serials, kind, who, reason, time)?;
        (self.log)(&format!(
            "revoke: {} {who}, {}",
            kind.as_str(),
            reason.as_str()
        ));
        Ok(Reply {
            call: Icall::default(),
            parts: Vec::new(),
        })
    }

    /// Puts serials on the denylist. All of them or none: the next list is made on a copy, and replaces the list
    /// only once it is written.
    fn deny(
        &self,
        denylist: &mut Denylist,
        serials: Vec<String>,
        kind: EntryKind,
        who: &str,
        reason: Reason,
        time: u64,
    ) -> Result<(), Fail> {
        let mut next = denylist.clone();
        for serial in serials {
            next.add(
                DenylistEntry {
                    serial,
                    kind,
                    who: who.to_owned(),
                    time,
                    reason,
                },
                time,
            )
            .map_err(|_| Fail::DENYLIST_FULL)?;
        }
        if next != *denylist {
            self.write_denylist(&next)
                .map_err(|e| io_fail(self.log, "the denylist", &e))?;
            *denylist = next;
        }
        Ok(())
    }

    /// The record of a node's serials, or `not_ready`: a record that is missing or damaged says nothing
    /// that a revoke could rely on (C10 8).
    fn node_serials(&self, node: &str) -> Result<NodeSerials, Fail> {
        let bytes = match sw_files::read(&self.layout.node(node), 512) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                (self.log)(&format!("the record of {node} is missing"));
                return Err(Fail::NOT_READY);
            }
            Err(error) => {
                (self.log)(&format!("the record of {node}: {error}"));
                return Err(Fail::NOT_READY);
            }
        };
        let record = NodeSerials::parse(&bytes).map_err(|_| Fail::NOT_READY)?;
        record.check_file_name(node).map_err(|_| Fail::NOT_READY)?;
        Ok(record)
    }

    fn server_certs(&self, inner: &Inner, now: i64) -> Result<Reply, Fail> {
        let ready = ready_of(&inner.keys)?;
        for listener in [Listener::People, Listener::Agent] {
            self.renew(ready, listener, now).map_err(|why| {
                (self.log)(&format!("server-certs: {why}"));
                Fail::INTERNAL
            })?;
        }
        (self.log)("server-certs: both listeners have new certificates");
        Ok(Reply {
            call: Icall::default(),
            parts: Vec::new(),
        })
    }

    fn export_keys(&self, inner: &mut Inner, call: &Icall, mono: u64) -> Result<Reply, Fail> {
        let reason = call.reason.as_deref().ok_or(Fail::BAD_FORMAT)?;
        let Inner {
            keys,
            rates,
            seal_open,
            ..
        } = inner;
        let (access, agent, from_credentials) = match keys {
            Keys::None => return Err(Fail::NOT_READY),
            Keys::Ready(ready) => (
                ready.access.key_pkcs8(),
                ready.agent.key_pkcs8(),
                ready.from_credentials,
            ),
            Keys::Damaged(sealed) => (sealed.access.clone(), sealed.agent.clone(), true),
        };
        match reason {
            "seal" => {
                // Once for each `init`, and never when the keys came from the credentials.
                if from_credentials || !*seal_open {
                    return Err(Fail::DENIED);
                }
                *seal_open = false;
            }
            "backup" => {
                if !store::there(&self.layout.setup_done) {
                    return Err(Fail::DENIED);
                }
                rates.take("backup", 6, mono).map_err(Fail::rate)?;
            }
            _ => return Err(Fail::BAD_FORMAT),
        }
        // One line, with the reason and no key.
        (self.log)(&format!("export-keys: {reason}"));
        Ok(Reply {
            call: Icall::default(),
            parts: vec![key_pem(&access).to_vec(), key_pem(&agent).to_vec()],
        })
    }
}

/// Whether the certificate `asks` may renew (C10 8), and the entry that stays in the record for it.
///
/// A copied certificate must not live on where nobody can cut it off, so only one that is on record renews. Without a
/// readable record there is nothing to compare with, and the node must be able to renew.
fn renewable(
    known: Option<&NodeSerials>,
    denylist: &Denylist,
    asks: &str,
    time: u64,
) -> Result<IssuedSerial, Fail> {
    if denylist.contains(asks) {
        return Err(Fail::DENIED);
    }
    let Some(record) = known else {
        // When it was made is not known here. The later date keeps it on the denylist long enough if it goes there.
        return Ok(IssuedSerial {
            serial: asks.to_owned(),
            issued: time,
        });
    };
    let age = |of: &IssuedSerial| time.saturating_sub(of.issued);
    let held = [Some(&record.current), record.previous.as_ref()]
        .into_iter()
        .flatten()
        .find(|held| held.serial == asks)
        .ok_or(Fail::DENIED)?;
    let wait = NODE_YOUNG
        .saturating_sub(age(held))
        .max(NODE_AGAIN.saturating_sub(age(&record.current)));
    if wait > 0 {
        return Err(Fail::rate(u32::try_from(wait).unwrap_or(u32::MAX)));
    }
    Ok(held.clone())
}

/// The ready state, or `not_ready`.
fn ready_of(keys: &Keys) -> Result<&Ready, Fail> {
    match keys {
        Keys::Ready(ready) => Ok(ready),
        Keys::None | Keys::Damaged(_) => Err(Fail::NOT_READY),
    }
}
