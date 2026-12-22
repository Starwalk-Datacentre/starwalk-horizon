//! C8, the web process's side: signing in with a key, the token, the roles, and a signature on a proposal.
//! A scripted client stands for `sw`, with the request and response code that `sw` uses (`sw-api`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{Browser, Person, TLS13, World, config, now, sha256};
use rustls::ClientConfig;
use starwalk_horizon_web::{Clock, Timing};
use sw_api::reply::{self, Response};
use sw_api::{Fail, PARTS, TEXT};
use sw_docs::{Action, Challenge, Deploy, Intent, Keys, Proposals, SessionDoc};
use sw_horizon::outbox::{self, Asks};
use sw_horizon::registry;
use sw_sig::Namespace;
use sw_store::{NewProposal, Role, State};
use sw_testkit::TestKey;
use sw_text::{Health, Image};

const ID: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";

/// A Horizon with a clock that the test moves.
struct Horizon {
    world: World,
    web: starwalk_horizon_web::Handle,
    now: Arc<AtomicU64>,
}

impl Horizon {
    fn start(name: &str, software_keys: bool) -> Horizon {
        let world = World::new(name);
        let at = Arc::new(AtomicU64::new(now()));
        let clock = {
            let at = at.clone();
            Clock::new(move || at.load(Ordering::SeqCst))
        };
        let timing = Timing {
            clean: Duration::from_millis(100),
            ..Timing::default()
        };
        let mut cfg = config();
        cfg.software_keys = software_keys;
        let web = world.web_with(timing, clock, cfg);
        Horizon {
            world,
            web,
            now: at,
        }
    }

    fn address(&self) -> SocketAddr {
        self.web.address()
    }

    fn later(&self, seconds: u64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }

    /// A person with a role and a certificate that is recorded for them.
    fn person(&self, name: &str, role: Role) -> Person {
        let person = self.world.person(name, false);
        let mut people = self.world.people();
        let _ = people.add(name, role, State::Active, now());
        people
            .record(
                &person.serial,
                &sha256(&person.certificate),
                name,
                None,
                now(),
            )
            .unwrap();
        person
    }

    fn register(&self, name: &str, key: &TestKey) {
        let line = key.hardware().unwrap().to_string();
        self.world.people().add_key(name, &line, now()).unwrap();
    }

    fn client(&self, person: &Person) -> Api {
        Api {
            address: self.address(),
            config: self.world.client(Some(person), TLS13),
            token: None,
        }
    }

    /// An intent for a proposal that ends `lasts` seconds from now, stored with no signature.
    fn proposal(&self, id: &str, lasts: u64) -> Vec<u8> {
        // Horizon's clock in these tests stands still until it is moved, so a proposal is stamped by it, not
        // by the machine's, or a slow run would leave it open after the clock has passed it.
        let created = self.now.load(Ordering::SeqCst);
        let bytes = Intent {
            id: id.to_owned(),
            node: "app-1".to_owned(),
            app: "shop".to_owned(),
            environment: "production".to_owned(),
            generation: 1,
            created,
            expires: created + lasts,
            proposer: "admin-dev".to_owned(),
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
        .unwrap();
        self.world
            .people()
            .add_proposal(&NewProposal {
                id,
                node: "app-1",
                app: "shop",
                environment: "production",
                action: "deploy",
                proposer: "admin-dev",
                created,
                expires: created + lasts,
                intent: &bytes,
                digest: &sha256(&bytes),
                generation: 1,
            })
            .unwrap();
        bytes
    }
}

/// What `sw` does, over one connection for each call.
struct Api {
    address: SocketAddr,
    config: Arc<ClientConfig>,
    token: Option<String>,
}

impl Api {
    fn call(&self, method: &str, target: &str, body: Option<(&str, &[u8])>) -> Option<Response> {
        self.call_with(method, target, body, self.token.as_deref())
    }

    fn call_with(
        &self,
        method: &str,
        target: &str,
        body: Option<(&str, &[u8])>,
        token: Option<&str>,
    ) -> Option<Response> {
        let mut connection = Browser::connect(self.address, self.config.clone())?;
        let request = reply::request(method, target, "127.0.0.1", token, body).unwrap();
        let got = connection.ask_bytes(&request)?;
        Some(reply::read(&mut got.as_slice()).unwrap())
    }

    fn challenge(&self) -> Response {
        self.call("POST", "/api/v1/login", None).unwrap()
    }

    fn answer(&self, challenge: &[u8], signature: &[u8]) -> Response {
        let body = sw_api::parts::write(&[challenge, signature]).unwrap();
        self.call("POST", "/api/v1/login/answer", Some((PARTS, &body)))
            .unwrap()
    }

    /// Signs in with a security key that is touched, and keeps the token.
    fn sign_in(&mut self, key: &TestKey) -> String {
        let challenge = self.challenge();
        assert_eq!(
            challenge.status,
            200,
            "{:?}",
            Fail::from_document(&challenge.body)
        );
        let signature = key
            .sign_hardware(Namespace::Request, &challenge.body, 0x01, 1)
            .unwrap();
        let answer = self.answer(&challenge.body, &signature);
        assert_eq!(
            answer.status,
            200,
            "{:?}",
            Fail::from_document(&answer.body)
        );
        let session = SessionDoc::parse(&answer.body).unwrap();
        self.token = Some(session.token.clone());
        session.token
    }
}

fn post_signature(api: &Api, id: &str, signature: &[u8]) -> Response {
    let body = sw_api::parts::write(&[signature]).unwrap();
    api.call(
        "POST",
        &format!("/api/v1/proposals/{id}/signature"),
        Some((PARTS, &body)),
    )
    .unwrap()
}

fn refusal(response: &Response) -> Option<Fail> {
    Fail::from_document(&response.body)
}

fn expect(response: &Response, status: u16, fail: Fail) {
    assert_eq!((response.status, refusal(response)), (status, Some(fail)));
}

/// C8 `login`: a challenge that is too old, used twice, answered by another person's key or on another
/// certificate, signed in the wrong namespace, a security key that was not touched, and a software key.
#[test]
fn login() {
    let horizon = Horizon::start("login", false);
    let admin = horizon.person("admin-ops", Role::Admin);
    let other = horizon.person("admin-dev", Role::Admin);
    let key = TestKey::new(21).unwrap();
    let stranger = TestKey::new(22).unwrap();
    horizon.register("admin-ops", &key);
    horizon.register("admin-dev", &stranger);
    let api = horizon.client(&admin);

    // A good answer gives a token that opens a call.
    let mut good = horizon.client(&admin);
    let token = good.sign_in(&key);
    assert_eq!(token.len(), 26);
    let listed = good.call("GET", "/api/v1/proposals", None).unwrap();
    assert_eq!(listed.status, 200);
    assert_eq!(Proposals::parse(&listed.body).unwrap().items.len(), 0);

    // The challenge names the person and this connection's certificate.
    let challenge = api.challenge();
    let doc = Challenge::parse(&challenge.body).unwrap();
    assert_eq!(doc.person, "admin-ops");
    assert_eq!(doc.cert, sha256(&admin.certificate));
    let signature = key
        .sign_hardware(Namespace::Request, &challenge.body, 0x01, 2)
        .unwrap();
    assert_eq!(api.answer(&challenge.body, &signature).status, 200);

    // Used twice: the second answer finds no challenge.
    expect(
        &api.answer(&challenge.body, &signature),
        401,
        Fail::Unauthorized,
    );

    // Too old: 60 seconds, and then it is gone.
    let challenge = api.challenge();
    let signature = key
        .sign_hardware(Namespace::Request, &challenge.body, 0x01, 3)
        .unwrap();
    horizon.later(60);
    expect(
        &api.answer(&challenge.body, &signature),
        401,
        Fail::Unauthorized,
    );
    // 59 seconds is not too old.
    let challenge = api.challenge();
    let signature = key
        .sign_hardware(Namespace::Request, &challenge.body, 0x01, 4)
        .unwrap();
    horizon.later(59);
    assert_eq!(api.answer(&challenge.body, &signature).status, 200);

    // Another person's key.
    let challenge = api.challenge();
    let wrong = stranger
        .sign_hardware(Namespace::Request, &challenge.body, 0x01, 5)
        .unwrap();
    expect(
        &api.answer(&challenge.body, &wrong),
        401,
        Fail::Unauthorized,
    );

    // Another certificate of the same person: the challenge names the one it was given on.
    let second = horizon.person("admin-ops", Role::Admin);
    let on_second = horizon.client(&second);
    let challenge = api.challenge();
    let signature = key
        .sign_hardware(Namespace::Request, &challenge.body, 0x01, 6)
        .unwrap();
    expect(
        &on_second.answer(&challenge.body, &signature),
        401,
        Fail::Unauthorized,
    );

    // The namespace of an approval is no namespace of a login.
    let challenge = api.challenge();
    let approval = key
        .sign_hardware(Namespace::Intent, &challenge.body, 0x01, 7)
        .unwrap();
    expect(
        &api.answer(&challenge.body, &approval),
        400,
        Fail::BadSignature,
    );

    // A security key with no touch. Flag 0x04 alone (a PIN) is not a touch either.
    for flags in [0x00, 0x04] {
        let challenge = api.challenge();
        let untouched = key
            .sign_hardware(Namespace::Request, &challenge.body, flags, 8)
            .unwrap();
        expect(
            &api.answer(&challenge.body, &untouched),
            401,
            Fail::Unauthorized,
        );
    }

    // Software keys while the switch is off: a person who holds only one has no challenge, and one who holds
    // both cannot answer with it.
    let soft = TestKey::new(23).unwrap();
    horizon
        .world
        .people()
        .add_key("admin-ops", &soft.software().unwrap().to_string(), now())
        .unwrap();
    let challenge = api.challenge();
    let signature = soft
        .sign_software(Namespace::Request, &challenge.body)
        .unwrap();
    expect(
        &api.answer(&challenge.body, &signature),
        401,
        Fail::Unauthorized,
    );
    let nobody = horizon.person("admin-lee", Role::Admin);
    let lee = TestKey::new(25).unwrap();
    horizon
        .world
        .people()
        .add_key("admin-lee", &lee.software().unwrap().to_string(), now())
        .unwrap();
    expect(&horizon.client(&nobody).challenge(), 403, Fail::Forbidden);
    // And a person with no key at all.
    let keyless = horizon.person("admin-nix", Role::Admin);
    expect(&horizon.client(&keyless).challenge(), 403, Fail::Forbidden);
    // A malformed answer.
    let body = sw_api::parts::write(&[b"one part only"]).unwrap();
    let response = api
        .call("POST", "/api/v1/login/answer", Some((PARTS, &body)))
        .unwrap();
    expect(&response, 400, Fail::BadFormat);
    let _ = other;
}

/// The same with the switch on: a software key signs in, and its token works like any.
#[test]
fn a_software_key_signs_in_where_horizon_allows_one() {
    let horizon = Horizon::start("software", true);
    let admin = horizon.person("admin-ops", Role::Admin);
    let soft = TestKey::new(24).unwrap();
    horizon
        .world
        .people()
        .add_key("admin-ops", &soft.software().unwrap().to_string(), now())
        .unwrap();
    let api = horizon.client(&admin);
    let challenge = api.challenge();
    let signature = soft
        .sign_software(Namespace::Request, &challenge.body)
        .unwrap();
    assert_eq!(api.answer(&challenge.body, &signature).status, 200);
}

/// C8 `token`: a token works only on the certificate that opened it, ends after an hour, and goes with the
/// person.
#[test]
fn token() {
    let horizon = Horizon::start("token", false);
    let admin = horizon.person("admin-ops", Role::Admin);
    let key = TestKey::new(31).unwrap();
    horizon.register("admin-ops", &key);
    let mut api = horizon.client(&admin);
    let token = api.sign_in(&key);

    // No token, a token that is no token, and one that was never given.
    let bare = api
        .call_with("GET", "/api/v1/proposals", None, None)
        .unwrap();
    expect(&bare, 401, Fail::Unauthorized);
    let made_up = api
        .call_with(
            "GET",
            "/api/v1/proposals",
            None,
            Some("0000000000000000000000000a"),
        )
        .unwrap();
    expect(&made_up, 401, Fail::Unauthorized);

    // Another certificate, even of the same person.
    let second = horizon.person("admin-ops", Role::Admin);
    let on_second = horizon.client(&second);
    let there = on_second
        .call_with("GET", "/api/v1/proposals", None, Some(&token))
        .unwrap();
    expect(&there, 401, Fail::Unauthorized);
    assert_eq!(
        api.call("GET", "/api/v1/proposals", None).unwrap().status,
        200
    );

    // An hour: the token is good until the second before it ends.
    horizon.later(3599);
    assert_eq!(
        api.call("GET", "/api/v1/proposals", None).unwrap().status,
        200
    );
    horizon.later(1);
    expect(
        &api.call("GET", "/api/v1/proposals", None).unwrap(),
        401,
        Fail::Unauthorized,
    );

    // A person who is revoked is cut off at the door, and their tokens are gone.
    let token = api.sign_in(&key);
    horizon.world.people().end_sessions("admin-ops").unwrap();
    let after = api
        .call_with("GET", "/api/v1/proposals", None, Some(&token))
        .unwrap();
    expect(&after, 401, Fail::Unauthorized);
    horizon.world.revoke_serial(&admin.serial, "admin-ops");
    horizon
        .world
        .people()
        .set_state("admin-ops", State::Revoked, now())
        .unwrap();
    assert!(
        api.call_with("GET", "/api/v1/proposals", None, Some(&token))
            .is_none(),
        "a revoked person gets no answer"
    );
}

/// C8 `roles`: every call for every role.
#[test]
fn roles() {
    let horizon = Horizon::start("roles", false);
    let intent = horizon.proposal(ID, 3000);
    let roles = [
        ("admin-ops", Role::Admin, 41u8),
        ("operator-one", Role::Operator, 42),
        ("viewer-one", Role::Viewer, 43),
        ("auditor-one", Role::Auditor, 44),
    ];
    for (name, role, seed) in roles {
        let person = horizon.person(name, role);
        let key = TestKey::new(seed).unwrap();
        horizon.register(name, &key);
        let mut api = horizon.client(&person);
        // Every role with a key signs in, and registers their own keys.
        api.sign_in(&key);
        let own = Keys {
            person: name.to_owned(),
            keys: vec![key.hardware().unwrap()],
        }
        .to_bytes()
        .unwrap();
        let put = api.call("PUT", "/api/v1/keys", Some((TEXT, &own))).unwrap();
        assert_eq!(put.status, 200, "{name} registers keys");
        // Another person's keys are another person's.
        let theirs = Keys {
            person: "someone-else".to_owned(),
            keys: vec![key.hardware().unwrap()],
        }
        .to_bytes()
        .unwrap();
        let put = api
            .call("PUT", "/api/v1/keys", Some((TEXT, &theirs)))
            .unwrap();
        expect(&put, 403, Fail::Forbidden);

        let sees_apps = matches!(role, Role::Admin | Role::Operator | Role::Viewer);
        let writes = matches!(role, Role::Admin | Role::Operator);
        let list = api.call("GET", "/api/v1/proposals", None).unwrap();
        assert_eq!(
            list.status,
            if sees_apps { 200 } else { 403 },
            "{name} lists"
        );
        let one = api
            .call("GET", &format!("/api/v1/proposals/{ID}"), None)
            .unwrap();
        assert_eq!(
            one.status,
            if sees_apps { 200 } else { 403 },
            "{name} reads one"
        );
        let signature = key
            .sign_hardware(Namespace::Intent, &intent, 0x01, 1)
            .unwrap();
        let body = sw_api::parts::write(&[&signature]).unwrap();
        let signed = api
            .call(
                "POST",
                &format!("/api/v1/proposals/{ID}/signature"),
                Some((PARTS, &body)),
            )
            .unwrap();
        assert_eq!(
            signed.status,
            if writes { 200 } else { 403 },
            "{name} signs"
        );
        // Every role reads a report, of a node that is enrolled: none is here.
        let report = api.call("GET", "/api/v1/nodes/app-1/report", None).unwrap();
        assert_eq!(report.status, 404, "{name}");
        // Only an Admin enrols and revokes.
        if role != Role::Admin {
            let body = enrolment("app-1", 7, 7, horizon.now.load(Ordering::SeqCst));
            let enrolled = api
                .call("POST", "/api/v1/nodes", Some((PARTS, &body)))
                .unwrap();
            expect(&enrolled, 403, Fail::Forbidden);
            let revoked = api
                .call("POST", "/api/v1/nodes/app-1/revoke", None)
                .unwrap();
            expect(&revoked, 403, Fail::Forbidden);
        }
    }
}

/// C8 `signature_submit`: a key that is not the caller's, a wrong namespace, a signature over other bytes, a
/// second signature from one key, and then the file in the outbox.
#[test]
fn signature_submit() {
    let horizon = Horizon::start("signature", false);
    let admin = horizon.person("admin-ops", Role::Admin);
    let lead = horizon.person("admin-lead", Role::Operator);
    let key = TestKey::new(51).unwrap();
    let second = TestKey::new(52).unwrap();
    let theirs = TestKey::new(53).unwrap();
    horizon.register("admin-ops", &key);
    horizon.register("admin-ops", &second);
    horizon.register("admin-lead", &theirs);
    let intent = horizon.proposal(ID, 3000);
    let mut api = horizon.client(&admin);
    api.sign_in(&key);
    let sign = |key: &TestKey, namespace, message: &[u8]| {
        key.sign_hardware(namespace, message, 0x01, 1).unwrap()
    };

    // Not the caller's key: a good signature of a key that belongs to someone else.
    let foreign = sign(&theirs, Namespace::Intent, &intent);
    expect(&post_signature(&api, ID, &foreign), 403, Fail::Forbidden);
    // Another namespace, other bytes, and not a signature at all.
    let wrong_namespace = sign(&key, Namespace::Request, &intent);
    expect(
        &post_signature(&api, ID, &wrong_namespace),
        400,
        Fail::BadSignature,
    );
    let other_bytes = sign(&key, Namespace::Intent, b"not the intent");
    expect(
        &post_signature(&api, ID, &other_bytes),
        400,
        Fail::BadSignature,
    );
    expect(
        &post_signature(&api, ID, b"not a signature"),
        400,
        Fail::BadSignature,
    );
    // A proposal that is not there, and one that has ended.
    let good = sign(&key, Namespace::Intent, &intent);
    expect(
        &post_signature(&api, "0aaaaaaaaaaaaaaaaaaaaaaaaa", &good),
        404,
        Fail::NotFound,
    );
    // More than one part.
    let two = sw_api::parts::write(&[&good, &good]).unwrap();
    let response = api
        .call(
            "POST",
            &format!("/api/v1/proposals/{ID}/signature"),
            Some((PARTS, &two)),
        )
        .unwrap();
    expect(&response, 400, Fail::BadFormat);
    // Nothing of this reached the outbox.
    assert!(
        outbox::list(&horizon.world.layout, "app-1")
            .unwrap()
            .is_empty()
    );

    // A good signature: the answer is the proposal with one signature, and the node's file is queued.
    let ok = post_signature(&api, ID, &good);
    assert_eq!(ok.status, 200);
    let list = Proposals::parse(&ok.body).unwrap();
    assert_eq!(
        (list.items[0].signatures, list.items[0].id.as_str()),
        (1, ID)
    );
    assert_eq!(list.items[0].digest, sha256(&intent));
    let names = outbox::list(&horizon.world.layout, "app-1").unwrap();
    assert_eq!(names.len(), 1);
    assert_eq!((names[0].asks(), names[0].id.as_str()), (Asks::Work, ID));
    let frame = outbox::read(&horizon.world.layout, "app-1", &names[0])
        .unwrap()
        .unwrap();
    assert_eq!(frame.parts.len(), 3, "the work, the intent, one signature");
    assert_eq!(frame.parts[1], intent);
    assert_eq!(frame.parts[2], good);

    // A second signature from the same key is a conflict, and a second key is taken: still one file, now with
    // both signatures.
    expect(&post_signature(&api, ID, &good), 409, Fail::Conflict);
    let by_second = sign(&second, Namespace::Intent, &intent);
    assert_eq!(post_signature(&api, ID, &by_second).status, 200);
    let names = outbox::list(&horizon.world.layout, "app-1").unwrap();
    assert_eq!(names.len(), 1);
    let frame = outbox::read(&horizon.world.layout, "app-1", &names[0])
        .unwrap()
        .unwrap();
    assert_eq!(frame.parts.len(), 4);

    // The proposal as `sw` reads it: the intent, then both signatures.
    let one = api
        .call("GET", &format!("/api/v1/proposals/{ID}"), None)
        .unwrap();
    let parts = sw_api::parts::parse(&one.body).unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], intent.as_slice());

    // Eight signatures at most: the ninth is refused. They come from keys that this person holds.
    for seed in 60..66u8 {
        let more = TestKey::new(seed).unwrap();
        horizon.register("admin-ops", &more);
        assert_eq!(
            post_signature(&api, ID, &sign(&more, Namespace::Intent, &intent)).status,
            200
        );
    }
    let ninth = TestKey::new(70).unwrap();
    horizon.register("admin-ops", &ninth);
    expect(
        &post_signature(&api, ID, &sign(&ninth, Namespace::Intent, &intent)),
        409,
        Fail::Conflict,
    );

    // A proposal that has ended takes no signature.
    let ended = "1k2f9qxm4a8b6c3d5e1g0h2j4n";
    let old = horizon.proposal(ended, 100);
    horizon.later(101);
    let late = key.sign_hardware(Namespace::Intent, &old, 0x01, 1).unwrap();
    // The token has ended too, so sign in again.
    api.sign_in(&key);
    expect(&post_signature(&api, ended, &late), 404, Fail::NotFound);
    let _ = lead;
}

/// A receipt of the node for an intent, put where the parse process puts it. The node names the intent only when
/// it read it: a refusal of the signatures names no intent, only its digest (C2 5, step 2).
fn receipt(
    horizon: &Horizon,
    intent: &[u8],
    rseq: u32,
    result: &str,
    code: &str,
    signed_by: &[&TestKey],
) {
    let read = !matches!(code, "unknown_signer" | "bad_signature" | "key_type_denied");
    use sw_docs::{Receipt, ReceiptKind, ReceiptSignature};
    let document = Receipt {
        node: "app-1".to_owned(),
        epoch: 1,
        rseq,
        prev: [0; 32],
        time: now(),
        kind: ReceiptKind::Intent,
        digest: sha256(intent),
        reference: read.then(|| ID.to_owned()),
        result: result.to_owned(),
        code: code.to_owned(),
        policy_version: 1,
        app: read.then(|| "shop".to_owned()),
        generation: read.then_some(1),
        signatures: signed_by
            .iter()
            .map(|key| ReceiptSignature {
                key: Some(sw_sig::fingerprint(key.hardware().unwrap().blob()).unwrap()),
                person: None,
                flags: Some(1),
                counter: Some(1),
                result: if code == "ok" { "counted" } else { "verified" }.to_owned(),
            })
            .collect(),
    }
    .to_bytes()
    .unwrap();
    let mut view = sw_store::View::open(&horizon.world.layout.view_db()).unwrap();
    view.put_receipt(&sw_store::ReceiptRow {
        node: "app-1",
        epoch: 1,
        rseq,
        received: now(),
        kind: "intent",
        reference: read.then_some(ID),
        app: read.then_some("shop"),
        item: &sha256(intent),
        document: &document,
        signature: b"signature",
    })
    .unwrap();
}

fn wait_for(what: &str, mut holds: impl FnMut() -> bool) {
    for _ in 0..80 {
        if holds() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("never: {what}");
}

fn files(horizon: &Horizon) -> Vec<outbox::Name> {
    outbox::list(&horizon.world.layout, "app-1").unwrap()
}

fn signatures_in_file(horizon: &Horizon) -> Option<usize> {
    let names = files(horizon);
    let name = names.first()?;
    let frame = outbox::read(&horizon.world.layout, "app-1", name).ok()??;
    Some(frame.parts.len() - 2)
}

/// C10 9.2 with C8 5: a refusal for want of signatures is not the end. The file goes again when a signature has
/// come that the last decision did not look at, and not otherwise, and a decision that is final ends it.
#[test]
fn the_relay_follows_what_the_node_decided() {
    let horizon = Horizon::start("relay", false);
    let admin = horizon.person("admin-ops", Role::Admin);
    let (first, second) = (TestKey::new(81).unwrap(), TestKey::new(82).unwrap());
    horizon.register("admin-ops", &first);
    horizon.register("admin-ops", &second);
    let intent = horizon.proposal(ID, 3000);
    let mut api = horizon.client(&admin);
    api.sign_in(&first);

    // One signature goes out. The node refuses it as of a key it does not list, and so never read the intent: its
    // receipt has only the digest. The file goes, the list still waits for a signature.
    let sign = |key: &TestKey| {
        let signature = key
            .sign_hardware(Namespace::Intent, &intent, 0x01, 1)
            .unwrap();
        post_signature(&api, ID, &signature)
    };
    assert_eq!(sign(&first).status, 200);
    assert_eq!(signatures_in_file(&horizon), Some(1));
    receipt(&horizon, &intent, 1, "refused", "unknown_signer", &[&first]);
    // The receipt takes the file away, and nothing sends it again: it was decided with every signature held.
    wait_for("the answered file goes", || files(&horizon).is_empty());
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        files(&horizon).is_empty(),
        "a refusal of what is held is not sent again"
    );
    // It still waits for a signature, and the list says so.
    let listed = api.call("GET", "/api/v1/proposals", None).unwrap();
    assert_eq!(Proposals::parse(&listed.body).unwrap().items.len(), 1);

    // The second signature goes out with both.
    assert_eq!(sign(&second).status, 200);
    assert_eq!(signatures_in_file(&horizon), Some(2));
    // A late receipt of the first try, which looked at one key only, takes that file away as well.
    receipt(
        &horizon,
        &intent,
        2,
        "refused",
        "not_enough_signers",
        &[&first],
    );
    // The pass sees a key that the decision did not, and queues it again.
    wait_for("the second signature is sent after all", || {
        signatures_in_file(&horizon) == Some(2)
    });

    // A decision that is final, with both keys looked at, ends it.
    receipt(&horizon, &intent, 3, "applied", "ok", &[&first, &second]);
    wait_for("the applied file goes", || files(&horizon).is_empty());
    std::thread::sleep(Duration::from_millis(500));
    assert!(files(&horizon).is_empty());
    let listed = api.call("GET", "/api/v1/proposals", None).unwrap();
    assert_eq!(
        Proposals::parse(&listed.body).unwrap().items.len(),
        0,
        "a proposal that was applied waits for no one"
    );
}

/// The body of `POST /api/v1/nodes`: the proof that a node makes, of `node`, with the TLS key `tls` and the
/// report key `report` (seeds of test keys), made at `time`, and the signature of the TLS key.
fn enrolment(node: &str, tls: u8, report: u8, time: u64) -> Vec<u8> {
    let tls = TestKey::new(tls).unwrap();
    let proof = sw_docs::Enrol {
        node: node.to_owned(),
        public_key: tls.software().unwrap(),
        report_key: TestKey::new(report).unwrap().software().unwrap(),
        time,
    }
    .to_bytes()
    .unwrap();
    let signature = tls.sign_software(Namespace::Csr, &proof).unwrap();
    sw_api::parts::write(&[&proof, &signature]).unwrap()
}

fn enrol_call(api: &Api, target: &str, body: &[u8]) -> Response {
    api.call("POST", target, Some((PARTS, body))).unwrap()
}

/// The serial of the certificate in an answer of an enrolment, as the denylist writes it.
fn serial_of(answer: &Response) -> String {
    let parts = sw_api::parts::parse(&answer.body).unwrap();
    let pem = std::str::from_utf8(parts[1]).unwrap();
    let der = sw_pki::pem_decode(pem, "CERTIFICATE").unwrap();
    sw_pki::read_client(&der).unwrap().serial.to_hex()
}

/// A Horizon with a running issuer, and an Admin who is signed in.
fn with_issuer(name: &str) -> (Horizon, Api) {
    let mut horizon = Horizon::start(name, false);
    horizon.world.serve_issuer();
    let admin = horizon.person("admin-ops", Role::Admin);
    let key = TestKey::new(41).unwrap();
    horizon.register("admin-ops", &key);
    let mut api = horizon.client(&admin);
    api.sign_in(&key);
    (horizon, api)
}

/// C8 `enrol`: a proof by another key, a stale time, a name already taken, a caller that is not an Admin (in
/// `roles`), and a name enrolled again with and without `replace`.
#[test]
fn enrol() {
    let (horizon, api) = with_issuer("enrol");
    let now = horizon.now.load(Ordering::SeqCst);
    let target = "/api/v1/nodes";

    // A proof signed by another key, or in another namespace, is not a proof.
    let good = enrolment("app-3", 7, 8, now);
    let parts = sw_api::parts::parse(&good).unwrap();
    let other = TestKey::new(9).unwrap();
    for signature in [
        other.sign_software(Namespace::Csr, parts[0]).unwrap(),
        TestKey::new(7)
            .unwrap()
            .sign_software(Namespace::Request, parts[0])
            .unwrap(),
    ] {
        let body = sw_api::parts::write(&[parts[0], &signature]).unwrap();
        expect(&enrol_call(&api, target, &body), 400, Fail::BadSignature);
    }
    // A clock that is more than 300 seconds out, either way.
    for time in [now - 301, now + 301] {
        let answer = enrol_call(&api, target, &enrolment("app-3", 7, 8, time));
        expect(&answer, 400, Fail::BadFormat);
    }
    // A body that is not the two parts.
    let one = sw_api::parts::write(&[parts[0]]).unwrap();
    expect(&enrol_call(&api, target, &one), 400, Fail::BadFormat);
    assert!(matches!(
        registry::look(&horizon.world.layout, "app-3"),
        registry::Lookup::Missing
    ));

    // A good one: where the agent connects, its certificate and the root that it checks Horizon with.
    let answer = enrol_call(&api, target, &good);
    assert_eq!(answer.status, 200, "{:?}", refusal(&answer));
    let held = sw_api::parts::parse(&answer.body).unwrap();
    let conf = sw_docs::NodeConf::parse(held[0]).unwrap();
    assert_eq!(
        (conf.node.as_str(), conf.horizon.as_str(), conf.agent_port),
        ("app-3", "127.0.0.1", 9443)
    );
    assert!(held[1].starts_with(b"-----BEGIN CERTIFICATE-----\n"));
    assert_eq!(
        held[2],
        std::fs::read(horizon.world.layout.agent_ca()).unwrap()
    );
    let registry::Lookup::Active(record) = registry::look(&horizon.world.layout, "app-3") else {
        panic!("not enrolled");
    };
    assert_eq!(record.by, "admin-ops");
    assert_eq!(
        record.report_key,
        TestKey::new(8).unwrap().software().unwrap()
    );
    let first = serial_of(&answer);

    // The name is taken, until the Admin says to replace.
    let again = enrolment("app-3", 10, 11, now);
    expect(&enrol_call(&api, target, &again), 409, Fail::Conflict);
    let replaced = enrol_call(&api, "/api/v1/nodes?replace=1", &again);
    assert_eq!(replaced.status, 200, "{:?}", refusal(&replaced));
    let registry::Lookup::Active(record) = registry::look(&horizon.world.layout, "app-3") else {
        panic!("not enrolled");
    };
    assert_eq!(
        record.report_key,
        TestKey::new(11).unwrap().software().unwrap()
    );
    // The certificate before is cancelled, and the new one is not.
    let denylist = std::fs::read_to_string(horizon.world.layout.denylist()).unwrap();
    assert!(denylist.contains(&first), "{denylist}");
    assert!(!denylist.contains(&serial_of(&replaced)), "{denylist}");

    // Its report is there once the parse process has checked one.
    let report = api.call("GET", "/api/v1/nodes/app-3/report", None).unwrap();
    assert_eq!(report.status, 404);
    let mut view = sw_store::View::open(&horizon.world.layout.view_db()).unwrap();
    view.put_report("app-3", 1, 1, now, b"the report", b"its signature")
        .unwrap();
    let report = api.call("GET", "/api/v1/nodes/app-3/report", None).unwrap();
    assert_eq!(report.status, 200);
    let held = sw_api::parts::parse(&report.body).unwrap();
    assert_eq!(held, [b"the report".as_slice(), b"its signature"]);
}

/// C8 `node_revoke`: the denylist gets the serial, the record that ends the session says revoked, the name stays
/// taken, and the node comes back with `replace` only.
#[test]
fn node_revoke() {
    let (horizon, api) = with_issuer("revoke");
    let now = horizon.now.load(Ordering::SeqCst);
    let answer = enrol_call(&api, "/api/v1/nodes", &enrolment("web-1", 7, 8, now));
    assert_eq!(answer.status, 200, "{:?}", refusal(&answer));
    let serial = serial_of(&answer);

    let unknown = api
        .call("POST", "/api/v1/nodes/edge-1/revoke", None)
        .unwrap();
    expect(&unknown, 404, Fail::NotFound);
    let revoked = api
        .call("POST", "/api/v1/nodes/web-1/revoke", None)
        .unwrap();
    assert_eq!(revoked.status, 200, "{:?}", refusal(&revoked));
    assert!(revoked.body.is_empty());
    let denylist = std::fs::read_to_string(horizon.world.layout.denylist()).unwrap();
    assert!(denylist.contains(&serial), "{denylist}");
    assert!(matches!(
        registry::look(&horizon.world.layout, "web-1"),
        registry::Lookup::Revoked(_)
    ));

    let back = enrolment("web-1", 10, 11, now);
    expect(
        &enrol_call(&api, "/api/v1/nodes", &back),
        409,
        Fail::Conflict,
    );
    let replaced = enrol_call(&api, "/api/v1/nodes?replace=1", &back);
    assert_eq!(replaced.status, 200, "{:?}", refusal(&replaced));
    assert!(matches!(
        registry::look(&horizon.world.layout, "web-1"),
        registry::Lookup::Active(_)
    ));
}
