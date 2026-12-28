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
use std::time::{Duration, Instant};

use common::{Browser, Person, TLS13, Wanted, World, answer_click, config, now, sha256};
use rustls::ClientConfig;
use starwalk_horizon_web::{Clock, Timing};
use sw_api::reply::{self, Response};
use sw_api::{Fail, PARTS, TEXT};
use sw_docs::v2;
use sw_docs::v2::policy::Policy;
use sw_docs::v2::wire::{Lines, Work};
use sw_docs::{
    Challenge, Keys, Logs, NodeRecord, Proposals, Read, RecordState, Report, ReportApp, Sending,
    SessionDoc, Star, WorkKind,
};
use sw_horizon::outbox::{self, Asks};
use sw_horizon::registry;
use sw_sig::Namespace;
use sw_store::{Role, State};
use sw_testkit::TestKey;
use sw_text::Image;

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
            approvals: Duration::from_millis(100),
            logs: Duration::from_secs(3),
            facts: Duration::from_secs(3),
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

    /// An approval that ends `lasts` seconds from now, stored with no signature.
    fn proposal(&self, id: &str, lasts: u64) -> Vec<u8> {
        // Horizon's clock in these tests stands still until it is moved, so a proposal is stamped by it, not
        // by the machine's, or a slow run would leave it open after the clock has passed it.
        let created = self.now.load(Ordering::SeqCst);
        Wanted {
            id,
            created,
            lasts,
            ..SHOP
        }
        .hold(&self.world)
    }
}

const SHOP: Wanted<'static> = Wanted {
    id: ID,
    node: "app-1",
    app: "shop",
    environment: "production",
    generation: 1,
    created: 0,
    lasts: 3000,
    proposer: "admin-dev",
    reason: "A test",
    image: "registry.example.com/shop",
    file: None,
};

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

    // So does one of a key in a computer's own chip.
    let line = key.chip().unwrap().to_string();
    horizon
        .world
        .people()
        .add_key("admin-ops", &line, now())
        .unwrap();
    let challenge = api.challenge();
    let signature = key
        .sign_chip(Namespace::Request, &challenge.body, 0x01, 1)
        .unwrap();
    assert_eq!(api.answer(&challenge.body, &signature).status, 200);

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
        let read = read_approval(&api, &sha256(&intent));
        assert_eq!(
            read.status,
            if sees_apps { 200 } else { 403 },
            "{name} reads an approval"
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
        let sent = send(
            &api,
            &Sent::of(&[Wanted {
                id: TWO,
                proposer: name,
                created: horizon.now.load(Ordering::SeqCst),
                ..SHOP
            }]),
        );
        assert_eq!(sent.status, if writes { 404 } else { 403 }, "{name} sends");
        // Every role reads a report, of a node that is enrolled: none is here.
        let report = api.call("GET", "/api/v1/nodes/app-1/report", None).unwrap();
        assert_eq!(report.status, 404, "{name}");
        let receipts = "/api/v1/nodes/app-1/receipts?epoch=1&after=0";
        let receipts = api.call("GET", receipts, None).unwrap();
        assert_eq!(receipts.status, 404, "{name} reads receipts");
        let logs = ask_logs(&api, Lines::default());
        assert_eq!(
            logs.status,
            if writes { 404 } else { 403 },
            "{name} reads logs"
        );
        let facts = ask_image(&api);
        assert_eq!(
            facts.status,
            if writes { 404 } else { 403 },
            "{name} asks for facts"
        );
        // No server is enrolled, nobody chose anything, and there is no draft.
        for (method, what) in [("GET", "changes"), ("GET", "draft"), ("PUT", "draft")] {
            let body = sw_api::parts::write(&[b"services: {}"]).unwrap();
            let body = (method == "PUT").then_some((PARTS, body.as_slice()));
            let target = format!("/api/v1/nodes/app-1/apps/photos/{what}");
            let answer = api.call(method, &target, body).unwrap();
            let wanted = if writes { 404 } else { 403 };
            assert_eq!(answer.status, wanted, "{name}: {method} {what}");
        }
        let click = ask_click(&api, "stop", "app = photos\n");
        assert_eq!(
            click.status,
            if writes { 404 } else { 403 },
            "{name} clicks"
        );
        let junk = sw_api::parts::write(&[b"junk", b"junk"]).unwrap();
        let sent = api
            .call("POST", "/api/v1/bundles", Some((PARTS, &junk)))
            .unwrap();
        assert_eq!(
            sent.status,
            if role == Role::Admin { 400 } else { 403 },
            "{name} sends a bundle"
        );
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
    assert_eq!((names[0].asks, names[0].id.as_str()), (Asks::Work, ID));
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

    // The proposal as `sw` reads it: the header, the approval, then both signatures.
    let one = api
        .call("GET", &format!("/api/v1/proposals/{ID}"), None)
        .unwrap();
    let parts = sw_api::parts::parse(&one.body).unwrap();
    assert_eq!(parts.len(), 4);
    let head = Work::parse_held(parts[0]).unwrap();
    assert_eq!((head.id.as_str(), head.parts.signatures), (ID, 2));
    assert_eq!(parts[1], intent.as_slice());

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

/// The parts of `POST /api/v1/proposals`, with a header that says what is there.
#[derive(Clone, Default)]
struct Sent {
    texts: Vec<Vec<u8>>,
    files: Option<Vec<u8>>,
    list: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    draft: Option<Vec<u8>>,
    changes: Option<[u8; 32]>,
}

impl Sent {
    fn of(wanted: &[Wanted<'_>]) -> Sent {
        let texts: Vec<Vec<u8>> = wanted.iter().map(Wanted::text).collect();
        let files: Vec<u8> = wanted
            .iter()
            .filter_map(|it| it.file)
            .flatten()
            .copied()
            .collect();
        let list = (texts.len() > 1).then(|| list_of(&texts));
        Sent {
            texts,
            files: Some(files).filter(|files| !files.is_empty()),
            list,
            signature: None,
            draft: None,
            changes: None,
        }
    }

    /// Signed with this key, the list when there is one.
    fn by(self, key: &TestKey) -> Sent {
        let signature = match &self.list {
            Some(list) => key.sign_hardware(Namespace::List, list, 0x01, 1),
            None => key.sign_hardware(Namespace::Intent, &self.texts[0], 0x01, 1),
        };
        Sent {
            signature: Some(signature.unwrap()),
            ..self
        }
    }

    fn body(&self) -> Vec<u8> {
        let header = Sending {
            approvals: u32::try_from(self.texts.len()).unwrap(),
            files: self.files.is_some(),
            signature: self.signature.is_some(),
            draft: self.draft.is_some(),
            changes: self.changes,
        }
        .to_bytes()
        .unwrap();
        let beside = [&self.files, &self.list, &self.signature, &self.draft];
        let mut parts: Vec<&[u8]> = vec![&header];
        parts.extend(self.texts.iter().map(Vec::as_slice));
        parts.extend(beside.into_iter().flatten().map(Vec::as_slice));
        sw_api::parts::write(&parts).unwrap()
    }
}

fn list_of(texts: &[Vec<u8>]) -> Vec<u8> {
    let approvals = texts.iter().map(|text| sha256(text)).collect();
    v2::approval::List { approvals }.to_bytes().unwrap()
}

fn send(api: &Api, sent: &Sent) -> Response {
    let body = sent.body();
    api.call("POST", "/api/v1/proposals", Some((PARTS, &body)))
        .unwrap()
}

fn undecided(api: &Api) -> Vec<sw_docs::Proposal> {
    let listed = api.call("GET", "/api/v1/proposals", None).unwrap();
    Proposals::parse(&listed.body).unwrap().items
}

/// A Horizon with a server, and an Operator with a key who is signed in.
fn with_sender(name: &str) -> (Horizon, Api, TestKey) {
    let horizon = Horizon::start(name, false);
    enrolled(&horizon, "app-1", RecordState::Active);
    let person = horizon.person("admin-dev", Role::Operator);
    let key = TestKey::new(51).unwrap();
    horizon.register("admin-dev", &key);
    let mut api = horizon.client(&person);
    api.sign_in(&key);
    (horizon, api, key)
}

const TWO: &str = "3m8v1x7c5n2b9k4j6h0g8f3d2s";
const THREE: &str = "5q2w8r4t6y1p9a3s7d0f5g2h4j";

/// C8 5: an approval as `sw` sends it, with a file and a signature, and then a list with one signature for all of it.
#[test]
fn sending() {
    let (horizon, api, key) = with_sender("sending");
    let created = horizon.now.load(Ordering::SeqCst);
    let shop = Wanted {
        created,
        file: Some(b"greeting = hello"),
        ..SHOP
    };
    let mut sent = Sent::of(&[shop]).by(&key);
    sent.draft = Some(b"services: {}".to_vec());
    let answer = send(&api, &sent);
    assert_eq!(answer.status, 200, "{:?}", refusal(&answer));
    let said = Proposals::parse(&answer.body).unwrap().items;
    assert_eq!(said, undecided(&api));
    assert_eq!((said.len(), said[0].signatures, said[0].list), (1, 1, None));
    assert_eq!(said[0].digest, sha256(&sent.texts[0]));
    let draft = horizon.world.people().draft("app-1", "shop").unwrap();
    assert_eq!(draft.as_deref(), Some("services: {}"));
    // It is on its way to the server, with the file.
    let frame = |id: &str| {
        let names = outbox::list(&horizon.world.layout, "app-1").unwrap();
        let name = names.iter().find(|name| name.id == id).unwrap();
        outbox::read(&horizon.world.layout, "app-1", name)
            .unwrap()
            .unwrap()
            .parts
    };
    let parts = frame(ID);
    assert_eq!(parts.len(), 4);
    let head = Work::parse(&parts[0]).unwrap();
    assert_eq!((head.parts.files, head.parts.signatures), (Some(16), 1));
    assert_eq!(parts[1], sent.texts[0]);
    assert_eq!(parts[2], b"greeting = hello");
    assert_eq!(parts[3], sent.signature.unwrap());

    // Two in a list, without a signature: they wait, and nothing goes to the server.
    let blog = Wanted {
        id: TWO,
        app: "blog",
        file: Some(b"one"),
        ..shop
    };
    let notes = Wanted {
        id: THREE,
        app: "notes",
        file: Some(b"other"),
        ..shop
    };
    let sent = Sent::of(&[blog, notes]);
    let answer = send(&api, &sent);
    assert_eq!(answer.status, 200, "{:?}", refusal(&answer));
    let list = sent.list.clone().unwrap();
    assert_eq!(undecided(&api).len(), 3);
    for one in Proposals::parse(&answer.body).unwrap().items {
        assert_eq!((one.signatures, one.list), (0, Some(sha256(&list))));
    }
    let queued = || outbox::list(&horizon.world.layout, "app-1").unwrap().len();
    assert_eq!(queued(), 1);
    // Whoever reads one gets its own file and the list, which is what they sign.
    let read = |id: &str| {
        let one = api.call("GET", &format!("/api/v1/proposals/{id}"), None);
        let body = one.unwrap().body;
        let parts = sw_api::parts::parse(&body).unwrap();
        parts.into_iter().map(<[u8]>::to_vec).collect::<Vec<_>>()
    };
    let parts = read(THREE);
    assert_eq!(
        parts[1..],
        [sent.texts[1].clone(), b"other".to_vec(), list.clone()]
    );
    // The list signed in the namespace of an approval, and an approval in the one of a list, are no signatures.
    for (namespace, message) in [
        (Namespace::Intent, &list),
        (Namespace::List, &sent.texts[1]),
        (Namespace::Request, &list),
    ] {
        let wrong = key.sign_hardware(namespace, message, 0x01, 1).unwrap();
        expect(
            &post_signature(&api, THREE, &wrong),
            400,
            Fail::BadSignature,
        );
    }
    // One signature over the list counts for both, and both go to the server with it.
    let over = key.sign_hardware(Namespace::List, &list, 0x01, 1).unwrap();
    assert_eq!(post_signature(&api, THREE, &over).status, 200);
    assert_eq!(queued(), 3);
    for (id, text, file) in [(TWO, 0, &b"one"[..]), (THREE, 1, b"other")] {
        let parts = frame(id);
        let head = Work::parse(&parts[0]).unwrap();
        assert_eq!(head.parts.signatures, 0);
        assert_eq!(head.parts.list, Some((sha256(&list), 1)));
        let all = [
            sent.texts[text].clone(),
            file.to_vec(),
            list.clone(),
            over.clone(),
        ];
        assert_eq!(parts[1..], all, "{id}");
    }
    expect(&post_signature(&api, TWO, &over), 409, Fail::Conflict);
    // Another key signs one of them alone. The server gets the list for the signature over it, and only there.
    let second = TestKey::new(52).unwrap();
    horizon.register("admin-dev", &second);
    let alone = second
        .sign_hardware(Namespace::Intent, &sent.texts[0], 0x01, 1)
        .unwrap();
    assert_eq!(post_signature(&api, TWO, &alone).status, 200);
    let parts = frame(TWO);
    let head = Work::parse(&parts[0]).unwrap();
    assert_eq!((head.parts.signatures, head.parts.list.unwrap().1), (1, 1));
    assert_eq!(parts[4..], [alone, over.clone()]);
    let signatures: Vec<u32> = undecided(&api).iter().map(|one| one.signatures).collect();
    assert_eq!(signatures.iter().sum::<u32>(), 4);
}

/// What Horizon does not take: nothing of it is kept, and nothing goes to a server.
#[test]
fn sending_refused() {
    let (horizon, api, key) = with_sender("sending-refused");
    enrolled(&horizon, "web-1", RecordState::Revoked);
    let created = horizon.now.load(Ordering::SeqCst);
    let shop = Wanted { created, ..SHOP };
    let filed = Wanted {
        file: Some(b"greeting = hello"),
        ..shop
    };
    let blog = Wanted {
        id: TWO,
        app: "blog",
        ..shop
    };
    let changed = |change: &dyn Fn(&mut Sent), of: &[Wanted<'_>]| {
        let mut sent = Sent::of(of).by(&key);
        change(&mut sent);
        sent
    };
    let theirs = TestKey::new(53).unwrap();
    horizon.person("admin-ops", Role::Admin);
    horizon.register("admin-ops", &theirs);
    let refused = [
        (
            "in another's name",
            403,
            Fail::Forbidden,
            Sent::of(&[Wanted {
                proposer: "admin-ops",
                ..shop
            }])
            .by(&key),
        ),
        (
            "signed by another's key",
            403,
            Fail::Forbidden,
            Sent::of(&[shop]).by(&theirs),
        ),
        (
            "a server that is not there",
            404,
            Fail::NotFound,
            Sent::of(&[Wanted {
                node: "edge-1",
                ..shop
            }])
            .by(&key),
        ),
        (
            "a server that was removed",
            404,
            Fail::NotFound,
            Sent::of(&[Wanted {
                node: "web-1",
                ..shop
            }])
            .by(&key),
        ),
        (
            "one that has ended",
            400,
            Fail::BadFormat,
            Sent::of(&[Wanted {
                created: created - 3000,
                ..shop
            }])
            .by(&key),
        ),
        (
            "one from the future",
            400,
            Fail::BadFormat,
            Sent::of(&[Wanted {
                created: created + 61,
                ..shop
            }])
            .by(&key),
        ),
        (
            "another file",
            400,
            Fail::BadFormat,
            changed(
                &|it| it.files = Some(b"greeting = HELLO".to_vec()),
                &[filed],
            ),
        ),
        (
            "a file that is too short",
            400,
            Fail::BadFormat,
            changed(&|it| it.files = Some(b"greeting = hell".to_vec()), &[filed]),
        ),
        (
            "more than the file",
            400,
            Fail::BadFormat,
            changed(
                &|it| it.files = Some(b"greeting = hello!".to_vec()),
                &[filed],
            ),
        ),
        (
            "no file",
            400,
            Fail::BadFormat,
            changed(&|it| it.files = None, &[filed]),
        ),
        (
            "a file nobody named",
            400,
            Fail::BadFormat,
            changed(&|it| it.files = Some(b"x".to_vec()), &[shop]),
        ),
        (
            "a list of others",
            400,
            Fail::BadFormat,
            changed(
                &|it| it.list = Some(list_of(&[b"a".to_vec(), b"b".to_vec()])),
                &[shop, blog],
            ),
        ),
        (
            "a list with one more",
            400,
            Fail::BadFormat,
            changed(
                &|it| {
                    let mut all = it.texts.clone();
                    all.push(b"c".to_vec());
                    it.list = Some(list_of(&all));
                },
                &[shop, blog],
            ),
        ),
        (
            "a list signed as one approval",
            400,
            Fail::BadSignature,
            changed(
                &|it| {
                    let list = it.list.clone().unwrap();
                    it.signature = Some(
                        key.sign_hardware(Namespace::Intent, &list, 0x01, 1)
                            .unwrap(),
                    );
                },
                &[shop, blog],
            ),
        ),
        (
            "a list with a signature over one of it",
            400,
            Fail::BadSignature,
            changed(
                &|it| {
                    it.signature = Some(
                        key.sign_hardware(Namespace::Intent, &it.texts[0], 0x01, 1)
                            .unwrap(),
                    );
                },
                &[shop, blog],
            ),
        ),
        (
            "the same id twice",
            409,
            Fail::Conflict,
            Sent::of(&[shop, Wanted { id: ID, ..blog }]).by(&key),
        ),
        (
            "the same start of an id twice",
            409,
            Fail::Conflict,
            Sent::of(&[
                shop,
                Wanted {
                    id: "7k2f9qxm00000000000000000a",
                    ..blog
                },
            ])
            .by(&key),
        ),
        (
            "a draft that is no text",
            400,
            Fail::BadFormat,
            changed(&|it| it.draft = Some(vec![0xff, 0xfe]), &[shop]),
        ),
        (
            "a draft that is too long",
            413,
            Fail::TooLarge,
            changed(&|it| it.draft = Some(vec![b'a'; 262_145]), &[shop]),
        ),
        (
            "not the one form",
            400,
            Fail::BadFormat,
            changed(
                &|it| {
                    let text = String::from_utf8(it.texts[0].clone()).unwrap();
                    it.texts[0] = text
                        .replace("updates = show", "updates =  show")
                        .into_bytes();
                },
                &[shop],
            ),
        ),
        (
            "version 1",
            400,
            Fail::BadVersion,
            changed(
                &|it| {
                    let text = String::from_utf8(it.texts[0].clone()).unwrap();
                    it.texts[0] = text.replace("version = 2\n", "version = 1\n").into_bytes();
                },
                &[shop],
            ),
        ),
    ];
    for (what, status, why, sent) in &refused {
        let answer = send(&api, sent);
        assert_eq!((answer.status, answer.refusal()), (*status, *why), "{what}");
    }
    // A header that counts wrong.
    let good = Sent::of(&[shop]).by(&key);
    let body = good.body();
    let parts = sw_api::parts::parse(&body).unwrap();
    for parts in [&parts[..2], &[&parts[..], &[b"more"]].concat()] {
        let body = sw_api::parts::write(parts).unwrap();
        let answer = api.call("POST", "/api/v1/proposals", Some((PARTS, &body)));
        expect(&answer.unwrap(), 400, Fail::BadFormat);
    }
    assert!(undecided(&api).is_empty());
    assert!(
        outbox::list(&horizon.world.layout, "app-1")
            .unwrap()
            .is_empty()
    );
    assert_eq!(horizon.world.people().bytes_of("admin-dev").unwrap(), 0);

    // Taken once, and not again: not the same one, and not another with the same short reference.
    assert_eq!(send(&api, &good).status, 200);
    expect(&send(&api, &good), 409, Fail::Conflict);
    let like = Wanted {
        id: "7k2f9qxm00000000000000000a",
        ..blog
    };
    expect(&send(&api, &Sent::of(&[like])), 409, Fail::Conflict);
    assert_eq!(undecided(&api).len(), 1);

    // A role that does not write, and nobody at all.
    let viewer = horizon.person("viewer-one", Role::Viewer);
    let key = TestKey::new(54).unwrap();
    horizon.register("viewer-one", &key);
    let mut sees = horizon.client(&viewer);
    let own = Wanted {
        proposer: "viewer-one",
        ..blog
    };
    expect(&send(&sees, &Sent::of(&[own])), 401, Fail::Unauthorized);
    sees.sign_in(&key);
    expect(
        &send(&sees, &Sent::of(&[own]).by(&key)),
        403,
        Fail::Forbidden,
    );
}

/// Somebody who sends without end fills neither the list nor the disk, and the others can still send.
#[test]
fn sending_has_room_for_everybody() {
    let (horizon, api, key) = with_sender("sending-room");
    let created = horizon.now.load(Ordering::SeqCst);
    let ids: Vec<String> = (0..60u32)
        .map(|n| format!("{n:08}aaaaaaaaaaaaaaaaaa"))
        .collect();
    let shop = |id| Wanted {
        id,
        created,
        ..SHOP
    };
    let many = |of: std::ops::Range<usize>| {
        let all: Vec<Wanted<'_>> = ids[of].iter().map(|id| shop(id.as_str())).collect();
        Sent::of(&all)
    };
    for of in [0..24, 24..48] {
        assert_eq!(send(&api, &many(of)).status, 200);
    }
    // 48 wait. Three more would be 51, and two are 50.
    expect(&send(&api, &many(48..51)), 503, Fail::Busy);
    assert_eq!(undecided(&api).len(), 48);
    assert_eq!(send(&api, &many(48..50)).status, 200);
    expect(
        &send(&api, &Sent::of(&[shop(&ids[50])]).by(&key)),
        503,
        Fail::Busy,
    );
    assert_eq!(
        undecided(&api).len(),
        50,
        "the longest list of one person reads"
    );
    // Another person has as much room.
    let person = horizon.person("deploy-one", Role::Operator);
    let key = TestKey::new(55).unwrap();
    horizon.register("deploy-one", &key);
    let mut second = horizon.client(&person);
    second.sign_in(&key);
    let theirs = Wanted {
        proposer: "deploy-one",
        ..shop(&ids[51])
    };
    assert_eq!(send(&second, &Sent::of(&[theirs])).status, 200);
}

/// The one call that takes more than 1 MiB takes up to 4, and no other does.
#[test]
fn sending_takes_large_files() {
    let (horizon, api, key) = with_sender("sending-large");
    let created = horizon.now.load(Ordering::SeqCst);
    let file = vec![b'x'; 524_288];
    let ids = [ID, TWO, THREE];
    let all = ids.map(|id| Wanted {
        id,
        created,
        file: Some(&file),
        ..SHOP
    });
    let sent = Sent::of(&all).by(&key);
    assert!(sent.body().len() > 1024 * 1024);
    let answer = send(&api, &sent);
    assert_eq!(answer.status, 200, "{:?}", refusal(&answer));
    assert_eq!(
        outbox::list(&horizon.world.layout, "app-1").unwrap().len(),
        3
    );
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
    view.put_report(&sw_store::ReportRow {
        node: "app-3",
        epoch: 1,
        seq: 1,
        received: now,
        document: b"the report",
        signature: b"its signature",
        readings: &[],
    })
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

/// Someone with a role, a security key and a live sign in.
fn signed_in(horizon: &Horizon, name: &str, role: Role, seed: u8) -> Api {
    let person = horizon.person(name, role);
    let key = TestKey::new(seed).unwrap();
    horizon.register(name, &key);
    let mut api = horizon.client(&person);
    api.sign_in(&key);
    api
}

/// The registry's record of a node, as enrolling writes it.
fn enrolled(horizon: &Horizon, node: &str, state: RecordState) {
    let record = NodeRecord {
        node: node.to_owned(),
        report_key: TestKey::new(9).unwrap().software().unwrap(),
        state,
        enrolled: now(),
        by: "admin-ops".to_owned(),
        changed: now(),
    };
    registry::write(&horizon.world.layout, &record).unwrap();
}

/// A report of `app-1` that names these apps, received now.
fn report(horizon: &Horizon, seq: u32, apps: &[&str]) {
    let at = horizon.now.load(Ordering::SeqCst);
    let apps = apps
        .iter()
        .map(|name| ReportApp {
            name: (*name).to_owned(),
            environment: "production".to_owned(),
            generation: 1,
            image: Image {
                registry: "registry.example.com".to_owned(),
                path: (*name).to_owned(),
                digest: [7; 32],
            },
            state: "running".to_owned(),
            since: at,
            restarts: 0,
            port: Some(20000),
        })
        .collect();
    let document = Report {
        node: "app-1".to_owned(),
        epoch: 1,
        seq,
        time: at,
        rseq: 0,
        rdigest: [0; 32],
        agent_version: (0, 1, 0),
        policy_version: 1,
        policy_digest: [1; 32],
        policy_source: "local".to_owned(),
        max_validity: Some(3600),
        state: "ok".to_owned(),
        clock_synced: true,
        cert_expires: at + 90 * 86_400,
        uptime: 10,
        os: "Debian GNU/Linux 13".to_owned(),
        kernel: "6.12".to_owned(),
        arch: "aarch64".to_owned(),
        runtime: "podman 5.4.2".to_owned(),
        cpu_percent: 1,
        memory_percent: 2,
        disk_percent: 3,
        apps,
    }
    .to_bytes()
    .unwrap();
    sw_store::View::open(&horizon.world.layout.view_db())
        .unwrap()
        .put_report(&sw_store::ReportRow {
            node: "app-1",
            epoch: 1,
            seq,
            received: at,
            document: &document,
            signature: b"signature",
            readings: &[],
        })
        .unwrap();
}

/// The node's side of a read of logs: what waits for it in the outbox.
fn asked_logs(horizon: &Horizon) -> Read {
    let mut found = None;
    wait_for("a read in the outbox", || {
        found = files(horizon)
            .iter()
            .find(|name| name.asks == Asks::Read)
            .and_then(|name| {
                let frame = outbox::read(&horizon.world.layout, "app-1", name).ok()??;
                Read::parse(&frame.parts[0]).ok()
            });
        found.is_some()
    });
    found.unwrap()
}

/// Asks `app-1` for something. Gives what came back.
fn ask_facts(api: &Api, question: &str) -> Response {
    let path = "/api/v1/nodes/app-1/facts";
    api.call("POST", path, Some((TEXT, question.as_bytes())))
        .unwrap()
}

/// A question about what an image is today.
const ABOUT_AN_IMAGE: &str =
    "format = starwalk-read\nversion = 2\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\nkind = image
source = docker.io/library/postgres\ntag = 16-alpine\n";

fn ask_image(api: &Api) -> Response {
    ask_facts(api, ABOUT_AN_IMAGE)
}

/// A report of version 2 from `app-1`, received now.
fn new_report(horizon: &Horizon) {
    put_new_report(horizon, 1, &report_2());
}

fn report_2() -> Vec<u8> {
    let new = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors/report-2/valid-report.in");
    std::fs::read(new).unwrap()
}

fn put_new_report(horizon: &Horizon, seq: u32, document: &[u8]) {
    sw_store::View::open(&horizon.world.layout.view_db())
        .unwrap()
        .put_report(&sw_store::ReportRow {
            node: "app-1",
            epoch: 2,
            seq,
            received: horizon.now.load(Ordering::SeqCst),
            document,
            signature: b"signature",
            readings: &[],
        })
        .unwrap();
}

/// Asks for a click on `app-1`. `what` is the line of the app or the container.
fn ask_click(api: &Api, verb: &str, what: &str) -> Response {
    let ask = format!("format = starwalk-ask\nversion = 1\nverb = {verb}\n{what}");
    let path = "/api/v1/nodes/app-1/clicks";
    api.call("POST", path, Some((TEXT, ask.as_bytes())))
        .unwrap()
}

/// Asks for lines of the app `shop` on `app-1`.
fn ask_logs(api: &Api, lines: Lines) -> Response {
    ask_of(api, "app-1", "shop", None, lines)
}

fn ask_of(api: &Api, node: &str, app: &str, container: Option<&str>, lines: Lines) -> Response {
    let read = v2::wire::Read {
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        kind: v2::wire::ReadKind::Logs,
        app: Some(app.to_owned()),
        container: container.map(str::to_owned),
        docker: Vec::new(),
        image: None,
        lines,
    };
    let bytes = read.to_bytes().unwrap();
    let path = format!("/api/v1/nodes/{node}/logs");
    api.call("POST", &path, Some((TEXT, &bytes))).unwrap()
}

/// The node's answer, put where the parse process puts it. Gives the header and its signature.
fn answer_logs(horizon: &Horizon, read: &Read, body: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let header = Logs {
        node: "app-1".to_owned(),
        id: read.id.clone(),
        app: "shop".to_owned(),
        time: now(),
        lines: 1,
        bytes: u32::try_from(body.len()).unwrap(),
        truncated: false,
        body: sha256(body),
    }
    .to_bytes()
    .unwrap();
    let signature = TestKey::new(9)
        .unwrap()
        .sign_software(Namespace::Report, &header)
        .unwrap();
    sw_store::View::open(&horizon.world.layout.view_db())
        .unwrap()
        .put_logs("app-1", "shop", &read.id, now(), &header, &signature, body)
        .unwrap();
    (header, signature)
}

fn is_rate(response: &Response) -> bool {
    response.status == 429 && matches!(refusal(response), Some(Fail::Rate(_)))
}

/// C8 `logs_call`: the roles that may and may not, a node with no session, a node that does not answer, and a
/// second call within 2 seconds. What `sw` checks of the answer, its digest and its key, is in `sw.rs`.
#[test]
fn logs_call() {
    let horizon = Horizon::start("logs", false);
    let admin = signed_in(&horizon, "admin-ops", Role::Admin, 41);
    let operator = signed_in(&horizon, "operator-one", Role::Operator, 42);
    let viewer = signed_in(&horizon, "viewer-one", Role::Viewer, 43);
    let auditor = signed_in(&horizon, "auditor-one", Role::Auditor, 44);
    let get = |api: &Api| ask_logs(api, Lines::default());

    expect(&get(&admin), 404, Fail::NotFound);
    enrolled(&horizon, "app-1", RecordState::Active);
    // Enrolled and never heard from, then not heard from for too long.
    expect(&get(&admin), 503, Fail::NodeOffline);
    report(&horizon, 1, &["shop"]);
    horizon.later(101);
    expect(&get(&admin), 503, Fail::NodeOffline);
    report(&horizon, 2, &["shop"]);
    for (app, container) in [("web", None), ("shop", Some("db"))] {
        let other = ask_of(&admin, "app-1", app, container, Lines::default());
        expect(&other, 404, Fail::NotFound);
    }
    expect(&get(&viewer), 403, Fail::Forbidden);
    expect(&get(&auditor), 403, Fail::Forbidden);
    let send = |body: &[u8]| {
        let path = "/api/v1/nodes/app-1/logs";
        admin.call("POST", path, Some((TEXT, body))).unwrap()
    };
    expect(&send(b"nothing"), 400, Fail::BadFormat);
    let look =
        "format = starwalk-read\nversion = 2\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\nkind = look\n";
    expect(&send(look.as_bytes()), 400, Fail::BadFormat);
    // A server with 0.1.0 knows no search. It is not asked for something else in its place.
    let search = Lines {
        find: Some("a secret".to_owned()),
        ..Lines::default()
    };
    expect(&ask_logs(&admin, search), 400, Fail::BadVersion);
    assert!(files(&horizon).is_empty(), "none of these reached the node");

    // A node that does not answer. The read does not wait for it in the outbox after that.
    let asked = Instant::now();
    expect(&get(&admin), 504, Fail::Timeout);
    assert!(asked.elapsed() >= Duration::from_secs(3));
    assert!(files(&horizon).is_empty());
    assert!(is_rate(&get(&operator)), "too soon after the last");
    std::thread::sleep(Duration::from_millis(2100));

    // It answers, and what it said comes back as it came.
    let since = horizon.now.load(Ordering::SeqCst) - 3600;
    let asked = |since| Lines {
        lines: Some(50),
        since: Some(since),
        ..Lines::default()
    };
    std::thread::scope(|scope| {
        let node = scope.spawn(|| {
            let read = asked_logs(&horizon);
            assert!(read.logs);
            assert_eq!(read.app.as_deref(), Some("shop"));
            assert_eq!((read.lines, read.since), (Some(50), Some(since)));
            assert!(is_rate(&get(&operator)), "one at a time");
            answer_logs(&horizon, &read, b"one line\n")
        });
        let got = ask_logs(&admin, asked(since));
        let (header, signature) = node.join().unwrap();
        assert_eq!(got.status, 200, "{:?}", refusal(&got));
        let parts = sw_api::parts::parse(&got.body).unwrap();
        assert_eq!(
            parts,
            [header.as_slice(), signature.as_slice(), b"one line\n"]
        );
    });

    // A node that was cut off is not asked.
    enrolled(&horizon, "app-1", RecordState::Revoked);
    std::thread::sleep(Duration::from_millis(2100));
    expect(&get(&admin), 404, Fail::NotFound);
}

fn put_receipt(horizon: &Horizon, rseq: u32) {
    sw_store::View::open(&horizon.world.layout.view_db())
        .unwrap()
        .put_receipt(&sw_store::ReceiptRow {
            node: "app-1",
            epoch: 1,
            rseq,
            received: now(),
            kind: "intent",
            reference: None,
            app: None,
            item: &[0; 32],
            document: format!("receipt {rseq}").as_bytes(),
            signature: format!("signature {rseq}").as_bytes(),
        })
        .unwrap();
}

/// C8 5: the receipts of a journal, 15 at a call, in order, each with its signature.
#[test]
fn receipts_call() {
    let horizon = Horizon::start("receipts", false);
    let auditor = signed_in(&horizon, "auditor-one", Role::Auditor, 44);
    let get = |query: &str| {
        let target = format!("/api/v1/nodes/app-1/receipts?{query}");
        auditor.call("GET", &target, None).unwrap()
    };
    expect(&get("epoch=1&after=0"), 404, Fail::NotFound);
    enrolled(&horizon, "app-1", RecordState::Active);
    let none = get("epoch=1&after=0");
    assert_eq!((none.status, none.body.is_empty()), (200, true));
    // Stored out of order, as they may come in.
    for rseq in (1..=17).rev() {
        put_receipt(&horizon, rseq);
    }
    let first = get("epoch=1&after=0");
    let parts = sw_api::parts::parse(&first.body).unwrap();
    assert_eq!(parts.len(), 30);
    assert_eq!(parts[..2], [b"receipt 1".as_slice(), b"signature 1"]);
    assert_eq!(parts[28..], [b"receipt 15".as_slice(), b"signature 15"]);
    let next = get("epoch=1&after=15");
    let parts = sw_api::parts::parse(&next.body).unwrap();
    assert_eq!(parts[..2], [b"receipt 16".as_slice(), b"signature 16"]);
    assert_eq!(parts.len(), 4);
    for query in ["epoch=1&after=17", "epoch=2&after=0"] {
        let past = get(query);
        assert_eq!((past.status, past.body.is_empty()), (200, true), "{query}");
    }
    // A node that was cut off keeps its history.
    enrolled(&horizon, "app-1", RecordState::Revoked);
    assert_eq!(get("epoch=1&after=16").status, 200);
}

/// The files that wait for a node.
fn waiting(horizon: &Horizon, node: &str) -> Vec<outbox::Name> {
    outbox::list(&horizon.world.layout, node).unwrap()
}

/// C8 5: an owner's policy and its signatures are kept and queued for the nodes that it names.
#[test]
fn bundle_submit() {
    let horizon = Horizon::start("bundle", false);
    let admin = signed_in(&horizon, "admin-ops", Role::Admin, 41);
    let owner = TestKey::new(50).unwrap();
    let send = |parts: &[&[u8]]| {
        let body = sw_api::parts::write(parts).unwrap();
        admin
            .call("POST", "/api/v1/bundles", Some((PARTS, &body)))
            .unwrap()
    };
    let mut read = Policy::first("app-1", "admin-ops", None);
    read.policy_version = 2;
    let policy = read.to_bytes().unwrap();
    let signature = owner
        .sign_hardware(Namespace::Policy, &policy, 0x01, 1)
        .unwrap();

    // It names no node that is enrolled.
    expect(&send(&[&policy, &signature]), 404, Fail::NotFound);
    enrolled(&horizon, "app-1", RecordState::Active);
    // What is not a signature over these bytes is refused here, and nothing is queued.
    let other = owner
        .sign_hardware(Namespace::Policy, b"something else", 0x01, 1)
        .unwrap();
    expect(&send(&[&policy, &other]), 400, Fail::BadSignature);
    let intent = owner
        .sign_hardware(Namespace::Intent, &policy, 0x01, 1)
        .unwrap();
    expect(&send(&[&policy, &intent]), 400, Fail::BadSignature);
    expect(
        &send(&[&policy, b"not a signature"]),
        400,
        Fail::BadSignature,
    );
    expect(&send(&[&policy]), 400, Fail::BadFormat);
    let four: [&[u8]; 5] = [&policy, &signature, &signature, &signature, &signature];
    expect(&send(&four), 400, Fail::BadFormat);
    expect(&send(&[b"not a policy", &signature]), 400, Fail::BadFormat);
    assert!(waiting(&horizon, "app-1").is_empty());

    let sent = send(&[&policy, &signature]);
    assert_eq!((sent.status, sent.body.is_empty()), (200, true));
    let names = waiting(&horizon, "app-1");
    assert_eq!(names.len(), 1);
    let frame = outbox::read(&horizon.world.layout, "app-1", &names[0])
        .unwrap()
        .unwrap();
    let work = Work::parse(&frame.parts[0]).unwrap();
    assert_eq!(
        (work.kind, work.parts.signatures, work.digest),
        (WorkKind::Bundle, 1, sha256(&policy))
    );
    assert_eq!(frame.parts[1..], [policy.clone(), signature.clone()]);
    let held = horizon.world.people().bundles(10).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].version, held[0].applies_to.as_str()), (2, "app-1"));
    assert_eq!(held[0].submitter, "admin-ops");

    // The same bytes again: the same bundle, and still one file of it.
    assert_eq!(send(&[&policy, &signature]).status, 200);
    assert_eq!(horizon.world.people().bundles(10).unwrap().len(), 1);
    assert_eq!(waiting(&horizon, "app-1").len(), 1);

    // One for every node goes to those that are enrolled and not cut off.
    enrolled(&horizon, "edge-1", RecordState::Active);
    enrolled(&horizon, "web-1", RecordState::Revoked);
    read.applies_to = Star::All;
    read.policy_version = 3;
    let policy = read.to_bytes().unwrap();
    let signature = owner
        .sign_hardware(Namespace::Policy, &policy, 0x01, 2)
        .unwrap();
    assert_eq!(send(&[&policy, &signature]).status, 200);
    assert_eq!(waiting(&horizon, "edge-1").len(), 1);
    assert!(waiting(&horizon, "web-1").is_empty());
}

/// A server is asked in the version that it speaks, which its last report tells: one of 0.1.0 would end the session
/// at a question of version 2, and an updated one at the old one.
#[test]
fn a_question_has_the_version_of_the_server() {
    let horizon = Horizon::start("versions", false);
    let admin = signed_in(&horizon, "admin-ops", Role::Admin, 41);
    enrolled(&horizon, "app-1", RecordState::Active);
    let asked = |lines: Lines| {
        let layout = &horizon.world.layout;
        let mut header = None;
        std::thread::scope(|scope| {
            let call = scope.spawn(|| ask_logs(&admin, lines));
            // An answer without a question is a refusal, and is shown below.
            wait_for("a question", || {
                header = files(&horizon)
                    .first()
                    .and_then(|name| outbox::read(layout, "app-1", name).ok()?)
                    .map(|frame| frame.parts[0].clone());
                header.is_some() || call.is_finished()
            });
            expect(&call.join().unwrap(), 504, Fail::Timeout);
        });
        header.unwrap()
    };
    report(&horizon, 1, &["shop"]);
    // From the oldest line on: a server with 0.1.0 goes back 7 days, and refuses to go further.
    let all = Lines {
        lines: Some(50),
        since: Some(1),
        ..Lines::default()
    };
    let old = Read::parse(&asked(all.clone())).unwrap();
    assert_eq!(
        (old.logs, old.app.as_deref(), old.lines),
        (true, Some("shop"), Some(50))
    );
    let week = horizon.now.load(Ordering::SeqCst) - 7 * 86_400;
    assert!((week..week + 600).contains(&old.since.unwrap()));

    let new = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors/report-2/valid-report.in");
    let new = std::fs::read(new).unwrap();
    let at = horizon.now.load(Ordering::SeqCst);
    sw_store::View::open(&horizon.world.layout.view_db())
        .unwrap()
        .put_report(&sw_store::ReportRow {
            node: "app-1",
            epoch: 2,
            seq: 1,
            received: at,
            document: &new,
            signature: b"signature",
            readings: &[],
        })
        .unwrap();
    std::thread::sleep(Duration::from_millis(2100));
    let every = Lines {
        find: Some("a word".to_owned()),
        marks: vec!["error".to_owned()],
        slots: Some(24),
        before: Some(v2::LogPlace {
            moment: (at, 5),
            count: 3,
        }),
        ..all
    };
    let new = v2::wire::Read::parse(&asked(every.clone())).unwrap();
    assert_eq!(new.kind, v2::wire::ReadKind::Logs);
    assert_eq!((new.app.as_deref(), new.lines), (Some("shop"), every));
    // Horizon made the id.
    assert_ne!(new.id, "3q8d5n1w7r2t4y6b9c0e2f4g6h");
}

/// C8 5 with C5 7.1: Horizon makes the click and names the person, sends it once, and passes on what the server said.
#[test]
fn clicks_call() {
    const PHOTOS: &str = "app = photos\n";
    let horizon = Horizon::start("clicks", false);
    let operator = signed_in(&horizon, "admin-dev", Role::Operator, 42);
    let layout = &horizon.world.layout;
    let stop = || ask_click(&operator, "stop", PHOTOS);

    // A server that Horizon does not know, one that has sent nothing, and one with 0.1.0, which knows no clicks.
    expect(&stop(), 404, Fail::NotFound);
    enrolled(&horizon, "app-1", RecordState::Active);
    expect(&stop(), 503, Fail::NodeOffline);
    report(&horizon, 1, &["photos"]);
    expect(&stop(), 400, Fail::BadVersion);
    assert!(files(&horizon).is_empty());

    let new = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors/report-2/valid-report.in");
    let at = horizon.now.load(Ordering::SeqCst);
    sw_store::View::open(&layout.view_db())
        .unwrap()
        .put_report(&sw_store::ReportRow {
            node: "app-1",
            epoch: 2,
            seq: 1,
            received: at,
            document: &std::fs::read(new).unwrap(),
            signature: b"signature",
            readings: &[],
        })
        .unwrap();

    // Taken, refused, and with a fault of the server's own.
    let clicked = |verb: &str, what: &str, code: Option<&str>| {
        std::thread::scope(|scope| {
            let call = scope.spawn(|| ask_click(&operator, verb, what));
            let click = answer_click(layout, "app-1", code);
            (click, call.join().unwrap())
        })
    };
    let (click, taken) = clicked("stop", PHOTOS, None);
    assert_eq!(taken.status, 200);
    let said = v2::click::Answer::parse(&taken.body).unwrap();
    assert_eq!((said.id.as_str(), said.refused), (click.id.as_str(), None));
    assert_eq!(
        (click.node.as_str(), click.by.as_str()),
        ("app-1", "admin-dev")
    );
    assert_eq!(click.verb, v2::Action::Stop);
    assert_eq!(click.target, v2::click::Target::App("photos".to_owned()));
    assert!((at..at + 60).contains(&click.created));

    let (lock, refused) = clicked("lock", "", Some("nothing_to_do"));
    assert_eq!(lock.target, v2::click::Target::Server);
    assert_ne!(lock.id, click.id);
    let said = v2::click::Answer::parse(&refused.body).unwrap();
    assert_eq!(said.refused.as_deref(), Some("nothing_to_do"));
    let (_, broken) = clicked("start", PHOTOS, Some("internal"));
    expect(&broken, 500, Fail::Internal);
    assert!(files(&horizon).is_empty(), "a click stays for later");

    // What is no click, or says more than one may.
    for (verb, what) in [
        ("deploy", PHOTOS),
        ("unlock", ""),
        ("lock", PHOTOS),
        ("stop", ""),
        ("stop", "app = photos\nby = admin-ops\n"),
    ] {
        expect(&ask_click(&operator, verb, what), 400, Fail::BadFormat);
    }

    // No answer. The click goes away, so that the server does not get it later.
    let started = Instant::now();
    expect(&stop(), 504, Fail::Timeout);
    assert!((2..4).contains(&started.elapsed().as_secs()));
    assert!(files(&horizon).is_empty());

    // A server that has been silent for longer than 100 seconds.
    horizon.now.fetch_add(101, Ordering::SeqCst);
    expect(&stop(), 503, Fail::NodeOffline);
    // And one that was cut off.
    enrolled(&horizon, "app-1", RecordState::Revoked);
    expect(&stop(), 404, Fail::NotFound);
}

/// C8 5: who may have a server find something out, what may be asked, and that the answer comes back as the server
/// signed it.
#[test]
fn facts_call() {
    let horizon = Horizon::start("facts", false);
    let operator = signed_in(&horizon, "admin-dev", Role::Operator, 42);
    let layout = &horizon.world.layout;

    // A server that Horizon does not know, one that has sent nothing, and one with 0.1.0, which finds nothing out.
    expect(&ask_image(&operator), 404, Fail::NotFound);
    enrolled(&horizon, "app-1", RecordState::Active);
    expect(&ask_image(&operator), 503, Fail::NodeOffline);
    report(&horizon, 1, &["photos"]);
    expect(&ask_image(&operator), 400, Fail::BadVersion);
    new_report(&horizon);

    // Other questions have a call of their own, or none yet.
    let start = "format = starwalk-read\nversion = 2\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\n";
    let container = "ab".repeat(32);
    for (what, question) in [
        ("nothing", String::new()),
        ("a report", format!("{start}kind = report\n")),
        ("a look", format!("{start}kind = look\n")),
        ("logs", format!("{start}kind = logs\napp = photos\n")),
        (
            "docker",
            format!("{start}kind = docker\ndocker = {container}\n"),
        ),
        ("writes", format!("{start}kind = writes\napp = photos\n")),
        ("no image", format!("{start}kind = image\n")),
        ("more", format!("{ABOUT_AN_IMAGE}app = photos\n")),
    ] {
        let refused = ask_facts(&operator, &question);
        assert_eq!(refused.status, 400, "{what}");
        assert_eq!(refusal(&refused), Some(Fail::BadFormat), "{what}");
    }
    assert!(files(&horizon).is_empty(), "one of these is on its way");

    // Horizon puts its own id in, and passes the rest on. Answers of another server and to another question do not
    // count, and the right one comes back byte for byte.
    std::thread::scope(|scope| {
        let call = scope.spawn(|| ask_image(&operator));
        let mut asked = None;
        wait_for("a question", || {
            asked = files(&horizon)
                .iter()
                .find(|name| name.asks == Asks::Read)
                .and_then(|name| outbox::read(layout, "app-1", name).ok()?);
            asked.is_some()
        });
        let asked = v2::wire::Read::parse(&asked.unwrap().parts[0]).unwrap();
        assert_ne!(asked.id, "3q8d5n1w7r2t4y6b9c0e2f4g6h");
        let sent = v2::wire::Read::parse(ABOUT_AN_IMAGE.as_bytes()).unwrap();
        assert_eq!((asked.kind, &asked.image), (sent.kind, &sent.image));
        let mut view = sw_store::View::open(&layout.view_db()).unwrap();
        let mut put = |node: &str, id: &str, document: &[u8]| {
            view.put_facts(node, id, now(), document, b"signed")
                .unwrap();
        };
        put("web-1", &asked.id, b"of another server");
        put("app-1", &sent.id, b"to another question");
        std::thread::sleep(Duration::from_millis(500));
        assert!(!call.is_finished());
        put("app-1", &asked.id, b"what the server found");
        let answer = call.join().unwrap();
        assert_eq!(answer.status, 200, "{:?}", refusal(&answer));
        assert_eq!(
            sw_api::parts::parse(&answer.body).unwrap(),
            [b"what the server found".as_slice(), b"signed"]
        );
    });
    wait_for("an empty outbox", || files(&horizon).is_empty());

    // No answer. The question goes away, so that the server does not look for nobody.
    let started = Instant::now();
    expect(&ask_image(&operator), 504, Fail::Timeout);
    assert!(started.elapsed() >= Duration::from_secs(3));
    assert!(files(&horizon).is_empty());

    // A server that has been silent for longer than 100 seconds, and one that was cut off.
    horizon.later(101);
    expect(&ask_image(&operator), 503, Fail::NodeOffline);
    enrolled(&horizon, "app-1", RecordState::Revoked);
    expect(&ask_image(&operator), 404, Fail::NotFound);
}

/// C5 10: a server takes 30 questions about images in a minute. Horizon says so, and does not send one more that the
/// server would leave without an answer.
#[test]
fn a_server_is_asked_about_thirty_images_a_minute() {
    let horizon = Horizon::start("facts-rate", false);
    let operator = signed_in(&horizon, "admin-dev", Role::Operator, 42);
    enrolled(&horizon, "app-1", RecordState::Active);
    new_report(&horizon);
    std::thread::scope(|scope| {
        let calls: Vec<_> = (0..31)
            .map(|_| scope.spawn(|| ask_image(&operator)))
            .collect();
        let answers: Vec<Response> = calls.into_iter().map(|c| c.join().unwrap()).collect();
        let late = answers.iter().filter(|a| a.status == 504).count();
        let refused = answers.iter().filter(|a| is_rate(a)).count();
        assert_eq!((late, refused), (30, 1));
    });
}

/// What `person` chose for an app, as a page would keep it. Says its SHA-256.
fn chose(horizon: &Horizon, person: &str, app: &str, days: u32) -> (Vec<u8>, [u8; 32]) {
    let list = v2::changes::Changes {
        node: "app-1".to_owned(),
        app: app.to_owned(),
        approval: Some([7; 32]),
        by: person.to_owned(),
        time: horizon.now.load(Ordering::SeqCst),
        changes: vec![v2::changes::Change::WaitDays(days)],
    };
    let list = list.to_bytes().unwrap();
    let digest = sha256(&list);
    let new = sw_store::NewChanges {
        person,
        node: "app-1",
        app,
        list: &list,
        digest: &digest,
    };
    let now = horizon.now.load(Ordering::SeqCst);
    assert!(horizon.world.people().put_changes(&new, now).unwrap());
    (list, digest)
}

/// C8 5: what somebody chose on a page is for them alone, also for an Admin, who is told that there is nothing. It goes
/// with the approval that carries it out, when it is still the same, and after 30 days that nobody touched it.
#[test]
fn changes_belong_to_one_person() {
    const CHANGES: &str = "/api/v1/nodes/app-1/apps/shop/changes";
    let (horizon, api, key) = with_sender("changes");
    let admin = signed_in(&horizon, "admin-ops", Role::Admin, 52);
    let read = |api: &Api| api.call("GET", CHANGES, None).unwrap();
    let (list, old) = chose(&horizon, "admin-dev", "shop", 3);
    let answer = read(&api);
    assert_eq!((answer.status, &answer.body), (200, &list));
    expect(&read(&admin), 404, Fail::NotFound);
    let (theirs, _) = chose(&horizon, "admin-ops", "shop", 9);
    assert_eq!(read(&admin).body, theirs);
    assert_eq!(read(&api).body, list);
    for other in [
        "/api/v1/nodes/app-1/apps/blog/changes",
        "/api/v1/nodes/app-2/apps/shop/changes",
    ] {
        let answer = api.call("GET", other, None).unwrap();
        expect(&answer, 404, Fail::NotFound);
    }

    // They chose something else while the window was open: what it sends takes the old list, and this one stays.
    let (newer, digest) = chose(&horizon, "admin-dev", "shop", 5);
    let sending = |id, changes| {
        let created = horizon.now.load(Ordering::SeqCst);
        let wanted = Wanted {
            id,
            created,
            ..SHOP
        };
        let mut sent = Sent::of(&[wanted]).by(&key);
        sent.changes = changes;
        sent
    };
    assert_eq!(send(&api, &sending(ID, Some(old))).status, 200);
    assert_eq!(read(&api).body, newer);
    // What is refused takes nothing with it.
    let mut broken = sending(TWO, Some(digest));
    broken.signature = Some(b"no signature".to_vec());
    expect(&send(&api, &broken), 400, Fail::BadSignature);
    assert_eq!(read(&api).body, newer);
    assert_eq!(send(&api, &sending(TWO, Some(digest))).status, 200);
    expect(&read(&api), 404, Fail::NotFound);
    assert_eq!(read(&admin).body, theirs);

    // Horizon looks at them once an hour, and more often in a test.
    let held = || {
        let people = horizon.world.people();
        people.changes("admin-ops", "app-1", "shop").unwrap()
    };
    horizon.later(29 * 86_400);
    std::thread::sleep(Duration::from_millis(300));
    assert!(held().is_some());
    horizon.later(86_400);
    wait_for("the list to go", || held().is_none());
}

/// C8 5: the draft of an app is a text that Horizon never reads. An Operator and an Admin change it, and it may be of an
/// app that no server knows yet.
#[test]
fn a_draft_is_kept_as_it_is() {
    const DRAFT: &str = "/api/v1/nodes/app-1/apps/photos/draft";
    let (horizon, api, _) = with_sender("draft");
    let admin = signed_in(&horizon, "admin-ops", Role::Admin, 52);
    let put = |api: &Api, target: &str, parts: &[&[u8]]| {
        let body = sw_api::parts::write(parts).unwrap();
        api.call("PUT", target, Some((PARTS, &body))).unwrap()
    };
    let read = |api: &Api| api.call("GET", DRAFT, None).unwrap();
    expect(&read(&api), 404, Fail::NotFound);
    // Horizon does not say what is wrong with it. It is not a compose file at all.
    let text = "services:\r\n\tgr\u{fc}n: [\u{202e}\n";
    let answer = put(&api, DRAFT, &[text.as_bytes()]);
    assert_eq!((answer.status, answer.body.len()), (200, 0));
    let got = read(&admin);
    assert_eq!(got.status, 200);
    assert_eq!(sw_api::parts::parse(&got.body).unwrap(), [text.as_bytes()]);
    // The longest one, from somebody else.
    let longest = vec![b'a'; 262_144];
    assert_eq!(put(&admin, DRAFT, &[&longest]).status, 200);
    assert_eq!(
        sw_api::parts::parse(&read(&api).body).unwrap(),
        [longest.as_slice()]
    );
    for (why, parts, status, fail) in [
        (
            "too long",
            &[vec![b'a'; 262_145]] as &[Vec<u8>],
            413,
            Fail::TooLarge,
        ),
        ("no text", &[vec![0xff, 0xfe]], 400, Fail::BadFormat),
        ("a zero", &[b"a\0b".to_vec()], 400, Fail::BadFormat),
        (
            "two parts",
            &[b"a".to_vec(), b"b".to_vec()],
            400,
            Fail::BadFormat,
        ),
    ] {
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let answer = put(&api, DRAFT, &parts);
        assert_eq!(answer.status, status, "{why}");
        assert_eq!(refusal(&answer), Some(fail), "{why}");
    }
    assert_eq!(
        horizon.world.people().bytes_of("admin-ops").unwrap(),
        262_144
    );

    // For a server that is there.
    let elsewhere = "/api/v1/nodes/app-2/apps/photos/draft";
    let small: &[&[u8]] = &[b"services: {}"];
    expect(&put(&api, elsewhere, small), 404, Fail::NotFound);
    enrolled(&horizon, "app-1", RecordState::Revoked);
    expect(&put(&api, DRAFT, small), 404, Fail::NotFound);
}

/// C8 5: drafts take room on the disk like approvals and files do, and one person has only so much of it.
#[test]
fn drafts_do_not_fill_the_disk() {
    let (horizon, api, key) = with_sender("draft-room");
    let full = "a".repeat(262_144);
    {
        let mut people = horizon.world.people();
        for n in 0..1023 {
            let draft = sw_store::NewDraft {
                node: "app-1",
                app: &format!("app-{n}"),
                draft: &full,
                person: "admin-dev",
            };
            people.put_draft(&draft, 100).unwrap();
        }
    }
    let put = |app: &str, len: usize| {
        let body = sw_api::parts::write(&[&full.as_bytes()[..len]]).unwrap();
        let target = format!("/api/v1/nodes/app-1/apps/{app}/draft");
        api.call("PUT", &target, Some((PARTS, &body))).unwrap()
    };
    // 10000 bytes are left. The approval alone has room, and with its draft it has not.
    assert_eq!(put("one", 252_144).status, 200);
    let created = horizon.now.load(Ordering::SeqCst);
    let mut sent = Sent::of(&[Wanted { created, ..SHOP }]).by(&key);
    sent.draft = Some(vec![b'a'; 10_000]);
    expect(&send(&api, &sent), 503, Fail::Busy);
    expect(&put("two", 10_001), 503, Fail::Busy);
    assert_eq!(put("two", 10_000).status, 200);
    expect(&put("three", 1), 503, Fail::Busy);
}

fn read_approval(api: &Api, digest: &[u8; 32]) -> Response {
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let path = format!("/api/v1/approvals/sha256:{hex}");
    api.call("GET", &path, None).unwrap()
}

/// C8 5: an approval can be read for as long as a report names it, as the one in force or beside a copy, and 30 days
/// longer, with who signed it. Everything else goes 30 days after it has ended.
#[test]
fn approval_in_force_is_kept() {
    const DAY: u64 = 86_400;
    const FOUR: &str = "2c5v8b1n4m7k0j3h6g9f1d4s7a";
    let (horizon, mut api, key) = with_sender("in-force");
    let ids = [ID, TWO, THREE, FOUR];
    let texts = ids.map(|id| horizon.proposal(id, 3000));
    let digests = [0, 1, 2, 3].map(|n: usize| sha256(&texts[n]));
    let signature = key
        .sign_hardware(Namespace::Intent, &texts[0], 0x01, 1)
        .unwrap();
    assert_eq!(post_signature(&api, ID, &signature).status, 200);
    let held = |of: &Horizon| {
        let people = of.world.people();
        ids.map(|id| people.proposal(id).unwrap().is_some())
    };
    let gone = |of: &Horizon, wanted: [bool; 4]| {
        wait_for("Horizon to look at the approvals", || held(of) == wanted);
    };
    // Long enough for Horizon to look many times.
    let looked = || std::thread::sleep(Duration::from_millis(700));

    // Horizon was off for months, and no server has said anything since: nobody knows what is in force.
    horizon.later(100 * DAY);
    looked();
    assert_eq!(held(&horizon), [true; 4]);

    // The first is in force and the second stands beside a copy. The third is neither. The last is for another server,
    // which was never enrolled here.
    let named = |approvals: &[(&str, &[u8; 32])]| {
        let mut report = v2::report::Report::parse(&report_2()).unwrap();
        for app in &mut report.apps {
            app.approval = app.approval.map(|_| [0xee; 32]);
            app.copies.clear();
        }
        let app = report
            .apps
            .iter_mut()
            .find(|app| app.approval.is_some())
            .unwrap();
        for (place, digest) in approvals {
            match *place {
                "in force" => app.approval = Some(**digest),
                _ => app.copies.push(v2::DataCopy {
                    time: 1_799_006_412,
                    why: v2::CopyReason::Update,
                    mb: 1,
                    approval: **digest,
                }),
            }
        }
        report.to_bytes().unwrap()
    };
    let both = named(&[("in force", &digests[0]), ("a copy", &digests[1])]);
    put_new_report(&horizon, 1, &both);
    gone(&horizon, [true, true, false, false]);
    api.sign_in(&key);
    let read = read_approval(&api, &digests[0]);
    assert_eq!((read.status, &read.body), (200, &texts[0]));
    assert_eq!(read_approval(&api, &digests[1]).status, 200);
    expect(&read_approval(&api, &digests[2]), 404, Fail::NotFound);
    // Who allowed it is there too.
    let one = api.call("GET", &format!("/api/v1/proposals/{ID}"), None);
    let one = one.unwrap();
    let parts = sw_api::parts::parse(&one.body).unwrap();
    assert!(parts.contains(&signature.as_slice()));
    // It waits for nobody.
    assert!(undecided(&api).is_empty());

    // The server is off for a year. What it said last still stands.
    horizon.later(365 * DAY);
    looked();
    assert_eq!(held(&horizon), [true, true, false, false]);

    // Another approval took the place of the first. It stays for 30 days more.
    put_new_report(&horizon, 2, &named(&[("a copy", &digests[1])]));
    looked();
    horizon.later(29 * DAY);
    put_new_report(&horizon, 3, &named(&[("a copy", &digests[1])]));
    looked();
    assert_eq!(held(&horizon), [true, true, false, false]);
    horizon.later(2 * DAY);
    gone(&horizon, [false, true, false, false]);

    // What does not read is no answer: neither a report, nor the record of a server.
    put_new_report(&horizon, 4, b"format = starwalk-report\nversion = 2\n");
    horizon.later(31 * DAY);
    looked();
    assert_eq!(held(&horizon), [false, true, false, false]);
    // The record goes first and comes back last: a look in between must not find a server that needs nothing.
    let record = horizon.world.layout.registry().join("app-1");
    std::fs::write(&record, "damaged").unwrap();
    put_new_report(&horizon, 5, &named(&[]));
    looked();
    assert_eq!(held(&horizon), [false, true, false, false]);
    put_new_report(&horizon, 6, &named(&[("a copy", &digests[1])]));
    enrolled(&horizon, "app-1", RecordState::Active);
    looked();

    // A server that is cut off keeps nothing alive.
    enrolled(&horizon, "app-1", RecordState::Revoked);
    looked();
    assert_eq!(held(&horizon), [false, true, false, false]);
    horizon.later(31 * DAY);
    gone(&horizon, [false; 4]);
}
