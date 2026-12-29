//! Sign in, activation, people, keys and renewal through a scripted browser (plan section 5, step 1.4c): C7
//! `login`, `activation` and `renewal`, the rate limit, and the web process's side of C9 `setup_golive`. The
//! certificates and packages come from the real issuer, over its socket.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::visitor::{
    Answer, PASSWORD, Visitor, encode, hidden, person_of, pressed_open, with_password,
};
use common::{
    Browser, Person, TLS13, World, answer_click, answer_logs_2, answer_read, now, sha256,
};
use rustls::ClientConfig;
use starwalk_horizon_issuer as issuer;
use starwalk_horizon_web::{Clock, Timing};
use sw_docs::{Icall, Op};
use sw_store::{Role, SessionRule, State};

/// The security key of the worked example of C9 8.
const CHIP_KEY: &str = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBFs2iQ2svXyalrt0oe4os9LXW3LgmiDvJc+Ob9ip8DUNDhS+2NRoKjTYNTi9/1uW6JpmZuwNtXRdAvoSEAct91oAAAAEc3NoOg==";
const SECURITY_KEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=";

/// A clock that the test moves forward.
fn movable() -> (Clock, Arc<AtomicU64>) {
    let offset = Arc::new(AtomicU64::new(0));
    let by = offset.clone();
    (
        Clock::new(move || now() + by.load(Ordering::SeqCst)),
        offset,
    )
}

/// The values shown once on a page: the passphrase, then the activation code.
fn secrets(page: &str) -> Vec<String> {
    page.split("class=\"secret\">")
        .skip(1)
        .map(|rest| rest.split('<').next().unwrap().to_owned())
        .collect()
}

fn download_path(page: &str) -> String {
    let from = page.find("href=\"/download/").expect("a download link") + 6;
    page[from..].split('"').next().unwrap().to_owned()
}

/// Downloads the package of a page and opens it with its passphrase.
fn take_package(visitor: &mut Visitor, page: &str) -> Person {
    let path = download_path(page);
    let file = visitor.get(&path);
    assert_eq!(file.status, 200, "{}", file.text());
    assert!(
        file.header("content-disposition")
            .is_some_and(|d| d.starts_with("attachment; filename=\"starwalk-access-"))
    );
    // Once only.
    assert_eq!(visitor.get(&path).status, 404);
    person_of(&file.body, &secrets(page)[0])
}

/// An admin adds a person: their certificate from the package, and their code.
fn add(
    world: &World,
    admin: &mut Visitor,
    csrf: &str,
    name: &str,
    role: &str,
) -> (Visitor, Person, String) {
    let answer = admin.post(
        "/invite-user",
        &[("csrf", csrf), ("name", name), ("role", role)],
    );
    assert_eq!(answer.status, 200, "{}", answer.text());
    let page = answer.text();
    let code = secrets(&page)[1].clone();
    let person = take_package(admin, &page);
    (Visitor::new(world, admin.address, &person), person, code)
}

fn activate(visitor: &mut Visitor, code: &str, password: &str) -> Answer {
    let token = visitor.token();
    visitor.post(
        "/activate",
        &[("t", &token), ("code", code), ("password", password)],
    )
}

/// A Horizon with a signed in admin.
fn horizon(
    name: &str,
) -> (
    World,
    starwalk_horizon_web::Handle,
    Visitor,
    String,
    Arc<AtomicU64>,
) {
    horizon_with(name, Timing::default())
}

fn horizon_with(
    name: &str,
    timing: Timing,
) -> (
    World,
    starwalk_horizon_web::Handle,
    Visitor,
    String,
    Arc<AtomicU64>,
) {
    let mut world = World::new(name);
    world.serve_issuer();
    let ops = world.person("admin-ops", true);
    with_password(&world, "admin-ops");
    let (clock, offset) = movable();
    let web = world.web_at(timing, clock);
    let mut admin = Visitor::new(&world, web.address(), &ops);
    let csrf = admin.signed_in();
    (world, web, admin, csrf, offset)
}

/// C7 7.2: a page that looks again by itself does not lengthen the session, and a press does.
#[test]
fn looking_again_is_no_use() {
    let (_world, _web, mut admin, _, offset) = horizon("looking-again");
    for _ in 0..29 {
        offset.fetch_add(60, Ordering::SeqCst);
        assert!(
            admin
                .look_again("/")
                .text()
                .contains("<title>Overview · Horizon")
        );
    }
    offset.fetch_add(60, Ordering::SeqCst);
    assert!(admin.look_again("/").text().contains("You were signed out"));

    admin.signed_in();
    offset.fetch_add(20 * 60, Ordering::SeqCst);
    assert!(
        admin
            .look_again("/")
            .text()
            .contains("<title>Overview · Horizon")
    );
    assert_eq!(admin.get("/users").status, 200);
    offset.fetch_add(20 * 60, Ordering::SeqCst);
    assert!(
        admin
            .look_again("/")
            .text()
            .contains("<title>Overview · Horizon")
    );
    // A page that a person loads again, where the browser says so, counts.
    let by_hand = "Cache-Control: max-age=0\r\nSec-Fetch-User: ?1\r\n";
    let loaded = admin.send_with("GET", "/", by_hand, None).unwrap();
    assert!(loaded.text().contains("<title>Overview · Horizon"));
    offset.fetch_add(20 * 60, Ordering::SeqCst);
    assert!(
        admin
            .look_again("/")
            .text()
            .contains("<title>Overview · Horizon")
    );
    offset.fetch_add(10 * 60, Ordering::SeqCst);
    assert!(admin.look_again("/").text().contains("You were signed out"));
}

/// C7 7.2: shorter times hold for the sessions that are open, from their next request, and longer ones do not exist.
#[test]
fn shorter_sessions_hold_at_once() {
    let (world, _web, mut admin, _, offset) = horizon("shorter-sessions");
    let rule = |idle_minutes, life_hours| SessionRule {
        idle_minutes,
        life_hours,
    };
    assert_eq!(world.people().session_rule().unwrap(), SessionRule::LONGEST);
    offset.fetch_add(6 * 60, Ordering::SeqCst);
    assert!(
        admin
            .look_again("/")
            .text()
            .contains("<title>Overview · Horizon")
    );
    world.people().set_session_rule(rule(5, 1)).unwrap();
    // It says how long a session lasts now, and not how long it may.
    let words = "You were signed out. A session lasts 1 hour, or 5 minutes without activity.";
    assert!(admin.get("/").text().contains(words));

    // One hour in all, however much it is used.
    admin.signed_in();
    for _ in 0..14 {
        offset.fetch_add(4 * 60, Ordering::SeqCst);
        assert!(admin.get("/").text().contains("<title>Overview · Horizon"));
    }
    offset.fetch_add(4 * 60, Ordering::SeqCst);
    assert!(admin.get("/").text().contains("You were signed out"));

    for (idle, life) in [(31, 12), (30, 13), (4, 1), (5, 0), (u64::MAX, 1)] {
        assert!(world.people().set_session_rule(rule(idle, life)).is_err());
    }
    assert_eq!(world.people().session_rule().unwrap(), rule(5, 1));
}

/// They need no database and no menu, and say nothing of what is inside.
#[test]
fn pages_of_what_went_wrong() {
    let (world, web, mut admin, csrf, _) = horizon("wrong");
    let (mut viewer, _) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    let mut looks = std::collections::BTreeMap::new();
    let missing = admin.get("/nothing/here");
    let refused = viewer.get("/settings");
    let stale = admin.post("/settings/session", &[("csrf", "another"), ("life", "1")]);
    assert_ne!(csrf, "another");
    for (answer, status, words) in [
        (missing, 404, "Page not found"),
        (refused, 403, "You are signed in as <b>Viewer</b>."),
        (stale, 403, "This form has expired"),
    ] {
        let page = answer.text();
        assert_eq!(answer.status, status, "{page}");
        assert!(page.contains(words), "{words}: {page}");
        assert!(page.contains("class=\"door plain\"") && page.contains("href=\"/\""));
        assert!(!page.contains("viewer-kim") && !page.contains("class=\"menu\""));
        follows_the_rules(words, &page, &mut looks);
    }
    let mut last = admin.get("/settings");
    for _ in 0..125 {
        last = admin.get("/settings");
    }
    assert_eq!(last.status, 429);
    let page = last.text();
    assert!(page.contains("120 requests per minute"), "{page}");
    follows_the_rules("rate", &page, &mut looks);
}

#[test]
fn an_admin_chooses_how_long_a_session_lasts() {
    let (world, web, mut admin, csrf, offset) = horizon("settings");
    let page = admin.get("/settings").text();
    for words in [
        "href=\"/settings\" aria-current=\"page\"",
        "<option value=\"12\" selected>12 hours</option>",
        "<option value=\"30\" selected>30 minutes</option>",
        "sudo swh software-keys on",
    ] {
        assert!(page.contains(words), "{words}: {page}");
    }
    let certificates = admin.get("/settings/certificates").text();
    assert!(!certificates.contains("Cannot be read"), "{certificates}");
    assert!(certificates.contains("0 of 300"), "{certificates}");
    let instance = admin.get("/settings/instance").text();
    assert!(instance.contains(env!("CARGO_PKG_VERSION")) && instance.contains("sudo swh doctor"));
    assert_eq!(admin.get("/settings/registries").status, 404);

    let save = |admin: &mut Visitor, life: &str, idle: &str| {
        let fields = [("csrf", csrf.as_str()), ("life", life), ("idle", idle)];
        let answer = admin.post("/settings/session", &fields);
        assert_eq!(answer.header("location").as_deref(), Some("/settings"));
        admin.get("/settings").text()
    };
    // Longer ones do not exist, and neither do words.
    for (life, idle) in [
        ("13", "30"),
        ("12", "31"),
        ("0", "5"),
        ("1", "4"),
        ("", "x"),
    ] {
        let refused = save(&mut admin, life, idle);
        assert!(
            refused.contains("class=\"told bad"),
            "{life} {idle}: {refused}"
        );
    }
    assert_eq!(world.people().session_rule().unwrap(), SessionRule::LONGEST);
    let saved = save(&mut admin, "4", "10");
    for words in [
        "Session length: 4 hours, or 10 minutes without activity.",
        "<option value=\"4\" selected>",
        "<option value=\"10\" selected>",
    ] {
        assert!(saved.contains(words), "{words}: {saved}");
    }
    // The same again changes nothing, and is said once.
    save(&mut admin, "4", "10");
    let all = admin.get("/activity").text();
    let words =
        "<b>admin-ops</b> set the session length to 4 hours, or 10 minutes without activity";
    assert_eq!(all.matches(words).count(), 1, "{all}");

    let (mut viewer, theirs) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    for path in ["/settings", "/settings/instance"] {
        assert_eq!(viewer.get(path).status, 403, "{path}");
    }
    assert!(!viewer.get("/").text().contains("href=\"/settings\""));
    let fields = [("csrf", theirs.as_str()), ("life", "1"), ("idle", "5")];
    assert_eq!(viewer.post("/settings/session", &fields).status, 403);

    // It holds for the session that is open.
    offset.fetch_add(11 * 60, Ordering::SeqCst);
    assert!(admin.get("/").text().contains("You were signed out"));
}

#[test]
fn login() {
    let mut world = World::new("login");
    world.serve_issuer();
    let ops = world.person("admin-ops", true);
    let dev = world.person("admin-dev", true);
    with_password(&world, "admin-ops");
    with_password(&world, "admin-dev");
    let (clock, offset) = movable();
    let web = world.web_at(Timing::default(), clock);
    let at = web.address();
    let mut v = Visitor::new(&world, at, &ops);
    let mut d = Visitor::new(&world, at, &dev);

    let front = v.get("/");
    assert_eq!(front.status, 200);
    for words in [
        "<h1 class=\"px\">Sign in",
        "example-org, as <b>admin-ops</b>.",
        "class=\"door\"",
    ] {
        assert!(front.text().contains(words), "{words}: {}", front.text());
    }
    // A form with no token, or with another certificate's, sends nothing.
    assert_eq!(v.post("/sign-in", &[("password", PASSWORD)]).status, 403);
    let devs = d.token();
    assert_eq!(
        v.post("/sign-in", &[("t", &devs), ("password", PASSWORD)])
            .status,
        403
    );
    assert!(v.cookie.is_none());

    let wrong = v.sign_in("tulip-orbit-quartz-lump");
    assert_eq!(wrong.status, 401);
    assert!(wrong.text().contains("Wrong password."));
    // The light does not rise again after a wrong password.
    assert!(wrong.text().contains("class=\"door stays\""));
    let right = v.sign_in(PASSWORD);
    assert_eq!(right.status, 303);
    assert_eq!(right.header("location").as_deref(), Some("/"));
    let cookie = right.header("set-cookie").unwrap();
    for part in [
        "__Host-swh_session=",
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Path=/",
    ] {
        assert!(cookie.contains(part), "{cookie}");
    }
    let home = v.get("/");
    assert!(
        home.text().contains("<title>Overview · Horizon"),
        "{}",
        home.text()
    );

    // A session belongs to the certificate that opened it: on another, it is removed.
    let mut thief = Visitor::new(&world, at, &dev);
    thief.cookie = v.cookie.clone();
    let turned = thief.get("/");
    assert!(turned.text().contains("You were signed out"));
    assert!(thief.cookie.is_none());
    assert!(v.get("/").text().contains("You were signed out"));

    // A form of a session needs its token.
    let csrf = v.signed_in();
    assert_eq!(v.post("/sign-out", &[]).status, 403);
    assert_eq!(
        v.post("/sign-out", &[("csrf", &"0".repeat(64))]).status,
        403
    );
    assert!(v.get("/").text().contains("<title>Overview · Horizon"));
    let out = v.post("/sign-out", &[("csrf", &csrf)]);
    assert_eq!(out.status, 303);
    assert!(v.cookie.is_none());
    assert!(v.get("/").text().contains("Sign in"));

    // Idle for 30 minutes ends it.
    v.signed_in();
    offset.fetch_add(30 * 60, Ordering::SeqCst);
    assert!(v.get("/").text().contains("You were signed out"));
    // And 12 hours in all, however much it is used.
    v.signed_in();
    for _ in 0..24 {
        offset.fetch_add(29 * 60, Ordering::SeqCst);
        assert!(v.get("/").text().contains("<title>Overview · Horizon"));
    }
    offset.fetch_add(29 * 60, Ordering::SeqCst);
    assert!(v.get("/").text().contains("You were signed out"));

    // Five wrong passwords lock the login for 15 minutes, also against the right one.
    for _ in 0..4 {
        assert_eq!(d.sign_in("not-the-password").status, 401);
    }
    let fifth = d.sign_in("not-the-password");
    assert_eq!(fifth.status, 429);
    assert!(fifth.text().contains("Sign-in is locked until"));
    assert_eq!(d.sign_in(PASSWORD).status, 429);
    offset.fetch_add(15 * 60, Ordering::SeqCst);
    assert_eq!(d.sign_in(PASSWORD).status, 303);

    // A revoked person's session ends with their connection.
    v.signed_in();
    assert!(
        world
            .people()
            .set_state("admin-ops", State::Revoked, now())
            .unwrap()
    );
    assert!(v.send("GET", "/", None).is_none());
}

#[test]
fn a_flood_of_wrong_passwords_is_slowed() {
    let mut world = World::new("rate");
    world.serve_issuer();
    let names = [
        "admin-one",
        "admin-two",
        "admin-three",
        "admin-four",
        "admin-five",
    ];
    let people: Vec<Person> = names.iter().map(|n| world.person(n, true)).collect();
    for name in names {
        with_password(&world, name);
    }
    let (clock, offset) = movable();
    let web = world.web_at(Timing::default(), clock);
    let mut visitors: Vec<Visitor> = people
        .iter()
        .map(|p| Visitor::new(&world, web.address(), p))
        .collect();
    for visitor in &mut visitors[..4] {
        for _ in 0..5 {
            assert_ne!(visitor.sign_in("not-the-password").status, 303);
        }
    }
    let last = &mut visitors[4];
    assert_eq!(last.sign_in("not-the-password").status, 401);
    let slowed = last.sign_in(PASSWORD);
    assert_eq!(slowed.status, 429);
    assert!(slowed.text().contains("Too many wrong passwords"));
    offset.fetch_add(60, Ordering::SeqCst);
    assert_eq!(last.sign_in(PASSWORD).status, 303);
}

#[test]
fn activation() {
    let (world, web, mut admin, csrf, offset) = horizon("activate");
    let (mut kim, kims, code) = add(&world, &mut admin, &csrf, "admin-kim", "viewer");
    let (mut lee, _, lees) = add(&world, &mut admin, &csrf, "admin-lee", "operator");
    assert_eq!(code.len(), 9);

    let front = kim.get("/");
    assert!(
        front.text().contains("<h1 class=\"px\">Set password"),
        "{}",
        front.text()
    );
    // The sign in form of a pending person opens nothing.
    let token = kim.token();
    let tried = kim.post("/sign-in", &[("t", &token), ("password", PASSWORD)]);
    assert!(tried.text().contains("<h1 class=\"px\">Set password"));
    assert!(kim.cookie.is_none());

    // A code on another person's certificate is wrong there.
    let other = activate(&mut lee, &code, PASSWORD);
    assert_eq!(other.status, 401);
    assert!(other.text().contains("4 tries left"), "{}", other.text());
    let wrong = activate(&mut kim, "AAAA-AAAA", PASSWORD);
    assert!(wrong.text().contains("4 tries left"));

    // The password rules, with the code right: the code stays good.
    let common = sw_password::COMMON.lines().find(|l| l.len() >= 12).unwrap();
    let refused = activate(&mut kim, &code, common);
    assert_eq!(refused.status, 422);
    assert!(
        refused.text().contains("one of the 10,000 most common"),
        "{}",
        refused.text()
    );
    assert_eq!(activate(&mut kim, &code, "short").status, 422);
    assert_eq!(activate(&mut kim, &code, "admin-kim").status, 422);

    let typed = code.to_lowercase().replace('-', "");
    let done = activate(&mut kim, &typed, PASSWORD);
    assert_eq!(done.status, 303, "{}", done.text());
    assert!(kim.get("/").text().contains("<title>Overview · Horizon"));
    // Used once: the person is active, and no code is taken.
    let mut again = Visitor::new(&world, web.address(), &kims);
    let token = again.token();
    let reused = again.post(
        "/activate",
        &[("t", &token), ("code", &code), ("password", PASSWORD)],
    );
    assert_eq!(reused.header("location").as_deref(), Some("/"));
    assert!(again.cookie.is_none());

    // Five wrong tries void the code, and the right one no longer works.
    let token = lee.token();
    for _ in 0..4 {
        activate(&mut lee, "BBBB-BBBB", PASSWORD);
    }
    let void = lee.get("/");
    assert!(
        void.text().contains("can no longer be used"),
        "{}",
        void.text()
    );
    // Nothing is left to type, and what is sent all the same is refused.
    assert!(!void.text().contains("<form"));
    let sent = [
        ("t", token.as_str()),
        ("code", &lees),
        ("password", PASSWORD),
    ];
    assert_eq!(lee.post("/activate", &sent).status, 403);
    assert!(lee.cookie.is_none());

    // A code is good for 24 hours.
    let (mut max, _, late) = add(&world, &mut admin, &csrf, "admin-max", "viewer");
    let token = max.token();
    offset.fetch_add(24 * 3600, Ordering::SeqCst);
    let sent = [
        ("t", token.as_str()),
        ("code", &late),
        ("password", PASSWORD),
    ];
    let old = max.post("/activate", &sent);
    assert_eq!(old.status, 403);
    assert!(old.text().contains("can no longer be used"));
}

#[test]
fn renewal() {
    let mut world = World::new("renewal");
    world.serve_issuer();
    let ops = world.person("admin-ops", false);
    // An hour over 310 days ago, so that 54 whole days are left.
    let made = now() - 310 * 86_400 - 3600;
    {
        let mut people = world.people();
        people
            .add("admin-ops", Role::Admin, State::Active, made)
            .unwrap();
        people
            .record(
                &ops.serial,
                &sha256(&ops.certificate),
                "admin-ops",
                None,
                made,
            )
            .unwrap();
    }
    with_password(&world, "admin-ops");
    let web = world.web(Timing::default());
    let mut old = Visitor::new(&world, web.address(), &ops);
    let signed = old.sign_in(PASSWORD);
    assert_eq!(signed.header("location").as_deref(), Some("/renew"));
    let offer = old.get("/renew");
    assert!(
        offer.text().contains("Your access expires in 54 days"),
        "{}",
        offer.text()
    );
    let csrf = hidden(&offer.text(), "csrf");
    let made = old.post("/renew", &[("csrf", &csrf)]);
    assert_eq!(made.status, 200, "{}", made.text());
    let new = take_package(&mut old, &made.text());
    let recorded = world.people().certificate(&new.serial).unwrap().unwrap();
    assert_eq!(recorded.replaces.as_deref(), Some(ops.serial.as_str()));
    // The old one works until the new one is used.
    assert_eq!(old.get("/").status, 200);

    let mut fresh = Visitor::new(&world, web.address(), &new);
    let first = fresh.sign_in(PASSWORD);
    assert_eq!(first.header("location").as_deref(), Some("/"));
    assert_eq!(world.people().certificate(&ops.serial).unwrap(), None);
    let denylist = std::fs::read_to_string(world.layout.denylist()).unwrap();
    assert!(
        denylist.contains(&ops.serial) && denylist.contains("reason = replaced"),
        "{denylist}"
    );
    assert!(old.send("GET", "/", None).is_none());
}

#[test]
fn only_an_admin_changes_people_and_revoking_cuts_off() {
    let (world, web, mut admin, csrf, _) = horizon("people");
    let (mut kim, first, code) = add(&world, &mut admin, &csrf, "admin-kim", "viewer");
    assert_eq!(activate(&mut kim, &code, PASSWORD).status, 303);
    let kims = hidden(&kim.get("/").text(), "csrf");

    let list = admin.get("/users").text();
    for words in [
        "admin-kim",
        "Viewer",
        "2 users.",
        "href=\"/invite-user\"",
        "href=\"/users/admin-kim\"",
        "href=\"/users/admin-kim/renew\"",
        "Revoke access of admin-kim?",
        "action=\"/users/admin-kim/revoke\"",
        // 365 days in the first second, 364 after it.
        ">Expires ",
    ] {
        assert!(list.contains(words), "{words}: {list}");
    }
    // Nobody is offered to cut themselves off.
    assert!(!list.contains("/users/admin-ops/re"), "{list}");
    // Nobody else sees who has access, or learns whether there is such a person. Their own page is theirs.
    for page in ["/users", "/users/admin-ops", "/users/admin-none"] {
        let refused = kim.get(page);
        assert_eq!(refused.status, 403, "{page}");
        assert!(!refused.text().contains("admin-ops"), "{page}");
    }
    let own = kim.get("/users/admin-kim").text();
    assert!(
        !own.contains(">Manage</h2>"),
        "a heading over nothing: {own}"
    );
    assert!(own.contains("This is you.") && own.contains("href=\"/keys/add\""));
    for words in ["href=\"/users\"", "/invite-user", "/users/admin-kim/re"] {
        assert!(!own.contains(words), "{words}: {own}");
    }
    // The activity names who did it, and offers no page that is not theirs.
    let all = kim.get("/activity?kind=users").text();
    assert!(
        all.contains("<b>admin-ops</b> invited <b>admin-kim</b> as Viewer"),
        "{all}"
    );
    assert!(!all.contains("href=\"/users/admin-ops\"") && !all.contains("href=\"/users\""));
    for (path, fields) in [
        (
            "/invite-user",
            vec![("name", "admin-new"), ("role", "admin")],
        ),
        ("/users/admin-ops/revoke", vec![]),
        ("/users/admin-ops/reset", vec![]),
        ("/users/admin-ops/renew", vec![("reason", "lost")]),
    ] {
        let mut fields = fields;
        fields.push(("csrf", &kims));
        let answer = kim.post(path, &fields);
        assert_eq!(answer.status, 403, "{path}");
    }
    assert_eq!(kim.get("/users/admin-kim/renew").status, 403);
    assert_eq!(kim.get("/invite-user").status, 403);
    assert_eq!(admin.get("/users/admin-none").status, 404);
    // Where they were in 0.1.0.
    for (old, new) in [("/people", "/users"), ("/keys", "/users/admin-kim")] {
        assert_eq!(kim.get(old).header("location").as_deref(), Some(new));
    }
    // And a name is used once, and is a name.
    let taken = admin.post(
        "/invite-user",
        &[("csrf", &csrf), ("name", "admin-kim"), ("role", "viewer")],
    );
    assert!(taken.text().contains("That name is taken"));
    let bad = admin.post(
        "/invite-user",
        &[("csrf", &csrf), ("name", "Admin Kim"), ("role", "viewer")],
    );
    assert_eq!(bad.status, 422);

    // Nobody revokes or resets themselves.
    let mine = admin.get("/users/admin-ops").text();
    assert!(mine.contains("This is you.") && mine.contains("sudo swh recover admin-ops"));
    for path in ["/users/admin-ops/revoke", "/users/admin-ops/reset"] {
        assert!(!mine.contains(path));
        assert_eq!(admin.post(path, &[("csrf", &csrf)]).status, 404);
    }
    let lost = [("csrf", csrf.as_str()), ("reason", "lost")];
    assert_eq!(admin.post("/users/admin-ops/renew", &lost).status, 404);

    // A password reset ends the sessions; the certificate stays.
    let reset = admin.post("/users/admin-kim/reset", &[("csrf", &csrf)]);
    let new_code = secrets(&reset.text())[0].clone();
    assert!(
        kim.get("/")
            .text()
            .contains("<h1 class=\"px\">Set password")
    );
    let waits = admin.get("/users/admin-kim").text();
    for words in ["Password reset", "Code valid until", "Not set."] {
        assert!(waits.contains(words), "{words}: {waits}");
    }
    assert_eq!(activate(&mut kim, &new_code, PASSWORD).status, 303);

    // A lost package: the old certificate stops now.
    let lost = admin.post(
        "/users/admin-kim/renew",
        &[("csrf", &csrf), ("reason", "lost")],
    );
    assert_eq!(lost.status, 200, "{}", lost.text());
    let second = take_package(&mut admin, &lost.text());
    assert!(kim.send("GET", "/", None).is_none());
    let denylist = std::fs::read_to_string(world.layout.denylist()).unwrap();
    assert!(denylist.contains(&first.serial) && denylist.contains("reason = lost"));
    let mut kim = Visitor::new(&world, web.address(), &second);
    assert_eq!(kim.sign_in(PASSWORD).status, 303);

    // Revoking cuts off at once.
    let revoked = admin.post("/users/admin-kim/revoke", &[("csrf", &csrf)]);
    assert_eq!(revoked.header("location").as_deref(), Some("/users"));
    assert!(kim.send("GET", "/", None).is_none());
    let denylist = std::fs::read_to_string(world.layout.denylist()).unwrap();
    assert!(denylist.contains(&second.serial) && denylist.contains("reason = revoked"));
    let list = admin.get("/users").text();
    for words in [
        "Access of admin-kim is revoked.",
        ">Revoked</h2>",
        "1 user.",
    ] {
        assert!(list.contains(words), "{words}: {list}");
    }
    // What is left of them can be read, and not changed.
    let gone = admin.get("/users/admin-kim").text();
    assert!(gone.contains("Revoked on") && !gone.contains("action=\"/users/"));
    assert_eq!(admin.get("/users/admin-kim/renew").status, 404);
    assert_eq!(
        admin
            .post("/users/admin-kim/reset", &[("csrf", &csrf)])
            .status,
        404
    );

    // All of it stands in the activity, and on their page.
    let all = admin.get("/activity?kind=users").text();
    let person = "<a href=\"/users/admin-kim\">admin-kim</a>";
    for words in [
        format!("<b>admin-ops</b> invited {person} as Viewer"),
        "<b>admin-kim</b> set a password".to_owned(),
        format!("<b>admin-ops</b> reset the password of {person}"),
        format!("<b>admin-ops</b> replaced the lost certificate of {person}"),
        format!("<b>admin-ops</b> revoked the access of {person}"),
    ] {
        assert!(all.contains(&words), "{words}: {all}");
    }
    assert!(gone.contains("revoked the access of"), "{gone}");
    let file = admin.get("/activity/export?kind=users").text();
    assert!(
        file.contains("\"admin-ops\",\"user-invited\",\"\",\"\",\"ok\",\"viewer\""),
        "{file}"
    );
}

/// The certificate of somebody else ends: an Admin is told, and a new one that waits for them settles it.
#[test]
fn an_admin_is_told_when_the_access_of_somebody_ends() {
    let (world, web, mut admin, csrf, _) = horizon("ending");
    let lee = world.person("operator-lee", false);
    let made = now() - 360 * 86_400 - 3600;
    {
        let mut people = world.people();
        people
            .add("operator-lee", Role::Operator, State::Active, made)
            .unwrap();
        let digest = sha256(&lee.certificate);
        people
            .record(&lee.serial, &digest, "operator-lee", None, made)
            .unwrap();
    }
    let words = "Access of operator-lee expires in 4 days";
    let (mut viewer, _) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    assert!(!viewer.get("/").text().contains(words));
    let list = admin.get("/users").text();
    assert!(
        list.contains(words) && list.contains("class=\"amber\""),
        "{list}"
    );
    let one = admin.get("/users/operator-lee").text();
    assert!(
        one.contains("After that they can no longer sign in"),
        "{one}"
    );
    let form = admin.get("/users/operator-lee/renew").text();
    assert!(form.contains("value=\"ending\" checked"), "{form}");
    let answer = admin.post(
        "/users/operator-lee/renew",
        &[("csrf", &csrf), ("reason", "ending")],
    );
    let new = take_package(&mut admin, &answer.text());
    let recorded = world.people().certificate(&new.serial).unwrap().unwrap();
    assert_eq!(recorded.replaces.as_deref(), Some(lee.serial.as_str()));
    let one = admin.get("/users/operator-lee").text();
    assert!(
        !one.contains(words) && one.contains("Made, not used yet"),
        "{one}"
    );
}

#[test]
fn people_register_their_own_keys() {
    let (world, web, mut admin, csrf, _) = horizon("keys");
    let own = "/users/admin-ops";
    // A key made up from a number: the shape of a security key, held by nobody.
    let made_up = |n: u8| {
        let mut blob = sw_text::PublicKey::parse(SECURITY_KEY)
            .unwrap()
            .blob()
            .to_vec();
        blob[40] ^= n;
        format!(
            "sk-ssh-ed25519@openssh.com {}",
            sw_text::base64::encode(&blob)
        )
    };
    let put = |admin: &mut Visitor, name: &str, line: &str| {
        admin.post(
            "/keys/add",
            &[("csrf", &csrf), ("name", name), ("key", line)],
        )
    };
    assert!(admin.get(own).text().contains("None yet."));
    assert_eq!(admin.get("/keys/add").status, 200);
    // Without a name it is called what stands behind the line.
    let line = format!("{SECURITY_KEY} admin-ops@laptop");
    let added = put(&mut admin, "", &line);
    assert_eq!(
        added.header("location").as_deref(),
        Some(own),
        "{}",
        added.text()
    );
    let page = admin.get(own).text();
    for words in [
        "admin-ops@laptop is added.",
        "Only one security key",
        "add another one first",
        "SHA256:",
    ] {
        assert!(page.contains(words), "{words}: {page}");
    }
    // The only key is not taken away, on the page or past it.
    let id = |page: &str| {
        let from = page.find("action=\"/keys/").expect("a key to remove") + 14;
        page[from..].split('/').next().unwrap().to_owned()
    };
    assert!(!page.contains("action=\"/keys/"), "{page}");

    let twice = put(&mut admin, "", &line);
    assert!(twice.text().contains("registered already"));
    let software = sw_sig::Signer::from_seed(&[9; 32])
        .unwrap()
        .public()
        .to_string();
    assert!(
        put(&mut admin, "", &software)
            .text()
            .contains("That is a software key")
    );
    // What was typed is still there.
    let junk = put(&mut admin, "Desk", "ssh-rsa AAAA");
    assert_eq!(junk.status, 422);
    assert!(junk.text().contains("value=\"Desk\"") && junk.text().contains("ssh-rsa AAAA"));

    // The third is of a computer's own chip.
    for line in [made_up(1), made_up(2), CHIP_KEY.to_owned()] {
        assert_eq!(put(&mut admin, "Spare", &line).status, 303);
    }
    let full = admin.get(own).text();
    assert!(full.contains("4 of 4 registered") && !full.contains("href=\"/keys/add\""));
    let fifth = put(&mut admin, "", &made_up(4));
    assert!(fifth.text().contains("You have 4 keys"), "{}", fifth.text());

    // Somebody else neither sees them nor takes one away. An Admin sees them only.
    let first = id(&full);
    let (mut viewer, theirs) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    assert_eq!(viewer.get(own).status, 403);
    let line = made_up(9);
    world.people().add_key("viewer-kim", &line, now()).unwrap();
    let seen = admin.get("/users/viewer-kim").text();
    assert!(seen.contains("SHA256:") && seen.contains("Only viewer-kim can change them"));
    assert!(!seen.contains("action=\"/keys/"));
    let remove = |id: &str| format!("/keys/{id}/remove");
    assert_eq!(
        viewer.post(&remove(&first), &[("csrf", &theirs)]).status,
        404
    );
    for _ in 0..3 {
        let id = id(&admin.get(own).text());
        assert_eq!(admin.post(&remove(&id), &[("csrf", &csrf)]).status, 303);
    }
    let left = world.people().held_keys("admin-ops").unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(admin.post(&remove(&first), &[("csrf", &csrf)]).status, 404);
    assert_eq!(world.people().held_keys("admin-ops").unwrap().len(), 1);
    let all = admin.get("/activity").text();
    assert!(all.contains("added the security key <b>Spare</b>"), "{all}");
    assert!(all.contains("removed the security key <b>admin-ops@laptop</b>"));
}

#[test]
fn the_first_person_is_taken_in_from_setup() {
    let mut world = World::new("first");
    world.serve_issuer();
    let reply = world.root(
        issuer::Door::Setup,
        issuer::Who::Setup,
        Op::IssuePerson,
        &Icall {
            name: Some("admin-ops".to_owned()),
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
    let ops = Person {
        certificate: opened.leaf_cert.clone(),
        key: opened.key_pkcs8.to_vec(),
        serial: reply.call.serial.clone().unwrap(),
    };
    let first = sw_docs::Person {
        name: "admin-ops".to_owned(),
        role: "admin".to_owned(),
        hash: sw_password::hash(PASSWORD).unwrap(),
        serial: ops.serial.clone(),
        digest: reply.call.digest.unwrap(),
        key_1: Some(sw_text::PublicKey::parse(SECURITY_KEY).unwrap()),
        created: now(),
    };
    let handed = world.layout.bootstrap().join("first-person");
    std::fs::write(&handed, first.to_bytes().unwrap()).unwrap();
    let timing = Timing {
        handover: Duration::from_millis(100),
        ..Timing::default()
    };
    let web = world.web(timing);
    let waited = Instant::now();
    while handed.exists() {
        assert!(waited.elapsed() < Duration::from_secs(5), "not imported");
        std::thread::sleep(Duration::from_millis(50));
    }
    let signed_in = world.layout.bootstrap().join("first-signin");
    assert!(!signed_in.exists());
    let mut v = Visitor::new(&world, web.address(), &ops);
    let csrf = v.signed_in();
    assert!(signed_in.exists());
    assert!(v.get("/").text().contains("press Finish"));
    assert!(v.get("/users/admin-ops").text().contains("SHA256:"));
    assert!(!csrf.is_empty());

    // Once setup has finished, nothing is taken in from that folder.
    std::fs::write(world.layout.setup_done(), b"").unwrap();
    std::fs::write(&handed, first.to_bytes().unwrap()).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(handed.exists());
    assert!(!v.get("/").text().contains("press Finish"));
}

/// A person of another role, with a password and a certificate, signed in.
fn visitor_of(world: &World, address: SocketAddr, name: &str, role: Role) -> (Visitor, String) {
    let (_, visitor, csrf) = member(world, address, name, role);
    (visitor, csrf)
}

/// Somebody with a certificate, who is signed in.
fn member(world: &World, address: SocketAddr, name: &str, role: Role) -> (Person, Visitor, String) {
    let person = world.person(name, false);
    {
        let mut people = world.people();
        people.add(name, role, State::Active, now()).unwrap();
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
    with_password(world, name);
    let mut visitor = Visitor::new(world, address, &person);
    let csrf = visitor.signed_in();
    (person, visitor, csrf)
}

/// A request to deploy an app, as `sw` leaves it with Horizon.
fn asked(world: &World, id: &str, node: &str, app: &str, lasts: u64) {
    common::Wanted {
        id,
        node,
        app,
        environment: "production",
        generation: 43,
        created: now(),
        lasts,
        proposer: "admin-dev",
        reason: "Ship the <fix>",
        image: "docker.io/traefik/whoami",
        file: None,
    }
    .hold(world);
}

/// A request that waits for people has no page of its own: it stands under Needs attention and with its app, or with
/// its server while the app is not there. Who may approve gets the command, and nobody approves on a page.
#[test]
fn a_request_waits_where_it_belongs() {
    let (world, web, mut admin, csrf, _) = horizon("requests");
    enrolled(&world, &["app-1", "web-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|_| {});
    let (known, new) = ("11111111aaaaaaaaaaaaaaaaaa", "22222222bbbbbbbbbbbbbbbbbb");
    asked(&world, known, "app-1", "shop", 3000);
    asked(&world, new, "app-1", "notes", 2000);

    let home = admin.get("/").text();
    for words in [
        "Deploy of shop is waiting for approval",
        "Deploy of notes is waiting for approval",
        "Requested by admin-dev for app-1. Expires in",
        "href=\"/apps/app-1/shop\"",
    ] {
        assert!(home.contains(words), "{words}: {home}");
    }
    let mut looks = std::collections::BTreeMap::new();
    let app = admin.get("/apps/app-1/shop").text();
    let server = admin.get("/servers/app-1").text();
    follows_the_rules("the app", &app, &mut looks);
    follows_the_rules("the server", &server, &mut looks);
    for words in [
        "sw approve 11111111<",
        "Ship the &lt;fix&gt;",
        "docker.io/traefik/whoami",
    ] {
        assert!(app.contains(words), "{words}: {app}");
    }
    assert!(!app.contains("sw approve 22222222"), "{app}");
    assert!(server.contains("sw approve 22222222<"), "{server}");
    assert!(!server.contains("sw approve 11111111"), "{server}");
    assert!(!admin.get("/servers/web-1").text().contains("sw approve"));

    // An app that is not there has a page from the moment somebody asks for it, and the list names it.
    let notes = admin.get("/apps/app-1/notes").text();
    follows_the_rules("an app that is asked for", &notes, &mut looks);
    for words in ["Not approved yet", "sw approve 22222222<"] {
        assert!(notes.contains(words), "{words}: {notes}");
    }
    assert!(!notes.contains("It was removed"), "{notes}");
    let list = admin.get("/apps").text();
    follows_the_rules("the list with an app that comes", &list, &mut looks);
    for words in [
        "notes is not approved yet",
        "admin-dev wants to add it to app-1.",
    ] {
        assert!(list.contains(words), "{words}: {list}");
    }
    assert!(!list.contains("shop is not approved yet"), "{list}");
    assert_eq!(admin.get("/apps/web-1/notes").status, 404);

    // The button opens StarWalk's window. The page after it goes on by itself, and says what to do without a window.
    for page in [&app, &server] {
        assert!(page.contains("/open\""), "{page}");
    }
    let open = "/requests/11111111/open";
    assert!(app.contains(&format!("action=\"{open}\"")), "{app}");
    let opens = admin.post(open, &[("csrf", &csrf)]);
    assert_eq!(opens.status, 200, "an answer that leads away is blocked");
    let page = opens.text();
    follows_the_rules("the page that opens the window", &page, &mut looks);
    let address = {
        let rest = page.split("content=\"0;url=").nth(1).unwrap();
        rest.split('"').next().unwrap().to_owned()
    };
    let read = sw_docs::v2::open::Address::parse(&address).unwrap();
    assert_eq!(read.host, common::config().address);
    assert!(page.contains(&format!("href=\"{address}\"")), "{page}");
    assert!(page.contains("sw approve 11111111<"), "{page}");
    assert!(
        !page.contains("Needs attention: 0"),
        "it still waits: {page}"
    );
    assert!(page.contains("href=\"/apps/app-1/shop\""), "{page}");
    assert_eq!(page.matches("http-equiv=\"refresh\"").count(), 1, "{page}");
    // Each press makes another code, and only a press does.
    let second = admin.post(open, &[("csrf", &csrf)]).text();
    assert!(!second.contains(&read.code), "{second}");
    assert_eq!(admin.get(open).status, 404);
    assert_eq!(admin.post(open, &[("csrf", "wrong")]).status, 403);
    assert_eq!(
        admin
            .post("/requests/0aaaaaaa/open", &[("csrf", &csrf)])
            .status,
        404
    );

    // Its old addresses lead to where it is now. Nothing on a page makes one.
    for (from, to) in [
        ("/proposals", "/"),
        ("/proposals/11111111", "/apps/app-1/shop"),
        ("/proposals/22222222", "/apps/app-1/notes"),
    ] {
        let away = admin.get(from);
        assert_eq!(
            (away.status, away.header("location").unwrap()),
            (303, to.to_owned())
        );
    }
    for gone in ["/proposals/0aaaaaaa", "/proposals/new", "/proposals/remove"] {
        assert_eq!(admin.get(gone).status, 404, "{gone}");
    }
    assert_eq!(admin.post("/proposals/new", &[("csrf", &csrf)]).status, 404);

    // A Viewer sees that it waits, without the command and without being asked. An Auditor sees nothing of it.
    let (mut viewer, viewer_csrf) = visitor_of(&world, web.address(), "viewer-one", Role::Viewer);
    let seen = viewer.get("/apps/app-1/shop").text();
    assert!(
        seen.contains("Deploy of shop is waiting for approval"),
        "{seen}"
    );
    assert!(!seen.contains("sw approve"), "{seen}");
    assert!(!viewer.get("/").text().contains("waiting for approval"));
    let send = "/requests/11111111/send";
    assert_eq!(viewer.post(send, &[("csrf", &viewer_csrf)]).status, 403);
    assert!(!seen.contains("/open\""), "{seen}");
    assert_eq!(viewer.post(open, &[("csrf", &viewer_csrf)]).status, 403);
    let (mut auditor, _) = visitor_of(&world, web.address(), "auditor-one", Role::Auditor);
    assert_eq!(auditor.get("/proposals/11111111").status, 403);
    assert!(!auditor.get("/").text().contains("waiting for approval"));

    // Whoever approved it is not asked again, and the same signatures can be sent once more.
    assert!(!app.contains("Send again"), "{app}");
    world
        .people()
        .add_signature(
            known,
            &sw_store::StoredSignature {
                key: "a key".to_owned(),
                person: "admin-ops".to_owned(),
                signature: b"a signature".to_vec(),
                added: now(),
                over_list: false,
            },
        )
        .unwrap();
    let app = admin.get("/apps/app-1/shop").text();
    for words in [
        "Deploy of shop was sent to app-1",
        "Approved by admin-ops.",
        "Send again",
    ] {
        assert!(app.contains(words), "{words}: {app}");
    }
    follows_the_rules("the app with a signature", &app, &mut looks);
    assert!(!app.contains("/open\""), "{app}");
    assert!(!admin.get("/").text().contains("Deploy of shop"));
    let box_of = || {
        sw_horizon::outbox::list(&world.layout, "app-1")
            .unwrap()
            .len()
    };
    assert_eq!(box_of(), 0);
    assert_eq!(admin.post(send, &[("csrf", "wrong")]).status, 403);
    assert_eq!(box_of(), 0);
    let sent = admin.post(send, &[("csrf", &csrf)]);
    assert_eq!(
        (sent.status, sent.header("location").unwrap()),
        (303, "/apps/app-1/shop".to_owned())
    );
    assert_eq!(box_of(), 1);
    let app = admin.get("/apps/app-1/shop").text();
    assert!(
        app.contains("The approval of shop was sent to app-1 again"),
        "{app}"
    );
    assert!(
        !app.contains("action=\"/requests/"),
        "it is on its way: {app}"
    );
    assert_eq!(
        admin
            .post("/requests/0aaaaaaa/send", &[("csrf", &csrf)])
            .status,
        404
    );
}

/// An app that somebody approved a moment ago has a page before its server reports it: first it is being installed, then
/// it starts, and one that never came says so.
#[test]
fn an_app_has_its_page_from_the_start() {
    use sw_docs::v2::Action;
    use sw_docs::v2::click::Target;
    use sw_docs::v2::receipt::Receipt;
    let (world, _web, mut admin, csrf, _) = horizon("coming");
    enrolled(&world, &["app-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|report| report.apps.clear());
    assert_eq!(admin.get("/apps/app-1/notes").status, 404);
    let id = "22222222bbbbbbbbbbbbbbbbbb";
    asked(&world, id, "app-1", "notes", 2000);
    let signature = sw_store::StoredSignature {
        key: "a key".to_owned(),
        person: "admin-ops".to_owned(),
        signature: b"a signature".to_vec(),
        added: now(),
        over_list: false,
    };
    world.people().add_signature(id, &signature).unwrap();
    let soon = "http-equiv=\"refresh\" content=\"3\"";
    let mut looks = std::collections::BTreeMap::new();

    // Approved, and on its way.
    let page = admin.get("/apps/app-1/notes").text();
    follows_the_rules("an app that is being installed", &page, &mut looks);
    for words in ["Installing", "Deploy of notes was sent to app-1", soon] {
        assert!(page.contains(words), "{words}: {page}");
    }
    let list = admin.get("/apps").text();
    for words in [
        "notes is being installed",
        "app-1 gets the image and starts it.",
    ] {
        assert!(list.contains(words), "{words}: {list}");
    }
    assert!(!list.contains("No apps yet"), "{list}");

    // The receipt comes before the report. The page knows for how long that is so.
    let proposal = world.people().proposal(id).unwrap().unwrap();
    let mut put = |rseq: u32, received: u64, change: &dyn Fn(&mut Receipt)| {
        let mut receipt = Receipt::parse(include_bytes!(
            "../../../tests/vectors/receipt-2/valid-signed.in"
        ))
        .unwrap();
        (receipt.epoch, receipt.rseq, receipt.time) = (1, rseq, received);
        (receipt.digest, receipt.reference) = (proposal.digest, Some(id.to_owned()));
        (receipt.result, receipt.code) = ("applied".to_owned(), "ok".to_owned());
        receipt.container = None;
        (receipt.target, receipt.generation) = (Target::App("notes".to_owned()), Some(1));
        change(&mut receipt);
        view.put_receipt(&sw_store::ReceiptRow {
            node: "app-1",
            epoch: 1,
            rseq,
            received,
            kind: "intent",
            reference: Some(id),
            app: Some("notes"),
            item: &proposal.digest,
            document: &receipt.to_bytes().unwrap(),
            signature: b"signature",
        })
        .unwrap();
    };
    put(1, now(), &|_| {});
    let page = admin.get("/apps/app-1/notes").text();
    follows_the_rules("an app that was started", &page, &mut looks);
    for words in ["Starting", "app-1 has started it", " added ", soon] {
        assert!(page.contains(words), "{words}: {page}");
    }
    // A failure of something that came after it changes nothing about that.
    put(2, now() - 61, &|_| {});
    let page = admin.get("/apps/app-1/notes").text();
    for words in ["Not reported", "It was removed, or never ran."] {
        assert!(page.contains(words), "{words}: {page}");
    }
    assert!(!page.contains(soon), "{page}");
    // One that failed is not coming either.
    put(3, now(), &|receipt| {
        receipt.result = "rolled_back".to_owned();
        receipt.code = "start_failed".to_owned();
    });
    let page = admin.get("/apps/app-1/notes").text();
    for words in [
        "Did not start",
        "It is not on app-1: it did not start.",
        " could not add ",
        "href=\"/add-app?server=app-1&amp;name=notes\"",
    ] {
        assert!(page.contains(words), "{words}: {page}");
    }
    assert!(!page.contains("It was removed"), "{page}");
    let form = admin.get("/add-app?server=app-1&name=notes").text();
    assert!(form.contains("value=\"notes\""), "{form}");

    // Its name can be used again at once, after a failure and after a removal (C6 6).
    let taken = |admin: &mut Visitor| {
        let fields = [
            ("csrf", csrf.as_str()),
            ("image", "nginx"),
            ("name", "notes"),
            ("server", "app-1"),
        ];
        let page = admin.post("/add-app", &fields);
        page.status
    };
    assert_eq!(taken(&mut admin), 200);
    put(4, now() - 3600, &|receipt| {
        receipt.action = Some(Action::Remove);
    });
    let page = admin.get("/apps/app-1/notes").text();
    follows_the_rules("an app that was removed", &page, &mut looks);
    for words in ["Removed", "notes was removed", " removed ", "Add it again"] {
        assert!(page.contains(words), "{words}: {page}");
    }
    assert_eq!(taken(&mut admin), 200);
    put(5, now(), &|receipt| {
        (receipt.result, receipt.code) = ("refused".to_owned(), "old_generation".to_owned());
    });
    let page = admin.get("/apps/app-1/notes").text();
    assert!(
        page.contains("the server has already seen a newer approval of it"),
        "{page}"
    );
}

/// Only an app that is to be there comes, and only a server that answers is waited for.
#[test]
fn only_what_comes_is_shown_as_coming() {
    let (world, _web, mut admin, _, _) = horizon("not-coming");
    enrolled(&world, &["app-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now() - 3600, &|_| {});
    drop(view);
    let made = now();
    let row = sw_store::NewProposal {
        id: "33333333aaaaaaaaaaaaaaaaaa",
        node: "app-1",
        app: Some("old"),
        docker: None,
        environment: Some("production"),
        action: "remove",
        proposer: "admin-dev",
        created: made,
        expires: made + 3000,
        intent: b"",
        digest: &[1; 32],
        generation: 0,
        files: None,
    };
    let none = sw_store::Beside::default();
    world.people().add_proposals(&[row], &none, made).unwrap();
    assert_eq!(admin.get("/apps/app-1/old").status, 404);
    assert!(
        !admin
            .get("/apps")
            .text()
            .contains("old is not approved yet")
    );

    let id = "22222222bbbbbbbbbbbbbbbbbb";
    asked(&world, id, "app-1", "notes", 2000);
    let signature = sw_store::StoredSignature {
        key: "a key".to_owned(),
        person: "admin-ops".to_owned(),
        signature: b"a signature".to_vec(),
        added: now(),
        over_list: false,
    };
    world.people().add_signature(id, &signature).unwrap();
    let page = admin.get("/apps/app-1/notes").text();
    assert!(page.contains("Waiting for app-1"), "{page}");
    assert!(!page.contains("content=\"3\""), "{page}");
    let list = admin.get("/apps").text();
    assert!(
        list.contains("app-1 is offline. It installs notes when it is back."),
        "{list}"
    );
}

/// Requests that are not the deploy of one app: each says what it is, and stands with its app or its server.
#[test]
fn every_request_says_what_it_is() {
    let (world, _web, mut admin, csrf, _) = horizon("kinds");
    enrolled(&world, &["app-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|_| {});
    let made = now();
    let row = sw_store::NewProposal {
        id: "",
        node: "app-1",
        app: None,
        docker: None,
        environment: None,
        action: "unlock",
        proposer: "admin-dev",
        created: made,
        expires: made + 3000,
        intent: b"",
        digest: &[1; 32],
        generation: 0,
        files: None,
    };
    let shop = |id, action| sw_store::NewProposal {
        id,
        action,
        app: Some("shop"),
        environment: Some("production"),
        ..row
    };
    let list = sw_docs::v2::approval::List {
        approvals: [[1; 32], [2; 32], [3; 32]].into_iter().collect(),
    };
    let list = list.to_bytes().unwrap();
    let alone = [
        sw_store::NewProposal {
            id: "11111111aaaaaaaaaaaaaaaaaa",
            ..row
        },
        sw_store::NewProposal {
            id: "22222222aaaaaaaaaaaaaaaaaa",
            docker: Some(&[7; 32]),
            environment: Some("production"),
            action: "stop",
            ..row
        },
        shop("33333333aaaaaaaaaaaaaaaaaa", "move-back"),
    ];
    let digest = sha256(&list);
    let of_three = sw_store::Beside {
        list: Some((&digest, &list)),
        ..sw_store::Beside::default()
    };
    let none = sw_store::Beside::default();
    world.people().add_proposals(&alone, &none, made).unwrap();
    let restore = [shop("44444444aaaaaaaaaaaaaaaaaa", "restore")];
    world
        .people()
        .add_proposals(&restore, &of_three, made)
        .unwrap();

    // Without the list of what needs attention, which is the same on every page.
    let mut main = |at: &str| {
        admin
            .get(at)
            .text()
            .split_once("<main ")
            .unwrap()
            .1
            .to_owned()
    };
    let server = main("/servers/app-1");
    let app = main("/apps/app-1/shop");
    for (page, words) in [
        (&server, "Unlock of app-1 is waiting for approval"),
        (
            &server,
            "Stop of a container in Docker is waiting for approval",
        ),
        (&app, "Move of shop back to Docker is waiting for approval"),
        (&app, "Restore of shop is waiting for approval"),
        (&app, "It came with 2 other requests."),
    ] {
        assert!(page.contains(words), "{words}: {page}");
    }
    assert_eq!(app.matches("It came with").count(), 1);
    assert!(!server.contains("Restore of shop"), "{server}");
    assert!(!app.contains("Unlock of"), "{app}");
    for (short, words, back) in [
        ("11111111", "The request for app-1<", "/servers/app-1"),
        (
            "22222222",
            "The request for a container in Docker on app-1<",
            "/servers/app-1",
        ),
        (
            "33333333",
            "The request for shop on app-1<",
            "/apps/app-1/shop",
        ),
    ] {
        let page = admin.post(&format!("/requests/{short}/open"), &[("csrf", &csrf)]);
        let page = page.text();
        assert!(page.contains(words), "{words}: {page}");
        assert!(page.contains(&format!("href=\"{back}\"")), "{back}: {page}");
    }
}

/// What StarWalk's window does: calls of the API on one person's certificate.
struct Window {
    address: SocketAddr,
    config: Arc<ClientConfig>,
    token: Option<String>,
}

impl Window {
    fn of(world: &World, address: SocketAddr, person: &Person) -> Window {
        Window {
            address,
            config: world.client(Some(person), TLS13),
            token: None,
        }
    }

    fn call(&self, method: &str, target: &str, body: Option<(&str, &[u8])>) -> (u16, Vec<u8>) {
        use sw_api::reply;
        let mut connection = Browser::connect(self.address, self.config.clone()).unwrap();
        let token = self.token.as_deref();
        let request = reply::request(method, target, "127.0.0.1", token, body).unwrap();
        let got = connection.ask_bytes(&request).unwrap();
        let answer = reply::read(&mut got.as_slice()).unwrap();
        (answer.status, answer.body)
    }

    /// The status, and the word of a refusal.
    fn word(&self, method: &str, target: &str, body: Option<(&str, &[u8])>) -> (u16, String) {
        let (status, body) = self.call(method, target, body);
        let text = String::from_utf8_lossy(&body).into_owned();
        let code = text
            .lines()
            .find_map(|line| line.strip_prefix("code = "))
            .unwrap_or("")
            .to_owned();
        (status, code)
    }

    fn show(&self, code: &str) -> Result<sw_docs::SessionDoc, (u16, String)> {
        let body = sw_docs::v2::open::Open {
            code: code.to_owned(),
        }
        .to_bytes()
        .unwrap();
        let sent = Some((sw_api::TEXT, body.as_slice()));
        let (status, answer) = self.call("POST", "/api/v1/open", sent);
        if status == 200 {
            return Ok(sw_docs::SessionDoc::parse(&answer).unwrap());
        }
        let text = String::from_utf8(answer).unwrap();
        let code = text.split("code = ").nth(1).unwrap();
        Err((status, code.lines().next().unwrap().to_owned()))
    }

    fn sign(&self, id: &str, signature: &[u8]) -> (u16, String) {
        let body = sw_api::parts::write(&[signature]).unwrap();
        let target = format!("/api/v1/proposals/{id}/signature");
        self.word("POST", &target, Some((sw_api::PARTS, &body)))
    }
}

/// C8 4.1: a code opens one session, for the person who pressed the button, within 5 minutes.
#[test]
fn code_works_once_for_one_person() {
    use sw_docs::v2::open::About;
    let (world, web, _, _, offset) = horizon("codes");
    enrolled(&world, &["app-1"]);
    let id = "11111111aaaaaaaaaaaaaaaaaa";
    asked(&world, id, "app-1", "shop", 3000);
    asked(&world, "33333333cccccccccccccccccc", "app-1", "blog", 200);
    let at = web.address();
    let (person, mut admin, csrf) = member(&world, at, "admin-dev", Role::Admin);
    let (other, mut second, second_csrf) = member(&world, at, "deploy-one", Role::Operator);
    let mine = Window::of(&world, at, &person);
    let theirs = Window::of(&world, at, &other);
    let refused = || Err((404, "not_found".to_owned()));

    let code = pressed_open(&mut admin, &csrf, "11111111");
    let before = now();
    let session = mine.show(&code).unwrap();
    assert_eq!(session.person, "admin-dev");
    assert_eq!(session.about, Some(About::Approve(id.to_owned())));
    assert!((before + 900..=now() + 900).contains(&session.expires));
    // A second time.
    assert_eq!(mine.show(&code), refused());
    // Somebody else. The code is gone with that, because it is no secret any more.
    let code = pressed_open(&mut admin, &csrf, "11111111");
    assert_eq!(theirs.show(&code), refused());
    assert_eq!(mine.show(&code), refused());
    // One that was never made, and what is no code.
    assert_eq!(mine.show(id), refused());
    let bad = |body: &[u8]| mine.word("POST", "/api/v1/open", Some((sw_api::TEXT, body)));
    let two = format!("format = starwalk-open\nversion = 2\ncode = {id}\n");
    assert_eq!(bad(b"code"), (400, "bad_format".to_owned()));
    assert_eq!(bad(two.as_bytes()), (400, "bad_version".to_owned()));

    // Another computer of the same person, with a certificate of its own.
    let laptop = world.person("admin-dev", false);
    let digest = sha256(&laptop.certificate);
    world
        .people()
        .record(&laptop.serial, &digest, "admin-dev", None, now())
        .unwrap();
    let on_laptop = Window::of(&world, at, &laptop);
    let code = pressed_open(&mut admin, &csrf, "11111111");
    let session = on_laptop.show(&code).unwrap();
    // The session stays with the certificate that it was opened on.
    let stolen = Window {
        token: Some(session.token),
        ..Window::of(&world, at, &person)
    };
    let report = "/api/v1/nodes/app-1/report";
    assert_eq!(
        stolen.word("GET", report, None),
        (401, "unauthorized".to_owned())
    );

    // Eight at once for one person, and the oldest goes. Another person's stay.
    let kept = pressed_open(&mut second, &second_csrf, "11111111");
    let codes: Vec<String> = (0..9)
        .map(|_| pressed_open(&mut admin, &csrf, "11111111"))
        .collect();
    assert_eq!(mine.show(&codes[0]), refused());
    assert!(mine.show(&codes[1]).is_ok());
    assert!(theirs.show(&kept).is_ok());

    // 5 minutes. The clock of the test also runs by itself, so there are some seconds between the two.
    let (young, old) = (
        pressed_open(&mut admin, &csrf, "11111111"),
        pressed_open(&mut admin, &csrf, "11111111"),
    );
    offset.fetch_add(280, Ordering::SeqCst);
    assert!(mine.show(&young).is_ok());
    offset.fetch_add(20, Ordering::SeqCst);
    assert_eq!(mine.show(&old), refused());
    // A request whose time ran out opens nothing.
    let over = admin.post("/requests/33333333/open", &[("csrf", &csrf)]);
    assert_eq!(over.status, 404);
}

/// C8 4.1: with the session of a link somebody reads its request and reports, and sends one approval. Every other call
/// is refused, for an Admin too, who may make each of them after signing in with a key.
#[test]
fn session_of_a_link_cannot_click() {
    use sw_api::{PARTS, TEXT};
    use sw_sig::Namespace;
    use sw_testkit::TestKey;
    let (world, web, _, _, offset) = horizon("link-session");
    enrolled(&world, &["app-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|_| {});
    let (id, another) = ("11111111aaaaaaaaaaaaaaaaaa", "22222222bbbbbbbbbbbbbbbbbb");
    asked(&world, id, "app-1", "shop", 3000);
    asked(&world, another, "app-1", "notes", 3000);
    let at = web.address();
    let (person, mut admin, csrf) = member(&world, at, "admin-dev", Role::Admin);
    let keys = [TestKey::new(61).unwrap(), TestKey::new(62).unwrap()];
    for key in &keys {
        let line = key.hardware().unwrap().to_string();
        world.people().add_key("admin-dev", &line, now()).unwrap();
    }
    let mut window = Window::of(&world, at, &person);
    let code = pressed_open(&mut admin, &csrf, "11111111");
    window.token = Some(window.show(&code).unwrap().token);
    let forbidden = || (403, "forbidden".to_owned());

    let one = |id: &str| format!("/api/v1/proposals/{id}");
    assert_eq!(window.call("GET", &one(id), None).0, 200);
    assert_eq!(
        window.call("GET", "/api/v1/nodes/app-1/report", None).0,
        200
    );
    // The approval that a report names, to compare with.
    let digest = sha256(&world.people().proposal(id).unwrap().unwrap().intent);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let approval = format!("/api/v1/approvals/sha256:{hex}");
    assert_eq!(window.call("GET", &approval, None).0, 200);
    // It may have a server find something out. Horizon does not know this one, and says so.
    let image = b"format = starwalk-read\nversion = 2\nid = 3q8d5n1w7r2t4y6b9c0e2f4g6h\nkind = image\nsource = docker.io/library/postgres\ntag = 16-alpine\n";
    let facts = "/api/v1/nodes/web-9/facts";
    assert_eq!(
        window.word("POST", facts, Some((TEXT, image))),
        (404, "not_found".to_owned())
    );
    let list = sw_api::parts::write(&[b"part".as_slice()]).unwrap();
    let (text, parts) = (Some((TEXT, b"a = b\n".as_slice())), Some((PARTS, &*list)));
    for (method, target, body) in [
        ("POST", "/api/v1/nodes/app-1/clicks", text),
        ("POST", "/api/v1/nodes/app-1/logs", text),
        ("PUT", "/api/v1/keys", text),
        ("POST", "/api/v1/nodes", parts),
        ("POST", "/api/v1/nodes?replace=1", parts),
        ("POST", "/api/v1/nodes/app-1/revoke", None),
        ("POST", "/api/v1/bundles", parts),
        ("GET", "/api/v1/proposals", None),
        ("POST", "/api/v1/proposals", parts),
        ("GET", "/api/v1/nodes/app-1/receipts?epoch=1&after=0", None),
        ("GET", &*one(another), None),
    ] {
        assert_eq!(window.word(method, target, body), forbidden(), "{target}");
    }

    let intent = |id: &str| world.people().proposal(id).unwrap().unwrap().intent;
    let signed = |key: &TestKey, id: &str| {
        key.sign_hardware(Namespace::Intent, &intent(id), 0x01, 1)
            .unwrap()
    };
    assert_eq!(
        window.sign(another, &signed(&keys[0], another)),
        forbidden()
    );
    // A signature that is none takes nothing away.
    assert_eq!(
        window.sign(id, b"no signature"),
        (400, "bad_signature".to_owned())
    );
    assert_eq!(window.sign(id, &signed(&keys[0], id)).0, 200);
    // One approval, and no second one with their other key.
    assert_eq!(window.sign(id, &signed(&keys[1], id)), forbidden());
    assert_eq!(world.people().signatures(id).unwrap().len(), 1);
    assert_eq!(world.people().signatures(another).unwrap().len(), 0);
    // It still reads, until its 15 minutes are over.
    offset.fetch_add(880, Ordering::SeqCst);
    assert_eq!(window.call("GET", &one(id), None).0, 200);
    offset.fetch_add(20, Ordering::SeqCst);
    assert_eq!(
        window.word("GET", &one(id), None),
        (401, "unauthorized".to_owned())
    );
}

/// C8 4.1: a link about what somebody chose for an app reads that list, and no other one. A link about something else
/// reads none, not even the one of its own app.
#[test]
fn session_of_a_link_reads_the_changes_it_is_about() {
    let (world, web, _, _, _) = horizon("link-changes");
    enrolled(&world, &["app-1"]);
    let at = web.address();
    let (person, _, _) = member(&world, at, "admin-dev", Role::Admin);
    for (app, list) in [("photos", b"of photos"), ("shop", b"of a shop")] {
        let new = sw_store::NewChanges {
            person: "admin-dev",
            node: "app-1",
            app,
            list,
            digest: &sha256(list),
        };
        assert!(world.people().put_changes(&new, now()).unwrap());
    }
    let window = |token: &str, about: &str| {
        world
            .people()
            .open_link_session(
                &sha256(token.as_bytes()),
                "admin-dev",
                &sha256(&person.certificate),
                about,
                now(),
                now() + 900,
            )
            .unwrap();
        Window {
            token: Some(token.to_owned()),
            ..Window::of(&world, at, &person)
        }
    };
    let changes = |node: &str, app: &str| format!("/api/v1/nodes/{node}/apps/{app}/changes");
    let forbidden = || (403, "forbidden".to_owned());
    let change = window("4c7n0w3z6r9t2y5b8d1f4h7k0m", "change app-1 photos");
    let (status, body) = change.call("GET", &changes("app-1", "photos"), None);
    assert_eq!((status, body.as_slice()), (200, &b"of photos"[..]));
    let deploy = window("6t9y2b5d8f1h4k7n0q3s6v9x2z", "deploy app-1 photos");
    for (window, target) in [
        (&change, changes("app-1", "shop")),
        (&change, changes("app-2", "photos")),
        (&deploy, changes("app-1", "photos")),
    ] {
        assert_eq!(window.word("GET", &target, None), forbidden(), "{target}");
    }
}

/// C8 4.1, revision 36: a link that is about changing an app reads the draft of this app, to show what is new in the
/// file. It reads no other draft and changes none, and a link about something else reads none.
#[test]
fn link_reads_only_its_own_draft() {
    let (world, web, _, _, _) = horizon("link-draft");
    enrolled(&world, &["app-1", "app-2"]);
    let at = web.address();
    let (person, _, _) = member(&world, at, "admin-dev", Role::Admin);
    for (node, app) in [("app-1", "photos"), ("app-1", "shop"), ("app-2", "photos")] {
        let draft = sw_store::NewDraft {
            node,
            app,
            draft: "services: {}",
            person: "admin-ops",
        };
        world.people().put_draft(&draft, now()).unwrap();
    }
    let draft = |node: &str, app: &str| format!("/api/v1/nodes/{node}/apps/{app}/draft");
    let parts = sw_api::parts::write(&[b"services: {}".as_slice()]).unwrap();
    let forbidden = || (403, "forbidden".to_owned());
    for (token, about, reads) in [
        ("4c7n0w3z6r9t2y5b8d1f4h7k0m", "change app-1 photos", true),
        ("6t9y2b5d8f1h4k7n0q3s6v9x2z", "deploy app-1 photos", true),
        ("1a4c7n0w3z6r9t2y5b8d1f4h7k", "stop app-1 photos", false),
        ("2b5d8f1h4k7n0q3s6v9x2z5c8e", "deploy app-1", false),
        (
            "3c6f9h2k5n8q1s4v7x0z3b6d9g",
            "approve 11111111aaaaaaaaaaaaaaaaaa",
            false,
        ),
    ] {
        let digest = sha256(&person.certificate);
        let hash = sha256(token.as_bytes());
        let end = now() + 900;
        let opened =
            world
                .people()
                .open_link_session(&hash, "admin-dev", &digest, about, now(), end);
        opened.unwrap();
        let window = Window {
            token: Some(token.to_owned()),
            ..Window::of(&world, at, &person)
        };
        if reads {
            let (status, body) = window.call("GET", &draft("app-1", "photos"), None);
            assert_eq!((status, &body), (200, &parts), "{about}");
        } else {
            let answer = window.word("GET", &draft("app-1", "photos"), None);
            assert_eq!(answer, forbidden(), "{about}");
        }
        for (node, app) in [("app-1", "shop"), ("app-2", "photos")] {
            let answer = window.word("GET", &draft(node, app), None);
            assert_eq!(answer, forbidden(), "{about}: {app} on {node}");
        }
        let put = Some((sw_api::PARTS, &*parts));
        let answer = window.word("PUT", &draft("app-1", "photos"), put);
        assert_eq!(answer, forbidden(), "{about}");
    }
}

/// C8 4.1: a window that was opened to write an approval sends one, and no second one. It signs nothing that others asked
/// for.
#[test]
fn session_of_a_link_sends_one_approval() {
    use sw_api::PARTS;
    use sw_docs::Sending;
    use sw_sig::Namespace;
    use sw_testkit::TestKey;
    let (world, web, _, _, _) = horizon("link-sends");
    enrolled(&world, &["app-1"]);
    let waits = "11111111aaaaaaaaaaaaaaaaaa";
    asked(&world, waits, "app-1", "shop", 3000);
    let at = web.address();
    let (person, _, _) = member(&world, at, "admin-dev", Role::Admin);
    let key = TestKey::new(61).unwrap();
    let line = key.hardware().unwrap().to_string();
    world.people().add_key("admin-dev", &line, now()).unwrap();
    let token = "4c7n0w3z6r9t2y5b8d1f4h7k0m";
    world
        .people()
        .open_link_session(
            &sha256(token.as_bytes()),
            "admin-dev",
            &sha256(&person.certificate),
            "deploy app-1 photos",
            now(),
            now() + 900,
        )
        .unwrap();
    let window = Window {
        token: Some(token.to_owned()),
        ..Window::of(&world, at, &person)
    };
    let send = |id: &str, signed: bool| {
        let text = common::Wanted {
            id,
            node: "app-1",
            app: "photos",
            environment: "production",
            generation: 1,
            created: now(),
            lasts: 3000,
            proposer: "admin-dev",
            reason: "Photos of the family",
            image: "docker.io/traefik/whoami",
            file: None,
        }
        .text();
        let header = Sending {
            approvals: 1,
            files: false,
            signature: true,
            draft: false,
            changes: None,
        };
        let header = header.to_bytes().unwrap();
        let signature = if signed {
            key.sign_hardware(Namespace::Intent, &text, 0x01, 1)
                .unwrap()
        } else {
            b"no signature".to_vec()
        };
        let body = sw_api::parts::write(&[&header, &text, &signature]).unwrap();
        window.word("POST", "/api/v1/proposals", Some((PARTS, &body)))
    };
    let (first, second) = ("33333333cccccccccccccccccc", "44444444dddddddddddddddddd");
    // What is refused takes nothing away.
    assert_eq!(send(first, false), (400, "bad_signature".to_owned()));
    assert_eq!(send(first, true).0, 200);
    assert_eq!(send(second, true), (403, "forbidden".to_owned()));
    let held = world.people().proposal(second).unwrap();
    assert!(held.is_none());
    let intent = world.people().proposal(waits).unwrap().unwrap().intent;
    let signature = key
        .sign_hardware(Namespace::Intent, &intent, 0x01, 1)
        .unwrap();
    assert_eq!(
        window.sign(waits, &signature),
        (403, "forbidden".to_owned())
    );
    assert!(world.people().signatures(waits).unwrap().is_empty());
}

/// The server pages: the list and its empty state, a server and its report, how to add one, who may remove one,
/// and a removal that takes the server's typed name (C7 8, design 6).
#[test]
fn servers_pages() {
    use starwalk_horizon_web::nodes;
    let (world, web, mut admin, csrf, _) = horizon("servers");

    let empty = admin.get("/servers");
    assert_eq!(empty.status, 200, "{}", empty.text());
    for words in [
        "No servers yet",
        "sw node add you@10.0.0.7 --name app-1",
        "href=\"/add-server\"",
    ] {
        assert!(empty.text().contains(words), "{words}: {}", empty.text());
    }
    let add = admin.get("/add-server");
    assert_eq!(add.status, 200);
    for words in [
        "sw node add you@10.0.0.33 --name app-3<",
        "releases/tag/v",
        "SHA256SUMS",
        "127.0.0.1:9443",
    ] {
        assert!(add.text().contains(words), "{words}: {}", add.text());
    }

    // A server as an enrolment leaves it: a certificate from the issuer, a record and a report.
    let tls = sw_testkit::TestKey::new(7).unwrap();
    let issued = world.root(
        issuer::Door::Clients,
        issuer::Who::Web,
        Op::IssueNode,
        &Icall {
            node: Some("app-1".to_owned()),
            public_key: Some(tls.software().unwrap()),
            ..Icall::default()
        },
    );
    let pem = std::str::from_utf8(issued.parts.first().unwrap()).unwrap();
    let serial = sw_pki::read_client(&sw_pki::pem_decode(pem, "CERTIFICATE").unwrap())
        .unwrap()
        .serial
        .to_hex();
    let example = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/contracts/examples/wire/report"),
    )
    .unwrap();
    let odd = example
        .replace("node = app-1\n", "node = web-1\n")
        .replace("state = ok\n", "state = quarantine\n");
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    for (key, node, report) in [
        (8, "app-1", Some(&example)),
        (9, "web-1", Some(&odd)),
        (10, "edge-1", None),
    ] {
        let key = sw_testkit::TestKey::new(key).unwrap();
        nodes::enrol(
            &world.layout,
            node,
            key.software().unwrap(),
            "admin-ops",
            now(),
        )
        .unwrap();
        if let Some(report) = report {
            let parsed = sw_docs::Report::parse(report.as_bytes()).unwrap();
            view.put_report(&sw_store::ReportRow {
                node,
                epoch: parsed.epoch,
                seq: parsed.seq,
                received: now(),
                document: report.as_bytes(),
                signature: b"signature",
                readings: &[],
            })
            .unwrap();
        }
    }

    let list = admin.get("/servers").text();
    for words in [
        "href=\"/servers/app-1\"",
        "Online",
        "No report yet",
        "22%",
        "63%",
        "of 3 servers online",
    ] {
        assert!(list.contains(words), "{words}: {list}");
    }
    let page = admin.get("/servers/app-1");
    assert_eq!(page.status, 200);
    for words in [
        "Debian GNU/Linux 13 (trixie)",
        "Podman 5.4.0, rootless",
        "href=\"/apps/app-1/shop\"",
        "Version 7</a>, from a signed bundle",
        "SHA256:",
        "Verify its reports",
        "sw node pin app-1",
        "href=\"/servers/app-1/remove\"",
    ] {
        assert!(page.text().contains(words), "{words}: {}", page.text());
    }
    assert!(
        admin
            .get("/servers/web-1")
            .text()
            .contains("web-1 lost its records")
    );
    assert_eq!(admin.get("/servers/db-1").status, 404);
    assert_eq!(admin.get("/servers/..").status, 404);

    // A Viewer looks, and cannot remove. An Auditor sees no server.
    let (mut viewer, viewers) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    let seen = viewer.get("/servers/app-1");
    assert_eq!(seen.status, 200);
    assert!(!seen.text().contains("/remove\""), "{}", seen.text());
    assert!(
        !viewer
            .get("/servers")
            .text()
            .contains("href=\"/add-server\"")
    );
    assert_eq!(viewer.get("/servers/app-1/remove").status, 403);
    let refused = viewer.post(
        "/servers/app-1/remove",
        &[("csrf", &viewers), ("confirm", "app-1")],
    );
    assert_eq!(refused.status, 403);
    let (mut auditor, _) = visitor_of(&world, web.address(), "auditor-lee", Role::Auditor);
    for path in ["/servers", "/servers/app-1", "/add-server"] {
        assert_eq!(auditor.get(path).status, 403, "{path}");
    }

    // The removal takes the server's name, typed.
    let form = admin.get("/servers/app-1/remove");
    assert_eq!(form.status, 200);
    for words in [
        "to confirm",
        "sudo swh node revoke app-1",
        "<code>--replace</code>",
    ] {
        assert!(form.text().contains(words), "{words}: {}", form.text());
    }
    let wrong = admin.post(
        "/servers/app-1/remove",
        &[("csrf", &csrf), ("confirm", "app-2")],
    );
    assert_eq!(wrong.status, 422);
    assert!(wrong.text().contains("Type the server name exactly."));
    let denylist = || std::fs::read_to_string(world.layout.denylist()).unwrap_or_default();
    assert!(!denylist().contains(&serial));
    let gone = admin.post(
        "/servers/app-1/remove",
        &[("csrf", &csrf), ("confirm", "app-1")],
    );
    assert_eq!(gone.status, 303, "{}", gone.text());
    assert_eq!(gone.header("location").unwrap(), "/servers/app-1");
    assert!(denylist().contains(&serial), "{}", denylist());

    let after = admin.get("/servers/app-1").text();
    assert!(after.contains("Disconnected"), "{after}");
    assert!(!after.contains("/servers/app-1/remove"));
    let list = admin.get("/servers").text();
    assert!(
        list.contains("Disconnected") && list.contains("of 2 servers online"),
        "{list}"
    );
    assert_eq!(admin.get("/servers/app-1/remove").status, 303);
    assert!(!admin.get("/").text().contains("href=\"/servers/app-1\""));
}

/// The Apps, App, Logs and Activity pages, the policy, and what each role sees of them (C7 8).
#[test]
fn app_and_audit_pages() {
    use starwalk_horizon_web::nodes;
    let (world, web, mut admin, _, _) = horizon("apps");
    let empty = admin.get("/apps");
    assert_eq!(empty.status, 200, "{}", empty.text());
    assert!(empty.text().contains("No apps yet"), "{}", empty.text());
    let page = admin.get("/activity").text();
    assert!(page.contains("<b>admin-ops</b> signed in"), "{page}");

    // A server with one app, two receipts and a bundle that was sent to it.
    let key = sw_testkit::TestKey::new(7).unwrap();
    nodes::enrol(
        &world.layout,
        "app-1",
        key.software().unwrap(),
        "admin-ops",
        now(),
    )
    .unwrap();
    let wire = |name: &str| {
        std::fs::read(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/contracts/examples/wire")
                .join(name),
        )
        .unwrap()
    };
    let mut parsed = sw_docs::Report::parse(&wire("report")).unwrap();
    parsed
        .apps
        .iter_mut()
        .for_each(|app| app.port = Some(20_004));
    let report = parsed.to_bytes().unwrap();
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    view.put_report(&sw_store::ReportRow {
        node: "app-1",
        epoch: parsed.epoch,
        seq: parsed.seq,
        received: now(),
        document: &report,
        signature: b"signature",
        readings: &[],
    })
    .unwrap();
    for (name, rseq, app) in [("receipt1", 1, None), ("receipt2", 2, Some("shop"))] {
        view.put_receipt(&sw_store::ReceiptRow {
            node: "app-1",
            epoch: parsed.epoch,
            rseq,
            received: now(),
            kind: "intent",
            reference: None,
            app,
            item: &[0; 32],
            document: &wire(name),
            signature: b"signature",
        })
        .unwrap();
    }
    let policy = wire("../policy");

    world
        .people()
        .add_bundle(
            &sw_store::Bundle {
                id: "bundle-one".to_owned(),
                digest: sha256(&policy),
                version: 9,
                applies_to: "app-1".to_owned(),
                policy: policy.clone(),
                signatures: Vec::new(),
                submitter: "admin-ops".to_owned(),
                created: now(),
            },
            &["app-1".to_owned()],
        )
        .unwrap();

    let list = admin.get("/apps").text();
    for words in [
        "href=\"/apps/app-1/shop\"",
        "production",
        "3f9a41…92a3",
        "Running",
    ] {
        assert!(list.contains(words), "{words}: {list}");
    }
    let page = admin.get("/apps/app-1/shop");
    assert_eq!(page.status, 200);
    for words in [
        "registry.example.com/shop",
        "3f9a41…92a3",
        "No data yet",
        "Changed by admin-dev, admin-lead",
        "Recent activity",
        "<b>admin-dev</b> and <b>admin-lead</b> changed",
        "href=\"/apps/app-1/shop/logs\"",
        // C2 3.1: the page shows how to reach the app from one's own computer.
        "ssh -L 8080:127.0.0.1:20004 you@",
    ] {
        assert!(page.text().contains(words), "{words}: {}", page.text());
    }
    for path in [
        "/apps/app-1/nothing",
        "/apps/web-9/shop",
        "/apps/app-1/Shop",
    ] {
        assert_eq!(admin.get(path).status, 404, "{path}");
    }
    assert!(
        admin
            .get("/servers/app-1")
            .text()
            .contains("href=\"/apps/app-1/shop\"")
    );

    // Logs of a server with 0.1.0: the lines without a time, and none of what only an updated server can do.
    let lines = b"<script>alert(1)</script>\nready\n";
    let layout = world.layout.clone();
    let shown = std::thread::scope(|scope| {
        let answer = scope.spawn(|| answer_read(&layout, "app-1", &key, lines, lines, 0));
        let shown = admin.get("/apps/app-1/shop/logs?since=15&q=ready&live=yes&only=errors");
        answer.join().unwrap();
        shown
    });
    assert_eq!(shown.status, 200);
    for words in [
        "&lt;script&gt;alert(1)&lt;/script&gt;",
        "<b>2 lines</b> from the last 15 minutes",
        "app-1 has an outdated agent",
        "Wrap lines",
    ] {
        assert!(shown.text().contains(words), "{words}: {}", shown.text());
    }
    for never in ["<script>", "Search logs", "Errors and warnings", "lamp"] {
        assert!(!shown.text().contains(never), "{never}: {}", shown.text());
    }

    // A change was carried out, so home leads with what waits, and the first steps are gone.
    let quiet = admin.get("/").text();
    assert!(quiet.contains("app-1 has an outdated agent"), "{quiet}");
    assert!(!quiet.contains("Get started"), "{quiet}");
    asked(&world, "33333333cccccccccccccccccc", "app-1", "shop", 3000);
    let home = admin.get("/").text();
    assert!(
        home.contains("Deploy of shop is waiting for approval"),
        "{home}"
    );

    let audit = admin.get("/activity").text();
    for words in [
        "<b>SHA256:O6yycnyl9UV8…</b> changed the policy of ",
        "admin-dev, admin-lead",
        "Number 42 of this app",
        "sw receipts app-1 --all",
        "<b>admin-ops</b> signed in",
        "Recorded by Horizon",
        "Password",
        "href=\"/servers/app-1\"",
    ] {
        assert!(audit.contains(words), "{words}: {audit}");
    }
    // The page of all policies is gone: each stands with its server. 0.1.0 does not report what is in it.
    let away = admin.get("/policy");
    assert_eq!(
        (away.status, away.header("location").unwrap()),
        (303, "/servers".to_owned())
    );
    let held = admin.get("/servers/app-1/policy").text();
    for words in [
        "The rules are not reported",
        "From a signed bundle",
        "Version 9",
        "Sent by admin-ops",
        "<em>In force</em>",
        "format = starwalk-policy",
    ] {
        assert!(held.contains(words), "{words}: {held}");
    }
    assert!(!held.contains("Policy level"), "{held}");

    // A Viewer sees apps and the activity, and no logs.
    let (mut viewer, _) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    let seen = viewer.get("/apps/app-1/shop");
    assert_eq!(seen.status, 200);
    assert!(!seen.text().contains("/logs\""), "{}", seen.text());
    assert_eq!(viewer.get("/apps/app-1/shop/logs").status, 403);
    let download = "/apps/app-1/shop/logs/download";
    assert_eq!(viewer.get(download).status, 403);
    assert_eq!(viewer.get("/servers/app-1/policy").status, 200);
    let home = viewer.get("/").text();
    for words in ["waiting for approval", "href=\"/add-server\"", "verb"] {
        assert!(!home.contains(words), "{words}: {home}");
    }

    // An Auditor gets the activity and the node policy, and is offered nothing else.
    let (mut auditor, _) = visitor_of(&world, web.address(), "auditor-lee", Role::Auditor);
    for path in ["/apps", "/apps/app-1/shop", "/apps/app-1/shop/logs"] {
        assert_eq!(auditor.get(path).status, 403, "{path}");
    }
    let home = auditor.get("/").text();
    for words in ["<h1>Activity</h1>", "<b>shop</b> on <b>app-1</b>"] {
        assert!(home.contains(words), "{words}: {home}");
    }
    // Neither a link to what is closed to them, nor how much of it there is.
    for words in [
        "href=\"/apps",
        "href=\"/servers",
        "href=\"/proposals",
        "href=\"/users\"",
        "online",
        "outdated agent",
    ] {
        assert!(!home.contains(words), "{words}: {home}");
    }
    let file = auditor.get("/activity/export");
    assert_eq!(file.status, 200);
    assert!(file.text().contains("\"admin-dev admin-lead\""));
    let held = auditor.get("/policy");
    assert_eq!(held.status, 200);
    assert!(held.text().contains("href=\"/servers/app-1/policy\""));
    assert!(
        !held.text().contains("href=\"/servers\""),
        "{}",
        held.text()
    );
    let one = auditor.get("/servers/app-1/policy");
    assert_eq!(one.status, 200);
    assert!(one.text().contains("Version 9"), "{}", one.text());
    for words in [
        "href=\"/servers\"",
        "href=\"/servers/app-1\"",
        "/activity\"",
        "verb",
    ] {
        let page = one.text().replace("href=\"/activity\"", "");
        assert!(!page.contains(words), "{words}: {page}");
    }
    assert_eq!(auditor.get("/servers/app-1").status, 403);
}

/// The activity: receipts and sign-ins together, day by day, with its filters, its parts and its file.
#[test]
fn the_activity_of_everything() {
    use sw_docs::v2::Action;
    use sw_docs::v2::receipt::{Kind, Receipt};
    let (world, _web, mut admin, _, _) = horizon("activity");
    let template = Receipt::parse(include_bytes!(
        "../../../tests/vectors/receipt-2/valid-click.in"
    ))
    .unwrap();
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    let mut put = |rseq: u32, time: u64, received: u64, change: &dyn Fn(&mut Receipt)| {
        let mut receipt = template.clone();
        (receipt.epoch, receipt.rseq, receipt.time) = (1, rseq, time);
        change(&mut receipt);
        view.put_receipt(&sw_store::ReceiptRow {
            node: "app-1",
            epoch: 1,
            rseq,
            received,
            kind: receipt.kind.as_str(),
            reference: receipt.reference.as_deref(),
            app: Some("photos"),
            item: &[0; 32],
            document: &receipt.to_bytes().unwrap(),
            signature: b"signature",
        })
        .unwrap();
    };
    let (day, t) = (86_400, now());
    for rseq in 1..=44 {
        put(rseq, t - 5 * day, t - 5 * day, &|_| {});
    }
    put(45, t - 2 * day, t - day, &|receipt| {
        receipt.kind = Kind::SelfDone;
        (receipt.by, receipt.reference) = (None, None);
        "rolled_back".clone_into(&mut receipt.result);
        "health_failed".clone_into(&mut receipt.code);
        receipt.container = Some("server".to_owned());
    });
    // A server whose clock is a year ahead does not stand on top for a year.
    put(46, t + 365 * day, t - 3 * day, &|receipt| {
        receipt.action = Some(Action::Stop);
        receipt.by = Some("operator-kim".to_owned());
    });
    world.people().failed("operator-kim", "00", t - 60).unwrap();

    let page = admin.get("/activity").text();
    let place = |words: &str| {
        page.find(words)
            .unwrap_or_else(|| panic!("{words}: {page}"))
    };
    let order = [
        "<b>admin-ops</b> signed in",
        "could not sign in: wrong password",
        "could not be updated: the health check failed. It was rolled back",
        "<b>operator-kim</b> stopped",
        "<b>admin-lead</b> updated",
    ]
    .map(place);
    assert!(order.is_sorted(), "{order:?}");
    for words in [
        "Rolled back: the health check failed (container server)",
        "Received",
        "The name of the user is what Horizon told the server.",
        "docker.io/library/postgres:16.9-alpine",
        "sha256:26575987c12f",
        "Show 8 more",
        "href=\"/activity?parts=2\"",
        "href=\"/activity?kind=errors\"",
        "href=\"/activity?by=operator-kim\"",
    ] {
        assert!(page.contains(words), "{words}: {page}");
    }
    // An open line stays open: nothing is being done, so nothing loads the page again.
    assert!(!page.contains("http-equiv=\"refresh\""), "{page}");
    assert!(!admin.get("/activity?parts=2").text().contains("more</a>"));

    let rows = |page: &str| page.matches("<details").count();
    for (path, number) in [
        ("/activity", 40),
        ("/activity?parts=2", 48),
        ("/activity?kind=errors", 2),
        ("/activity?kind=running", 1),
        ("/activity?kind=approvals", 0),
        ("/activity?by=operator-kim", 2),
        ("/activity?by=operator-kim&kind=errors", 1),
        ("/activity?by=%3Cb%3E", 0),
    ] {
        let page = admin.get(path);
        assert_eq!(rows(&page.text()), number, "{path}: {}", page.text());
    }
    assert!(
        admin
            .get("/activity?by=nobody")
            .text()
            .contains("No matching events")
    );

    let file = admin.get("/activity/export?by=operator-kim");
    assert_eq!(
        file.header("content-type").unwrap(),
        "text/csv; charset=utf-8"
    );
    assert!(
        file.header("content-disposition")
            .unwrap()
            .contains("attachment")
    );
    let text = file.text();
    assert_eq!(text.lines().count(), 3, "{text}");
    assert!(
        text.contains("\"stop\",\"photos\",\"app-1\",\"applied\",\"ok\""),
        "{text}"
    );
    // All of it, and not the part that the page shows.
    assert_eq!(admin.get("/activity/export").text().lines().count(), 49);
    let old = admin.get("/audit");
    assert_eq!(
        (old.status, old.header("location").as_deref()),
        (303, Some("/activity"))
    );
}

/// While the servers are updated one after another, the pages show those of 0.1.0 and the updated ones side by side,
/// and say which still has to be updated (C5 3).
#[test]
fn servers_of_both_versions() {
    let (world, _web, mut admin, _, _) = horizon("versions");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &str| std::fs::read_to_string(root.join(path)).unwrap();
    let old = read("docs/contracts/examples/wire/report").replace("node = app-1", "node = web-1");
    let new = read("tests/vectors/report-2/valid-report.in");
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    for (n, node, report) in [(1u8, "web-1", &old), (2, "app-1", &new)] {
        let key = sw_testkit::TestKey::new(n).unwrap().software().unwrap();
        starwalk_horizon_web::nodes::enrol(&world.layout, node, key, "admin-ops", now()).unwrap();
        view.put_report(&sw_store::ReportRow {
            node,
            epoch: 1,
            seq: 1,
            received: now(),
            document: report.as_bytes(),
            signature: b"signature",
            readings: &[],
        })
        .unwrap();
    }
    let click = read("tests/vectors/receipt-2/valid-click.in");
    view.put_receipt(&sw_store::ReceiptRow {
        node: "app-1",
        epoch: 1,
        rseq: 18,
        received: now(),
        kind: "click",
        reference: None,
        app: Some("photos"),
        item: &[0; 32],
        document: click.as_bytes(),
        signature: b"signature",
    })
    .unwrap();
    drop(view);

    let update = "The agent is outdated";
    let page = admin.get("/servers/web-1").text();
    assert!(page.contains(update), "{page}");
    let page = admin.get("/servers/app-1").text();
    assert!(!page.contains(update), "{page}");
    for words in ["photos", "0.2.0", "Stopped"] {
        assert!(page.contains(words), "{words}: {page}");
    }
    let apps = admin.get("/apps").text();
    for words in ["/apps/web-1/shop", "/apps/app-1/shop", "/apps/app-1/photos"] {
        assert!(apps.contains(words), "{words}: {apps}");
    }
    for (path, words) in [
        ("/apps/app-1/photos", "<b>admin-lead</b> updated"),
        ("/activity", "<b>admin-lead</b> updated"),
        ("/apps/web-1/shop", "web-1 has an outdated agent"),
    ] {
        let page = admin.get(path).text();
        assert!(page.contains(words), "{path}: {page}");
    }
}

/// An updated server with an app in each state, of which `change` can change more.
fn reported(
    view: &mut sw_store::View,
    node: &str,
    seq: u32,
    received: u64,
    change: &dyn Fn(&mut sw_docs::v2::report::Report),
) {
    use sw_docs::v2::{State, report};
    let mut report = report::Report::parse(include_bytes!(
        "../../../tests/vectors/report-2/valid-report.in"
    ))
    .unwrap();
    let mut like = report.apps.remove(1);
    like.environment = "lab".to_owned();
    like.form = 2;
    report.apps = [
        ("blog", State::Failed),
        ("import", State::Done),
        ("mail", State::Unhealthy),
        ("photos", State::Running),
        ("shop", State::Running),
        ("wiki", State::Stopped),
    ]
    .into_iter()
    .map(|(name, state)| {
        let mut app = like.clone();
        app.name = name.to_owned();
        app.state = state;
        app.containers[0].state = state;
        app
    })
    .collect();
    report.node = node.to_owned();
    report.epoch = 1;
    report.seq = seq;
    report.time = received;
    report.locked = None;
    report.cert_expires = received + 60 * 86_400;
    change(&mut report);
    view.put_report(&sw_store::ReportRow {
        node,
        epoch: 1,
        seq,
        received,
        document: &report.to_bytes().unwrap(),
        signature: b"signature",
        readings: &[],
    })
    .unwrap();
}

fn enrolled(world: &World, nodes: &[&str]) {
    for (n, node) in (1u8..).zip(nodes) {
        let key = sw_testkit::TestKey::new(n).unwrap().software().unwrap();
        starwalk_horizon_web::nodes::enrol(&world.layout, node, key, "admin-ops", now()).unwrap();
    }
}

/// The parts of a page that begin with `from` and end with `to`.
fn parts<'a>(page: &'a str, from: &str, to: &str) -> Vec<&'a str> {
    page.split(from)
        .skip(1)
        .map(|rest| rest.split(to).next().unwrap())
        .collect()
}

/// The rules of docs/ui-plan.md section 14, for one page.
fn follows_the_rules(at: &str, page: &str, looks: &mut std::collections::BTreeMap<String, String>) {
    assert_eq!(page.matches("<h1").count(), 1, "{at}: one title: {page}");
    for never in [
        "<script",
        " style=\"",
        " onclick",
        "<img",
        "src=\"http",
        "<iframe",
    ] {
        assert!(!page.contains(never), "{at}: {never}");
    }
    for link in parts(page, "<link ", ">") {
        assert!(link.contains("href=\"/assets/"), "{at}: {link}");
    }
    // The filled button in a question belongs to the question.
    let filled = page.matches("class=\"btn main").count();
    assert!(filled <= 1, "{at}: {filled} filled buttons: {page}");
    for form in parts(page, "<form ", "</form>") {
        if form.contains("method=\"post\"") {
            assert_eq!(form.matches("name=\"csrf\"").count(), 1, "{at}: {form}");
        }
    }
    for tag in ["button", "a"] {
        for whole in parts(page, &format!("<{tag} "), &format!("</{tag}>")) {
            let (head, inside) = whole.split_once('>').unwrap();
            let words: String = inside
                .split('<')
                .map(|piece| piece.split_once('>').map_or(piece, |(_, text)| text))
                .collect();
            assert!(
                head.contains("aria-label=") || words.chars().any(char::is_alphanumeric),
                "{at}: nothing to read out: {whole}"
            );
        }
    }
    // An action has one icon and one colour, whatever page it is on.
    for form in parts(page, "<form class=\"one\"", "</form>") {
        // Signing out is no action of a server.
        if !form.contains("name=\"verb\"") {
            continue;
        }
        let verb = hidden(form, "verb");
        let button = form.split("<button").nth(1).unwrap();
        let colour = ["warn", "bad"]
            .into_iter()
            .find(|c| {
                button
                    .split('>')
                    .next()
                    .unwrap()
                    .contains(&format!(" {c}\""))
            })
            .unwrap_or("none");
        let icon = parts(button, "<svg", "</svg>").concat();
        let look = format!("{colour} {}", icon.split_once('>').unwrap().1);
        let known = looks.entry(verb.clone()).or_insert_with(|| look.clone());
        assert_eq!(*known, look, "{at}: {verb}");
    }
}

/// Every page of apps and servers in every state keeps the rules of the design, for each role.
#[test]
fn pages_keep_the_rules_of_the_design() {
    let (world, web, mut admin, _, _) = horizon("rules");
    let mut looks = std::collections::BTreeMap::new();
    for path in [
        "/",
        "/apps",
        "/servers",
        "/add-server",
        "/add-app",
        "/users",
        "/users/admin-ops",
        "/invite-user",
        "/keys/add",
        "/settings",
        "/settings/certificates",
        "/settings/instance",
    ] {
        follows_the_rules(path, &admin.get(path).text(), &mut looks);
    }
    let nodes = ["app-1", "db-1", "edge-1", "web-1", "web-2"];
    enrolled(&world, &nodes);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    let old = include_str!("../../../docs/contracts/examples/wire/report")
        .replace("node = app-1", "node = web-2");
    reported(&mut view, "app-1", 1, now(), &|_| {});
    reported(&mut view, "edge-1", 1, now() - 900, &|_| {});
    reported(&mut view, "web-1", 1, now(), &|report| {
        report.locked = Some(report.time - 300);
        report.state = "quarantine".to_owned();
        report.disk_percent = 97;
        report.clock_synced = false;
        report.cert_expires = report.time + 86_400;
    });
    view.put_report(&sw_store::ReportRow {
        node: "web-2",
        epoch: 1,
        seq: 1,
        received: now(),
        document: old.as_bytes(),
        signature: b"signature",
        readings: &[],
    })
    .unwrap();

    let mut paths: Vec<String> = [
        "/",
        "/?range=30d",
        "/apps",
        "/apps?show=attention",
        "/servers",
    ]
    .map(str::to_owned)
    .to_vec();
    for node in nodes {
        paths.push(format!("/servers/{node}"));
        paths.push(format!("/servers/{node}/activity"));
        paths.push(format!("/servers/{node}/policy"));
    }
    paths.push("/add-app".to_owned());
    paths.push("/add-app?server=app-1".to_owned());
    for node in ["app-1", "edge-1", "web-1"] {
        for app in ["blog", "import", "mail", "photos", "wiki"] {
            paths.push(format!("/apps/{node}/{app}"));
        }
        paths.push(format!("/apps/{node}/blog/activity"));
        paths.push(format!("/apps/{node}/blog/settings"));
    }
    paths.push("/apps/web-2/shop".to_owned());
    paths.push("/apps/edge-1/photos/logs".to_owned());
    for path in &paths {
        let page = admin.get(path);
        assert_eq!(page.status, 200, "{path}");
        follows_the_rules(path, &page.text(), &mut looks);
    }
    follows_the_rules(
        "/servers/app-1/remove",
        &admin.get("/servers/app-1/remove").text(),
        &mut looks,
    );
    for verb in ["start", "stop", "restart", "lock"] {
        assert!(looks.contains_key(verb), "{verb}: {looks:?}");
    }

    // Each state in its words, and what to do about it.
    for (path, words) in [
        ("/", "edge-1 is offline"),
        ("/", "blog is down"),
        ("/", "mail is unhealthy"),
        ("/", "web-1 lost its records"),
        ("/", "web-1: disk 97% full"),
        ("/servers/edge-1", "systemctl status starwalk-node"),
        ("/servers/web-1", "sudo swn unlock"),
        (
            "/servers/web-2",
            "sw node update you@&lt;address&gt; --name web-2",
        ),
        ("/servers/db-1", "No report yet"),
        ("/apps/edge-1/photos", "edge-1 is offline"),
        ("/apps/edge-1/photos/logs", "The log is on edge-1"),
        ("/apps/web-1/photos", "web-1 is locked"),
        ("/apps/app-1/import", "Completed"),
        ("/apps/app-1/wiki", "Stopped"),
    ] {
        let page = admin.get(path).text();
        assert!(page.contains(words), "{path}: {words}: {page}");
    }

    // The icon of an app comes from its image. It loses its colour when the app is stopped or nobody knows.
    reported(&mut view, "app-1", 2, now() + 1, &|report| {
        for app in &mut report.apps {
            for container in &mut app.containers {
                container.source.registry = "docker.io".to_owned();
                container.source.path = "library/redis".to_owned();
            }
        }
        report.os = "Ubuntu 24.04.3 LTS".to_owned();
    });
    let icon = |page: &str| page.split("class=\"ai big").nth(1).unwrap()[..200].to_owned();
    let running = icon(&admin.get("/apps/app-1/photos").text());
    assert!(running.contains("class=\"logo\"") && running.contains("color=\"#"));
    assert!(!running.starts_with(" pale"), "{running}");
    assert!(icon(&admin.get("/apps/app-1/wiki").text()).starts_with(" pale"));
    assert!(icon(&admin.get("/servers/app-1").text()).contains("class=\"logo\""));
    follows_the_rules("/apps", &admin.get("/apps").text(), &mut looks);

    // An Operator acts and does not manage servers. A Viewer only looks.
    let (mut operator, _) = visitor_of(&world, web.address(), "operator-kim", Role::Operator);
    let (mut viewer, _) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    for path in [
        "/",
        "/apps",
        "/apps/app-1/photos",
        "/servers",
        "/servers/app-1",
    ] {
        let page = operator.get(path).text();
        follows_the_rules(path, &page, &mut looks);
        assert!(page.contains("name=\"verb\""), "{path}");
        assert!(!page.contains("/remove\""), "{path}");
        let page = viewer.get(path).text();
        follows_the_rules(path, &page, &mut looks);
        assert!(!page.contains("name=\"verb\""), "{path}");
        assert!(!page.contains("/logs\""), "{path}");
    }
}

/// The daily buttons of the pages: what is sent, what the page says at once, and how it ended.
#[test]
fn the_daily_buttons_of_the_pages() {
    use sw_docs::v2::{Action, click::Target};
    let (world, web, mut admin, csrf, _) = horizon("press");
    enrolled(&world, &["app-1", "edge-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    let begun = now();
    // The server has written no receipt yet.
    let none =
        |report: &mut sw_docs::v2::report::Report| (report.rseq, report.rdigest) = (0, [0; 32]);
    reported(&mut view, "app-1", 1, begun - 2, &none);
    reported(&mut view, "edge-1", 1, begun - 900, &|_| {});

    let layout = world.layout.clone();
    let press = |visitor: &mut Visitor, path: &str, fields: &[(&str, &str)], code: Option<&str>| {
        std::thread::scope(|scope| {
            let node = path.split('/').nth(2).unwrap();
            let click = scope.spawn(|| answer_click(&layout, node, code));
            let answer = visitor.post(path, fields);
            (answer, click.join().unwrap())
        })
    };

    // Restart from the list goes back to the list, as it was filtered.
    let (answer, click) = press(
        &mut admin,
        "/apps/app-1/shop",
        &[
            ("csrf", &csrf),
            ("verb", "restart"),
            ("back", "apps?show=attention"),
        ],
        None,
    );
    assert_eq!(answer.status, 303, "{}", answer.text());
    assert_eq!(answer.header("location").unwrap(), "/apps?show=attention");
    assert_eq!(click.verb, Action::Restart);
    assert_eq!(click.target, Target::App("shop".to_owned()));
    assert_eq!(click.by, "admin-ops");
    let page = admin.get("/apps/app-1/shop").text();
    for words in ["Restarting shop on app-1.", "Restarting", "disabled"] {
        assert!(page.contains(words), "{words}: {page}");
    }
    // The page looks again soon, because something is being done.
    assert!(page.contains("http-equiv=\"refresh\" content=\"3\""));

    // The receipt and the report after it: the page says how it ended, once more to who pressed it.
    let mut receipt = sw_docs::v2::receipt::Receipt::parse(include_bytes!(
        "../../../tests/vectors/receipt-2/valid-click.in"
    ))
    .unwrap();
    receipt.epoch = 1;
    receipt.rseq = 1;
    receipt.time = now();
    receipt.action = Some(Action::Restart);
    receipt.by = Some("admin-ops".to_owned());
    receipt.reference = Some(click.id.clone());
    receipt.target = Target::App("shop".to_owned());
    receipt.result = "rolled_back".to_owned();
    receipt.code = "health_failed".to_owned();
    let document = receipt.to_bytes().unwrap();
    view.put_receipt(&sw_store::ReceiptRow {
        node: "app-1",
        epoch: 1,
        rseq: 1,
        received: now(),
        kind: "click",
        reference: Some(&click.id),
        app: Some("shop"),
        item: &receipt.digest,
        document: &document,
        signature: b"signature",
    })
    .unwrap();
    // Horizon asks for a report, so that the page is right without waiting for the next one.
    let page = admin.get("/apps/app-1/shop").text();
    assert!(page.contains("Restarting"), "{page}");
    let asked = sw_horizon::outbox::list(&world.layout, "app-1").unwrap();
    assert!(
        asked
            .iter()
            .any(|name| name.asks == sw_horizon::outbox::Asks::Read),
        "{asked:?}"
    );
    // A report that does not know the receipt was made before it, whatever its time says.
    reported(&mut view, "app-1", 2, now() + 1, &none);
    let page = admin.get("/apps/app-1/shop").text();
    assert!(page.contains("Restarting"), "{page}");
    // One that knows it was made after it, also in the same second.
    reported(&mut view, "app-1", 3, receipt.time, &|report| {
        report.rseq = 1
    });
    let page = admin.get("/apps/app-1/shop").text();
    let ended = "Could not restart shop on app-1: the health check failed. It was rolled back.";
    assert!(page.contains(ended), "{page}");
    assert!(page.contains("http-equiv=\"refresh\" content=\"30\""));

    // What the server refuses is said in words, with its reason.
    let (answer, _) = press(
        &mut admin,
        "/apps/app-1/shop",
        &[("csrf", &csrf), ("verb", "stop"), ("back", "")],
        Some("rate"),
    );
    assert_eq!(answer.header("location").unwrap(), "/apps/app-1/shop");
    let page = admin.get("/apps/app-1/shop").text();
    assert!(page.contains("Too many actions."), "{page}");

    // The lock.
    let (answer, click) = press(
        &mut admin,
        "/servers/app-1",
        &[("csrf", &csrf), ("verb", "lock"), ("back", "servers")],
        None,
    );
    assert_eq!(answer.header("location").unwrap(), "/servers");
    assert_eq!(click.target, Target::Server);
    let page = admin.get("/servers").text();
    assert!(page.contains("app-1 is locked."), "{page}");
    assert!(page.contains("Locking"), "{page}");
    // As soon as the server reports the lock, that is what the page says.
    reported(&mut view, "app-1", 4, now() + 2, &|report| {
        report.locked = Some(report.time);
    });
    let page = admin.get("/servers/app-1").text();
    assert!(page.contains("Locked since a moment ago"), "{page}");
    assert!(!page.contains("Locking"), "{page}");
    reported(&mut view, "app-1", 5, now() + 3, &|_| {});

    // A server that is offline gets nothing.
    let answer = admin.post(
        "/apps/edge-1/shop",
        &[("csrf", &csrf), ("verb", "stop"), ("back", "overview")],
    );
    assert_eq!(answer.header("location").unwrap(), "/");
    let page = admin.get("/").text();
    assert!(
        page.contains("edge-1 is offline, so nothing was sent."),
        "{page}"
    );
    assert!(
        sw_horizon::outbox::list(&world.layout, "edge-1")
            .unwrap()
            .is_empty()
    );

    // Without the token, with another verb, or for something that is not there: no.
    for (path, token, verb, status) in [
        ("/apps/app-1/shop", "another", "stop", 403),
        ("/apps/app-1/shop", csrf.as_str(), "remove", 400),
        ("/apps/app-1/shop", csrf.as_str(), "lock", 400),
        ("/servers/app-1", csrf.as_str(), "unlock", 400),
        ("/apps/web-9/shop", csrf.as_str(), "stop", 404),
    ] {
        let answer = admin.post(path, &[("csrf", token), ("verb", verb), ("back", "")]);
        assert_eq!(answer.status, status, "{path} {verb}");
    }

    // An Operator may, a Viewer may not.
    let (mut operator, token) = visitor_of(&world, web.address(), "operator-kim", Role::Operator);
    let (answer, click) = press(
        &mut operator,
        "/apps/app-1/wiki",
        &[("csrf", &token), ("verb", "start"), ("back", "")],
        None,
    );
    assert_eq!(answer.status, 303);
    assert_eq!(click.by, "operator-kim");
    // The result is told to who pressed, and to nobody else.
    assert!(!admin.get("/").text().contains("Starting wiki on app-1."));
    assert!(operator.get("/").text().contains("Starting wiki on app-1."));
    let (mut viewer, token) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    for path in ["/apps/app-1/shop", "/servers/app-1"] {
        let verb = if path.starts_with("/apps") {
            "stop"
        } else {
            "lock"
        };
        let answer = viewer.post(path, &[("csrf", &token), ("verb", verb), ("back", "")]);
        assert_eq!(answer.status, 403, "{path}");
    }
}

/// A log file of a container: each line with how many seconds ago it came.
fn log_file(lines: &[(u64, &str)]) -> String {
    lines
        .iter()
        .map(|(ago, text)| {
            let moment = sw_journal::lines::utc((now() - ago, 0));
            format!("{moment} stdout F {text}\n")
        })
        .collect()
}

/// Asks for a page while the server gives one answer. Also what the server was asked.
fn read_page(
    world: &World,
    visitor: &mut Visitor,
    path: &str,
    file: &str,
) -> (Answer, sw_docs::v2::wire::Read) {
    let key = sw_testkit::TestKey::new(1).unwrap();
    let asked = std::sync::Mutex::new(None);
    let answer = std::thread::scope(|scope| {
        scope.spawn(|| {
            answer_logs_2(&world.layout, "app-1", &key, file, &|read, _| {
                *asked.lock().unwrap() = Some(read.clone());
            });
        });
        visitor.get(path)
    });
    let read = asked.lock().unwrap().take().unwrap();
    (answer, read)
}

/// The log of an app on an updated server: the lines, the search, the containers, older lines and the file.
#[test]
fn the_log_of_an_app() {
    let (world, _web, mut admin, _, _) = horizon("logpage");
    let mut looks = std::collections::BTreeMap::new();
    enrolled(&world, &["app-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|report| {
        let photos = report.apps.iter_mut().find(|a| a.name == "photos").unwrap();
        let mut second = photos.containers[0].clone();
        photos.containers[0].name = "database".to_owned();
        second.name = "server".to_owned();
        photos.containers.push(second);
    });
    let page = "/apps/app-1/photos/logs";

    let file = log_file(&[
        (7000, "from before the hour"),
        (300, "GET /<b>x</b> 200"),
        (200, "Error: no space"),
        (100, "a WARNING"),
    ]);
    let (all, read) = read_page(&world, &mut admin, &format!("{page}?live=no"), &file);
    assert_eq!(all.status, 200);
    let all = all.text();
    follows_the_rules(page, &all, &mut looks);
    assert_eq!((read.lines.lines, read.lines.slots), (Some(1000), Some(72)));
    assert_eq!((read.container, read.lines.marked), (None, false));
    assert!(read.lines.since.unwrap().abs_diff(now() - 3600) < 10);
    for words in [
        "<b>3 lines</b> in the last hour, <b>2</b> errors and warnings",
        "GET /&lt;b&gt;x&lt;/b&gt; 200",
        "<li class=\"e\">",
        "<li class=\"w\">",
        "class=\"hit\"",
        "All containers",
        "href=\"/apps/app-1/photos/logs?of=server&amp;live=no\"",
        "href=\"/apps/app-1/photos/logs?live=yes\"",
    ] {
        assert!(all.contains(words), "{words}: {all}");
    }
    // The page does not follow, and is not fetched again under somebody who reads it.
    for never in [
        "before the hour",
        "class=\"word\"",
        "http-equiv",
        "<!--open",
    ] {
        assert!(!all.contains(never), "{never}: {all}");
    }
    assert!(all.ends_with("</html>"), "{all}");

    // A search in one container, only for errors. What was looked for is marked.
    let path = format!("{page}?of=server&since=1440&q=space&only=errors&live=no");
    let (found, read) = read_page(&world, &mut admin, &path, &file);
    let found = found.text();
    follows_the_rules(&path, &found, &mut looks);
    assert_eq!(read.container.as_deref(), Some("server"));
    assert_eq!(read.lines.find.as_deref(), Some("space"));
    assert!(read.lines.marked && read.lines.marks.len() == 7);
    assert!(found.contains("no <mark>space</mark>"), "{found}");
    assert!(!found.contains("a WARNING"), "{found}");
    let (none, _) = read_page(
        &world,
        &mut admin,
        &format!("{page}?q=x%3Cy&live=no"),
        &file,
    );
    let none = none.text();
    assert!(none.contains("No matches for “x&lt;y”"), "{none}");
    assert!(none.contains("Show the last 24 hours"), "{none}");

    // More than a page holds: the newest, and the way to those before them.
    let many: Vec<(u64, String)> = (0..1200)
        .map(|n| (1300 - n, format!("line {n}.")))
        .collect();
    let many: Vec<(u64, &str)> = many.iter().map(|(ago, text)| (*ago, &**text)).collect();
    let file = log_file(&many);
    let (newest, _) = read_page(&world, &mut admin, &format!("{page}?live=no"), &file);
    let newest = newest.text();
    for words in [
        "<b>1,200 lines</b>",
        "The newest 1,000 are shown",
        "line 200.",
    ] {
        assert!(newest.contains(words), "{words}: {newest}");
    }
    assert!(!newest.contains("line 199."), "{newest}");
    let older = newest.split("\">Older lines").next().unwrap();
    let older = older
        .rsplit("href=\"")
        .next()
        .unwrap()
        .replace("&amp;", "&");
    let (older, _) = read_page(&world, &mut admin, &older, &file);
    let older = older.text();
    follows_the_rules("older", &older, &mut looks);
    for words in ["<b>200 lines</b> before", "line 199.", "Newest lines"] {
        assert!(older.contains(words), "{words}: {older}");
    }
    assert!(!older.contains("line 200."), "{older}");

    // The file has the lines as the server sent them.
    let path = format!("{page}/download?since=15&q=1199");
    let (file, _) = read_page(&world, &mut admin, &path, &file);
    assert_eq!(
        file.header("content-disposition").as_deref(),
        Some("attachment; filename=\"photos-app-1.log\"")
    );
    assert!(
        file.text().ends_with(" photos line 1199.\n"),
        "{}",
        file.text()
    );

    // What no server can look for is said at once, and nothing is asked.
    let odd = admin.get(&format!("{page}?q=%C3%A4")).text();
    assert!(odd.contains("This search does not work"), "{odd}");
    assert!(
        sw_horizon::outbox::list(&world.layout, "app-1")
            .unwrap()
            .is_empty()
    );
}

/// Live: new lines come at the end of a page that is kept open, each once. It goes on as a fresh page after its time,
/// and nothing more comes for somebody who has signed out or was cut off.
#[test]
fn a_log_that_follows() {
    let (world, web, mut admin, _, _) = horizon_with(
        "follow",
        Timing {
            // Two questions, 3 seconds apart. The first answer may be almost 3 seconds late on a busy machine.
            kept_open: Duration::from_millis(5900),
            ..Timing::default()
        },
    );
    enrolled(&world, &["app-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|_| {});
    let key = sw_testkit::TestKey::new(1).unwrap();
    let old = log_file(&[(100, "the first"), (0, "the second")]);
    let new = format!("{old}{}", log_file(&[(0, "the third")]));
    let answer = |file: &str| answer_logs_2(&world.layout, "app-1", &key, file, &|_, _| {});
    let path = "/apps/app-1/shop/logs";
    // The page while the server answers, with something that happens after the first answer.
    let follow = |visitor: &mut Visitor, then: &dyn Fn(), rest: &[&str]| {
        std::thread::scope(|scope| {
            let page = scope.spawn(|| visitor.get(path).text());
            answer(&old);
            // The lines are on the page by then, and the next question comes 3 seconds after them.
            std::thread::sleep(Duration::from_millis(1500));
            then();
            for file in rest {
                answer(file);
            }
            page.join().unwrap()
        })
    };

    let page = follow(&mut admin, &|| {}, &[&new, &new]);
    for line in ["the first", "the second", "the third"] {
        assert_eq!(page.matches(line).count(), 1, "{line}: {page}");
    }
    assert_eq!(page.matches("Checked at").count(), 3, "{page}");
    assert!(page.contains("Nothing came for 30 seconds."), "{page}");
    let again = "<meta http-equiv=\"refresh\" content=\"0\">";
    assert_eq!(page.matches("http-equiv").count(), 1, "{page}");
    assert!(page.contains(again) && page.ends_with("</html>"), "{page}");

    // Another tab signs out while the page is open.
    let (mut operator, csrf) = visitor_of(&world, web.address(), "operator-kim", Role::Operator);
    let mut tab = Visitor {
        address: operator.address,
        config: operator.config.clone(),
        cookie: operator.cookie.clone(),
    };
    let tab = std::sync::Mutex::new(&mut tab);
    let leave = || {
        let out = tab.lock().unwrap().post("/sign-out", &[("csrf", &csrf)]);
        assert_eq!(out.status, 303);
    };
    let page = follow(&mut operator, &leave, &[&new]);
    assert!(page.contains("You were signed out."), "{page}");
    assert!(
        !page.contains("the third") && !page.contains(again),
        "{page}"
    );

    // Somebody is cut off while the page is open.
    let (mut second, _) = visitor_of(&world, web.address(), "operator-lee", Role::Operator);
    let cut = || {
        world
            .people()
            .set_state("operator-lee", State::Revoked, now())
            .unwrap();
    };
    let page = follow(&mut second, &cut, &[&new]);
    assert!(page.contains("the second"), "{page}");
    assert!(
        !page.contains("the third") && !page.contains(again),
        "{page}"
    );
}

/// The search finds things and leads to actions. An address alone never acts, and Enter acts only on a page that another
/// page of Horizon led to.
#[test]
fn the_search_finds_and_only_a_press_acts() {
    const OURS: &str = "Sec-Fetch-Site: same-origin\r\n";
    let (world, web, mut admin, csrf, _) = horizon("search");
    enrolled(&world, &["app-1", "edge-1", "web-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|_| {});
    reported(&mut view, "edge-1", 1, now() - 900, &|report| {
        report.apps.retain(|app| app.name == "shop");
        report.apps[0].name = "stall".to_owned();
    });
    reported(&mut view, "web-1", 1, now(), &|report| {
        report.apps.retain(|app| app.name == "photos");
    });
    let mut looks = std::collections::BTreeMap::new();
    let mut find = |visitor: &mut Visitor, words: &str, lines: &str| {
        let path = format!("/search?q={}", encode(words));
        let answer = visitor.send_with("GET", &path, lines, None).unwrap();
        assert_eq!(answer.status, 200, "{words}");
        let page = answer.text();
        follows_the_rules(words, &page, &mut looks);
        // Something is typed here, so it is never loaded again by itself.
        assert!(!page.contains("http-equiv=\"refresh\""), "{words}");
        assert!(page.contains("type=\"search\" name=\"q\""), "{words}");
        // One thing at most has the focus.
        assert!(page.matches(" autofocus").count() <= 1, "{words}: {page}");
        page
    };
    let main = |page: &str| page.split("<main").nth(1).unwrap().to_owned();

    // The other pages have a link in its place, because they are loaded again by themselves.
    let overview = admin.get("/").text();
    assert!(overview.contains("href=\"/search\"") && !overview.contains("type=\"search\""));

    for (words, holds) in [
        ("", "Commands"),
        ("wiki", "href=\"/apps/app-1/wiki\""),
        ("WEB", "href=\"/servers/web-1\""),
        ("lab", "href=\"/apps/web-1/photos\""),
        ("admin", "href=\"/users/admin-ops\""),
        ("invite", "href=\"/invite-user\""),
        ("photos on web-1", "1 result for"),
        ("nothing-like-it", "No results for"),
        ("logs shop", "href=\"/apps/app-1/shop/logs\""),
        ("restart", "restart+blog"),
        ("restart photos", "2 matches for"),
        ("start shop", "nothing to start"),
        ("stop wiki", "stopped already"),
        ("restart stall", "edge-1 is offline."),
        ("lock edge-1", "edge-1 is offline."),
        ("lock", "Lock web-1"),
    ] {
        let page = main(&find(&mut admin, words, OURS)).replace("%20", "+");
        assert!(page.contains(holds), "{words}: {holds}: {page}");
        assert!(!page.contains("name=\"verb\""), "{words}: {page}");
    }

    // A server comes before the apps that are on it.
    let page = main(&find(&mut admin, "web", OURS));
    let place = |link: &str| page.find(link).unwrap_or(usize::MAX);
    assert!(place("href=\"/servers/web-1\"") < place("href=\"/apps/web-1/photos\""));

    // One app is meant: the page is the question, and its button has the focus.
    for (words, to, verb) in [
        ("restart shop", "/apps/app-1/shop", "restart"),
        ("Restart photos on web-1", "/apps/web-1/photos", "restart"),
        ("stop sho", "/apps/app-1/shop", "stop"),
        ("start wiki", "/apps/app-1/wiki", "start"),
        ("lock web-1", "/servers/web-1", "lock"),
    ] {
        let page = main(&find(&mut admin, words, OURS));
        let form = parts(&page, "<form ", "</form>").concat();
        assert!(
            form.contains(&format!("action=\"{to}\"")),
            "{words}: {page}"
        );
        assert_eq!(hidden(&form, "verb"), verb);
        assert_eq!(hidden(&form, "csrf"), csrf);
        assert!(form.contains(" autofocus"), "{words}: {form}");
        // Whoever was led here from anywhere else has to press the button itself.
        for lines in [
            "",
            "Sec-Fetch-Site: same-site\r\n",
            "Sec-Fetch-Site: cross-site\r\n",
            "Sec-Fetch-Site: none\r\n",
        ] {
            let page = main(&find(&mut admin, words, lines));
            assert!(
                page.contains("name=\"verb\"") && !page.contains(" autofocus"),
                "{words} {lines}"
            );
            assert!(!page.contains("Press Enter"), "{words} {lines}");
        }
    }
    // None of it was sent to a server.
    for node in ["app-1", "web-1"] {
        assert!(
            sw_horizon::outbox::list(&world.layout, node)
                .unwrap()
                .is_empty()
        );
    }
    // What was typed stays text.
    let page = find(&mut admin, "\"><b>x", OURS);
    assert!(
        !page.contains("\"><b>x") && page.contains("&lt;b&gt;x"),
        "{page}"
    );
    assert_eq!(
        admin
            .post("/search", &[("csrf", &csrf), ("q", "stop shop")])
            .status,
        404
    );

    // Another app or server from the page of one, on the same tab.
    for (path, there) in [
        ("/apps/app-1/shop", "href=\"/apps/web-1/photos\""),
        (
            "/apps/app-1/shop/activity",
            "href=\"/apps/web-1/photos/activity\"",
        ),
        (
            "/apps/edge-1/stall/logs",
            "href=\"/apps/web-1/photos/logs\"",
        ),
        ("/servers/web-1", "href=\"/servers/edge-1\""),
        (
            "/servers/web-1/activity",
            "href=\"/servers/edge-1/activity\"",
        ),
    ] {
        let page = admin.get(path).text();
        let list = parts(&page, "id=\"p-switch\"", "</div>").concat();
        assert!(list.contains(there), "{path}: {list}");
        assert_eq!(list.matches("aria-current=\"page\"").count(), 1, "{path}");
    }
    assert!(!admin.get("/apps").text().contains("p-switch"));

    // A Viewer finds and does not act, and does not learn who the users are. An Auditor sees no app.
    let (mut viewer, _) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    let page = find(&mut viewer, "restart shop", OURS);
    assert!(main(&page).contains("href=\"/apps/app-1/shop\"") && !page.contains("name=\"verb\""));
    let (mut auditor, _) = visitor_of(&world, web.address(), "auditor-kim", Role::Auditor);
    for visitor in [&mut viewer, &mut auditor] {
        for words in ["admin", "admin-ops", "invite", "settings", ""] {
            let page = find(visitor, words, OURS);
            for never in [
                "/users/admin-ops",
                "<option value=\"admin-ops\"",
                "/invite-user",
                "\"/settings",
            ] {
                assert!(!page.contains(never), "{words}: {never}: {page}");
            }
        }
    }
    for words in ["shop", "app-1", "web", ""] {
        let page = find(&mut auditor, words, OURS);
        assert!(
            !page.contains("href=\"/apps") && !page.contains("href=\"/servers"),
            "{words}: {page}"
        );
        assert!(!page.contains("<option value=\"shop\""), "{words}");
    }
}

/// docs/ui-plan.md section 12: Horizon reads the log of an app that fails once, by itself. The line that says why stands on
/// the overview and on the app's page, and only for those who may read logs.
#[test]
fn the_line_that_says_why_an_app_fails() {
    let (world, web, mut admin, _, _) = horizon_with(
        "trouble",
        Timing {
            trouble: Duration::from_millis(100),
            ..Timing::default()
        },
    );
    let (mut operator, _) = visitor_of(&world, web.address(), "ops-lee", Role::Operator);
    let (mut viewer, _) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    enrolled(&world, &["app-1", "web-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    // One is silent, so nobody asks it.
    reported(&mut view, "web-1", 1, now() - 900, &|_| {});
    reported(&mut view, "app-1", 1, now(), &|_| {});

    let key = sw_testkit::TestKey::new(1).unwrap();
    let asked = std::sync::Mutex::new(Vec::new());
    for (ago, text) in [
        (60, "error: no <b>mail</b> server"),
        (45, "Error: too slow"),
    ] {
        let file = log_file(&[(90, "starting"), (ago, text), (30, "GET /health 200")]);
        answer_logs_2(&world.layout, "app-1", &key, &file, &|read, body| {
            // It is called again with the answer.
            if body.is_empty() {
                asked.lock().unwrap().push(read.clone());
            }
        });
    }
    let asked = asked.into_inner().unwrap();
    let names: Vec<_> = asked.iter().map(|read| read.app.as_deref()).collect();
    assert_eq!(names, [Some("blog"), Some("mail")]);
    assert_eq!(asked[0].lines.lines, Some(200));

    let blog = "<code>error: no &lt;b&gt;mail&lt;/b&gt; server</code>";
    let mail = "<code>Error: too slow</code>";
    let until = Instant::now() + Duration::from_secs(10);
    while !admin.get("/").text().contains(mail) {
        let page = admin.get("/").text();
        assert!(Instant::now() < until, "the line did not come: {page}");
        std::thread::sleep(Duration::from_millis(300));
    }
    let mut looks = std::collections::BTreeMap::new();
    for visitor in [&mut admin, &mut operator] {
        for (path, line) in [
            ("/", blog),
            ("/", mail),
            ("/apps/app-1/blog", blog),
            ("/apps/app-1/mail", mail),
        ] {
            let page = visitor.get(path).text();
            follows_the_rules(path, &page, &mut looks);
            assert!(
                page.contains(line) && page.contains("From the log, "),
                "{path}: {page}"
            );
        }
    }
    for path in ["/", "/apps/app-1/blog", "/apps/app-1/mail"] {
        let page = viewer.get(path).text();
        assert!(page.contains("blog") || page.contains("mail"), "{path}");
        for never in ["From the log", "too slow", "&lt;b&gt;"] {
            assert!(!page.contains(never), "{path}: {never}");
        }
    }

    // Once is enough, and what has recovered is forgotten.
    std::thread::sleep(Duration::from_millis(2500));
    assert!(
        sw_horizon::outbox::list(&world.layout, "app-1")
            .unwrap()
            .is_empty()
    );
    reported(&mut view, "app-1", 2, now(), &|report| {
        report.apps.retain(|app| app.name != "blog");
    });
    std::thread::sleep(Duration::from_millis(400));
    reported(&mut view, "app-1", 3, now(), &|_| {});
    let page = admin.get("/").text();
    assert!(
        page.contains("blog is down") && !page.contains(blog),
        "{page}"
    );
    assert!(page.contains(mail), "{page}");
}

/// docs/ui-plan.md section 5: whoever may press the daily buttons chooses the icon of an app or of a server, from a
/// library that ships with Horizon. It is a picture and nothing else: no server hears of it.
#[test]
fn the_icon_of_an_app_and_of_a_server_is_chosen() {
    let (world, web, mut admin, _, _) = horizon("icon");
    let (mut operator, _) = visitor_of(&world, web.address(), "ops-lee", Role::Operator);
    let (mut viewer, _) = visitor_of(&world, web.address(), "viewer-kim", Role::Viewer);
    let (mut auditor, _) = visitor_of(&world, web.address(), "audit-sam", Role::Auditor);
    enrolled(&world, &["app-1", "web-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|_| {});
    let icon = "/apps/app-1/blog/icon";
    let chosen = |page: &str| -> Vec<String> {
        parts(page, "<button type=\"submit\" name=\"icon\"", "</button>")
            .iter()
            .filter(|button| button.contains("aria-pressed=\"true\""))
            .map(|button| button.split('"').nth(1).unwrap().to_owned())
            .collect()
    };
    let icons = |page: &str| page.matches("name=\"icon\"").count();

    // Every kind of page keeps the rules, for an app and for a server, also for one that has not reported.
    let mut looks = std::collections::BTreeMap::new();
    for of in [icon, "/servers/app-1/icon", "/servers/web-1/icon"] {
        for query in [
            "",
            "?set=logos",
            "?set=logos&page=21",
            "?set=logos&page=9999",
            "?set=symbols&page=2",
            "?set=starwalk",
            "?set=letters",
            "?set=nothing&page=x",
            "?q=camera",
            "?q=camera&set=symbols",
            "?q=zzzz",
            "?q=zzzz&set=logos",
            "?q=%3Cb%3E%22",
        ] {
            let path = format!("{of}{query}");
            let answer = operator.get(&path);
            assert_eq!(answer.status, 200, "{path}");
            let page = answer.text();
            follows_the_rules(&path, &page, &mut looks);
            // Something is typed here, so it never looks again by itself.
            assert!(!page.contains("http-equiv=\"refresh\""), "{path}");
            assert!(!page.contains("Reset to automatic"), "{path}");
        }
    }
    let first = operator.get(&format!("{icon}?set=logos")).text();
    assert_eq!(icons(&first), 160);
    assert!(first.contains("1 to 160 of 3,360"), "{first}");
    let last = operator.get(&format!("{icon}?set=logos&page=9999")).text();
    assert_eq!(icons(&last), 160);
    assert!(last.contains("3,201 to 3,360 of 3,360"), "{last}");
    let none = operator.get(&format!("{icon}?q=%3Cb%3E")).text();
    assert!(none.contains("No icons found for “&lt;b&gt;”"), "{none}");
    assert!(
        operator
            .get(&format!("{icon}?q=photo"))
            .text()
            .contains("value=\"symbols:camera\"")
    );

    // The big icon leads there, for those who may change it.
    let link = "aria-label=\"Change icon\"";
    for path in ["/apps/app-1/blog", "/servers/app-1"] {
        assert!(admin.get(path).text().contains(link), "{path}");
        assert!(operator.get(path).text().contains(link), "{path}");
        assert!(!viewer.get(path).text().contains(link), "{path}");
    }

    // A press takes it at once and comes back to the same place. Every page has it.
    let csrf = hidden(&operator.get(icon).text(), "csrf");
    let press = |visitor: &mut Visitor, path: &str, fields: &[(&str, &str)]| {
        let csrf = hidden(&visitor.get("/apps").text(), "csrf");
        let mut all = vec![("csrf", csrf.as_str())];
        all.extend(fields);
        visitor.post(path, &all)
    };
    let answer = press(
        &mut operator,
        icon,
        &[
            ("q", "cam era"),
            ("set", "symbols"),
            ("icon", "symbols:camera"),
        ],
    );
    assert_eq!(answer.status, 303);
    assert_eq!(
        answer.header("location").as_deref(),
        Some("/apps/app-1/blog/icon?q=cam%20era&set=symbols")
    );
    let page = operator.get(&format!("{icon}?q=camera&set=symbols")).text();
    assert!(page.contains("Icon of blog changed."), "{page}");
    assert!(page.contains("Camera symbol, selected manually"), "{page}");
    assert_eq!(chosen(&page), ["symbols:camera"]);
    assert!(page.contains("Reset to automatic"), "{page}");
    let drawn = parts(&page, "<svg class=\"ic\"", "</svg>")
        .into_iter()
        .find(|svg| svg.contains("M13.997"))
        .expect("the camera")
        .to_owned();
    for path in ["/", "/apps", "/apps/app-1/blog", "/search?q=blog"] {
        assert!(viewer.get(path).text().contains(&drawn), "{path}");
    }
    let other = viewer.get("/apps/app-1/mail").text();
    let big = parts(&other, "class=\"ai big", "</span>");
    assert!(!big[0].contains(&drawn), "{big:?}");

    // A server, with letters.
    let server = "/servers/app-1/icon";
    let answer = press(&mut admin, server, &[("set", "letters"), ("letters", "Z9")]);
    assert_eq!(
        answer.header("location").as_deref(),
        Some("/servers/app-1/icon?set=letters")
    );
    let page = admin.get(&format!("{server}?set=letters")).text();
    assert!(page.contains("Letters Z9, selected manually"), "{page}");
    assert!(
        viewer
            .get("/servers")
            .text()
            .contains("aria-hidden=\"true\">Z9</span>")
    );

    // What does not exist changes nothing.
    let held = || {
        let list = world.people().icons().unwrap();
        list.into_iter()
            .map(|i| format!("{}/{} {}:{}", i.node, i.app, i.library, i.name))
            .collect::<Vec<_>>()
    };
    let before = ["app-1/ letters:Z9", "app-1/blog symbols:camera"];
    assert_eq!(held(), before);
    for (fields, words) in [
        (
            vec![("icon", "symbols:no-such")],
            "This icon does not exist",
        ),
        (vec![("icon", "image:camera")], "This icon does not exist"),
        (vec![("icon", "camera")], "This icon does not exist"),
        (vec![], "This icon does not exist"),
        (vec![("letters", "abc")], "Use one or two letters or digits"),
        (vec![("letters", "<b")], "Use one or two letters or digits"),
        (vec![("icon", "letters:é")], "This icon does not exist"),
    ] {
        assert_eq!(press(&mut operator, icon, &fields).status, 303);
        let page = operator.get(icon).text();
        assert!(page.contains(words), "{fields:?}: {page}");
        assert_eq!(held(), before);
    }

    // Who may not, and what is not there.
    for visitor in [&mut viewer, &mut auditor] {
        assert_eq!(visitor.get(icon).status, 403);
        assert_eq!(visitor.get(server).status, 403);
        let csrf = hidden(&visitor.get("/activity").text(), "csrf");
        let answer = visitor.post(icon, &[("csrf", &csrf), ("icon", "logos:immich")]);
        assert_eq!(answer.status, 403);
    }
    assert_eq!(operator.post(icon, &[("icon", "logos:immich")]).status, 403);
    for path in [
        "/apps/app-1/nothing/icon",
        "/apps/web-1/blog/icon",
        "/apps/edge-9/blog/icon",
        "/servers/edge-9/icon",
        "/servers/%3Cb/icon",
    ] {
        assert_eq!(operator.get(path).status, 404, "{path}");
        let answer = operator.post(path, &[("csrf", &csrf), ("icon", "logos:immich")]);
        assert_eq!(answer.status, 404, "{path}");
    }
    assert_eq!(held(), before);
    // No server was told anything.
    assert!(
        sw_horizon::outbox::list(&world.layout, "app-1")
            .unwrap()
            .is_empty()
    );

    // Back to what Horizon finds by itself.
    let answer = press(&mut operator, icon, &[("verb", "automatic")]);
    assert_eq!(answer.header("location").as_deref(), Some(icon));
    let page = operator.get(icon).text();
    assert!(
        page.contains("blog has its automatic icon again."),
        "{page}"
    );
    assert!(!page.contains("Reset to automatic") && !page.contains("selected manually"));
    assert_eq!(held(), ["app-1/ letters:Z9"]);

    // One that this version does not have counts as none.
    world
        .people()
        .set_icon("app-1", None, Some(("logos", "no-such-logo")))
        .unwrap();
    let page = admin.get(server).text();
    assert!(page.contains("matched from the operating system"), "{page}");
}

/// Every server of today can be locked, whatever `can` in its report says: a server that 0.1.0 set up reports an empty
/// one, because it has no lock around its apps.
#[test]
fn a_server_without_a_lock_around_apps_can_be_locked() {
    let (world, _web, mut admin, _, _) = horizon("lockable");
    enrolled(&world, &["app-1", "web-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|report| report.can.clear());
    reported(&mut view, "web-1", 1, now(), &|report| {
        report.can.clear();
        report.locked = Some(now());
    });
    let page = admin.get("/servers/app-1").text();
    assert!(page.contains("lock_app-1"), "{page}");
    let page = admin.get("/servers/web-1").text();
    assert!(!page.contains("lock_web-1"), "{page}");
}

/// The policy of a server as its report gives it: a tab that shows and changes nothing (docs/ui-plan.md section 8).
#[test]
fn the_policy_is_a_tab_of_the_server() {
    use sw_docs::v2::policy::{Access, Environment, Set};
    use sw_docs::v2::report::{Docker, RegistryTrouble, Trouble};
    let (world, web, mut admin, _, _) = horizon("policy");
    let (mut auditor, _) = visitor_of(&world, web.address(), "audit-sam", Role::Auditor);
    let empty = auditor.get("/policy").text();
    assert!(empty.contains("No servers yet"), "{empty}");
    enrolled(&world, &["app-1", "db-1", "web-1"]);
    let mut view = sw_store::View::open(&world.layout.view_db()).unwrap();
    reported(&mut view, "app-1", 1, now(), &|report| {
        let mut own = Environment::new("lab", Set::Normal);
        own.accesses.push(Access::ServerNetwork);
        own.accesses.sort_unstable();
        own.verify_required = true;
        report.environments = vec![
            own,
            Environment::new("production", Set::Careful),
            Environment::new("vault", Set::Strict),
        ];
        report.registries = vec!["docker.io".to_owned(), "ghcr.io".to_owned()];
        report.trouble = vec![RegistryTrouble {
            registry: "ghcr.io".to_owned(),
            trouble: Trouble::Timeout,
        }];
        report.docker = Docker::Shown;
        report.docker_environment = Some("lab".to_owned());
    });
    reported(&mut view, "web-1", 1, now(), &|report| {
        report.state = "policy_invalid".to_owned();
    });

    let on = |page: &str| -> Vec<String> {
        parts(page, "<li class=\"on\"", "</b>")
            .iter()
            .map(|level| level.rsplit('>').next().unwrap().to_owned())
            .collect()
    };
    let refused = |page: &str| -> Vec<String> {
        parts(page, "Not allowed: </span>", "<small>")
            .iter()
            .map(|rule| rule.rsplit('>').next().unwrap().trim().to_owned())
            .collect()
    };
    let lab = admin.get("/servers/app-1/policy").text();
    assert_eq!(on(&lab), ["Custom"]);
    assert_eq!(refused(&lab), ["Docker socket"]);
    for words in [
        "One approval, each with a PIN or a fingerprint",
        "From docker.io and ghcr.io",
        "ghcr.io does not answer this server.",
        "Inside /media, /mnt and /srv",
        "Shown, with the rules of lab",
        "sudo swn rules set lab normal",
        "Set on the server",
        "/servers/app-1/policy?environment=production",
    ] {
        assert!(lab.contains(words), "{words}: {lab}");
    }
    let careful = admin
        .get("/servers/app-1/policy?environment=production")
        .text();
    assert_eq!(on(&careful), ["Careful"]);
    assert_eq!(
        refused(&careful),
        ["Update", "Host network", "Docker socket"]
    );
    let strict = admin.get("/servers/app-1/policy?environment=vault").text();
    assert_eq!(on(&strict), ["Strict"]);
    // The lock is the only thing that a click can still do there.
    assert!(!refused(&strict).contains(&"Lock the server".to_owned()));
    for words in [
        "2 approvals, from different users",
        "Every app needs a memory limit.",
    ] {
        assert!(strict.contains(words), "{words}: {strict}");
    }
    // An environment that is not there is the first one, and nothing of the address is on the page.
    let other = admin
        .get("/servers/app-1/policy?environment=%3Cb%3Enone")
        .text();
    assert_eq!(on(&other), ["Custom"]);
    assert!(
        !other.contains("none&lt;") && !other.contains("&lt;b&gt;"),
        "{other}"
    );
    // Horizon shows it. Nothing on the page sends a change of it.
    assert!(!lab.contains("action=\"/servers/app-1/policy"), "{lab}");

    // Two bundles were sent to app-1, whose policy is of version 1 and of neither of them.
    for version in [1, 2] {
        let policy = format!("policy {version} <b>").into_bytes();
        let bundle = sw_store::Bundle {
            id: format!("bundle-{version}"),
            digest: sha256(&policy),
            version,
            applies_to: "app-1".to_owned(),
            policy,
            signatures: Vec::new(),
            submitter: "admin-ops".to_owned(),
            created: now(),
        };
        let to = ["app-1".to_owned()];
        world.people().add_bundle(&bundle, &to).unwrap();
    }
    let sent = admin.get("/servers/app-1/policy").text();
    for words in [
        "<em>Not in force yet</em>",
        "<em>Not in force</em>",
        "policy 2 &lt;b&gt;",
    ] {
        assert_eq!(sent.matches(words).count(), 1, "{words}: {sent}");
    }
    assert!(
        !admin
            .get("/servers/web-1/policy")
            .text()
            .contains("Signed bundles")
    );

    let broken = admin.get("/servers/web-1/policy").text();
    assert!(
        broken.contains("web-1 has a policy file that is not valid"),
        "{broken}"
    );
    let silent = admin.get("/servers/db-1/policy").text();
    assert!(silent.contains("No report yet"), "{silent}");
    assert_eq!(admin.get("/servers/none/policy").status, 404);

    // An Auditor reads the policies, and is told nothing else of the servers.
    let mut looks = std::collections::BTreeMap::new();
    let list = auditor.get("/policy").text();
    for words in [
        "Custom (lab), Careful (production), Strict (vault)",
        "Never",
    ] {
        assert!(list.contains(words), "{words}: {list}");
    }
    let one = auditor.get("/servers/app-1/policy").text();
    assert_eq!(on(&one), ["Custom"]);
    for (path, page) in [("/policy", &list), ("one policy", &one)] {
        follows_the_rules(path, page, &mut looks);
        for words in [
            "href=\"/servers\"",
            "href=\"/servers/app-1\"",
            "/servers/app-1/activity",
        ] {
            assert!(!page.contains(words), "{words}: {page}");
        }
    }

    // An app that takes no press says so, and leads to the rules of its environment.
    reported(&mut view, "app-1", 2, now(), &|report| {
        report.environments = vec![Environment::new("lab", Set::Strict)];
    });
    let page = admin.get("/apps/app-1/shop").text();
    assert!(page.contains("Actions are turned off"), "{page}");
    let to = "href=\"/servers/app-1/policy?environment=lab\"";
    assert!(page.contains(to), "{page}");
}
