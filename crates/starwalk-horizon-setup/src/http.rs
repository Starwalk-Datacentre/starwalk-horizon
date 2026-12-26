//! The wizard over plain HTTP on the loopback (C9 8), reached through the SSH tunnel or on the machine's own
//! screen. The code opens one session, and every later page is under its token. A browser must name the
//! loopback in `Host`, so that a page elsewhere cannot reach the wizard through a name that resolves here.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use sw_docs::config::Mode;
use sw_docs::{Config, Icall, Op, Person};
use sw_horizon::form::Form;
use sw_horizon::{Layout, issuer};
use sw_text::{KeyKind, PublicKey, Type};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::host::Probes;
use crate::views::{self, Apps, Checks, Frame, LoginErrors, Reach, Units};
use crate::wizard::{CodeAnswer, Made, OFFERED_FOR, Wizard};
use crate::{Outcome, handover};

pub(crate) type Reply = Response<Full<Bytes>>;

/// The most one form holds.
const MOST_BODY: usize = 16 * 1024;
/// Ports below this need rights that Horizon's programs do not take.
const FIRST_PORT: u16 = 1024;
const SETUP_PORT: u16 = 7443;

pub(crate) struct Setup {
    pub layout: Layout,
    pub probes: Arc<dyn Probes>,
    pub wizard: Mutex<Wizard>,
    pub log: fn(&str),
    /// One package is made at a time.
    pub making: tokio::sync::Mutex<()>,
    /// Set when the program is done, and how.
    pub over: watch::Sender<Option<Outcome>>,
    pub body_wait: Duration,
}

impl Setup {
    fn wizard(&self) -> MutexGuard<'_, Wizard> {
        self.wizard.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn over(&self, outcome: Outcome) {
        // The receiver is gone only when the server is stopping anyway.
        let _ = self.over.send(Some(outcome));
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Reply {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in sw_ui::SECURITY_HEADERS {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn page(status: StatusCode, html: sw_ui::Html) -> Reply {
    respond(
        status,
        "text/html; charset=utf-8",
        Bytes::from(html.into_string()),
    )
}

fn words(status: StatusCode, text: &'static str) -> Reply {
    respond(
        status,
        "text/plain; charset=utf-8",
        Bytes::from_static(text.as_bytes()),
    )
}

fn redirect(to: &str) -> Reply {
    let mut response = words(StatusCode::SEE_OTHER, "");
    if let Ok(to) = HeaderValue::from_str(to) {
        response.headers_mut().insert(header::LOCATION, to);
    }
    response
}

/// The last answer of a connection.
fn last(mut response: Reply) -> Reply {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn asset(name: &str) -> Reply {
    match sw_ui::asset(name) {
        Some(asset) => {
            let mut response = respond(
                StatusCode::OK,
                asset.content_type,
                Bytes::from_static(asset.bytes),
            );
            // The browser keeps them, so the last page has them when this program has ended.
            if asset.forever {
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, max-age=31536000, immutable"),
                );
            }
            response
        }
        None => words(StatusCode::NOT_FOUND, "not found\n"),
    }
}

/// Whether the browser names the loopback, whatever the port of its tunnel.
fn local(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
}

async fn read_form(setup: &Setup, headers: &HeaderMap, body: Incoming) -> Result<Form, Reply> {
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or_else(|| words(StatusCode::LENGTH_REQUIRED, "length required\n"))?;
    if length > MOST_BODY {
        return Err(words(StatusCode::PAYLOAD_TOO_LARGE, "too large\n"));
    }
    let form_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim() == "application/x-www-form-urlencoded")
        });
    if !form_type {
        return Err(words(StatusCode::UNSUPPORTED_MEDIA_TYPE, "not a form\n"));
    }
    let collected = tokio::time::timeout(setup.body_wait, Limited::new(body, MOST_BODY).collect())
        .await
        .map_err(|_| words(StatusCode::REQUEST_TIMEOUT, "too slow\n"))?
        .map_err(|_| words(StatusCode::BAD_REQUEST, "bad request\n"))?;
    Form::parse(&collected.to_bytes())
        .ok_or_else(|| words(StatusCode::BAD_REQUEST, "bad request\n"))
}

pub(crate) async fn handle(setup: Arc<Setup>, request: Request<Incoming>) -> Reply {
    let (head, body) = request.into_parts();
    if head.headers.contains_key(header::TRANSFER_ENCODING) {
        return words(StatusCode::BAD_REQUEST, "bad request\n");
    }
    if !local(&head.headers) {
        return words(
            StatusCode::MISDIRECTED_REQUEST,
            "open setup at localhost, through your SSH tunnel\n",
        );
    }
    let form = match head.method {
        Method::GET | Method::HEAD => None,
        Method::POST => match read_form(&setup, &head.headers, body).await {
            Ok(form) => Some(form),
            Err(reply) => return reply,
        },
        _ => return words(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n"),
    };
    let path = head.uri.path();
    let parts: Vec<&str> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
    match (parts.as_slice(), &form) {
        (["assets", name], None) => asset(name),
        ([""], None) => redirect("/setup"),
        (["setup"], None) => enter(&setup, head.uri.query()),
        (["setup", token, rest @ ..], _) => {
            if !setup.wizard().holds(token) {
                return page(
                    StatusCode::NOT_FOUND,
                    views::stop(
                        "This page is not here",
                        "The link of a setup that has ended or started again does not work. Use the newest link the installer printed.",
                        None,
                    ),
                );
            }
            let frame = Frame {
                base: format!("/setup/{token}"),
            };
            match (rest, form) {
                ([] | [""], None) => redirect(&format!("{}/1", frame.base)),
                (["package"], None) if head.method == Method::GET => download(&setup, &frame),
                (["back"], None) => going_back(&setup, &frame),
                ([step], None) => match step.parse::<usize>() {
                    Ok(step @ 1..=6) => show(&setup, &frame, step),
                    _ => words(StatusCode::NOT_FOUND, "not found\n"),
                },
                (["1"], Some(form)) => organization(&setup, &frame, &form),
                (["2"], Some(form)) => login(&setup, &frame, &form).await,
                (["3"], Some(form)) => reach(&setup, &frame, &form),
                (["4"], Some(form)) => apps(&setup, &frame, &form).await,
                (["6"], Some(_)) => finish(&setup, &frame),
                _ => words(StatusCode::NOT_FOUND, "not found\n"),
            }
        }
        _ => words(StatusCode::NOT_FOUND, "not found\n"),
    }
}

/// `GET /setup?code=`.
fn enter(setup: &Setup, query: Option<&str>) -> Reply {
    let given = query.and_then(|q| Form::parse(q.as_bytes()));
    let code = given.as_ref().map(|f| f.get("code")).unwrap_or_default();
    if code.is_empty() {
        return page(StatusCode::OK, views::enter_code(""));
    }
    let answer = setup.wizard().enter(code);
    match answer {
        CodeAnswer::Opened(token) => redirect(&format!("/setup/{token}/1")),
        CodeAnswer::Wrong(left) => {
            (setup.log)("setup: a wrong code");
            let error = format!(
                "Not accepted. {left} tries left. After 5 wrong codes the setup program stops, and you run the installer again."
            );
            page(StatusCode::FORBIDDEN, views::enter_code(&error))
        }
        CodeAnswer::Used => page(
            StatusCode::FORBIDDEN,
            views::stop(
                "This link was used already",
                "The first browser that opened it goes on with setup. If that was not you, or you closed its page, start setup again for a new link:",
                Some("sudo swh setup"),
            ),
        ),
        CodeAnswer::Stopped => {
            (setup.log)("setup: stopped after 5 wrong codes");
            setup.over(Outcome::Refused);
            last(page(
                StatusCode::FORBIDDEN,
                views::stop(
                    "Setup stopped",
                    "Five wrong codes were given. Start setup again for a new link:",
                    Some("sudo swh setup"),
                ),
            ))
        }
    }
}

fn to_step(frame: &Frame, step: usize) -> Reply {
    redirect(&format!("{}/{step}", frame.base))
}

fn units(setup: &Setup) -> Units {
    let probes = &setup.probes;
    [
        (
            "starwalk-horizon-web",
            probes.active("starwalk-horizon-web.service"),
        ),
        (
            "starwalk-horizon-agent",
            probes.active("starwalk-horizon-agent.service"),
        ),
        (
            "starwalk-horizon-parse",
            probes.active("starwalk-horizon-parse.path"),
        ),
    ]
}

/// Whether Horizon is up on what was written last.
fn live(setup: &Setup) -> bool {
    !handover::pending(&setup.layout)
        && setup.probes.active("starwalk-horizon-web.service")
        && setup.probes.active("starwalk-horizon-agent.service")
}

/// The address people use, once it has been chosen.
fn site(wizard: &Wizard) -> String {
    format!(
        "{}:{}",
        wizard.answers.address.as_deref().unwrap_or_default(),
        wizard.answers.people_port
    )
}

fn show(setup: &Setup, frame: &Frame, step: usize) -> Reply {
    // Going live is watched from step 5 whatever has changed since.
    if step == 5 && handover::pending(&setup.layout) {
        return page(StatusCode::OK, views::going_live(&units(setup)));
    }
    if !setup.wizard().reachable(step) {
        let furthest = setup.wizard().furthest();
        return to_step(frame, furthest);
    }
    match step {
        1 => {
            let org = setup.wizard().answers.org.clone().unwrap_or_default();
            page(StatusCode::OK, views::organization(frame, &org, ""))
        }
        2 => {
            let (name, held) = {
                let w = setup.wizard();
                (
                    w.answers.name.clone().unwrap_or_default(),
                    w.answers.hash.is_some(),
                )
            };
            page(
                StatusCode::OK,
                views::login(frame, &name, held, &LoginErrors::default()),
            )
        }
        3 => {
            let mut reach = {
                let w = setup.wizard();
                Reach {
                    address: w.answers.address.clone().unwrap_or_default(),
                    people_port: w.answers.people_port.to_string(),
                    agent_port: w.answers.agent_port.to_string(),
                    ..Reach::default()
                }
            };
            // Only the errors: nothing was chosen yet.
            let _ = ports(setup, &mut reach);
            reach_page(setup, frame, reach, StatusCode::OK)
        }
        4 => {
            let apps = apps_of(setup);
            page(StatusCode::OK, views::apps(frame, &apps))
        }
        5 => made_page(setup, frame),
        _ => {
            let (name, serial, site) = {
                let w = setup.wizard();
                let serial = w
                    .made
                    .as_ref()
                    .map(|m| m.serial.clone())
                    .unwrap_or_default();
                (w.answers.name.clone().unwrap_or_default(), serial, site(&w))
            };
            match handover::signed_in(&setup.layout) {
                Some(at) => page(
                    StatusCode::OK,
                    views::signed_in(frame, &name, &clock(at), &serial),
                ),
                None => page(
                    StatusCode::OK,
                    views::test_it(frame, &site, &name, &clock(now())),
                ),
            }
        }
    }
}

/// `HH:MM:SS`, in UTC.
fn clock(time: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        time / 3600 % 24,
        time / 60 % 60,
        time % 60
    )
}

/// Step 5 once going live is over: the package, once.
fn made_page(setup: &Setup, frame: &Frame) -> Reply {
    let found = units(setup);
    if !(found[0].1 && found[1].1) {
        return page(StatusCode::OK, views::did_not_start(frame, &found));
    }
    let shown = {
        let mut w = setup.wizard();
        let name = w.answers.name.clone().unwrap_or_default();
        let org = w.answers.org.clone().unwrap_or_default();
        w.made.as_mut().and_then(|made| {
            made.passphrase
                .take()
                .map(|passphrase| (name, org, made.serial.clone(), passphrase))
        })
    };
    match shown {
        Some((name, org, serial, passphrase)) => page(
            StatusCode::OK,
            views::package(
                frame,
                &views::Package {
                    name: &name,
                    org: &org,
                    serial: &serial,
                    passphrase: &passphrase,
                },
            ),
        ),
        None => page(StatusCode::OK, views::offered_once(frame)),
    }
}

/// `GET /setup/{token}/package`: the file, once, within 15 minutes (C7 5).
fn download(setup: &Setup, frame: &Frame) -> Reply {
    let taken = {
        let mut w = setup.wizard();
        let name = w.answers.name.clone().unwrap_or_default();
        w.made.as_mut().and_then(|made| {
            let fresh = now() < made.at.saturating_add(OFFERED_FOR);
            made.package.take().filter(|_| fresh).map(|p| (name, p))
        })
    };
    let Some((name, bytes)) = taken else {
        return page(StatusCode::NOT_FOUND, views::offered_once(frame));
    };
    let mut response = respond(
        StatusCode::OK,
        "application/x-pkcs12",
        Bytes::copy_from_slice(&bytes),
    );
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"starwalk-access-{name}.p12\""
    )) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

fn going_back(setup: &Setup, frame: &Frame) -> Reply {
    let made = setup.wizard().made.is_some();
    if made {
        page(StatusCode::OK, views::going_back(frame))
    } else {
        let furthest = setup.wizard().furthest();
        to_step(frame, furthest)
    }
}

fn organization(setup: &Setup, frame: &Frame, form: &Form) -> Reply {
    let org = form.get("org").trim();
    if Type::TEXT.check(org).is_err() {
        let error = "Use 1 to 200 characters of ASCII: letters, digits, spaces and punctuation.";
        return page(
            StatusCode::UNPROCESSABLE_ENTITY,
            views::organization(frame, org, error),
        );
    }
    let mut w = setup.wizard();
    if w.answers.org.as_deref() != Some(org) {
        w.answers.org = Some(org.to_owned());
        w.made = None;
    }
    to_step(frame, 2)
}

async fn login(setup: &Setup, frame: &Frame, form: &Form) -> Reply {
    if !setup.wizard().reachable(2) {
        return to_step(frame, 1);
    }
    let name = form.get("name").trim().to_owned();
    let password = Zeroizing::new(form.get("password").to_owned());
    let confirm = Zeroizing::new(form.get("confirm").to_owned());
    let (held, same_name) = {
        let w = setup.wizard();
        (
            w.answers.hash.is_some(),
            w.answers.name.as_deref() == Some(name.as_str()),
        )
    };
    let keep = held && password.is_empty() && confirm.is_empty();
    let mut errors = LoginErrors::default();
    if Type::NAME.check(&name).is_err() {
        "Use 1 to 40 lowercase letters, digits and hyphens, starting with a letter or a digit."
            .clone_into(&mut errors.name);
    } else if keep && !same_name {
        "Enter a password for the new username.".clone_into(&mut errors.name);
    }
    if !keep {
        errors.broken = sw_password::broken(&password, &name);
        errors.mismatch = *password != *confirm;
    }
    if !errors.name.is_empty() || !errors.broken.is_empty() || errors.mismatch {
        return page(
            StatusCode::UNPROCESSABLE_ENTITY,
            views::login(frame, &name, held, &errors),
        );
    }
    if keep {
        return to_step(frame, 3);
    }
    let hashed = tokio::task::spawn_blocking(move || sw_password::hash(&password)).await;
    let Ok(Ok(hash)) = hashed else {
        (setup.log)("setup: the password could not be hashed");
        return words(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the password could not be hashed\n",
        );
    };
    let mut w = setup.wizard();
    w.answers.name = Some(name);
    w.answers.hash = Some(Zeroizing::new(hash));
    w.made = None;
    to_step(frame, 3)
}

fn checks(setup: &Setup) -> Checks {
    Checks {
        clock: setup.probes.clock_synced(),
        free: setup.probes.free_bytes(&setup.layout.state),
        lacks: setup.probes.node_lacks(),
        firewall: setup.probes.firewall(),
    }
}

fn reach_page(setup: &Setup, frame: &Frame, mut reach: Reach, status: StatusCode) -> Reply {
    if reach.address.is_empty() {
        reach.address = setup.probes.address().unwrap_or_default();
    }
    page(status, views::address(frame, &reach, &checks(setup)))
}

/// Whether Horizon itself holds a port, from an earlier step 5.
fn ours(setup: &Setup, port: u16) -> bool {
    let config = sw_files::read(&setup.layout.config, 2048)
        .ok()
        .flatten()
        .and_then(|bytes| Config::parse(&bytes).ok());
    let Some(config) = config else {
        return false;
    };
    (config.people_port == port && setup.probes.active("starwalk-horizon-web.service"))
        || (config.agent_port == port && setup.probes.active("starwalk-horizon-agent.service"))
}

fn port(setup: &Setup, text: &str) -> Result<u16, &'static str> {
    let port: u16 = text
        .parse()
        .map_err(|_| "Use a number from 1024 to 65535.")?;
    if port < FIRST_PORT {
        return Err("Ports below 1024 need rights that Horizon does not take. Use 1024 or higher.");
    }
    if port == SETUP_PORT {
        return Err("Setup itself uses 7443. Choose another port.");
    }
    if !setup.probes.port_free(port) && !ours(setup, port) {
        return Err("Another program uses this port. Choose another, or stop that program.");
    }
    Ok(port)
}

/// The two ports if both can be used. What is wrong with one is written beside it.
fn ports(setup: &Setup, reach: &mut Reach) -> Option<(u16, u16)> {
    let people = port(setup, &reach.people_port);
    let mut agent = port(setup, &reach.agent_port);
    if people.is_ok() && people == agent {
        agent = Err("Choose a port other than the one for users.");
    }
    if let Err(error) = people {
        error.clone_into(&mut reach.people_error);
    }
    if let Err(error) = agent {
        error.clone_into(&mut reach.agent_error);
    }
    people.ok().zip(agent.ok())
}

/// Why an address cannot be used, or `None`.
fn address_error(address: &str) -> Option<&'static str> {
    if Type::HOST.check(address).is_err() {
        return Some("Use a domain name or an IPv4 address.");
    }
    let loopback = address == "localhost"
        || address.ends_with(".localhost")
        || address
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    loopback.then_some("Other machines cannot reach this address.")
}

fn reach(setup: &Setup, frame: &Frame, form: &Form) -> Reply {
    if !setup.wizard().reachable(3) {
        let furthest = setup.wizard().furthest();
        return to_step(frame, furthest);
    }
    let mut reach = Reach {
        address: form.get("address").trim().to_ascii_lowercase(),
        people_port: form.get("people_port").trim().to_owned(),
        agent_port: form.get("agent_port").trim().to_owned(),
        ..Reach::default()
    };
    if let Some(error) = address_error(&reach.address) {
        error.clone_into(&mut reach.address_error);
    }
    let found_ports = ports(setup, &mut reach);
    if form.get("do") == "check" {
        return reach_page(setup, frame, reach, StatusCode::OK);
    }
    let found = checks(setup);
    let Some((people, agent)) = found_ports else {
        return page(
            StatusCode::UNPROCESSABLE_ENTITY,
            views::address(frame, &reach, &found),
        );
    };
    if !reach.address_error.is_empty() || !views::passes(&found) {
        return page(
            StatusCode::UNPROCESSABLE_ENTITY,
            views::address(frame, &reach, &found),
        );
    }
    let mut w = setup.wizard();
    let a = &w.answers;
    let changed = a.address.as_deref() != Some(reach.address.as_str())
        || a.people_port != people
        || a.agent_port != agent;
    if changed {
        w.answers.address = Some(reach.address);
        w.answers.people_port = people;
        w.answers.agent_port = agent;
        w.made = None;
    }
    to_step(frame, 4)
}

fn apps_of(setup: &Setup) -> Apps {
    let lacks = setup.probes.node_lacks();
    let w = setup.wizard();
    let a = &w.answers;
    let mode = a.mode.unwrap_or(if lacks.is_empty() {
        Mode::Single
    } else {
        Mode::Separate
    });
    Apps {
        mode,
        node: a.node.clone(),
        key: a.key.as_ref().map(ToString::to_string).unwrap_or_default(),
        node_error: String::new(),
        key_error: String::new(),
        lacks,
        install_command: setup.probes.install_command(),
        failed: String::new(),
    }
}

/// The signing key of a pasted line, which only a security key can be.
fn security_key(line: &str) -> Result<Option<PublicKey>, &'static str> {
    if line.is_empty() {
        return Ok(None);
    }
    let mut words = line.split_ascii_whitespace();
    let parsed = match (words.next(), words.next()) {
        (Some(kind), Some(blob)) => PublicKey::parse(&format!("{kind} {blob}")).ok(),
        _ => None,
    };
    match parsed {
        Some(key) if key.kind() == KeyKind::Hardware => Ok(Some(key)),
        Some(_) => Err(
            "This is a software key. Setup takes only a security key, which starts with sk-ssh-ed25519@openssh.com.",
        ),
        None => Err(
            "That is not a public key line. Paste the line from the .pub file of your security key.",
        ),
    }
}

async fn apps(setup: &Setup, frame: &Frame, form: &Form) -> Reply {
    if !setup.wizard().reachable(4) {
        let furthest = setup.wizard().furthest();
        return to_step(frame, furthest);
    }
    let mut apps = apps_of(setup);
    apps.mode = match form.get("mode") {
        "single" if apps.lacks.is_empty() => Mode::Single,
        _ => Mode::Separate,
    };
    let mut key = None;
    if apps.mode == Mode::Single {
        form.get("node").trim().clone_into(&mut apps.node);
        form.get("key").trim().clone_into(&mut apps.key);
        if Type::NAME.check(&apps.node).is_err() {
            "Use 1 to 40 lowercase letters, digits and hyphens.".clone_into(&mut apps.node_error);
        }
        match security_key(&apps.key) {
            Ok(found) => key = found,
            Err(why) => why.clone_into(&mut apps.key_error),
        }
        if !apps.node_error.is_empty() || !apps.key_error.is_empty() {
            return page(StatusCode::UNPROCESSABLE_ENTITY, views::apps(frame, &apps));
        }
    }
    let _turn = setup.making.lock().await;
    {
        let mut w = setup.wizard();
        let a = &w.answers;
        let changed = a.mode != Some(apps.mode)
            || (apps.mode == Mode::Single && (a.node != apps.node || a.key != key));
        if changed {
            w.answers.mode = Some(apps.mode);
            if apps.mode == Mode::Single {
                apps.node.clone_into(&mut w.answers.node);
                w.answers.key = key;
            }
            w.made = None;
        }
        if w.made.is_some() {
            return to_step(frame, 5);
        }
    }
    if handover::pending(&setup.layout) {
        "Horizon is still going live with the last answers. Try again in a moment."
            .clone_into(&mut apps.failed);
        return page(StatusCode::CONFLICT, views::apps(frame, &apps));
    }
    match make(setup).await {
        Ok(made) => {
            (setup.log)("setup: the package is made, going live");
            setup.wizard().made = Some(made);
            to_step(frame, 5)
        }
        Err(why) => {
            (setup.log)(&format!("setup: {why}"));
            apps.failed = why;
            page(StatusCode::SERVICE_UNAVAILABLE, views::apps(frame, &apps))
        }
    }
}

/// Asks the issuer on the setup socket, away from the thread that answers requests.
async fn ask(setup: &Setup, op: Op, call: Icall) -> Result<issuer::Answer, String> {
    let socket = setup.layout.issuer_setup_socket();
    match tokio::task::spawn_blocking(move || issuer::call(&socket, op, &call)).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(why)) => Err(why.to_string()),
        Err(why) => Err(why.to_string()),
    }
}

/// Step 5: both CAs and the listeners, the first person's package, and the hand over to Horizon.
async fn make(setup: &Setup) -> Result<Made, String> {
    let (config, name, hash, key) = {
        let w = setup.wizard();
        let a = &w.answers;
        let (Some(org), Some(name), Some(hash), Some(address), Some(mode)) = (
            a.org.clone(),
            a.name.clone(),
            a.hash.clone(),
            a.address.clone(),
            a.mode,
        ) else {
            return Err("some steps are not done".to_owned());
        };
        let config = Config {
            org,
            address,
            people_port: a.people_port,
            agent_port: a.agent_port,
            mode,
            node: (mode == Mode::Single).then(|| a.node.clone()),
            software_keys: false,
            created: now(),
        };
        let key = (mode == Mode::Single).then(|| a.key.clone()).flatten();
        (config, name, hash, key)
    };
    let init = Icall {
        org: Some(config.org.clone()),
        address: Some(config.address.clone()),
        ..Icall::default()
    };
    ask(setup, Op::Init, init).await?;
    let person = Icall {
        name: Some(name.clone()),
        ..Icall::default()
    };
    let mut answer = ask(setup, Op::IssuePerson, person).await?;
    let package = answer.rest.first_mut().map(std::mem::take);
    let call = &answer.call;
    let (Some(serial), Some(digest), Some(passphrase), Some(package)) = (
        call.serial.clone(),
        call.digest,
        call.passphrase
            .as_ref()
            .and_then(|p| p.expose_str())
            .map(|p| Zeroizing::new(p.to_owned())),
        package,
    ) else {
        return Err("the issuer sent no package".to_owned());
    };
    let first = Person {
        name,
        role: "admin".to_owned(),
        hash: hash.to_string(),
        serial: serial.clone(),
        digest,
        key_1: key,
        created: now(),
    };
    handover::go_live(&setup.layout, &config, &first)
        .map_err(|why| format!("the hand over: {why}"))?;
    Ok(Made {
        serial,
        package: Some(Zeroizing::new(package)),
        passphrase: Some(passphrase),
        at: now(),
    })
}

/// `POST /setup/{token}/6`: setup is over, and Horizon takes it from here.
fn finish(setup: &Setup, frame: &Frame) -> Reply {
    if !setup.wizard().reachable(6) || !live(setup) {
        return to_step(frame, 5);
    }
    let path = setup.layout.setup().join("finish");
    if let Err(why) = sw_horizon::files::replace(&path, b"", 0o600) {
        (setup.log)(&format!("setup: {why}"));
        return words(
            StatusCode::INTERNAL_SERVER_ERROR,
            "setup could not finish: see the journal\n",
        );
    }
    let (name, site) = {
        let w = setup.wizard();
        (w.answers.name.clone().unwrap_or_default(), site(&w))
    };
    (setup.log)("setup: finished");
    setup.over(Outcome::Finished);
    last(page(StatusCode::OK, views::finished(&site, &name)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use hyper::header::{self, HeaderMap, HeaderValue};

    use super::{address_error, local, security_key};

    #[test]
    fn only_the_loopback_is_named() {
        for (host, ok) in [
            ("localhost:7443", true),
            ("127.0.0.1:7443", true),
            ("localhost:8000", true),
            ("[::1]:7443", true),
            ("localhost", true),
            ("evil.example.com:7443", false),
            ("10.0.0.5:7443", false),
            ("localhost.evil.example.com", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static(host));
            assert_eq!(local(&headers), ok, "{host}");
        }
        assert!(!local(&HeaderMap::new()));
    }

    #[test]
    fn an_address_others_can_reach_and_a_security_key() {
        assert_eq!(address_error("10.0.0.5"), None);
        assert_eq!(address_error("horizon.example.com"), None);
        for bad in ["127.0.0.1", "0.0.0.0", "localhost", "a b", "::1", "HORIZON"] {
            assert!(address_error(bad).is_some(), "{bad}");
        }
        assert_eq!(security_key(""), Ok(None));
        assert!(
            security_key(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/Q x"
            )
            .is_err()
        );
        assert!(security_key("nonsense").is_err());
    }
}
