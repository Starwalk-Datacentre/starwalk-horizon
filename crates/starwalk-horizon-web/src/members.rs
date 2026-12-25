//! The pages of a person who is signed in: home, people and access, renewal and the downloads of packages
//! (C7 5, 6 and 9). Only an Admin changes people. Everything that cuts someone off is recorded here first, so
//! that the door refuses them at once, and then put on the denylist by the issuer.

use std::sync::Arc;

use crate::seen::About;
use hyper::StatusCode;
use sw_docs::config::Mode;
use sw_docs::{Icall, Op};
use sw_horizon::issuer;
use sw_password::{code_digest, new_code};
use sw_store::{How, Person, Role, State};
use sw_text::Type;
use sw_ui::Html;
use zeroize::Zeroizing;

use crate::audit;
use crate::door::Client;
use crate::handover;
use crate::http::{Reply, attachment, page, redirect};
use crate::proposals;
use crate::session::Signed;
use crate::state::{App, lock};
use crate::views::audit::Decided;
use crate::views::{self, Section, errors, home, people};
use sw_horizon::form::Form;

/// How long an activation code is good (C7 6).
const CODE_LIFE: u64 = 24 * 60 * 60;
/// How far the home page looks back for a sign in with `sw` and for a change that a server carried out.
const RECENT: u32 = 200;

/// A signed in request.
pub(crate) struct Ctx<'a> {
    pub app: &'a Arc<App>,
    pub client: &'a Client,
    pub signed: &'a Signed,
}

impl Ctx<'_> {
    pub(crate) fn view(
        &self,
        status: StatusCode,
        section: Section,
        title: &str,
        crumbs: &[&str],
        body: Html,
    ) -> Reply {
        page(
            status,
            views::app_page(
                self.app,
                self.client,
                self.signed,
                section,
                title,
                crumbs,
                body,
            ),
        )
    }

    pub(crate) fn failed(&self, why: &str) -> Reply {
        (self.app.log)(why);
        page(
            StatusCode::INTERNAL_SERVER_ERROR,
            errors::internal(self.app),
        )
    }

    pub(crate) fn missing(&self) -> Reply {
        page(StatusCode::NOT_FOUND, errors::not_found(self.app))
    }

    /// Only an Admin or an Operator proposes changes and signs (C7 8).
    pub(crate) fn writer(&self) -> Result<(), Reply> {
        if matches!(self.client.role, Role::Admin | Role::Operator) {
            Ok(())
        } else {
            Err(page(
                StatusCode::FORBIDDEN,
                errors::forbidden(self.app, self.client.role),
            ))
        }
    }

    /// An Admin, an Operator or a Viewer sees apps and what is proposed for them (C7 8).
    pub(crate) fn sees_apps(&self) -> Result<(), Reply> {
        if self.client.role == Role::Auditor {
            Err(page(
                StatusCode::FORBIDDEN,
                errors::forbidden(self.app, self.client.role),
            ))
        } else {
            Ok(())
        }
    }

    /// Only an Admin adds, changes and revokes people and servers (C7 8).
    pub(crate) fn admin(&self) -> Result<(), Reply> {
        if self.client.role == Role::Admin {
            Ok(())
        } else {
            Err(page(
                StatusCode::FORBIDDEN,
                errors::forbidden(self.app, self.client.role),
            ))
        }
    }
}

pub(crate) fn home(ctx: &Ctx<'_>) -> Reply {
    // An Auditor sees neither apps nor servers (C7 8), so the audit log is their first page.
    if ctx.client.role == Role::Auditor {
        return audit::log(ctx);
    }
    let app = ctx.app;
    let waiting = match proposals::waiting(ctx) {
        Ok(waiting) => waiting,
        Err(reply) => return reply,
    };
    let sign_ins = app.people().sign_ins(RECENT);
    let signed_with_sw = match sign_ins {
        Ok(sign_ins) => sign_ins
            .iter()
            .any(|s| s.ok && s.how == How::Key && s.person == ctx.client.person),
        Err(why) => return ctx.failed(&format!("the people: {why}")),
    };
    let held = views::view(app).map(|view| view.recent_receipts(RECENT));
    let deployed = match held {
        Some(Ok(held)) => held
            .iter()
            .filter_map(Decided::of)
            .any(|d| d.about == About::Approval && d.result == "applied"),
        Some(Err(why)) => return ctx.failed(&format!("the view: {why}")),
        None => false,
    };
    let has_key = app.people().keys().map(|keys| {
        keys.iter()
            .any(|(person, _, _)| *person == ctx.client.person)
    });
    let has_key = match has_key {
        Ok(has_key) => has_key,
        Err(why) => return ctx.failed(&format!("the people: {why}")),
    };
    let nodes = views::nodes(app);
    let body = home::home(&home::Home {
        name: &ctx.client.person,
        now: app.now(),
        finished: handover::finished(app),
        single: app.config.mode == Mode::Single,
        has_key,
        nodes: &nodes,
        waiting: &waiting,
        writer: ctx.writer().is_ok(),
        signed_with_sw,
        deployed,
    });
    ctx.view(StatusCode::OK, Section::Home, "Home", &["Home"], body)
}

/// The certificate of a person as their row shows it: the newest one made for them.
fn certificate(app: &App, person: &Person) -> Result<(people::Cert, String), sw_store::Error> {
    let store = app.people();
    let serials = store.serials(&person.name)?;
    let newest = serials
        .last()
        .map(|(serial, _)| serial.clone())
        .unwrap_or_default();
    if person.state == State::Revoked {
        return Ok((people::Cert::Cut(person.changed), newest));
    }
    let Some((serial, issued)) = serials.last() else {
        return Ok((people::Cert::Days(0), newest));
    };
    // A package for a pending person, or a replacement not used yet.
    let unused = person.state == State::Pending
        || store
            .certificate(serial)?
            .is_some_and(|c| c.replaces.is_some());
    let cert = if unused {
        people::Cert::Made(*issued)
    } else {
        people::Cert::Days(views::days_left(*issued, app.now()))
    };
    Ok((cert, newest))
}

fn entry(ctx: &Ctx<'_>, person: &Person) -> Result<people::Entry, sw_store::Error> {
    let (cert, serial) = certificate(ctx.app, person)?;
    Ok(people::Entry {
        name: person.name.clone(),
        role: person.role,
        state: person.state,
        cert,
        serial,
        last: person.last_sign_in,
        you: person.name == ctx.client.person,
    })
}

pub(crate) fn list(ctx: &Ctx<'_>) -> Reply {
    let listed = ctx.app.people().list();
    let entries = listed.and_then(|list| {
        list.iter()
            .map(|p| entry(ctx, p))
            .collect::<Result<Vec<_>, _>>()
    });
    match entries {
        Ok(entries) => {
            let body = people::list(
                &entries,
                &ctx.app.config.org,
                ctx.client.role == Role::Admin,
                ctx.app.now(),
            );
            ctx.view(
                StatusCode::OK,
                Section::Keys,
                "Keys and access",
                &["Keys and access"],
                body,
            )
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

fn add_page(ctx: &Ctx<'_>, name: &str, role: Role, error: &str, status: StatusCode) -> Reply {
    let body = people::add_form(&ctx.signed.csrf(), name, role, error);
    ctx.view(
        status,
        Section::Keys,
        "Add person",
        &["Keys and access", "Add person"],
        body,
    )
}

pub(crate) fn add_form(ctx: &Ctx<'_>) -> Reply {
    match ctx.admin() {
        Ok(()) => add_page(ctx, "", Role::Viewer, "", StatusCode::OK),
        Err(reply) => reply,
    }
}

/// A package from the issuer.
struct Issued {
    serial: String,
    digest: [u8; 32],
    passphrase: Zeroizing<String>,
    package: Zeroizing<Vec<u8>>,
}

/// Why there is no package, in words for the page.
async fn issue(app: &App, name: &str) -> Result<Issued, String> {
    let call = Icall {
        name: Some(name.to_owned()),
        ..Icall::default()
    };
    let socket = app.layout.issuer_socket();
    let answer =
        tokio::task::spawn_blocking(move || issuer::call(&socket, Op::IssuePerson, &call)).await;
    let mut answer = match answer {
        Ok(Ok(answer)) => answer,
        Ok(Err(issuer::Error::Refused { code, retry })) if code == "rate" => {
            let minutes = retry.unwrap_or(3600).div_ceil(60);
            return Err(format!(
                "10 packages were made in the last hour. Try again in {minutes} minutes."
            ));
        }
        Ok(Err(why)) => {
            (app.log)(&why.to_string());
            return Err(
                "The issuer did not make a package. Root can look with swh doctor.".to_owned(),
            );
        }
        Err(why) => {
            (app.log)(&format!("the issuer: {why}"));
            return Err("The issuer did not make a package.".to_owned());
        }
    };
    let package = answer.rest.first_mut().map(std::mem::take);
    let call = &answer.call;
    match (
        &call.serial,
        call.digest,
        call.passphrase.as_ref().and_then(|p| p.expose_str()),
        package,
    ) {
        (Some(serial), Some(digest), Some(passphrase), Some(package)) => Ok(Issued {
            serial: serial.clone(),
            digest,
            passphrase: Zeroizing::new(passphrase.to_owned()),
            package: Zeroizing::new(package),
        }),
        _ => {
            (app.log)("the issuer: an answer with no package");
            Err("The issuer did not make a package.".to_owned())
        }
    }
}

/// Puts serials on the denylist. The records are gone already, so the door refuses them whether or not this
/// works, and a failure is logged.
async fn deny(app: &App, name: &str, serials: Vec<String>, reason: &'static str) {
    for serial in serials {
        let call = Icall {
            kind: Some("person".to_owned()),
            who: Some(name.to_owned()),
            serial: Some(serial),
            reason: Some(reason.to_owned()),
            ..Icall::default()
        };
        let socket = app.layout.issuer_socket();
        match tokio::task::spawn_blocking(move || {
            issuer::call(&socket, Op::Revoke, &call).map(|_| ())
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(why)) => (app.log)(&format!("the denylist: {why}")),
            Err(why) => (app.log)(&format!("the denylist: {why}")),
        }
    }
}

/// Keeps a package for one download by this session, and writes the page that shows it once.
fn package_page(
    ctx: &Ctx<'_>,
    name: &str,
    issued: Issued,
    code: Option<&str>,
    crumb: &str,
) -> Reply {
    let app = ctx.app;
    let size = issued.package.len();
    let token = lock(&app.downloads).offer(name, issued.package, ctx.signed.token, app.now());
    let Some(token) = token else {
        return ctx.failed("no random bytes");
    };
    let download = format!("/download/{token}");
    let site = app.site();
    let body = people::package(&people::Package {
        name,
        download: &download,
        passphrase: &issued.passphrase,
        code,
        size,
        site: &site,
        you: name == ctx.client.person,
    });
    ctx.view(
        StatusCode::OK,
        Section::Keys,
        "Package made",
        &["Keys and access", crumb],
        body,
    )
}

/// `POST /add-person`.
pub(crate) async fn add(ctx: &Ctx<'_>, form: &Form) -> Reply {
    if let Err(reply) = ctx.admin() {
        return reply;
    }
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let name = form.get("name").trim();
    let Some(role) = Role::of(form.get("role")) else {
        return add_page(
            ctx,
            name,
            Role::Viewer,
            "Choose a role.",
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    };
    if Type::NAME.check(name).is_err() {
        return add_page(
            ctx,
            name,
            role,
            "Use 1 to 40 lowercase letters, digits and hyphens, starting with a letter or a digit.",
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }
    let held = app.people().person(name);
    match held {
        Ok(None) => {}
        Ok(Some(_)) => {
            return add_page(
                ctx,
                name,
                role,
                "That name is taken. A person who comes back needs a new name.",
                StatusCode::CONFLICT,
            );
        }
        Err(why) => return ctx.failed(&format!("the people: {why}")),
    }
    let issued = match issue(&app, name).await {
        Ok(issued) => issued,
        Err(why) => return add_page(ctx, name, role, &why, StatusCode::SERVICE_UNAVAILABLE),
    };
    let Ok(code) = new_code() else {
        return ctx.failed("no random bytes");
    };
    let now = app.now();
    let recorded = {
        let mut store = app.people();
        store
            .add(name, role, State::Pending, now)
            .and_then(|()| store.record(&issued.serial, &issued.digest, name, None, now))
            .and_then(|()| {
                store.open_code(
                    name,
                    &code_digest(&code),
                    now.saturating_add(CODE_LIFE),
                    now,
                )
            })
    };
    if let Err(why) = recorded {
        return ctx.failed(&format!("the people: {why}"));
    }
    (app.log)(&format!(
        "person added: {name} ({}) by {}",
        role.as_str(),
        ctx.client.person
    ));
    package_page(ctx, name, issued, Some(&code), "Add person")
}

/// The person of a page of one person, or the answer that says why not.
fn managed(ctx: &Ctx<'_>, name: &str) -> Result<Person, Reply> {
    ctx.admin()?;
    let held = ctx.app.people().person(name);
    match held {
        Ok(Some(person)) if person.state != State::Revoked => Ok(person),
        Ok(_) => Err(ctx.missing()),
        Err(why) => Err(ctx.failed(&format!("the people: {why}"))),
    }
}

pub(crate) fn manage(ctx: &Ctx<'_>, name: &str) -> Reply {
    let person = match managed(ctx, name) {
        Ok(person) => person,
        Err(reply) => return reply,
    };
    match entry(ctx, &person) {
        Ok(entry) => {
            let body = people::manage(
                &entry,
                &ctx.app.config.org,
                &ctx.signed.csrf(),
                ctx.app.now(),
            );
            ctx.view(
                StatusCode::OK,
                Section::Keys,
                &person.name,
                &["Keys and access", &person.name],
                body,
            )
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

/// The serials recorded for a person.
fn serials(app: &App, name: &str) -> Result<Vec<String>, sw_store::Error> {
    Ok(app
        .people()
        .serials(name)?
        .into_iter()
        .map(|(serial, _)| serial)
        .collect())
}

/// Forgets the records of these serials, so that the door refuses their certificates from now on.
fn forget(app: &App, serials: &[String]) -> Result<(), sw_store::Error> {
    let mut store = app.people();
    serials.iter().try_for_each(|serial| store.forget(serial))
}

/// The replacements made for a person that were never used, and the newest certificate they do use.
fn unused_and_current(
    app: &App,
    name: &str,
) -> Result<(Vec<String>, Option<String>), sw_store::Error> {
    let store = app.people();
    let mut unused = Vec::new();
    let mut current = None;
    for (serial, _) in store.serials(name)? {
        if store
            .certificate(&serial)?
            .is_some_and(|c| c.replaces.is_some())
        {
            unused.push(serial);
        } else {
            current = Some(serial);
        }
    }
    Ok((unused, current))
}

/// `POST /people/{name}/package`: a new package for someone who lost it, or whose certificate is ending.
pub(crate) async fn new_package(ctx: &Ctx<'_>, name: &str, form: &Form) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let person = match managed(ctx, name) {
        Ok(person) => person,
        Err(reply) => return reply,
    };
    let lost = match form.get("reason") {
        "lost" if person.name != ctx.client.person => true,
        "ending" => false,
        _ => return ctx.missing(),
    };
    let issued = match issue(&app, &person.name).await {
        Ok(issued) => issued,
        Err(why) => return ctx.failed(&why),
    };
    let now = app.now();
    let name = person.name.as_str();
    let done = if person.state == State::Pending {
        // Never used: the earlier package is void, and a new code goes with this one.
        let old = serials(&app, name);
        match new_code().ok() {
            None => return ctx.failed("no random bytes"),
            Some(code) => old.and_then(|old| {
                forget(&app, &old)?;
                let mut store = app.people();
                store.record(&issued.serial, &issued.digest, name, None, now)?;
                store.open_code(
                    name,
                    &code_digest(&code),
                    now.saturating_add(CODE_LIFE),
                    now,
                )?;
                Ok((old, "replaced", Some(code)))
            }),
        }
    } else if lost {
        serials(&app, name).and_then(|old| {
            forget(&app, &old)?;
            app.people()
                .record(&issued.serial, &issued.digest, name, None, now)?;
            Ok((old, "lost", None))
        })
    } else {
        unused_and_current(&app, name).and_then(|(unused, current)| {
            forget(&app, &unused)?;
            app.people().record(
                &issued.serial,
                &issued.digest,
                name,
                current.as_deref(),
                now,
            )?;
            Ok((unused, "replaced", None))
        })
    };
    match done {
        Ok((old, reason, code)) => {
            deny(&app, name, old, reason).await;
            (app.log)(&format!("new package for {name} by {}", ctx.client.person));
            package_page(ctx, name, issued, code.as_ref().map(|c| c.as_str()), name)
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

/// `POST /people/{name}/reset`: a new activation code, and no password until it is used.
pub(crate) async fn reset(ctx: &Ctx<'_>, name: &str) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let person = match managed(ctx, name) {
        Ok(person) => person,
        Err(reply) => return reply,
    };
    if person.name == ctx.client.person {
        return ctx.missing();
    }
    let Ok(code) = new_code() else {
        return ctx.failed("no random bytes");
    };
    let now = app.now();
    let opened = app.people().open_code(
        &person.name,
        &code_digest(&code),
        now.saturating_add(CODE_LIFE),
        now,
    );
    match opened {
        Ok(_) => {
            (app.log)(&format!(
                "password reset for {} by {}",
                person.name, ctx.client.person
            ));
            let body = people::code_made(&person.name, &code);
            ctx.view(
                StatusCode::OK,
                Section::Keys,
                "Password reset",
                &["Keys and access", &person.name],
                body,
            )
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

/// `POST /people/{name}/revoke`.
pub(crate) async fn revoke(ctx: &Ctx<'_>, name: &str, form: &Form) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let person = match managed(ctx, name) {
        Ok(person) => person,
        Err(reply) => return reply,
    };
    if person.name == ctx.client.person || form.get("confirm") != "yes" {
        return ctx.missing();
    }
    // Revoked here first: the door refuses them from this moment.
    let done = serials(&app, &person.name).and_then(|old| {
        app.people()
            .set_state(&person.name, State::Revoked, app.now())?;
        Ok(old)
    });
    match done {
        Ok(old) => {
            deny(&app, &person.name, old, "revoked").await;
            (app.log)(&format!(
                "revoked: {} by {}",
                person.name, ctx.client.person
            ));
            redirect("/people")
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

/// `GET /download/{token}`: the package, once.
pub(crate) fn download(ctx: &Ctx<'_>, token: &str) -> Reply {
    let taken = lock(&ctx.app.downloads).take(token, ctx.signed.token, ctx.app.now());
    match taken {
        Some((name, bytes)) => attachment(&name, &bytes),
        None => ctx.missing(),
    }
}

/// `GET /renew`: the offer of a new package, to someone whose certificate ends within 60 days.
pub(crate) fn renew_offer(ctx: &Ctx<'_>) -> Reply {
    let days = views::client_days(ctx.app, ctx.client);
    if days > views::RENEW_AT {
        return redirect("/");
    }
    let body = people::renew_offer(&ctx.client.person, days, &ctx.signed.csrf());
    ctx.view(
        StatusCode::OK,
        Section::Home,
        "New access package",
        &["New access package"],
        body,
    )
}

/// `POST /renew`: a new package for yourself, which replaces this certificate at its first sign in (C7 9).
pub(crate) async fn renew(ctx: &Ctx<'_>) -> Reply {
    if views::client_days(ctx.app, ctx.client) > views::RENEW_AT {
        return redirect("/");
    }
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let name = ctx.client.person.clone();
    let issued = match issue(&app, &name).await {
        Ok(issued) => issued,
        Err(why) => return ctx.failed(&why),
    };
    let done = unused_and_current(&app, &name).and_then(|(unused, _)| {
        forget(&app, &unused)?;
        app.people().record(
            &issued.serial,
            &issued.digest,
            &name,
            Some(&ctx.client.serial),
            app.now(),
        )?;
        Ok(unused)
    });
    match done {
        Ok(unused) => {
            deny(&app, &name, unused, "replaced").await;
            (app.log)(&format!("new package for {name}, made by themselves"));
            package_page(ctx, &name, issued, None, "New access package")
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}
