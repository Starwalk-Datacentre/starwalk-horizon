//! The users: who has access, inviting, renewal, revoking and the downloads of packages (C7 5, 6 and 9). Only an Admin
//! changes users. Everything that cuts someone off is recorded here first, so that the door refuses them at once, and
//! then put on the denylist by the issuer. What was changed, and by whom, stands in the activity.

use std::sync::Arc;

use hyper::StatusCode;
use hyper::body::Bytes;
use sw_docs::{Icall, Op};
use sw_horizon::issuer;
use sw_password::{code_digest, new_code};
use sw_store::{Change, People, Person, PersonEvent, Role, State};
use sw_text::Type;
use sw_ui::Html;
use sw_ui::page::Told;
use zeroize::Zeroizing;

use crate::activity::Read;
use crate::door::Client;
use crate::http::{Reply, attachment, page, redirect};
use crate::pressed::tell;
use crate::session::Signed;
use crate::signing;
use crate::state::{App, lock};
use crate::views::scene::{Scene, Sheet};
use crate::views::{self, Section, errors, users};
use sw_horizon::form::Form;

/// How long an activation code is good (C7 6).
const CODE_LIFE: u64 = 24 * 60 * 60;
/// How many events the page of a user shows.
const MOST_SHOWN: usize = 8;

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

/// The certificates that were made for a person and never used while another works, and the one that they use, or are
/// to use, with the time it was made.
type Certificates = (Vec<String>, Option<(String, u64)>);

fn certificates(store: &People, name: &str) -> Result<Certificates, sw_store::Error> {
    let mut unused = Vec::new();
    let mut current = None;
    for (serial, issued) in store.serials(name)? {
        if store
            .certificate(&serial)?
            .is_some_and(|c| c.replaces.is_some())
        {
            unused.push(serial);
        } else {
            current = Some((serial, issued));
        }
    }
    Ok((unused, current))
}

fn user_of(store: &People, person: &Person, you: &str) -> Result<users::User, sw_store::Error> {
    let (unused, current) = certificates(store, &person.name)?;
    let (serial, issued) = current.map_or((String::new(), None), |(serial, issued)| {
        (serial, Some(issued))
    });
    Ok(users::User {
        name: person.name.clone(),
        role: person.role,
        state: person.state,
        changed: person.changed,
        issued,
        serial,
        renewed: !unused.is_empty(),
        code_until: person.code_until,
        last: person.last_sign_in,
        you: person.name == you,
        keys: signing::keys_of(store, &person.name)?,
    })
}

/// The others whose certificate ends within `days`, and for whom no new one was made, with the days that are left.
pub(crate) fn ending(ctx: &Ctx<'_>, days: u64) -> Result<Vec<(String, u64)>, Reply> {
    let read = || -> Result<Vec<(String, u64)>, sw_store::Error> {
        let store = ctx.app.people();
        let mut ending = Vec::new();
        for person in store.list()? {
            if person.state != State::Active || person.name == ctx.client.person {
                continue;
            }
            if let (unused, Some((_, issued))) = certificates(&store, &person.name)?
                && unused.is_empty()
            {
                ending.push((person.name, views::days_left(issued, ctx.app.now())));
            }
        }
        ending.retain(|(_, left)| *left <= days);
        Ok(ending)
    };
    read().map_err(|why| ctx.failed(&format!("the people: {why}")))
}

/// What stands above a page of the users: the list, for those who may open it.
fn above(ctx: &Ctx<'_>) -> Vec<(&'static str, &'static str)> {
    if ctx.client.role == Role::Admin {
        vec![("Users", "/users")]
    } else {
        Vec::new()
    }
}

/// A page of the users. One where something is typed or shown once is never loaded again by itself.
fn sheet(ctx: &Ctx<'_>, status: StatusCode, name: Option<&str>, title: &str, body: Html) -> Reply {
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let of = name.map(|name| format!("/users/{name}"));
    let mut crumbs = above(ctx);
    if let (Some(name), Some(of)) = (name, &of) {
        crumbs.push((name, of));
    }
    crumbs.push((title, ""));
    let sheet = Sheet {
        status,
        title,
        active: "users",
        crumbs: &crumbs,
        live: false,
    };
    scene.page(&sheet, &scene.needs(), body)
}

pub(crate) fn form_page(
    ctx: &Ctx<'_>,
    status: StatusCode,
    name: &str,
    title: &str,
    body: Html,
) -> Reply {
    sheet(ctx, status, Some(name), title, body)
}

/// Writes down what was changed. The change itself has happened, so a failure is logged and stops nothing.
pub(crate) fn note(app: &App, by: &str, person: &str, what: Change, detail: &str) {
    let noted = app.people().note(&PersonEvent {
        at: app.now(),
        by: Some(by.to_owned()),
        person: person.to_owned(),
        what,
        detail: detail.to_owned(),
    });
    if let Err(why) = noted {
        (app.log)(&format!("the people: {why}"));
    }
}

/// `GET /users`. Only an Admin sees who has access (Rohan, 26 Dec 2026).
pub(crate) fn list(ctx: &Ctx<'_>) -> Reply {
    if let Err(reply) = ctx.admin() {
        return reply;
    }
    let read = || -> Result<Vec<users::User>, sw_store::Error> {
        let store = ctx.app.people();
        store
            .list()?
            .iter()
            .map(|person| user_of(&store, person, &ctx.client.person))
            .collect()
    };
    let users = match read() {
        Ok(users) => users,
        Err(why) => return ctx.failed(&format!("the people: {why}")),
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    scene.page(
        &Sheet::live("Users", "users", &[("Users", "/users")]),
        &scene.needs(),
        users::list(&scene, &users),
    )
}

/// The person of a name, or the answer that there is none.
fn person(ctx: &Ctx<'_>, name: &str) -> Result<(Person, users::User), Reply> {
    let read = || -> Result<Option<(Person, users::User)>, sw_store::Error> {
        let store = ctx.app.people();
        let Some(person) = store.person(name)? else {
            return Ok(None);
        };
        let user = user_of(&store, &person, &ctx.client.person)?;
        Ok(Some((person, user)))
    };
    match read() {
        Ok(Some(found)) => Ok(found),
        Ok(None) => Err(ctx.missing()),
        Err(why) => Err(ctx.failed(&format!("the people: {why}"))),
    }
}

/// `GET /users/{name}`: your own page, or any for an Admin. Nobody else learns whether there is such a person.
pub(crate) fn show(ctx: &Ctx<'_>, name: &str) -> Reply {
    if name != ctx.client.person
        && let Err(reply) = ctx.admin()
    {
        return reply;
    }
    let (_, user) = match person(ctx, name) {
        Ok(found) => found,
        Err(reply) => return reply,
    };
    let read = match Read::of(ctx) {
        Ok(read) => read,
        Err(reply) => return reply,
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let mut events = read.events();
    events.retain(|event| event.people().contains(&user.name.as_str()));
    events.truncate(MOST_SHOWN);
    let address = format!("/users/{}", user.name);
    let mut crumbs: Vec<(&str, &str)> = above(ctx);
    crumbs.push((&user.name, &address));
    scene.page(
        &Sheet::live(&user.name, "users", &crumbs),
        &scene.needs(),
        users::one(&scene, &user, &events),
    )
}

fn invite_page(ctx: &Ctx<'_>, name: &str, role: Role, error: &str, status: StatusCode) -> Reply {
    let body = users::invite(&ctx.signed.csrf(), name, role, error);
    sheet(ctx, status, None, "Invite user", body)
}

/// `GET /invite-user`.
pub(crate) fn invite_form(ctx: &Ctx<'_>) -> Reply {
    match ctx.admin() {
        Ok(()) => invite_page(ctx, "", Role::Viewer, "", StatusCode::OK),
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
fn package_page(ctx: &Ctx<'_>, name: &str, issued: Issued, code: Option<&str>) -> Reply {
    let app = ctx.app;
    let token = lock(&app.downloads).offer(name, issued.package, ctx.signed.token, app.now());
    let Some(token) = token else {
        return ctx.failed("no random bytes");
    };
    let download = format!("/download/{token}");
    let site = app.site();
    let body = users::package(&users::Package {
        name,
        download: &download,
        passphrase: &issued.passphrase,
        code,
        site: &site,
        you: name == ctx.client.person,
    });
    sheet(ctx, StatusCode::OK, Some(name), "New access", body)
}

/// `POST /invite-user`.
pub(crate) async fn invite(ctx: &Ctx<'_>, form: &Form) -> Reply {
    if let Err(reply) = ctx.admin() {
        return reply;
    }
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let name = form.get("name").trim();
    let Some(role) = Role::of(form.get("role")) else {
        return invite_page(
            ctx,
            name,
            Role::Viewer,
            "Choose a role.",
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    };
    if Type::NAME.check(name).is_err() {
        return invite_page(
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
            return invite_page(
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
        Err(why) => return invite_page(ctx, name, role, &why, StatusCode::SERVICE_UNAVAILABLE),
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
    note(
        &app,
        &ctx.client.person,
        name,
        Change::Invited,
        role.as_str(),
    );
    (app.log)(&format!(
        "person added: {name} ({}) by {}",
        role.as_str(),
        ctx.client.person
    ));
    package_page(ctx, name, issued, Some(&code))
}

/// The person whom an Admin is about to change, or the answer that says why not.
fn managed(ctx: &Ctx<'_>, name: &str) -> Result<(Person, users::User), Reply> {
    ctx.admin()?;
    let (person, user) = person(ctx, name)?;
    if person.state == State::Revoked {
        return Err(ctx.missing());
    }
    Ok((person, user))
}

fn renew_page(ctx: &Ctx<'_>, user: &users::User, error: &str, status: StatusCode) -> Reply {
    let body = users::renew(user, &ctx.signed.csrf(), error);
    form_page(ctx, status, &user.name, "Renew access", body)
}

/// `GET /users/{name}/renew`.
pub(crate) fn renew_form(ctx: &Ctx<'_>, name: &str) -> Reply {
    match managed(ctx, name) {
        Ok((_, user)) => renew_page(ctx, &user, "", StatusCode::OK),
        Err(reply) => reply,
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

/// `POST /users/{name}/renew`: a new package for someone who lost it, or whose certificate is ending.
pub(crate) async fn new_package(ctx: &Ctx<'_>, name: &str, form: &Form) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let (person, user) = match managed(ctx, name) {
        Ok(found) => found,
        Err(reply) => return reply,
    };
    let lost = match form.get("reason") {
        "lost" if person.name != ctx.client.person => true,
        "ending" => false,
        _ => return ctx.missing(),
    };
    let issued = match issue(&app, &person.name).await {
        Ok(issued) => issued,
        Err(why) => return renew_page(ctx, &user, &why, StatusCode::SERVICE_UNAVAILABLE),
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
        let held = certificates(&app.people(), name);
        held.and_then(|(unused, current)| {
            forget(&app, &unused)?;
            app.people().record(
                &issued.serial,
                &issued.digest,
                name,
                current.as_ref().map(|(serial, _)| serial.as_str()),
                now,
            )?;
            Ok((unused, "replaced", None))
        })
    };
    match done {
        Ok((old, reason, code)) => {
            deny(&app, name, old, reason).await;
            let what = if lost {
                Change::Replaced
            } else {
                Change::Renewed
            };
            note(&app, &ctx.client.person, name, what, "");
            (app.log)(&format!("new package for {name} by {}", ctx.client.person));
            package_page(ctx, name, issued, code.as_ref().map(|c| c.as_str()))
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

/// `POST /users/{name}/reset`: a new activation code, and no password until it is used.
pub(crate) async fn reset(ctx: &Ctx<'_>, name: &str) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let (person, _) = match managed(ctx, name) {
        Ok(found) => found,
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
            note(&app, &ctx.client.person, &person.name, Change::Reset, "");
            let body = users::code_made(&person.name, &code);
            form_page(ctx, StatusCode::OK, &person.name, "New code", body)
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

/// `POST /users/{name}/revoke`.
pub(crate) async fn revoke(ctx: &Ctx<'_>, name: &str) -> Reply {
    let app = Arc::clone(ctx.app);
    let _turn = app.changing.lock().await;
    let (person, _) = match managed(ctx, name) {
        Ok(found) => found,
        Err(reply) => return reply,
    };
    if person.name == ctx.client.person {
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
            note(&app, &ctx.client.person, &person.name, Change::Revoked, "");
            tell(
                ctx,
                Told {
                    good: true,
                    words: format!("Access of {} is revoked.", person.name),
                    again: false,
                },
            );
            redirect("/users")
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}

/// `GET /download/{token}`: the package, once.
pub(crate) fn download(ctx: &Ctx<'_>, token: &str) -> Reply {
    let taken = lock(&ctx.app.downloads).take(token, ctx.signed.token, ctx.app.now());
    match taken {
        Some((name, bytes)) => attachment(
            &format!("starwalk-access-{name}.p12"),
            "application/x-pkcs12",
            Bytes::copy_from_slice(&bytes),
        ),
        None => ctx.missing(),
    }
}

/// `GET /renew`: the offer of a new package, to someone whose certificate ends within 60 days.
pub(crate) fn renew_offer(ctx: &Ctx<'_>) -> Reply {
    let days = views::client_days(ctx.app, ctx.client);
    if days > views::RENEW_AT {
        return redirect(&format!("/users/{}", ctx.client.person));
    }
    let body = users::renew_own(days, &ctx.signed.csrf());
    let name = &ctx.client.person;
    form_page(ctx, StatusCode::OK, name, "Renew access", body)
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
    let held = certificates(&app.people(), &name);
    let done = held.and_then(|(unused, _)| {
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
            note(&app, &name, &name, Change::Renewed, "");
            package_page(ctx, &name, issued, None)
        }
        Err(why) => ctx.failed(&format!("the people: {why}")),
    }
}
