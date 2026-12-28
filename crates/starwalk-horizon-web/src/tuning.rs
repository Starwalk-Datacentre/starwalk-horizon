//! The settings of an app that is there (docs/ui-plan.md section 8.3). What somebody chooses here is a draft: a list of
//! changes that Horizon keeps for this person and shows to nobody else (C8 5). It does nothing by itself. StarWalk's
//! window puts it into the approval in force, and the person's key signs the result there.
//!
//! The page compares what was typed with the approval that it was made from, so the draft holds only what is new.

use hyper::StatusCode;
use sw_docs::v2::Action;
use sw_docs::v2::approval::{Approval, Ask, Change as Act, Deploy, Power};
use sw_docs::v2::changes::{Asked, Change, Changes};
use sw_docs::v2::open::{About, For};
use sw_docs::v2::report::Updates;
use sw_form::Form;
use sw_policy::secret::looks_like_one;
use sw_store::NewChanges;
use sw_text::Scalar;
use sw_ui::page::Told;

use crate::adding::LEAST_MEMORY;
use crate::apps::known;
use crate::http::{Reply, redirect};
use crate::members::Ctx;
use crate::pressed::tell;
use crate::requests::to_window;
use crate::session::{hex, sha256};
use crate::views::adding::opens;
use crate::views::scene::{Placed, Scene, Sheet};
use crate::views::tuning as view;

/// A variable of a container, as the page shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Variable {
    pub container: String,
    pub name: String,
    /// What it is now. `None` for one that is only in the draft.
    pub now: Option<String>,
    pub value: String,
    /// It goes with the next approval.
    pub gone: bool,
    pub wrong: &'static str,
}

impl Variable {
    /// A field of a page has one line, so a value with several is shown and not typed.
    pub(crate) fn fixed(&self) -> bool {
        self.now
            .as_ref()
            .is_some_and(|now| now.contains(char::is_control))
    }
}

/// An access that a container has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Has {
    pub container: String,
    pub access: Asked,
    pub gone: bool,
}

/// The line for a new variable, one for each container.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fresh {
    pub container: String,
    pub name: String,
    pub value: String,
    pub wrong: &'static str,
}

/// Everything that the page holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Typed {
    pub variables: Vec<Variable>,
    pub fresh: Vec<Fresh>,
    pub memory: Option<u32>,
    pub updates: Updates,
    pub wait: String,
    pub wrong_wait: String,
    pub accesses: Vec<Has>,
}

const PASSWORD: &str =
    "This looks like a password. It cannot be set here, because Horizon could read it.";
const NAME: &str =
    "A name has letters, digits and . _ - and starts with a letter or an underscore.";

/// The word that a page has for an access. `None` for a device that root named itself.
pub(crate) fn asked(power: &Power) -> Option<Asked> {
    Some(match power {
        Power::AllRights => Asked::AllRights,
        Power::Containers(_) => Asked::Containers,
        Power::Docker => Asked::Docker,
        Power::Home(_) => Asked::Home,
        Power::ServerDocker => Asked::ServerDocker,
        Power::ServerNetwork => Asked::ServerNetwork,
        Power::Vpn => Asked::Vpn,
        Power::Device { name, .. } => match name.as_str() {
            "graphics" => Asked::Graphics,
            "serial" => Asked::Serial,
            "tuner" => Asked::Tuner,
            _ => return None,
        },
    })
}

impl Typed {
    /// What holds now.
    fn of(deploy: &Deploy) -> Typed {
        let mut typed = Typed {
            variables: Vec::new(),
            fresh: Vec::new(),
            memory: deploy.memory_mb,
            updates: deploy.updates,
            wait: deploy.wait_days.to_string(),
            wrong_wait: String::new(),
            accesses: Vec::new(),
        };
        for one in &deploy.containers {
            typed
                .variables
                .extend(one.settings.iter().map(|(name, value)| Variable {
                    container: one.name.clone(),
                    name: name.clone(),
                    now: Some(value.clone()),
                    value: value.clone(),
                    gone: false,
                    wrong: "",
                }));
            typed.fresh.push(Fresh {
                container: one.name.clone(),
                ..Fresh::default()
            });
            let mut has: Vec<Asked> = one.access.iter().filter_map(asked).collect();
            has.dedup();
            typed.accesses.extend(has.into_iter().map(|access| Has {
                container: one.name.clone(),
                access,
                gone: false,
            }));
        }
        typed
    }

    /// Puts a draft into it. What the app does not have any more is left out, as the window does.
    fn with(mut self, changes: &[Change]) -> Typed {
        for change in changes {
            match change {
                Change::Updates(updates) => self.updates = *updates,
                Change::WaitDays(days) => self.wait = days.to_string(),
                Change::Memory(most) => self.memory = *most,
                Change::Setting {
                    container,
                    name,
                    value,
                } => self.set(container, name, value.as_deref()),
                Change::Access {
                    container,
                    access,
                    wanted: false,
                } => {
                    for has in &mut self.accesses {
                        has.gone |= has.container == *container && has.access == *access;
                    }
                }
                _ => {}
            }
        }
        self
    }

    fn set(&mut self, container: &str, name: &str, value: Option<&str>) {
        let mut all = self.variables.iter_mut();
        let there = all.find(|one| one.container == container && one.name == name);
        match (there, value) {
            (Some(one), Some(value)) => value.clone_into(&mut one.value),
            (Some(one), None) => one.gone = true,
            (None, Some(value)) if self.fresh.iter().any(|one| one.container == container) => {
                self.variables.push(Variable {
                    container: container.to_owned(),
                    name: name.to_owned(),
                    now: None,
                    value: value.to_owned(),
                    gone: false,
                    wrong: "",
                });
            }
            (None, _) => {}
        }
    }

    /// What was typed over it. A field that did not come leaves what is there.
    fn read(mut self, form: &Form) -> Typed {
        for (rest, value) in form.starting("v ") {
            // What only the draft has came with the page too.
            if let Some((container, name)) = rest.split_once(' ')
                && Scalar::Setting.parse(name).is_ok()
            {
                self.set(container, name, Some(value));
            }
        }
        for one in &mut self.variables {
            if one.fixed() {
                one.value = one.now.clone().unwrap_or_default();
            }
            one.gone = !form
                .get(&format!("d {} {}", one.container, one.name))
                .is_empty();
        }
        // One that is not in force and is taken away again was never there.
        self.variables.retain(|one| one.now.is_some() || !one.gone);
        for one in &mut self.accesses {
            let field = format!("x {} {}", one.container, one.access.as_str());
            one.gone = !form.get(&field).is_empty();
        }
        let mut add = Vec::new();
        for one in &mut self.fresh {
            one.name = form.get(&format!("k {}", one.container)).trim().to_owned();
            form.get(&format!("n {}", one.container))
                .clone_into(&mut one.value);
            if one.name.is_empty() {
                if !one.value.is_empty() {
                    one.wrong = "Type a name for it.";
                }
            } else if Scalar::Setting.parse(&one.name).is_err() {
                one.wrong = NAME;
            } else if looks_like_one(&one.name, &one.value) {
                (one.wrong, one.value) = (PASSWORD, String::new());
            } else if self
                .variables
                .iter()
                .any(|held| held.container == one.container && held.name == one.name)
            {
                one.wrong = "It is there already. Change it above.";
            } else {
                add.push(Variable {
                    container: one.container.clone(),
                    name: std::mem::take(&mut one.name),
                    now: None,
                    value: std::mem::take(&mut one.value),
                    gone: false,
                    wrong: "",
                });
            }
        }
        self.variables.extend(add);
        for one in &mut self.variables {
            let changed = one.now.as_ref() != Some(&one.value);
            if changed && !one.gone && looks_like_one(&one.name, &one.value) {
                one.wrong = PASSWORD;
                one.value = one.now.clone().unwrap_or_default();
            }
        }
        if let Some(memory) = form.has("memory") {
            self.memory = memory.parse().ok().filter(|mb| *mb >= LEAST_MEMORY);
        }
        if let Some(updates) = Updates::from_word(form.get("updates")) {
            self.updates = updates;
        }
        if let Some(wait) = form.has("wait") {
            wait.trim().clone_into(&mut self.wait);
        }
        self
    }

    fn days(&self) -> Option<u32> {
        self.wait.parse().ok().filter(|days| *days <= 30)
    }

    fn is_wrong(&self) -> bool {
        !self.wrong_wait.is_empty()
            || self.variables.iter().any(|one| !one.wrong.is_empty())
            || self.fresh.iter().any(|one| !one.wrong.is_empty())
    }

    /// What is not as it is now.
    fn changes(&self, deploy: &Deploy) -> Vec<Change> {
        let mut all = Vec::new();
        if self.updates != deploy.updates {
            all.push(Change::Updates(self.updates));
        }
        if let Some(days) = self.days().filter(|days| *days != deploy.wait_days) {
            all.push(Change::WaitDays(days));
        }
        if self.memory != deploy.memory_mb {
            all.push(Change::Memory(self.memory));
        }
        for one in &self.variables {
            let value = (!one.gone).then(|| one.value.clone());
            if value != one.now {
                all.push(Change::Setting {
                    container: one.container.clone(),
                    name: one.name.clone(),
                    value,
                });
            }
        }
        all.extend(
            self.accesses
                .iter()
                .filter(|has| has.gone)
                .map(|has| Change::Access {
                    container: has.container.clone(),
                    access: has.access,
                    wanted: false,
                }),
        );
        all
    }
}

/// Why the page has no fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Closed {
    /// Horizon has no text of the approval that it can read. An app of 0.1.0 has none.
    NoApproval,
    /// `sw` cannot write such an app yet.
    Folders,
}

/// The approval in force, and what it says about the app.
pub(crate) struct Base {
    pub digest: [u8; 32],
    pub deploy: Deploy,
}

/// The text with this digest, when it is an approval of this app.
fn base(ctx: &Ctx<'_>, node: &str, app: &str, digest: [u8; 32]) -> Result<Option<Base>, Reply> {
    let text = ctx.app.people().approval(&digest);
    let text = text.map_err(|why| ctx.failed(&format!("the approvals: {why}")))?;
    let approval = text.and_then(|text| Approval::parse(&text).ok());
    Ok(match approval {
        Some(Approval {
            node: there,
            ask: Ask::App(of, Act::Deploy(deploy)),
            ..
        }) if there == node && of.name == app => Some(Base {
            digest,
            deploy: *deploy,
        }),
        _ => None,
    })
}

/// This person's draft for the app. One for an app that was not there yet is not about this one.
fn draft(ctx: &Ctx<'_>, node: &str, app: &str) -> Result<Option<Changes>, Reply> {
    let held = ctx
        .app
        .people()
        .changes(&ctx.client.person, node, app)
        .map_err(|why| ctx.failed(&format!("the changes: {why}")))?;
    let list = held.and_then(|held| Changes::parse(&held).ok());
    Ok(list.filter(|list| list.approval.is_some()))
}

/// The scene and the app, when this person may change it and its server is known.
fn there<'a>(ctx: &'a Ctx<'a>, node: &str, app: &str) -> Result<Scene<'a>, Reply> {
    ctx.writer()?;
    if known(ctx, node, app)? {
        return Err(ctx.missing());
    }
    Scene::of(ctx)
}

fn placed<'s>(scene: &'s Scene<'_>, node: &str, app: &str) -> Option<Placed<'s>> {
    let mut apps = scene.apps().into_iter();
    apps.find(|at| at.node.name == node && at.app.name == app)
}

/// The base for the page of today, or why there is none.
fn open(ctx: &Ctx<'_>, at: Placed<'_>) -> Result<Result<Base, Closed>, Reply> {
    let Some(digest) = at.app.approval else {
        return Ok(Err(Closed::NoApproval));
    };
    let found = base(ctx, &at.node.name, &at.app.name, digest)?;
    Ok(match found {
        None => Err(Closed::NoApproval),
        Some(base) if !view::can(&base.deploy) => Err(Closed::Folders),
        Some(base) => Ok(base),
    })
}

fn draw(scene: &Scene<'_>, at: Placed<'_>, page: &view::Page<'_>, status: StatusCode) -> Reply {
    let here = at.address();
    let crumbs = [
        ("Apps", "/apps"),
        (at.app.name.as_str(), here.as_str()),
        ("Settings", ""),
    ];
    let sheet = Sheet {
        status,
        // Something is typed here.
        live: false,
        ..Sheet::live("Settings", "apps", &crumbs)
    };
    scene.page(&sheet, &scene.needs(), view::page(scene, at, page))
}

/// `GET /apps/{node}/{app}/settings`.
pub(crate) fn show(ctx: &Ctx<'_>, node: &str, app: &str) -> Reply {
    answer(show_or(ctx, node, app))
}

fn answer(reply: Result<Reply, Reply>) -> Reply {
    reply.unwrap_or_else(|reply| reply)
}

fn show_or(ctx: &Ctx<'_>, node: &str, app: &str) -> Result<Reply, Reply> {
    let scene = there(ctx, node, app)?;
    let at = placed(&scene, node, app).ok_or_else(|| ctx.missing())?;
    let base = match open(ctx, at)? {
        Ok(base) => base,
        Err(why) => return Ok(draw(&scene, at, &view::Page::Closed(why), StatusCode::OK)),
    };
    let draft = draft(ctx, node, app)?;
    let changes = draft.as_ref().map_or(&[][..], |list| &list.changes);
    let typed = Typed::of(&base.deploy).with(changes);
    let page = view::Page::Open {
        base: &base,
        typed: &typed,
        kept: draft.is_some(),
        moved: draft
            .as_ref()
            .is_some_and(|list| list.approval != Some(base.digest)),
        wrong: false,
    };
    Ok(draw(&scene, at, &page, StatusCode::OK))
}

/// `POST` to the same address: keeps a draft, throws it away, or goes on with it to StarWalk's window.
pub(crate) fn choose(ctx: &Ctx<'_>, node: &str, app: &str, form: &Form) -> Reply {
    answer(choose_or(ctx, node, app, form))
}

fn choose_or(ctx: &Ctx<'_>, node: &str, app: &str, form: &Form) -> Result<Reply, Reply> {
    let scene = there(ctx, node, app)?;
    let at = placed(&scene, node, app).ok_or_else(|| ctx.missing())?;
    let page = format!("{}/settings", at.address());
    let said = |good, words: &str| {
        let words = words.to_owned();
        tell(
            ctx,
            Told {
                good,
                words,
                again: false,
            },
        );
        redirect(&page)
    };
    let person = &ctx.client.person;
    let failed = |why: &dyn std::fmt::Display| ctx.failed(&format!("the changes: {why}"));
    if form.get("do") == "discard" {
        let dropped = ctx.app.people().drop_changes(person, node, app);
        dropped.map_err(|why| failed(&why))?;
        return Ok(said(true, "Your changes are discarded"));
    }
    let now = match open(ctx, at)? {
        Ok(base) => base,
        Err(why) => return Ok(draw(&scene, at, &view::Page::Closed(why), StatusCode::OK)),
    };
    // What was typed belongs to the approval that the page was made from. When another one is in force by now, the
    // draft says so, and the window tells the person.
    let from = form.get("approval");
    let base = if from == hex(&now.digest) {
        now
    } else {
        let older = Scalar::Digest.parse(&format!("sha256:{from}")).ok();
        let older = older.as_ref().and_then(sw_text::Value::as_digest);
        let older = match older {
            Some(digest) => base(ctx, node, app, *digest)?,
            None => None,
        };
        match older.filter(|base| view::can(&base.deploy)) {
            Some(base) => base,
            None => {
                return Ok(said(
                    false,
                    "The app was changed while this page was open. Your changes were not saved",
                ));
            }
        }
    };
    let mut typed = Typed::of(&base.deploy).read(form);
    let least = at.rule().map_or(0, |rule| rule.wait_days_min);
    if typed.days().is_none_or(|days| days < least) {
        typed.wrong_wait = format!("A number of days from {least} to 30.");
    }
    if typed.is_wrong() {
        let page = view::Page::Open {
            base: &base,
            typed: &typed,
            kept: draft(ctx, node, app)?.is_some(),
            moved: false,
            wrong: true,
        };
        return Ok(draw(&scene, at, &page, StatusCode::UNPROCESSABLE_ENTITY));
    }
    let changes = typed.changes(&base.deploy);
    if changes.is_empty() {
        let dropped = ctx.app.people().drop_changes(person, node, app);
        dropped.map_err(|why| failed(&why))?;
        return Ok(said(false, "Nothing is changed yet"));
    }
    let list = Changes {
        node: node.to_owned(),
        app: app.to_owned(),
        approval: Some(base.digest),
        by: person.clone(),
        time: ctx.app.now(),
        changes,
    };
    let Ok(list) = list.to_bytes() else {
        return Ok(said(
            false,
            "These are too many changes at once. Your changes were not saved",
        ));
    };
    let new = NewChanges {
        person,
        node,
        app,
        list: &list,
        digest: &sha256(&list),
    };
    let kept = ctx.app.people().put_changes(&new, ctx.app.now());
    if !kept.map_err(|why| failed(&why))? {
        return Ok(said(
            false,
            "You have unfinished changes of 100 other apps. Finish or discard some first",
        ));
    }
    if form.get("do") != "continue" {
        return Ok(said(
            true,
            "Draft saved. Nothing changes until you approve it",
        ));
    }
    let about = About::Change {
        node: node.to_owned(),
        app: app.to_owned(),
    };
    Ok(to_window(ctx, about, |scene, address| {
        opens(
            scene,
            &format!("Change {app} on {node}"),
            node,
            &page,
            address,
        )
    }))
}

/// `POST /apps/{node}/{app}/remove`: goes on to StarWalk's window, which asks whether the data goes too. Nothing is removed
/// before the person's key signed it there.
pub(crate) fn remove(ctx: &Ctx<'_>, node: &str, app: &str) -> Reply {
    answer(remove_or(ctx, node, app))
}

fn remove_or(ctx: &Ctx<'_>, node: &str, app: &str) -> Result<Reply, Reply> {
    let page = {
        let scene = there(ctx, node, app)?;
        let at = placed(&scene, node, app).ok_or_else(|| ctx.missing())?;
        format!("{}/settings", at.address())
    };
    let about = About::Ask {
        action: Action::Remove,
        node: node.to_owned(),
        what: For::App(app.to_owned()),
    };
    Ok(to_window(ctx, about, |scene, address| {
        let what = format!("Remove {app} from {node}");
        opens(scene, &what, node, &page, address)
    }))
}
