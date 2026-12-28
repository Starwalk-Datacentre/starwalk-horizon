//! An approval as `sw` writes it, from what a person chose and what the server's own report says (C2 3, C8 5). Nothing
//! here asks anybody and nothing is signed here. The person sees the result in full before the key signs it.
//!
//! What the server would refuse, and what it cannot do yet, is said here in words, before anybody touches a key.

use std::collections::BTreeMap;

use sw_docs::v2::approval::{
    Approval, Ask, Change as Act, Container, Deploy, Health, MAX_LIFE, OfApp, Power, Rights,
};
use sw_docs::v2::changes::{Asked, Change, Changes};
use sw_docs::v2::facts::Image;
use sw_docs::v2::policy::{Access, Click, Environment, Rights as Rule};
use sw_docs::v2::report::{App, Report, Updates};
use sw_policy::says::Sentence;
use sw_policy::secret::looks_like_one;
use sw_text::{InnerPort, Scalar, Source, Type};

use crate::Fail;

const DAY: u64 = 86_400;
/// How long a new version waits when nobody says otherwise (C2 3.8).
const WAIT_DAYS: u32 = 3;
/// How long an approval of one person lives. More people get as long as the server takes.
const LIFE: u64 = 3600;
/// Ports that are hardly ever the page of an app, though images declare them: SSH, and HTTPS with a certificate that
/// the app made for itself.
const NO_PAGE: [u16; 2] = [22, 443];

fn no(why: impl Into<String>) -> Fail {
    Fail::Refused(why.into())
}

/// An image as people type it, in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Typed {
    /// The registry and the path.
    pub source: Source,
    /// The tag. `latest` when none was typed, as everywhere.
    pub tag: String,
}

impl Typed {
    /// Reads `nginx`, `grafana/grafana:12.1` or `ghcr.io/example/app`, as Docker reads them.
    ///
    /// # Errors
    /// [`Fail::Refused`], with what is wrong.
    pub fn read(text: &str) -> Result<Typed, Fail> {
        let text = text.trim();
        let wrong = || {
            no(format!(
                "{text} is not the name of an image. One looks like nginx, grafana/grafana:12.1 or ghcr.io/example/app."
            ))
        };
        if text.contains('@') {
            return Err(no(format!(
                "Leave out the part of {text} from the @ on. The server finds the exact content itself, and you see it before you approve."
            )));
        }
        // A colon before the last slash belongs to a port of the registry.
        let (name, tag) = match text.rsplit_once(':') {
            Some((name, tag)) if !tag.contains('/') => (name, tag),
            _ => (text, "latest"),
        };
        let full = match name.split_once('/') {
            Some((first, _)) if first.contains(['.', ':']) || first == "localhost" => {
                name.to_owned()
            }
            Some(_) => format!("docker.io/{name}"),
            None => format!("docker.io/library/{name}"),
        };
        // Docker Hub's official images have a longer name too.
        let full = match full.strip_prefix("docker.io/") {
            Some(path) if !path.contains('/') => format!("docker.io/library/{path}"),
            _ => full,
        };
        let source = Scalar::Source.parse(&full).map_err(|_| wrong())?;
        Type::TAG.parse(tag).map_err(|_| wrong())?;
        Ok(Typed {
            source: source.as_source().cloned().ok_or_else(wrong)?,
            tag: tag.to_owned(),
        })
    }
}

/// What a person can still choose where the approval is shown. Nothing stands for what `sw` chose.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chosen {
    /// The environment of a new app.
    pub environment: Option<String>,
    /// Which port of a new app is its page.
    pub page: Option<u16>,
    /// Whether computers in the server's network can open the page.
    pub open_home: Option<bool>,
    /// Whether the data of an app that is removed goes too.
    pub delete: bool,
}

/// One such choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    /// What it is about.
    pub label: &'static str,
    /// Each way: the word that chooses it, how it reads, and whether it is chosen.
    pub ways: Vec<(String, String, bool)>,
}

impl Chosen {
    /// Takes the word of a [`Choice`]. Says no to any other word.
    pub fn take(&mut self, word: &str) -> bool {
        match word.split_once(' ') {
            Some(("environment", name)) => self.environment = Some(name.to_owned()),
            Some(("page", port)) => match port.parse() {
                Ok(port) => self.page = Some(port),
                Err(_) => return false,
            },
            Some(("open", "home")) => self.open_home = Some(true),
            Some(("open", "server")) => self.open_home = Some(false),
            Some(("data", "keep")) => self.delete = false,
            Some(("data", "delete")) => self.delete = true,
            _ => return false,
        }
        true
    }
}

/// What stays the same for every approval that is written from one report.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    /// The report, checked against the pinned key.
    pub report: &'a Report,
    /// Who asks.
    pub person: &'a str,
    /// The time by this computer's clock.
    pub now: u64,
}

/// An approval that is ready to be shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    /// The approval.
    pub approval: Approval,
    /// What a person has to know that is not in it.
    pub notes: Vec<Sentence>,
    /// What can still be chosen.
    pub choices: Vec<Choice>,
    /// How many people have to sign.
    pub signers: u32,
}

/// What `sw` writes, before it has an id and a time.
struct Draft {
    of: OfApp,
    deploy: Deploy,
    notes: Vec<Sentence>,
    choices: Vec<Choice>,
}

fn note(text: impl Into<String>, more: impl Into<String>, care: bool) -> Sentence {
    Sentence {
        text: text.into(),
        note: Some(more.into()),
        care,
    }
}

fn days(count: u64) -> String {
    match count {
        0 => "less than a day".to_owned(),
        1 => "1 day".to_owned(),
        days => format!("{days} days"),
    }
}

/// Whether the server knows an app only from a first try that failed. Nothing of it runs, and nobody's approval is in
/// force.
#[must_use]
pub fn never_ran(app: &App) -> bool {
    app.form == 2 && app.approval.is_none() && app.containers.is_empty()
}

impl<'a> Place<'a> {
    fn node(&self) -> &str {
        &self.report.node
    }

    /// The app of this name on the server.
    #[must_use]
    pub fn app(&self, name: &str) -> Option<&'a App> {
        self.report.apps.iter().find(|app| app.name == name)
    }

    fn environment(&self, name: &str) -> Result<&Environment, Fail> {
        let mut all = self.report.environments.iter();
        all.find(|one| one.name == name).ok_or_else(|| {
            no(format!(
                "{} has no environment {name} any more. Its rules changed.",
                self.node()
            ))
        })
    }

    /// The image of a new app, as it was typed.
    ///
    /// # Errors
    /// [`Fail::Refused`] when the list is not one of a single new app, or asks for something that comes later.
    pub fn wanted(&self, list: &Changes) -> Result<(String, Typed), Fail> {
        let mut images = list.changes.iter().filter_map(|change| match change {
            Change::Image { container, typed } => Some((container, typed)),
            _ => None,
        });
        let (Some((container, typed)), None) = (images.next(), images.next()) else {
            return Err(no(
                "A new app has one image here. Apps with several containers come with compose files, in the next part of this version.",
            ));
        };
        if list
            .changes
            .iter()
            .any(|c| matches!(c, Change::Data { .. }))
        {
            return Err(self.keeps_data(&list.app));
        }
        let typed = Typed::read(typed)?;
        if !self.report.registries.contains(&typed.source.registry) {
            return Err(no(format!(
                "{} takes no images from {}. It takes them from {}. Root on {} can allow another one: swn rules registry {}",
                self.node(),
                typed.source.registry,
                self.report.registries.join(", "),
                self.node(),
                typed.source.registry,
            )));
        }
        Ok((container.clone(), typed))
    }

    fn keeps_data(&self, what: &str) -> Fail {
        no(format!(
            "{what} keeps data in a folder, and this version cannot copy it before an update yet. Without that an update could lose it, so nothing was asked of {}. Folders for data come with the next part.",
            self.node()
        ))
    }

    /// A new app, with what the server found out about its image.
    ///
    /// # Errors
    /// [`Fail::Refused`] with what the server would refuse, or cannot do yet.
    pub fn new_app(
        &self,
        list: &Changes,
        image: &Image,
        chosen: &Chosen,
        id: String,
    ) -> Result<Written, Fail> {
        let (container, typed) = self.wanted(list)?;
        if !image.folders.is_empty() {
            return Err(self.keeps_data(&typed.source.to_string()));
        }
        let environments = &self.report.environments;
        let first = environments.first().ok_or_else(|| {
            no(format!(
                "{} has no rules yet, so it takes no app.",
                self.node()
            ))
        })?;
        // One that never started or was removed is still known there, with its environment and its number (C2 6).
        let tried = self.app(&list.app);
        if tried.is_some_and(|app| !never_ran(app)) {
            return Err(self.has_it(&list.app));
        }
        let gone = self.report.removed.iter().find(|one| one.app == list.app);
        let known = tried
            .map(|app| (&app.environment, app.generation))
            .or_else(|| gone.map(|app| (&app.environment, app.generation)));
        let environment = match (known, &chosen.environment) {
            (Some((name, _)), _) => self.environment(name)?,
            (None, Some(name)) => self.environment(name)?,
            (None, None) => first,
        };
        let mut notes = Vec::new();
        let mut choices = Vec::new();
        if known.is_none() && environments.len() > 1 {
            choices.push(Choice {
                label: "Environment",
                ways: environments
                    .iter()
                    .map(|one| {
                        let word = format!("environment {}", one.name);
                        (word, one.name.clone(), one.name == environment.name)
                    })
                    .collect(),
            });
        }
        let (ports, page) = ports(list, image, chosen, &mut choices);
        let wait_days = WAIT_DAYS.max(environment.wait_days_min);
        let (version, digest) = self.version(&typed, image, wait_days, &mut notes);
        let mut deploy = Deploy {
            wait_days,
            updates: Updates::Show,
            page: page.map(|port| (container.clone(), port)),
            open_home: false,
            memory_mb: None,
            cpu_millis: None,
            left_out: Vec::new(),
            containers: vec![Container {
                line: image.line.clone(),
                version: Some(version),
                digest: Some(digest),
                rights: match environment.rights {
                    Rule::Usual => Rights::Usual,
                    Rule::None => Rights::Only(Vec::new()),
                },
                health: Some(match (image.health, page) {
                    (true, _) => Health::Image,
                    (false, Some(port)) => Health::Tcp(port),
                    (false, None) => Health::Running,
                }),
                ports,
                ..empty(&container, typed.source)
            }],
            data: BTreeMap::new(),
            files: BTreeMap::new(),
            lent: BTreeMap::new(),
        };
        apply(&mut deploy, list, &mut notes);
        let of = OfApp {
            name: list.app.clone(),
            environment: environment.name.clone(),
            generation: known.map_or(1, |(_, generation)| generation.saturating_add(1)),
            base: None,
        };
        let open = chosen.open_home.unwrap_or(true);
        self.finish(
            Draft {
                of,
                deploy,
                notes,
                choices,
            },
            open,
            id,
        )
    }

    /// Why no other app gets the name of one that runs there.
    #[must_use]
    pub fn has_it(&self, app: &str) -> Fail {
        no(format!(
            "{} has an app called {app} already. Choose another name in Horizon.",
            self.node()
        ))
    }

    /// Which version it begins with. The newest is not taken while it is younger than the time that a new version waits
    /// on this server, unless somebody typed exactly that one (C2 3.8).
    fn version(
        &self,
        typed: &Typed,
        image: &Image,
        wait_days: u32,
        notes: &mut Vec<Sentence>,
    ) -> (String, [u8; 32]) {
        let age = image.made.map(|made| self.now.saturating_sub(made) / DAY);
        let young = age.filter(|age| *age < u64::from(wait_days));
        match (young, &image.before) {
            (Some(age), Some(before)) if typed.tag != image.version => {
                notes.push(note(
                    format!(
                        "It begins with {}, and not with the newest version.",
                        before.tag
                    ),
                    format!(
                        "{} came out {} ago. {} offers it once it has known it for {wait_days} days.",
                        image.version,
                        days(age),
                        self.node(),
                    ),
                    false,
                ));
                (before.tag.clone(), before.digest)
            }
            (young, _) => {
                if let Some(age) = young {
                    notes.push(note(
                        format!("Version {} came out {} ago.", image.version, days(age)),
                        "Problems in a new version are often found in its first days.",
                        true,
                    ));
                }
                (image.version.clone(), image.digest)
            }
        }
    }

    /// A change of an app that is there. `before` is the approval in force, by its text.
    ///
    /// # Errors
    /// [`Fail::Refused`] with what the server would refuse or cannot do yet, or when nothing would change.
    pub fn change(
        &self,
        list: &Changes,
        before: &Approval,
        chosen: &Chosen,
        id: String,
    ) -> Result<Written, Fail> {
        let node = self.node();
        let gone = || {
            no(format!(
                "What Horizon holds as the approval of {} on {node} is not one of this app. Do not sign anything for it, and tell whoever runs Horizon.",
                list.app
            ))
        };
        let app = self.app(&list.app).ok_or_else(gone)?;
        let base = app.approval.ok_or_else(gone)?;
        let (of, was) = match &before.ask {
            Ask::App(of, Act::Deploy(deploy)) if of.name == list.app && before.node == node => {
                (of, deploy)
            }
            _ => return Err(gone()),
        };
        if !was.data.is_empty() || !was.files.is_empty() || !was.lent.is_empty() {
            return Err(no(format!(
                "{} has files or folders, and this version cannot change such an app yet.",
                list.app
            )));
        }
        let mut notes = Vec::new();
        // Somebody else was faster. What was chosen is put into what holds now, and the person is told.
        if list.approval != Some(base) {
            let at = crate::journal::utc(before.created);
            let who = if before.proposer == self.person {
                format!(
                    "You changed {} after you had begun this, with an approval of {at}.",
                    list.app
                )
            } else {
                format!(
                    "Somebody changed {} after you had begun: {}, with an approval of {at}.",
                    list.app, before.proposer
                )
            };
            notes.push(note(
                who,
                "Your changes are put into what holds now. Look at all of them again.",
                true,
            ));
        }
        let mut deploy = Deploy::clone(was);
        apply(&mut deploy, list, &mut notes);
        let open = chosen.open_home.unwrap_or(was.open_home);
        let fresh = |deploy: &Deploy| Deploy {
            open_home: open && deploy.page.is_some(),
            ..deploy.clone()
        };
        if fresh(&deploy) == **was && chosen.open_home.is_none() {
            let mut why = format!(
                "{} is like that already, so there is nothing to approve.",
                list.app
            );
            for one in &notes {
                why = format!("{why}\n{} {}", one.text, one.note.as_deref().unwrap_or(""));
            }
            return Err(no(why));
        }
        // What runs may be newer than the version that this approval began with. It stays (C2 3.3).
        for one in deploy.containers.iter_mut().filter(|c| c.line.is_some()) {
            if app.containers.iter().any(|runs| runs.name == one.name) {
                (one.version, one.digest) = (None, None);
            }
        }
        let of = OfApp {
            name: list.app.clone(),
            environment: of.environment.clone(),
            generation: app.generation.saturating_add(1),
            base: Some(base),
        };
        self.finish(
            Draft {
                of,
                deploy,
                notes,
                choices: Vec::new(),
            },
            open,
            id,
        )
    }

    /// The end of an app. `before` is the approval in force, if Horizon still has its text. It says whether the app has
    /// data, also when the server has not counted that yet.
    ///
    /// # Errors
    /// [`Fail::Refused`] when the server does not have this app, or no longer has its rules.
    pub fn removal(
        &self,
        name: &str,
        before: Option<&Approval>,
        chosen: &Chosen,
        id: String,
    ) -> Result<Written, Fail> {
        let node = self.node();
        let app = self.app(name).ok_or_else(|| {
            no(format!(
                "{name} is not on {node} any more, so there is nothing to remove."
            ))
        })?;
        let keeps = match before.map(|before| &before.ask) {
            Some(Ask::App(_, Act::Deploy(deploy))) => !deploy.data.is_empty(),
            _ => false,
        };
        let has_data = keeps || !app.data.is_empty() || !app.copies.is_empty();
        let mut choices = Vec::new();
        if has_data {
            let size = app
                .data
                .iter()
                .fold(0_u32, |sum, one| sum.saturating_add(one.mb));
            let size = match size {
                0 => String::new(),
                mb => format!("{mb} MB of "),
            };
            let and = match app.copies.len() {
                0 => String::new(),
                1 => " and 1 backup".to_owned(),
                count => format!(" and {count} backups"),
            };
            choices.push(Choice {
                label: "Its data",
                ways: vec![
                    (
                        "data keep".to_owned(),
                        format!("Keep {size}data on {node}"),
                        !chosen.delete,
                    ),
                    (
                        "data delete".to_owned(),
                        format!("Delete {size}data{and}. This cannot be undone"),
                        chosen.delete,
                    ),
                ],
            });
        }
        let gone = if app.containers.is_empty() {
            "It never started, so nothing goes offline.".to_owned()
        } else {
            format!("{name} goes offline.")
        };
        let notes = vec![Sentence {
            text: gone,
            note: (!has_data).then(|| "It has no folders with data, so none is lost.".to_owned()),
            care: false,
        }];
        let of = OfApp {
            name: name.to_owned(),
            environment: app.environment.clone(),
            generation: app.generation.saturating_add(1),
            base: app.approval,
        };
        let environment = self.environment(&of.environment)?;
        let act = Act::Remove {
            delete: has_data && chosen.delete,
        };
        Ok(self.written(environment, Ask::App(of, act), notes, choices, id))
    }

    /// An approval of today, with the life that this environment needs.
    fn written(
        &self,
        environment: &Environment,
        ask: Ask,
        notes: Vec<Sentence>,
        choices: Vec<Choice>,
        id: String,
    ) -> Written {
        let most = self.report.max_validity.map_or(LIFE, u64::from);
        let life = if environment.signers > 1 {
            most.min(MAX_LIFE)
        } else {
            most.min(LIFE)
        };
        Written {
            approval: Approval {
                id,
                node: self.node().to_owned(),
                created: self.now,
                expires: self.now.saturating_add(life),
                proposer: self.person.to_owned(),
                reason: None,
                ask,
            },
            notes,
            choices,
            signers: environment.signers,
        }
    }

    /// The choice of who can open the page, the server's rules, and the approval itself.
    fn finish(&self, mut draft: Draft, open: bool, id: String) -> Result<Written, Fail> {
        let environment = self.environment(&draft.of.environment)?;
        let may_open = environment.accesses.contains(&Access::Open);
        // Without an address there is nothing to choose, and an app that is open stays so.
        let was_open = draft.deploy.open_home;
        let home = self.report.home_address;
        let can = draft.deploy.page.is_some() && may_open;
        draft.deploy.open_home = open && can && (home.is_some() || was_open);
        if let (Some(home), true) = (home, can) {
            draft.choices.push(Choice {
                label: "Who can open it",
                ways: vec![
                    (
                        "open home".to_owned(),
                        format!("In my network, at {}", home.address),
                        open,
                    ),
                    (
                        "open server".to_owned(),
                        "Only on this server".to_owned(),
                        !open,
                    ),
                ],
            });
        }
        if let Some(why) = self.refuses(environment, &draft.deploy) {
            return Err(no(format!(
                "{} would refuse this. {why} Nothing was sent.",
                self.node()
            )));
        }
        let ask = Ask::App(draft.of, Act::Deploy(Box::new(draft.deploy)));
        Ok(self.written(environment, ask, draft.notes, draft.choices, id))
    }

    /// Why the server would say no, as far as its report says what its rules are. The server decides.
    #[must_use]
    pub fn refuses(&self, environment: &Environment, deploy: &Deploy) -> Option<String> {
        let name = &environment.name;
        for one in &deploy.containers {
            if !self.report.registries.contains(&one.image.registry) {
                return Some(format!("It takes no images from {}.", one.image.registry));
            }
            let none = one.rights == Rights::Only(Vec::new());
            if environment.rights == Rule::None && !none {
                return Some(format!(
                    "In {name} no container may have rights, and {} has some.",
                    one.name
                ));
            }
            let mut powers = one.access.iter().map(Power::access);
            if let Some(power) = powers.find(|power| !environment.accesses.contains(power)) {
                return Some(format!(
                    "In {name} no app may have the access {}, and {} has it.",
                    power.as_str(),
                    one.name
                ));
            }
        }
        if deploy.wait_days < environment.wait_days_min {
            return Some(format!(
                "In {name} a new version waits for at least {}.",
                days(u64::from(environment.wait_days_min))
            ));
        }
        if deploy.updates == Updates::SelfDone && !environment.clicks.contains(&Click::Update) {
            return Some(format!(
                "In {name} every update needs a signature, so no app may update by itself."
            ));
        }
        if environment.memory_named && deploy.memory_mb.is_none() {
            return Some(format!(
                "In {name} each app needs a memory limit. Set one on the page in Horizon, and continue from there."
            ));
        }
        None
    }
}

/// The ports of a new app, and the one of its page: the person's own, else 80, else the lowest that is likely.
fn ports(
    list: &Changes,
    image: &Image,
    chosen: &Chosen,
    choices: &mut Vec<Choice>,
) -> (Vec<InnerPort>, Option<u16>) {
    let typed = list.changes.iter().filter_map(|change| match change {
        Change::Port { port, .. } => Some(*port),
        _ => None,
    });
    let typed: Vec<InnerPort> = typed.collect();
    let mut all: Vec<InnerPort> = typed.iter().chain(&image.ports).copied().collect();
    all.sort_unstable();
    all.dedup();
    let pages: Vec<u16> = all.iter().filter(|p| !p.udp).map(|p| p.port).collect();
    let own = typed.iter().find(|port| !port.udp).map(|port| port.port);
    let page = chosen
        .page
        .filter(|port| pages.contains(port))
        .or(own)
        .or_else(|| pages.contains(&80).then_some(80))
        .or_else(|| pages.iter().find(|port| !NO_PAGE.contains(port)).copied())
        .or_else(|| pages.first().copied());
    if pages.len() > 1 {
        choices.push(Choice {
            label: "Port of its page",
            ways: pages
                .iter()
                .map(|port| {
                    (
                        format!("page {port}"),
                        port.to_string(),
                        Some(*port) == page,
                    )
                })
                .collect(),
        });
    }
    (all, page)
}

/// A container with nothing but its name and its image.
fn empty(name: &str, image: Source) -> Container {
    Container {
        name: name.to_owned(),
        image,
        line: None,
        version: None,
        digest: None,
        image_id: None,
        from_docker: None,
        called: Vec::new(),
        hostname: None,
        kept_start: false,
        entrypoint: Vec::new(),
        command: Vec::new(),
        user: None,
        workdir: None,
        rights: Rights::Usual,
        access: Vec::new(),
        docker_of: None,
        network_of: None,
        ports: Vec::new(),
        health: None,
        health_wait: None,
        needs: Vec::new(),
        once: false,
        memory_mb: None,
        cpu_millis: None,
        shm_mb: None,
        stop_signal: None,
        stop_wait: None,
        init: false,
        read_only: false,
        tty: false,
        stdin: false,
        ulimits: Vec::new(),
        sysctls: BTreeMap::new(),
        dns: Vec::new(),
        settings: BTreeMap::new(),
        kept: Vec::new(),
        mounts: Vec::new(),
        labels: BTreeMap::new(),
        kept_labels: Vec::new(),
    }
}

/// Whether this is what the word on the page means.
fn is(power: &Power, asked: Asked) -> bool {
    match (power, asked) {
        (Power::AllRights, Asked::AllRights)
        | (Power::Containers(_), Asked::Containers)
        | (Power::Docker, Asked::Docker)
        | (Power::Home(_), Asked::Home)
        | (Power::ServerDocker, Asked::ServerDocker)
        | (Power::ServerNetwork, Asked::ServerNetwork)
        | (Power::Vpn, Asked::Vpn) => true,
        (Power::Device { name, .. }, Asked::Graphics | Asked::Serial | Asked::Tuner) => {
            name == asked.as_str()
        }
        _ => false,
    }
}

/// Puts what was chosen on the page into the app. What cannot be put there is named, and left out.
fn apply(deploy: &mut Deploy, list: &Changes, notes: &mut Vec<Sentence>) {
    let mut left = |what: String, why: String| notes.push(note(what, why, true));
    for change in &list.changes {
        let (container, name) = match change {
            Change::Updates(updates) => {
                deploy.updates = *updates;
                continue;
            }
            Change::WaitDays(days) => {
                deploy.wait_days = *days;
                continue;
            }
            Change::Memory(most) => {
                deploy.memory_mb = *most;
                continue;
            }
            Change::Cpu(most) => {
                deploy.cpu_millis = *most;
                continue;
            }
            // These make a new app, and are in it already.
            Change::Image { .. } | Change::Port { .. } | Change::Data { .. } => continue,
            Change::Setting {
                container, name, ..
            } => (container, format!("The setting {name}")),
            Change::Access {
                container, access, ..
            } => (container, format!("The access {}", access.as_str())),
        };
        let mut all = deploy.containers.iter_mut();
        let Some(one) = all.find(|one| one.name == *container) else {
            left(
                format!("{name} of {container} is left out."),
                format!("The app has no container {container} any more."),
            );
            continue;
        };
        match change {
            Change::Setting {
                name,
                value: Some(value),
                ..
            } => {
                if looks_like_one(name, value) {
                    left(
                        format!("The setting {name} is left out. It looks like a password."),
                        "Horizon could read it. Passwords that only the server can read come with the next part."
                            .to_owned(),
                    );
                    continue;
                }
                one.settings.insert(name.clone(), value.clone());
                one.kept.retain(|kept| kept != name);
            }
            Change::Setting { name, .. } => {
                one.settings.remove(name);
                one.kept.retain(|kept| kept != name);
            }
            Change::Access {
                access,
                wanted: false,
                ..
            } => one.access.retain(|power| !is(power, *access)),
            Change::Access { access, .. } if one.access.iter().any(|p| is(p, *access)) => {}
            _ => left(
                format!("{name} is left out."),
                "No server can give it to an app yet. It comes with a later part of this version."
                    .to_owned(),
            ),
        }
    }
}
