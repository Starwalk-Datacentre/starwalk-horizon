//! `sw window`: `sw` behind StarWalk's window (contracts C8 4.1 and C10 3.4). The window only draws. It says which link
//! opened it and what the person sent, and `sw` answers with pages.
//!
//! It runs from top to bottom as a command in the terminal does: each question is a page, and waits for its form. When
//! the window is closed, whatever waits ends.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use sw_docs::v2::Action;
use sw_docs::v2::approval::{Approval, Ask, Change};
use sw_docs::v2::facts::Image;
use sw_docs::v2::open::{About, Address, For, Open, Window};
use sw_docs::{SessionDoc, SwConf, SwNode};
use sw_form::Form;
use sw_frame::read_frame;
use sw_frame::window::{FromWindow, Page, TO_SW};
use sw_policy::says::{Known, says};
use sw_policy::view::deed;
use sw_sig::{Namespace, new_id, sha256};
use sw_text::Refusal;
use sw_ui::window as pages;
use zeroize::Zeroizing;

use crate::Fail;
use crate::ask::{self, MOST_ANSWER};
use crate::commands::{CONF, IDENTITY, Live, PACKAGE, from_file, key_file, printed};
use crate::conf;
use crate::facts;
use crate::folder::Folder;
use crate::identity::{Identity, MOST_PACKAGE, MOST_PEM};
use crate::keygen;
use crate::net::{self, Target};
use crate::node;
use crate::request::{self, Besides, Held, Line, crooked};
use crate::tty::{Ran, Tty};
use crate::write::{Chosen, Place, Written, never_ran};

/// How long a question of the key, or its touch, may wait for the person (C8 5.2).
const PATIENCE: Duration = Duration::from_secs(120);
/// How often it is looked whether the key was touched.
const LOOK: Duration = Duration::from_millis(50);
/// A report older than this is said to be old (C2 7), in seconds.
const FRESH: u64 = 120;
/// With less time left than this, an approval is written anew before it is signed, in seconds.
const LEFT: u64 = 600;
/// The most that is kept of what a program said.
const MOST_SAID: u64 = 4096;
/// What the window gives, besides the pipe.
#[derive(Debug)]
pub struct Setup {
    /// `sw`'s folder.
    pub folder: Folder,
    /// The clock.
    pub now: fn() -> u64,
    /// The `ssh-keygen` to use. `None` finds the one that C8 9 says.
    pub keygen: Option<PathBuf>,
    /// The path of `sw`, which `ssh-keygen` starts to ask for a PIN.
    pub helper: PathBuf,
}

/// The standard input and output without a buffer in between: what is typed must not stay in one.
///
/// # Errors
/// They are closed.
pub fn pipe() -> io::Result<(File, File)> {
    let from = rustix::stdio::stdin().try_clone_to_owned()?;
    let to = rustix::stdio::stdout().try_clone_to_owned()?;
    Ok((File::from(from), File::from(to)))
}

/// What a form of the window holds.
struct Sent {
    page: u32,
    body: Zeroizing<Vec<u8>>,
}

/// The window at the other end.
struct Glass<W> {
    to: W,
    from: Receiver<Sent>,
    /// The number of the page that is shown.
    number: u32,
    helper: PathBuf,
    /// What stands there while the key waits to be touched.
    touch: String,
}

fn closed() -> Fail {
    Fail::Ended("The window was closed.".to_owned())
}

impl<W: Write> Glass<W> {
    /// Shows a page. A page with a form is made with the number that it will have.
    fn show(&mut self, page: impl FnOnce(u32) -> String) -> Result<(), Fail> {
        let number = self.number.saturating_add(1);
        let html = page(number).into_bytes();
        let bytes = Page { number, html }
            .to_bytes()
            .map_err(|why| Fail::Failed(format!("A page that the window cannot take: {why}.")))?;
        self.number = number;
        self.to
            .write_all(&bytes)
            .and_then(|()| self.to.flush())
            .map_err(|_| closed())
    }

    /// The form of the page that is shown. One of an earlier page is left out: somebody pressed twice.
    fn form(&mut self, until: Option<Instant>) -> Result<Form, Fail> {
        loop {
            let sent = match until {
                None => self.from.recv().map_err(|_| closed())?,
                Some(until) => {
                    let left = until.saturating_duration_since(Instant::now());
                    self.from.recv_timeout(left).map_err(|why| match why {
                        RecvTimeoutError::Timeout => Fail::Failed("Nobody answered.".to_owned()),
                        RecvTimeoutError::Disconnected => closed(),
                    })?
                }
            };
            if sent.page == self.number {
                return Form::parse(&sent.body)
                    .ok_or_else(|| Fail::Failed("What the window sent is no form.".to_owned()));
            }
        }
    }

    /// A page with one field, and what was typed there.
    fn secret(
        &mut self,
        until: Option<Instant>,
        page: impl FnOnce(u32) -> String,
    ) -> Result<Zeroizing<String>, Fail> {
        self.show(page)?;
        let form = self.form(until)?;
        Ok(Zeroizing::new(form.get("secret").to_owned()))
    }

    /// The last page. It stays until the person closes it.
    fn last(&mut self, page: impl FnOnce(u32) -> String) -> Result<(), Fail> {
        self.show(page)?;
        self.form(None).map(|_| ())
    }

    /// The question of `ssh-keygen` on a page, and its answer.
    fn asked(&mut self, question: ask::Question, until: Instant) -> Result<(), Fail> {
        let pin = question.text.contains("PIN");
        let (title, label) = if pin {
            ("Type the PIN of your security key", "PIN")
        } else {
            ("Type the passphrase of your key", "Passphrase")
        };
        let answer = self.secret(Some(until), |number| {
            pages::secret(number, title, &question.text, label, "Continue", None)
        })?;
        if answer.len() > MOST_ANSWER {
            return Err(Fail::Failed("That is too long to be it.".to_owned()));
        }
        let touch = self.touch.clone();
        self.show(|_| touch)?;
        // A helper that is gone means that `ssh-keygen` ended, and its status says why.
        let _ = question.answer(&answer);
        Ok(())
    }

    /// Waits for `ssh-keygen`, and for what it asks.
    fn wait(&mut self, child: &mut Child, desk: &ask::Desk) -> Result<Option<Ran>, Fail> {
        let failed = |why: io::Error| Fail::Failed(format!("Cannot wait for ssh-keygen: {why}"));
        let mut until = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = child.try_wait().map_err(failed)? {
                let mut said = Vec::new();
                if let Some(from) = child.stderr.take() {
                    from.take(MOST_SAID)
                        .read_to_end(&mut said)
                        .map_err(failed)?;
                }
                return Ok(Some(Ran {
                    status,
                    said: Some(clean(&said)),
                }));
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            if let Some(question) = desk.question().map_err(failed)? {
                self.asked(question, Instant::now() + PATIENCE)?;
                until = Instant::now() + PATIENCE;
            }
            match self.from.recv_timeout(LOOK) {
                // Nothing can be pressed on this page. It is a second press on the one before.
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(closed()),
            }
        }
    }
}

/// What a program said, in printable characters and lines.
fn clean(said: &[u8]) -> String {
    let text = String::from_utf8_lossy(said);
    let text: String = text
        .chars()
        .map(|c| {
            if c == '\n' || (' '..='~').contains(&c) {
                c
            } else {
                '?'
            }
        })
        .collect();
    text.trim().to_owned()
}

/// The person at the window, for what signs in the terminal too.
impl<W: Write> Tty for Glass<W> {
    fn passphrase(&mut self, _prompt: &str) -> io::Result<Zeroizing<String>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn line(&mut self, _prompt: &str) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn say(&mut self, _line: &str) {}

    fn show(&mut self, _text: &str) {}

    fn width(&self) -> usize {
        80
    }

    fn run(&mut self, command: &mut Command) -> io::Result<Ran> {
        let desk = ask::Desk::open()?;
        desk.serve(command, &self.helper);
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let ended = self.wait(&mut child, &desk);
        if !matches!(ended, Ok(Some(_))) {
            // The key stops waiting too.
            let _ = child.kill();
            let _ = child.wait();
        }
        match ended {
            Ok(Some(ran)) => Ok(ran),
            Ok(None) => Err(io::ErrorKind::TimedOut.into()),
            Err(Fail::Ended(_)) => Err(io::ErrorKind::Interrupted.into()),
            Err(why) => Err(io::Error::other(why)),
        }
    }
}

/// Reads what the window says, in a thread of its own, so that a closed window is seen while something else waits.
fn listen(mut from: impl Read + Send + 'static, tell: mpsc::Sender<Sent>) {
    thread::spawn(move || {
        // Anything that is not the next form ends it, and so does the end of the pipe.
        while let Ok(frame) = read_frame(&mut from, &TO_SW)
            && let Ok(FromWindow::Form { page, body }) = FromWindow::read(frame)
        {
            let body = Zeroizing::new(body);
            if tell.send(Sent { page, body }).is_err() {
                return;
            }
        }
    });
}

/// `sw window`: one link, from its first page to its last.
///
/// # Errors
/// [`Fail::Usage`] when what is at the other end is not the window. Anything else the person has seen on a page.
pub fn run(
    setup: &Setup,
    mut from: impl Read + Send + 'static,
    to: impl Write,
) -> Result<(), Fail> {
    let first = read_frame(&mut from, &TO_SW).ok().map(FromWindow::read);
    let Some(Ok(FromWindow::Open { window, link })) = first else {
        return Err(Fail::Usage(
            "sw window is started by StarWalk's window, and not by hand.".to_owned(),
        ));
    };
    let release = match Window::parse(&window) {
        Ok(window) => Some(window.release),
        // A window of a later release may say more than this `sw` knows.
        Err(Refusal::BadVersion) => None,
        Err(_) => {
            return Err(Fail::Usage("That is not StarWalk's window.".to_owned()));
        }
    };
    let (tell, heard) = mpsc::channel();
    let mut glass = Glass {
        to,
        from: heard,
        number: 0,
        helper: setup.helper.clone(),
        touch: String::new(),
    };
    listen(from, tell);
    let ended = if release.as_deref() == Some(env!("CARGO_PKG_VERSION")) {
        opened(setup, &mut glass, &link)
    } else {
        glass.last(|number| {
            pages::stopped(
                number,
                "Install StarWalk again",
                "The window and sw on this computer are of two different versions. This brings both to the newest one:",
                Some(pages::INSTALL),
            )
        })
    };
    match ended {
        Ok(()) | Err(Fail::Ended(_)) => Ok(()),
        Err(Fail::Refused(why) | Fail::Failed(why) | Fail::Usage(why)) => {
            // The person reads why, and closes it.
            let _ = glass.last(|number| pages::stopped(number, "That did not work", &why, None));
            Ok(())
        }
    }
}

/// The settings of the last `sw login`, which say where Horizon is.
fn settings(folder: &Folder) -> Result<Option<SwConf>, Fail> {
    let saved = folder.read(CONF, conf::MOST)?;
    saved.map(|bytes| conf::read(&bytes)).transpose()
}

/// Who the person is: what the last sign in left, or the package with its passphrase. The flag says that it is new.
fn identity<W: Write>(folder: &Folder, glass: &mut Glass<W>) -> Result<(Identity, bool), Fail> {
    if let Some(pem) = folder.read(IDENTITY, MOST_PEM)? {
        return Ok((from_file(&pem)?, false));
    }
    let package = folder.read(PACKAGE, MOST_PACKAGE)?.ok_or_else(|| {
        Fail::Refused(
            "There is no access package on this computer yet. Sign in once in a terminal with sw login, and give it the package."
                .to_owned(),
        )
    })?;
    let mut wrong: Option<String> = None;
    loop {
        let passphrase = glass.secret(None, |number| {
            pages::secret(
                number,
                "Unlock StarWalk",
                "Type the passphrase that came with your access package. StarWalk asks for it again only after you signed out with sw logout.",
                "Passphrase",
                "Unlock",
                wrong.as_deref(),
            )
        })?;
        glass.show(|_| pages::waits("Unlocking"))?;
        match Identity::from_package(&package, &passphrase) {
            Ok(identity) => return Ok((identity, true)),
            Err(Fail::Ended(why) | Fail::Failed(why) | Fail::Refused(why) | Fail::Usage(why)) => {
                wrong = Some(why);
            }
        }
    }
}

/// The link, up to the session that its code gives.
fn opened<W: Write>(setup: &Setup, glass: &mut Glass<W>, link: &[u8]) -> Result<(), Fail> {
    glass.show(|_| pages::waits("Opening"))?;
    let address = std::str::from_utf8(link)
        .ok()
        .and_then(|link| Address::parse(link).ok())
        .ok_or_else(|| {
            Fail::Refused("That link is not one of Horizon's. Nothing was opened.".to_owned())
        })?;
    let conf = settings(&setup.folder)?.ok_or_else(|| {
        Fail::Refused(
            "StarWalk does not know your Horizon yet. Sign in once in a terminal: sw login --horizon ADDRESS --package FILE --key FILE"
                .to_owned(),
        )
    })?;
    if address.host != conf.horizon {
        return Err(Fail::Refused(format!(
            "This link is for another Horizon, at {}. Yours is at {}. StarWalk connected to nothing. If you did not press a button in that Horizon, close this window.",
            address.host, conf.horizon
        )));
    }
    let (identity, fresh) = identity(&setup.folder, glass)?;
    let target = Target {
        host: conf.horizon.clone(),
        port: conf.people_port,
    };
    let code = Open { code: address.code }
        .to_bytes()
        .map_err(|_| Fail::Failed("That code is not one.".to_owned()))?;
    glass.show(|_| pages::waits("Connecting to Horizon"))?;
    let answer = net::call(
        &identity,
        &target,
        "POST",
        "/api/v1/open",
        None,
        Some((sw_api::TEXT, &code)),
    )?;
    match answer.status {
        200 => {}
        404 => {
            return Err(Fail::Refused(
                "This link was used already, or it is older than 5 minutes. Press the button in Horizon once more."
                    .to_owned(),
            ));
        }
        _ => return Err(Fail::Failed(net::explain(&answer))),
    }
    let session = SessionDoc::parse(&answer.body)
        .map_err(|_| Fail::Failed("Horizon's session is not a session.".to_owned()))?;
    let about = session
        .about
        .clone()
        .filter(|_| session.person == conf.person)
        .ok_or_else(|| Fail::Failed("Horizon gave a session for something else.".to_owned()))?;
    // Only now is it kept, as `sw login` does. The session of a link is never written down.
    if fresh {
        let pem = identity.to_pem();
        setup.folder.write(IDENTITY, pem.as_bytes())?;
    }
    let live = Live {
        identity,
        session,
        conf,
    };
    match about {
        About::Approve(id) => approve(setup, glass, &live, &id),
        About::Change { node, app } => change(setup, glass, &live, &node, &app),
        About::Ask {
            action: Action::Remove,
            node,
            what: For::App(app),
        } => remove(setup, glass, &live, &node, &app),
        About::Ask { .. } => Err(Fail::Refused(
            "This version of the window cannot do that yet.".to_owned(),
        )),
    }
}

/// A sentence begins with a capital letter.
fn sentence(words: &str) -> String {
    let mut chars = words.chars();
    let first = chars.next().map(|c| c.to_ascii_uppercase());
    first.into_iter().chain(chars).collect()
}

fn left(seconds: u64) -> String {
    match seconds / 60 {
        0 => "In less than a minute".to_owned(),
        1 => "In 1 minute".to_owned(),
        minutes if minutes < 120 => format!("In {minutes} minutes"),
        minutes => format!("In {} hours", minutes / 60),
    }
}

/// A document with its digest, which is counted here and never taken from Horizon.
fn document(title: String, bytes: &[u8]) -> Result<pages::Document, Fail> {
    let digest = sha256(bytes).map_err(|_| Fail::Failed("No hash.".to_owned()))?;
    Ok(pages::Document {
        title,
        digest: digest.iter().map(|b| format!("{b:02x}")).collect(),
        text: std::str::from_utf8(bytes)
            .map_err(|_| crooked("it is not text"))?
            .to_owned(),
        ..pages::Document::default()
    })
}

fn drawn(one: sw_policy::says::Sentence) -> pages::Sentence {
    pages::Sentence {
        text: one.text,
        note: one.note,
        care: one.care,
    }
}

/// An approval, with what it says.
fn approval(held: &Held, known: &Known<'_>) -> Result<pages::Document, Fail> {
    let said = says(&held.text, known).map_err(|why| {
        Fail::Refused(format!("Cannot show the approval ({why}). Do not sign it."))
    })?;
    let row = |row: sw_policy::says::Row| pages::Row {
        what: match row.of {
            Some(of) => format!("{of}: {}", row.what),
            None => row.what,
        },
        before: row.before,
        after: row.after,
    };
    Ok(pages::Document {
        reason: held.approval.reason.clone(),
        changes: said.changes.into_iter().map(row).collect(),
        sentences: said.sentences.into_iter().map(drawn).collect(),
        left_out: said.left_out,
        ..document(deed(&held.approval), &held.text)?
    })
}

/// What an approval takes away, by its own bytes.
fn removes(approval: &Approval) -> pages::Removes {
    match &approval.ask {
        Ask::App(_, Change::Remove { delete: true }) => pages::Removes::Data,
        Ask::App(_, Change::Remove { delete: false }) => pages::Removes::App,
        _ => pages::Removes::Nothing,
    }
}

/// What the page says, made from the bytes that get signed (C2 7).
fn shown(
    held: &[Held],
    known: &[Known<'_>],
    list: Option<&[u8]>,
    signer: &str,
    now: u64,
) -> Result<pages::Request, Fail> {
    let asked = held.first().ok_or_else(|| crooked("it is gone"))?;
    let what = sentence(&deed(&asked.approval));
    let place = asked.approval.environment();
    let place = place.map_or_else(String::new, |name| format!(", in the environment {name}"));
    let mut says = format!("{what}{place}.");
    if held.len() > 1 {
        says = format!("One signature is for all {} of these.", held.len());
    } else if asked.list.is_some() && list.is_none() {
        says.push_str(
            " It came in a list, and not all of that list still waits. You sign this one alone.",
        );
    }
    let signed = request::signed_by(asked);
    let soonest = held.iter().map(|one| one.approval.expires).min();
    let mut documents = Vec::new();
    for (one, known) in held.iter().zip(known) {
        documents.push(approval(one, known)?);
    }
    if let Some(list) = list {
        documents.push(document(
            "The list that you sign, with the digest of each".to_owned(),
            list,
        )?);
    }
    Ok(pages::Request {
        title: format!("Approval request from {}", asked.approval.proposer),
        says,
        choices: Vec::new(),
        notes: Vec::new(),
        facts: vec![
            (
                "Signed by",
                if signed.is_empty() {
                    "Nobody yet".to_owned()
                } else {
                    signed.join(", ")
                },
            ),
            ("Ends", left(soonest.unwrap_or(0).saturating_sub(now))),
        ],
        documents,
        signer: signer.to_owned(),
        removes: held
            .iter()
            .map(|one| removes(&one.approval))
            .max()
            .unwrap_or_default(),
    })
}

/// Has the key sign what stands on the page. Why it did not is for the page, so that the person can try again.
fn signed<W: Write>(
    glass: &mut Glass<W>,
    (keygen, key): (&Path, &str),
    view: &pages::Request,
    namespace: Namespace,
    message: &[u8],
) -> Result<Result<Vec<u8>, String>, Fail> {
    glass.touch = pages::request(view, pages::Foot::Touch);
    let touch = glass.touch.clone();
    glass.show(|_| touch)?;
    match keygen::sign(keygen, key, namespace, message, glass) {
        Ok(signature) => Ok(Ok(signature)),
        Err(Fail::Failed(why)) => Ok(Err(why)),
        Err(other) => Err(other),
    }
}

/// A request that waits for this person: shown in full, signed after a press and a touch, and sent.
fn approve<W: Write>(
    setup: &Setup,
    glass: &mut Glass<W>,
    live: &Live,
    id: &str,
) -> Result<(), Fail> {
    let line = Line {
        folder: &setup.folder,
        live,
        now: (setup.now)(),
    };
    let keygen = setup.keygen.clone().map_or_else(keygen::locate, Ok)?;
    let key = key_file(None, Some(&live.conf))?;
    let (held, list) = line.of_link(id)?;
    let besides = Besides::of(line, &held)?;
    let view = shown(
        &held,
        &besides.known(&held),
        list.as_deref(),
        &live.conf.person,
        line.now,
    )?;
    let asked = held.first().ok_or_else(|| crooked("it is gone"))?;
    let (message, namespace) = request::message(asked, list.as_deref());
    let mut wrong: Option<String> = None;
    let signature = loop {
        glass
            .show(|number| pages::request(&view, pages::Foot::Approve(number, wrong.as_deref())))?;
        if glass.form(None)?.get("do") != "approve" {
            return Ok(());
        }
        match signed(glass, (&keygen, &key), &view, namespace, message)? {
            Ok(signature) => break signature,
            Err(why) => wrong = Some(why),
        }
    };
    glass.show(|_| pages::waits("Sending your signature"))?;
    request::send(line, id, &signature)?;
    // It is signed and sent. Without this list the next warning comes once more, and nothing else.
    let _ = besides.remember(&setup.folder, &held);
    let node = &asked.approval.node;
    glass.last(|number| {
        pages::done(
            number,
            "Approved",
            &format!("Horizon has your signature and sends it to {node}. What {node} does with it stands on the page of the request."),
        )
    })
}

/// What an approval is written from, besides the list and the report.
enum From {
    /// A new app: what the server found out about its image.
    Image(Box<Image>),
    /// A change: the approval in force.
    InForce(Box<Approval>),
}

/// The server's pinned key, which is compared now if this computer does not know it yet. `None` when the person does not
/// want to do that now.
fn pin<W: Write>(
    setup: &Setup,
    glass: &mut Glass<W>,
    line: Line<'_>,
    node: &str,
) -> Result<Option<SwNode>, Fail> {
    match node::pinned_in(&setup.folder, node)? {
        Some(pin) => Ok(Some(pin)),
        None => compared(setup, glass, line, node),
    }
}

/// What this person chose on a page, as an approval that `sw` writes (C8 5): a new app, or a change of one.
fn change<W: Write>(
    setup: &Setup,
    glass: &mut Glass<W>,
    live: &Live,
    node: &str,
    app: &str,
) -> Result<(), Fail> {
    let line = Line {
        folder: &setup.folder,
        live,
        now: (setup.now)(),
    };
    let Some(pin) = pin(setup, glass, line, node)? else {
        return Ok(());
    };
    glass.show(|_| pages::waits(&format!("Asking {node}")))?;
    let (list, digest) = line.changes(node, app)?;
    let report = facts::report(line, &pin)?;
    let place = |now| Place {
        report: &report,
        person: &live.conf.person,
        now,
    };
    let on_it = place(line.now).app(app).filter(|app| !never_ran(app));
    let from = match (on_it, list.approval) {
        (None, None) => {
            let (_, typed) = place(line.now).wanted(&list)?;
            let looking = format!("{node} is looking for {}", typed.source);
            glass.show(|_| pages::waits(&looking))?;
            From::Image(Box::new(facts::image(line, &pin, &typed, setup.now)?))
        }
        (Some(on_it), Some(_)) => {
            let base = on_it.approval.ok_or_else(|| {
                Fail::Refused(format!(
                    "{app} is still from 0.1.0, and nobody approved it in the form of today. It cannot be changed here."
                ))
            })?;
            From::InForce(Box::new(line.in_force(&base)?))
        }
        (Some(_), None) => return Err(place(line.now).has_it(app)),
        (None, Some(_)) => {
            return Err(Fail::Refused(format!(
                "{app} is not on {node} any more, so there is nothing to change."
            )));
        }
    };
    let write = |now, chosen: &Chosen, id| match &from {
        From::Image(image) => place(now).new_app(&list, image, chosen, id),
        From::InForce(before) => place(now).change(&list, before, chosen, id),
    };
    let own = Own {
        reported: report.time,
        changes: Some(digest),
    };
    let Some(signers) = own.agreed(setup, glass, line, &write)? else {
        return Ok(());
    };
    let ends = format!("How it goes stands on the page of {app}.");
    glass.last(|number| pages::done(number, "Approved", &sent(node, signers, &ends)))
}

/// The end of an app, asked for on its page (C8 4.1). Whether its data goes too is chosen here.
fn remove<W: Write>(
    setup: &Setup,
    glass: &mut Glass<W>,
    live: &Live,
    node: &str,
    app: &str,
) -> Result<(), Fail> {
    let line = Line {
        folder: &setup.folder,
        live,
        now: (setup.now)(),
    };
    let Some(pin) = pin(setup, glass, line, node)? else {
        return Ok(());
    };
    glass.show(|_| pages::waits(&format!("Asking {node}")))?;
    let report = facts::report(line, &pin)?;
    let place = |now| Place {
        report: &report,
        person: &live.conf.person,
        now,
    };
    // Without its text the app can still be removed. Then only the report says whether it has data.
    let base = place(line.now).app(app).and_then(|app| app.approval);
    let before = match base {
        Some(base) => line.had(&base)?,
        None => None,
    };
    let write = |now, chosen: &Chosen, id| place(now).removal(app, before.as_ref(), chosen, id);
    let own = Own {
        reported: report.time,
        changes: None,
    };
    let Some(signers) = own.agreed(setup, glass, line, &write)? else {
        return Ok(());
    };
    let ends = "Its activity stays in Horizon.";
    glass.last(|number| pages::done(number, "Approved", &sent(node, signers, ends)))
}

/// What happens to an approval that Horizon has now.
fn sent(node: &str, signers: u32, ends: &str) -> String {
    match signers.saturating_sub(1) {
        0 => format!("Horizon has your approval and sends it to {node}. {ends}"),
        1 => format!(
            "Horizon has your approval. One more person has to approve it before {node} takes it. They find it in Horizon."
        ),
        more => format!(
            "Horizon has your approval. {more} more people have to approve it before {node} takes it. They find it in Horizon."
        ),
    }
}

/// An approval that `sw` itself writes for the person in front of the window.
struct Own {
    /// When the server made the report that it is written from.
    reported: u64,
    /// The list of changes that it carries out.
    changes: Option<[u8; 32]>,
}

impl Own {
    /// Shows it, lets the person choose what is left to choose, has their key sign it, and sends it. How many people it
    /// needs, or `None` when the person left it.
    fn agreed<W: Write>(
        &self,
        setup: &Setup,
        glass: &mut Glass<W>,
        line: Line<'_>,
        write: &dyn Fn(u64, &Chosen, String) -> Result<Written, Fail>,
    ) -> Result<Option<u32>, Fail> {
        let conf = &line.live.conf;
        let keygen = setup.keygen.clone().map_or_else(keygen::locate, Ok)?;
        let key = key_file(None, Some(conf))?;
        let mut chosen = Chosen::default();
        let mut wrong: Option<String> = None;
        let mut last: Option<Chosen> = None;
        let mut besides: Option<Besides> = None;
        let (written, held, signature) = loop {
            let now = (setup.now)();
            let id = new_id().map_err(|_| Fail::Failed("No random numbers.".to_owned()))?;
            let written = match (write(now, &chosen, id), last.take()) {
                (Ok(written), _) => written,
                // The rules say no to what was just chosen. What was there before it stays, and the page says why.
                (Err(Fail::Refused(why)), Some(before)) => {
                    (chosen, wrong) = (before, Some(why));
                    continue;
                }
                (Err(other), _) => return Err(other),
            };
            let held = [Held::own(written.approval.clone())?];
            // It is about the approval in force, and no choice here changes that.
            let known = match &mut besides {
                Some(known) => known,
                none => none.insert(Besides::of(line, &held)?),
            };
            let [own] = &held;
            let known = known.known(&held);
            let known = known.first().ok_or_else(|| crooked("it is gone"))?;
            let view = proposed(own, known, &written, self.reported, now, &conf.person)?;
            glass.show(|number| {
                pages::request(&view, pages::Foot::Approve(number, wrong.as_deref()))
            })?;
            wrong = None;
            let form = glass.form(None)?;
            match form.get("do") {
                "approve" => {}
                other => {
                    let before = chosen.clone();
                    if !chosen.take(other) {
                        return Ok(None);
                    }
                    last = Some(before);
                    continue;
                }
            }
            // A server may take only short ones, so it is never more than half of its life.
            let life = own.approval.expires.saturating_sub(own.approval.created);
            let left = own.approval.expires.saturating_sub((setup.now)());
            if left < LEFT.min(life / 2) {
                wrong = Some("This stood here for a long time, so it was written anew. Look at it once more, then approve it.".to_owned());
                continue;
            }
            match signed(glass, (&keygen, &key), &view, Namespace::Intent, &own.text)? {
                Ok(signature) => break (written, held, signature),
                Err(why) => wrong = Some(why),
            }
        };
        glass.show(|_| pages::waits("Sending your approval"))?;
        let [own] = &held;
        line.send_own(own, &signature, self.changes)?;
        if let Some(besides) = besides {
            // Without this list the next warning comes once more, and nothing else.
            let _ = besides.remember(&setup.folder, &held);
        }
        Ok(Some(written.signers))
    }
}

/// Has the person compare a server's key with the server itself, and pins it (C6 9). Without it nothing that Horizon
/// shows of the server can be checked. The person pastes what the server prints, and `sw` compares: a button that only
/// says "they match" can be pressed without looking. `None` when the person does not want to now.
fn compared<W: Write>(
    setup: &Setup,
    glass: &mut Glass<W>,
    line: Line<'_>,
    node: &str,
) -> Result<Option<SwNode>, Fail> {
    glass.show(|_| pages::waits(&format!("Reading the key of {node}")))?;
    let key = facts::unproven(line, node)?;
    let right = printed(key.blob());
    let mut wrong: Option<String> = None;
    loop {
        glass.show(|number| pages::compare(number, node, node::KEY_ON_SERVER, wrong.as_deref()))?;
        let form = glass.form(None)?;
        if form.get("do") != "compare" {
            return Ok(None);
        }
        wrong = Some(match node::fingerprint_in(form.get("key")) {
            Some(typed) if typed == right => {
                return node::pin_in(&setup.folder, node, &key, (setup.now)()).map(Some);
            }
            Some(_) => format!(
                "This is not the key that Horizon has for {node}. Run the command once more, and make sure that you run it on {node}. If it stays like this, somebody may be between you and {node}: approve nothing there, and tell whoever runs Horizon."
            ),
            None => "There is no key in this text. Copy the whole line that the server prints. It has SHA256: in it.".to_owned(),
        });
    }
}

/// The page of an approval that this person is about to make.
fn proposed(
    own: &Held,
    known: &Known<'_>,
    written: &Written,
    reported: u64,
    now: u64,
    signer: &str,
) -> Result<pages::Request, Fail> {
    let it: &Approval = &own.approval;
    let of = it.app().ok_or_else(|| crooked("it has no app"))?;
    let (name, node, place) = (&of.name, &it.node, &of.environment);
    let (title, says) = if removes(it) != pages::Removes::Nothing {
        (
            format!("Remove {name} from {node}"),
            format!("In the environment {place}."),
        )
    } else if of.base.is_some() {
        (
            format!("Change {name}"),
            format!("On {node}, in the environment {place}."),
        )
    } else {
        (
            format!("Add {name} to {node}"),
            format!("In the environment {place}."),
        )
    };
    let mut notes: Vec<pages::Sentence> = Vec::new();
    let old = now.saturating_sub(reported);
    if old > FRESH {
        notes.push(pages::Sentence {
            text: format!("What Horizon has from {node} is {} minutes old.", old / 60),
            note: Some(format!(
                "Something may have changed there since. {node} refuses this when its app is not the one that you see."
            )),
            care: true,
        });
    }
    notes.extend(written.notes.iter().cloned().map(drawn));
    let mut facts = Vec::new();
    if written.signers > 1 {
        facts.push((
            "Needs",
            format!("{} people. You are the first.", written.signers),
        ));
    }
    Ok(pages::Request {
        title,
        says,
        choices: written
            .choices
            .iter()
            .map(|one| pages::Choice {
                label: one.label,
                ways: one.ways.clone(),
            })
            .collect(),
        notes,
        facts,
        documents: vec![approval(own, known)?],
        signer: signer.to_owned(),
        removes: removes(it),
    })
}

/// Where the window is (C9 4.1).
#[cfg(target_os = "macos")]
const WINDOW: &str = "/Library/StarWalk/StarWalk.app";
#[cfg(not(target_os = "macos"))]
const WINDOW: &str = "/usr/local/lib/starwalk/starwalk-window";

/// `sw open <link>`: a link that was copied by hand, in the window.
///
/// # Errors
/// [`Fail::Refused`] for a text that is no link, or without a window on this computer.
pub fn open(link: &str) -> Result<(), Fail> {
    if Address::parse(link).is_err() {
        return Err(Fail::Refused(
            "That is not a link of Horizon. One looks like this: starwalk:horizon.example.com/4c7n0w3z6r9t2y5b8d1f4h7k0m"
                .to_owned(),
        ));
    }
    if !Path::new(WINDOW).exists() {
        return Err(Fail::Refused(
            "StarWalk's window is not on this computer. A request that waits for you can be approved in the terminal: sw proposals, then sw approve."
                .to_owned(),
        ));
    }
    let mut command = if cfg!(target_os = "macos") {
        let mut open = Command::new("/usr/bin/open");
        open.args(["-a", WINDOW]);
        open
    } else {
        Command::new(WINDOW)
    };
    command
        .arg(link)
        .stdin(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|why| Fail::Failed(format!("Cannot open StarWalk's window: {why}")))
}
