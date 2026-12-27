//! The log of an app (contracts C6 7.1 and C9 9.2 point 7).
//!
//! The files are written by programs of the app's user, so that user reads them: [`answer`] is what
//! `starwalk-node-priv read-log` does, started by the user's own manager, without any right of the helper. The helper
//! takes its answer as it takes everything from outside: [`checked`] reads it in full before the writer signs it.

use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sw_docs::hcall::Direction;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::logs::Logs;
use sw_docs::v2::wire::Lines;
use sw_files::Owner;
use sw_journal::lines::{self, Files, Found, Moment};
use sw_sig::sha256;
use sw_text::Refusal;

use crate::logfiles::{self, CHECK, FAILED};

/// How long the files are read, at most (C6 7.1).
pub const READING: Duration = Duration::from_secs(4);

/// How many lines of a try that failed are kept (C2 3.9).
const KEPT: u32 = 200;

/// How often the files are opened again when their names changed in the meantime. That happens once a second at most.
const TRIES: u32 = 5;

/// The reader does not know the name of the server and does not need it. The writer puts it there.
const NO_NODE: &str = "reader";

/// Where the reader looks.
#[derive(Clone, Debug)]
pub struct Places {
    /// The home of the app's user.
    pub home: PathBuf,
    /// The folder of the user's manager: `/run/user/<uid>`.
    pub runtime: PathBuf,
}

fn open(path: &Path) -> Result<Option<File>, String> {
    sw_files::open(path).map_err(|error| format!("cannot open a log: {error}"))
}

/// The log of an app that 0.1.0 started. Podman keeps it beside the container, whose id is in a file of the unit.
fn of_0_1_0(places: &Places, app: &str) -> Result<Option<File>, String> {
    let id = sw_files::read(&places.runtime.join(format!("starwalk-{app}.cid")), 128)
        .map_err(|error| format!("cannot read the id of the container: {error}"))?;
    let id = id.and_then(|bytes| String::from_utf8(bytes).ok());
    let Some(id) = id.as_deref().map(str::trim) else {
        return Ok(None);
    };
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the id of the container is not one".to_owned());
    }
    let containers = ".local/share/containers/storage/overlay-containers";
    let log = places.home.join(containers).join(id);
    open(&log.join("userdata/ctr.log"))
}

/// The files with these names in the folder of the logs, each one once: the file in use has two names.
fn named(home: &Path, names: &[String]) -> Result<Vec<File>, String> {
    let folder = home.join("logs");
    let mut files: Vec<File> = Vec::new();
    for name in names {
        let Some(file) = open(&folder.join(name))? else {
            continue;
        };
        let which = |file: &File| file.metadata().map(|m| (m.dev(), m.ino())).ok();
        if files.iter().all(|other| which(other) != which(&file)) {
            files.push(file);
        }
    }
    Ok(files)
}

/// The files of one container, the newest first (C9 9.2 point 7).
fn files(places: &Places, form: u32, container: &str, failed: bool) -> Result<Vec<File>, String> {
    if failed {
        return named(&places.home, &[format!("{container}{FAILED}")]);
    }
    if form == 1 {
        return Ok(of_0_1_0(places, container)?.into_iter().collect());
    }
    in_use(&places.home, container)
}

/// The files of a container that runs. The helper may give them other names while they are opened: then a file is missing
/// or in the wrong place, and they are opened again.
fn in_use(home: &Path, container: &str) -> Result<Vec<File>, String> {
    let names = logfiles::names(container);
    let second = || {
        let path = home.join("logs").join(names.get(1)?);
        let found = std::fs::symlink_metadata(path).ok()?;
        Some((found.dev(), found.ino()))
    };
    let mut tries = 0;
    loop {
        let before = second();
        let files = named(home, &names)?;
        tries += 1;
        if second() == before || tries == TRIES {
            return Ok(files);
        }
    }
}

fn clock() -> Result<Moment, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970".to_owned())?;
    let thousandths = u16::try_from(now.subsec_millis()).unwrap_or(0);
    Ok((now.as_secs(), thousandths))
}

/// Keeps the last lines of a container that did not get healthy, in a file of their own (C2 3.9). `check` says that it
/// was the first check, whose lines have a file of their own. Else only those from `from` on are of that try: the
/// version before it wrote into the same file.
///
/// # Errors
/// A file cannot be read or written.
pub fn keep(
    home: &Path,
    container: &str,
    check: bool,
    from: Moment,
    within: Duration,
) -> Result<(), String> {
    let until = Instant::now() + within;
    let mut asked = Lines {
        lines: Some(KEPT),
        since: Some(from.0).filter(|&since| since > 0),
        ..Lines::default()
    };
    // The newest part first. One answer holds fewer lines when they are long.
    let mut parts: Vec<String> = Vec::new();
    while let Some(left) = asked.lines.filter(|&left| left > 0) {
        let files = Files {
            container: container.to_owned(),
            files: if check {
                named(home, &[format!("{container}{CHECK}")])?
            } else {
                in_use(home, container)?
            },
        };
        let found = lines::read(vec![files], &asked, clock()?, until, lines::LEAP_FROM)
            .map_err(|error| format!("cannot read a log: {error}"))?;
        if found.lines == 0 {
            break;
        }
        let shown = lines::check_form(&found.body).map_err(|code| format!("a log: {code}"))?;
        let ours = shown.iter().filter(|line| line.moment >= from);
        // As Podman writes them, so that they are read like every other log.
        parts.push(
            ours.map(|line| format!("{} stdout F {}\n", lines::utc(line.moment), line.text))
                .collect(),
        );
        asked.lines = Some(left.saturating_sub(found.lines));
        asked.before = found.next;
        if asked.before.is_none() {
            break;
        }
    }
    parts.reverse();
    let path = home.join("logs").join(format!("{container}{FAILED}"));
    sw_files::replace(
        &path,
        None,
        parts.concat().as_bytes(),
        0o600,
        Owner::current(),
    )
    .map_err(|error| format!("cannot write the lines: {error}"))
}

/// What the reader gives back: the header of an answer, an empty line, and the body.
fn written(call: &Hcall, found: &Found) -> Result<Vec<u8>, Refusal> {
    let header = Logs {
        node: NO_NODE.to_owned(),
        id: call.id.clone().ok_or(Refusal::BadFormat)?,
        target: call.target.clone(),
        container: call.container.clone(),
        failed: call.lines.failed,
        time: 1,
        lines: found.lines,
        bytes: u32::try_from(found.body.len()).map_err(|_| Refusal::TooLarge)?,
        next: found.next,
        oldest: found.oldest,
        counted: found.counted,
        slots: found.slots.clone(),
        body: sha256(&found.body)?,
    };
    let mut bytes = header.to_bytes()?;
    bytes.push(b'\n');
    bytes.extend_from_slice(&found.body);
    Ok(bytes)
}

/// Reads the lines that a `logs` call asks for, of these containers, as the user that runs this.
///
/// # Errors
/// The call is not one, or a file cannot be read.
pub fn answer(
    question: &[u8],
    places: &Places,
    form: u32,
    containers: &[&str],
    within: Duration,
) -> Result<Vec<u8>, String> {
    let until = Instant::now() + within;
    let call = Hcall::parse(question, Verb::Logs, Direction::Request)
        .map_err(|_| "the question is not one".to_owned())?;
    let now = clock()?;
    let mut logs = Vec::new();
    for container in containers {
        logs.push(Files {
            container: (*container).to_owned(),
            files: files(places, form, container, call.lines.failed)?,
        });
    }
    let found = lines::read(logs, &call.lines, now, until, lines::LEAP_FROM)
        .map_err(|error| format!("cannot read a log: {error}"))?;
    written(&call, &found).map_err(|code| format!("the answer cannot be written: {code}"))
}

/// Checks what the reader gave back: that it is an answer to this very question, about these containers.
pub(crate) fn checked(
    raw: &[u8],
    call: &Hcall,
    containers: &[String],
) -> Result<(Logs, Vec<u8>), Refusal> {
    let bad = Refusal::BadFormat;
    // A header has no empty line in it.
    let at = raw.windows(2).position(|two| two == b"\n\n").ok_or(bad)?;
    let (header, body) = raw.split_at(at + 2);
    let header = Logs::parse(header.strip_suffix(b"\n").ok_or(bad)?)?;
    let shown = lines::check(&header, body)?;
    let same = header.node == NO_NODE
        && Some(&header.id) == call.id.as_ref()
        && header.target == call.target
        && header.container == call.container
        && header.failed == call.lines.failed;
    let known = shown.iter().all(|line| {
        line.container
            .is_some_and(|name| containers.iter().any(|known| known == name))
    });
    if !same || !known || !lines::answers(&header, &shown, &call.lines) {
        return Err(bad);
    }
    Ok((header, body.to_vec()))
}
