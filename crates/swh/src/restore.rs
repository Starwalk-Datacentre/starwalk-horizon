//! `swh restore` (C9 10.3). The whole file is read and checked before anything of the install is written. What
//! it holds then takes the place of what the host holds. No path, owner or mode comes from the file: they are
//! those of section 6. A removal that this host made is never undone. `swh upgrade --rollback` puts a snapshot
//! back with the same rules.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::ops::RangeInclusive;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use sw_backup::{BackupHeader, Item, Kind, MOST_ENTRIES, Opener, read_body, read_header};
use sw_docs::config::Mode;
use sw_docs::{Config, Denylist, Icall, IssuerState, NodeRecord, NodeSerials, Op, Stored};
use sw_horizon::{issuer, registry};
use sw_pki::{Kind as CaKind, check_key, inspect, pem_decode, pem_decode_secret};
use sw_store::{PEOPLE_VERSION, VIEW_OLDEST, VIEW_VERSION};
use zeroize::Zeroizing;

use crate::HERE;
use crate::backup::size;
use crate::data::{self, Interruptible, failed};
use crate::golive::{UP_WITHIN, seal_keys, wait_for};
use crate::host::{Host, systemctl};
use crate::install::{self, numbers};
use crate::paths::Paths;
use crate::report::Report;
use crate::{Fail, confirm, doctor, enrol, files};
use sw_release::Version;

/// The start of a database or a frame that is read to check it.
const HEAD: u64 = 100;

/// What a file holds, checked. The CA keys stay in memory. The config and the denylist are written from what was
/// parsed, and the rest is staged.
pub(crate) struct Contents {
    pub config: Config,
    pub denylist: Denylist,
    pub records: BTreeMap<String, NodeRecord>,
    pub keys: Option<[Zeroizing<Vec<u8>>; 2]>,
    staged: Vec<(Item, PathBuf)>,
    names: HashSet<Item>,
}

fn database(head: &[u8], versions: RangeInclusive<i64>) -> Result<(), String> {
    match data::schema_of(head) {
        Some(version) if versions.contains(&i64::from(version)) => Ok(()),
        Some(version) => Err(format!(
            "its database is of version {version}, which this release does not read"
        )),
        None => Err("it is not a database".to_owned()),
    }
}

/// Checks the bytes of one entry that has no parsed form to keep.
fn check(item: &Item, bytes: &[u8]) -> Result<(), String> {
    let refused = |why: sw_text::Refusal| why.code().to_owned();
    match item {
        Item::IssuerState => IssuerState::parse(bytes).map(drop).map_err(refused),
        Item::Serials(node) => NodeSerials::parse(bytes)
            .and_then(|serials| serials.check_file_name(node))
            .map_err(refused),
        Item::Position(_) => Stored::parse(bytes).map(drop).map_err(refused),
        Item::AccessCa | Item::AgentCa => {
            let text = std::str::from_utf8(bytes).map_err(|_| "it is not text".to_owned())?;
            let der = pem_decode(text, "CERTIFICATE").map_err(|e| e.to_string())?;
            inspect(&der).map(drop).map_err(|e| e.to_string())
        }
        Item::AppDb => database(bytes, 2..=PEOPLE_VERSION),
        Item::ViewDb => database(bytes, VIEW_OLDEST..=VIEW_VERSION),
        _ => Ok(()),
    }
}

/// Whether a CA key is one of its kind.
fn ca_key(item: &Item, bytes: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "it is not text".to_owned())?;
    let der = pem_decode_secret(text, "PRIVATE KEY").map_err(|e| e.to_string())?;
    let kind = if *item == Item::AccessKey {
        CaKind::Access
    } else {
        CaKind::Agent
    };
    check_key(kind, &der).map_err(|e| e.to_string())
}

/// Reads a body to its end and checks every entry. With a staging folder, what takes the place of the host's
/// files is written there, under numbers, as it is read.
pub(crate) fn read_contents(
    input: &mut dyn Read,
    kind: Kind,
    staging: Option<&Path>,
) -> Result<Contents, Fail> {
    let mut config = None;
    let mut denylist = None;
    let mut records = BTreeMap::new();
    let (mut access, mut agent) = (None, None);
    let mut staged = Vec::new();
    let mut names = HashSet::new();
    read_body(input, kind, &mut |item, _, from| {
        let wrong = |why: String| {
            sw_backup::Error::Refused(format!("{} in it is not right: {why}", item.name()))
        };
        let parsed = |why: sw_text::Refusal| wrong(why.code().to_owned());
        names.insert(item.clone());
        if item.is_key() {
            // Room for the whole key at once, so that no copy is left behind.
            let mut bytes = Zeroizing::new(Vec::with_capacity(8192));
            from.read_to_end(&mut bytes)?;
            ca_key(item, &bytes).map_err(wrong)?;
            match item {
                Item::AccessKey => access = Some(bytes),
                _ => agent = Some(bytes),
            }
            return Ok(());
        }
        // Of a database or a frame the start is checked. The other entries are small and read whole.
        let most = match item {
            Item::AppDb | Item::ViewDb | Item::Inbox(_) => HEAD,
            _ => item.limit(),
        };
        let mut head = Vec::new();
        Read::take(&mut *from, most).read_to_end(&mut head)?;
        check(item, &head).map_err(wrong)?;
        match item {
            Item::Config => config = Some(Config::parse(&head).map_err(parsed)?),
            Item::Denylist => denylist = Some(Denylist::parse(&head).map_err(parsed)?),
            Item::Node(node) => {
                let record = NodeRecord::parse(&head).map_err(parsed)?;
                record.check_file_name(node).map_err(parsed)?;
                records.insert(node.clone(), record);
            }
            _ => {}
        }
        let Some(folder) = staging else {
            return Ok(());
        };
        if matches!(item, Item::Config | Item::Denylist) {
            return Ok(());
        }
        let path = folder.join(staged.len().to_string());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(&head)?;
        io::copy(from, &mut file)?;
        file.sync_all()?;
        staged.push((item.clone(), path));
        Ok(())
    })
    .map_err(|e| Fail::Failed(e.to_string()))?;
    let missing = || Fail::Failed("the file lacks a part that it needs".to_owned());
    Ok(Contents {
        config: config.ok_or_else(missing)?,
        denylist: denylist.ok_or_else(missing)?,
        records,
        keys: access.zip(agent).map(|(a, b)| [a, b]),
        staged,
        names,
    })
}

/// A folder of root's for what is being restored, gone when it is dropped.
pub(crate) struct Staging(pub PathBuf);

impl Staging {
    /// On the disk that the data is on. What an earlier run left goes first.
    pub(crate) fn new(paths: &Paths) -> Result<Staging, Fail> {
        let state = &paths.layout.state;
        if let Ok(entries) = fs::read_dir(state) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(".restore-") {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        let path = state.join(format!(".restore-{}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(failed(&path.display().to_string()))?;
        Ok(Staging(path))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a host holds that a restore never undoes.
#[derive(Default)]
pub(crate) struct Kept {
    pub(crate) denylist: Option<Denylist>,
    /// The servers that are revoked here.
    revoked: BTreeSet<String>,
    /// The servers whose certificate serials the issuer recorded here.
    serials: BTreeSet<String>,
    /// The people who are revoked here.
    people: Vec<String>,
}

fn listed(folder: &Path) -> Result<Vec<String>, Fail> {
    sw_horizon::files::names(folder, MOST_ENTRIES).map_err(failed(&folder.display().to_string()))
}

/// What this host holds that must stay.
pub(crate) fn kept(paths: &Paths, out: &mut Report<'_>) -> Result<Kept, Fail> {
    let mut kept = Kept::default();
    let list = paths.layout.denylist();
    if files::there(&list) {
        let most = Item::Denylist.limit();
        let read = sw_files::read(&list, most)
            .ok()
            .flatten()
            .and_then(|bytes| Denylist::parse(&bytes).ok());
        kept.denylist = Some(read.ok_or_else(|| {
            Fail::Failed(format!(
                "the denylist of this host cannot be read, so what it removed cannot be kept. To restore without \
                 it, move it away first: sudo mv {} /root/denylist.damaged",
                list.display()
            ))
        })?);
    }
    for node in listed(&paths.layout.registry())? {
        if matches!(
            registry::look(&paths.layout, &node),
            registry::Lookup::Revoked(_)
        ) {
            kept.revoked.insert(node);
        }
    }
    let serials = paths.layout.state.join("issuer/nodes");
    for node in listed(&serials)? {
        let read = sw_files::read(&serials.join(&node), Item::Serials(node.clone()).limit())
            .ok()
            .flatten()
            .and_then(|bytes| NodeSerials::parse(&bytes).ok());
        if read.is_some_and(|record| record.check_file_name(&node).is_ok()) {
            kept.serials.insert(node);
        }
    }
    let app = paths.layout.app_db();
    if app.exists() {
        match sw_store::revoked_people(&app) {
            Ok(names) => kept.people = names,
            Err(why) => out.line(&format!(
                "Warning: the people of this host cannot be read ({why}). The certificates of those it removed \
                 stay on the denylist."
            )),
        }
    }
    Ok(kept)
}

/// The entries of this host's denylist and of the file's. What is old enough to be dropped goes when there are
/// too many (C7 10).
pub(crate) fn merged(file: &Denylist, host: Option<&Denylist>, now: u64) -> Result<Denylist, Fail> {
    let mut list = host.cloned().unwrap_or_else(|| Denylist::new(now));
    for entry in &file.entries {
        list.add(entry.clone(), now).map_err(|_| {
            Fail::Failed(
                "the file and this host hold more removals together than the denylist can"
                    .to_owned(),
            )
        })?;
    }
    list.updated = now;
    Ok(list)
}

fn sidecars(database: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    ["-journal", "-wal", "-shm"].into_iter().map(|end| {
        let mut name = database.as_os_str().to_owned();
        name.push(end);
        PathBuf::from(name)
    })
}

fn gone(path: &Path) -> Result<(), Fail> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(failed(&path.display().to_string())(e)),
    }
}

/// Puts one staged file in its place, with the owner and mode of section 6.
fn put(paths: &Paths, host: &dyn Host, item: &Item, from: &Path) -> Result<(), Fail> {
    let place = data::place(paths, item)
        .ok_or_else(|| Fail::Failed(format!("{} has no place", item.name())))?;
    let what = place.path.display().to_string();
    // The installer makes every folder but the issuer's records of servers.
    if let Some(folder) = place.path.parent()
        && !folder.exists()
    {
        install::folder(host, folder, place.owner, place.group, 0o700)?;
    }
    if matches!(item, Item::AppDb | Item::ViewDb) {
        for sidecar in sidecars(&place.path) {
            gone(&sidecar)?;
        }
    }
    match fs::rename(from, &place.path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
            fs::copy(from, &place.path).map_err(failed(&what))?;
        }
        Err(e) => return Err(failed(&what)(e)),
    }
    fs::set_permissions(&place.path, fs::Permissions::from_mode(place.mode))
        .map_err(failed(&what))?;
    let (uid, gid) = numbers(host, place.owner, place.group)?;
    host.chown(&place.path, uid, gid).map_err(failed(&what))
}

/// Puts what was read in place of what the host holds. The writers and the issuer are stopped. `denylist` is the
/// file's with what the host had.
pub(crate) fn apply(
    paths: &Paths,
    host: &dyn Host,
    contents: &Contents,
    kept: &Kept,
    denylist: &Denylist,
    now: u64,
) -> Result<(), Fail> {
    let layout = &paths.layout;
    let refused =
        |what: &str, why: sw_text::Refusal| Fail::Failed(format!("{what}: {}", why.code()));
    // The removals go first. This list holds the file's and this host's, so it is right from here on.
    let bytes = denylist
        .to_bytes()
        .map_err(|why| refused("the denylist", why))?;
    let list = layout.denylist();
    files::write(&list, &bytes, 0o644).map_err(failed("the denylist"))?;
    let (uid, gid) = numbers(host, "swh-issuer", "swh-issuer")?;
    host.chown(&list, uid, gid)
        .map_err(failed("the denylist"))?;
    // The people are settled before their database takes its place, so that one that brings back a person
    // removed here is never there.
    for (item, from) in &contents.staged {
        if *item == Item::AppDb {
            sw_store::settle_restored(from, &kept.people, now)
                .map_err(|why| Fail::Failed(format!("the people: {why}")))?;
        }
    }
    // What the file does not hold goes, so that the two do not mix.
    for node in listed(&layout.registry())? {
        if !contents.names.contains(&Item::Node(node.clone())) && !kept.revoked.contains(&node) {
            gone(&layout.registry().join(node))?;
        }
    }
    for node in listed(&layout.positions())? {
        if !contents.names.contains(&Item::Position(node.clone())) {
            gone(&layout.positions().join(node))?;
        }
    }
    for file in listed(&layout.inbox())? {
        if !contents.names.contains(&Item::Inbox(file.clone())) {
            gone(&layout.inbox().join(file))?;
        }
    }
    let serials = layout.state.join("issuer/nodes");
    for node in listed(&serials)? {
        if !contents.names.contains(&Item::Serials(node.clone())) && !kept.serials.contains(&node) {
            gone(&serials.join(node))?;
        }
    }
    if !contents.names.contains(&Item::ViewDb) {
        let view = layout.view_db();
        gone(&view)?;
        for sidecar in sidecars(&view) {
            gone(&sidecar)?;
        }
    }
    for (item, from) in &contents.staged {
        match item {
            // This host's word on a server it removed, and its own record of serials, which is newer.
            Item::Node(node) if kept.revoked.contains(node) => {}
            Item::Serials(node) if kept.serials.contains(node) => {}
            _ => put(paths, host, item, from)?,
        }
    }
    let config = contents
        .config
        .to_bytes()
        .map_err(|why| refused("horizon.conf", why))?;
    files::write(&layout.config, &config, 0o644).map_err(failed("horizon.conf"))?;
    // Work that was queued is not sent.
    if let Ok(entries) = fs::read_dir(layout.outbox()) {
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                fs::remove_dir_all(&path).map_err(failed("the outbox"))?;
            } else {
                gone(&path)?;
            }
        }
    }
    Ok(())
}

const SOCKETS: [&str; 2] = [
    "starwalk-horizon-issuer.socket",
    "starwalk-horizon-issuer-root.socket",
];
const ISSUER: &str = "starwalk-horizon-issuer.service";

/// Stops the issuer and its sockets, which would start it again.
pub(crate) fn stop_issuer(host: &dyn Host) -> Result<(), Fail> {
    systemctl(host, &["stop", SOCKETS[0], SOCKETS[1], ISSUER]).map_err(Fail::Failed)?;
    Ok(())
}

/// Starts the issuer's sockets and the issuer.
pub(crate) fn start_issuer(host: &dyn Host) -> Result<(), Fail> {
    systemctl(host, &["enable", "--now", SOCKETS[0], SOCKETS[1]]).map_err(Fail::Failed)?;
    systemctl(host, &["enable", ISSUER]).map_err(Fail::Failed)?;
    systemctl(host, &["restart", ISSUER]).map_err(Fail::Failed)?;
    wait_for(host, &[ISSUER], UP_WITHIN)
}

/// Starts the web, listener and parse units, to run at every boot.
pub(crate) fn start_horizon(host: &dyn Host) -> Result<(), Fail> {
    let units = [
        "starwalk-horizon-web.service",
        "starwalk-horizon-agent.service",
        "starwalk-horizon-parse.path",
    ];
    systemctl(host, &["enable", "--now", units[0], units[1], units[2]]).map_err(Fail::Failed)?;
    wait_for(host, &units[..2], UP_WITHIN)
}

/// Stops setup for good, so that a restore takes its place.
fn stop_setup(paths: &Paths, host: &dyn Host) -> Result<(), Fail> {
    // Gone first: when the setup unit stops it finishes setup if this file is there.
    gone(&paths.layout.setup().join("finish"))?;
    for args in [
        ["stop", "starwalk-horizon-setup.service"].as_slice(),
        &["disable", "--now", "starwalk-horizon-live.path"],
        &["stop", "starwalk-horizon-issuer-setup.socket"],
    ] {
        systemctl(host, args).map_err(Fail::Failed)?;
    }
    Ok(())
}

/// The folders that only setup uses go once the restore has taken its place (C9 6). Until then `swh setup` still
/// starts it. Nothing is removed through a link.
fn remove_setup_folders(paths: &Paths) -> Result<(), Fail> {
    for folder in [paths.layout.bootstrap(), paths.layout.setup()] {
        match fs::remove_dir_all(&folder) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed(&folder.display().to_string())(e)),
        }
    }
    Ok(())
}

/// Opens the file and reads its header, which needs no passphrase.
fn open(input: &Path) -> Result<(File, Vec<u8>, BackupHeader, u64), Fail> {
    let what = input.display().to_string();
    let mut file = File::open(input).map_err(failed(&what))?;
    let found = file.metadata().map_err(failed(&what))?;
    if !found.is_file() {
        return Err(Fail::Failed(format!("{what} is not a file")));
    }
    let why = |e: sw_backup::Error| Fail::Failed(format!("{what}: {e}"));
    let bytes = read_header(&mut file).map_err(why)?;
    let header = BackupHeader::parse(&bytes).map_err(why)?;
    Ok((file, bytes, header, found.len()))
}

fn servers(count: usize) -> String {
    match count {
        1 => "1 server".to_owned(),
        n => format!("{n} servers"),
    }
}

/// What the person restoring must hear (C9 10.3).
fn say_what_is_lost(config: &Config, created: u64, set_up: bool, out: &mut Report<'_>) {
    let then = data::utc(created);
    out.line("");
    out.line("What the backup cannot bring back:");
    out.line(&format!(
        "  - It answers as {}. Reach this Horizon by that address: its certificates name it.",
        config.address
    ));
    out.line(&if set_up {
        format!(
            "  - A person or server removed after {then} is back, unless this host had removed it."
        )
    } else {
        format!("  - A person or server removed after {then} is back. Remove them again.")
    });
    out.line("  - A server added after then is not known here. Add it again.");
    out.line(
        "  - A person who renewed their certificate after then needs: sudo swh recover <person>",
    );
    out.line("  - Work approved and not delivered is not sent. Propose it again.");
}

/// Enrols this machine as the server that it is in the file, when it is not that already, as after a restore
/// onto another machine.
fn this_machine(
    paths: &Paths,
    host: &dyn Host,
    config: &Config,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    let (Mode::Single, Some(node)) = (config.mode, config.node.as_deref()) else {
        return Ok(());
    };
    match registry::look(&paths.layout, node) {
        registry::Lookup::Revoked(_) => {
            out.line(&format!(
                "This machine was removed as the server {node} here, so it is not enrolled."
            ));
            return Ok(());
        }
        // The node of this machine holds the key that is recorded: it is that server, and is left alone.
        registry::Lookup::Active(record)
            if enrol::node_key(paths).is_ok_and(|key| key.as_ref() == Some(&record.report_key)) =>
        {
            return Ok(());
        }
        _ => {}
    }
    enrol::install_node(paths, host)
        .and_then(|()| enrol::enrol_local(paths, host, out))
        .map_err(|why| {
            Fail::Failed(format!(
                "this machine is not enrolled as {node} yet: {why}. Try again with: sudo swh enrol-local"
            ))
        })?;
    out.line("Other signers and limits of its old policy are not in the backup: add them again.");
    out.line("If you moved to this machine, turn the old one off: its certificate is still good.");
    Ok(())
}

/// `swh restore --input <file> [--verify-only]`.
///
/// # Errors
/// Not root, no install, a newer file, a wrong passphrase or a damaged file, and then nothing is changed; or a
/// step that did not work.
pub fn restore(
    paths: &Paths,
    host: &dyn Host,
    input: &Path,
    verify_only: bool,
    stop: &AtomicBool,
    out: &mut Report<'_>,
) -> Result<(), Fail> {
    if !host.root() {
        return Err(Fail::Unusable("run it with sudo".to_owned()));
    }
    if host.user("swh-issuer").is_none() || !paths.units.join(ISSUER).exists() {
        return Err(Fail::Unusable(
            "install Horizon on this host first, then restore into it".to_owned(),
        ));
    }
    let (file, header_bytes, header, length) = open(input)?;
    let here = Version::parse(HERE)
        .and_then(|v| v.base())
        .ok_or_else(|| Fail::Failed(format!("{HERE} is not a version")))?;
    let (major, minor, patch) = header.release;
    let made = format!(
        "made on {} by v{major}.{minor}.{patch}",
        data::utc(header.created)
    );
    if header.release > here {
        return Err(Fail::Failed(format!(
            "this backup was {made}, which is newer than this v{HERE}. Upgrade first: sudo swh upgrade"
        )));
    }
    let room = length.saturating_add(256 * 1024 * 1024);
    if !verify_only
        && host
            .free_bytes(&paths.layout.state)
            .is_some_and(|free| free < room)
    {
        return Err(Fail::Failed(format!(
            "not enough room: {} of free space is needed for {}",
            size(room),
            paths.layout.state.display()
        )));
    }
    let passphrase = host
        .secret("The passphrase of the backup: ")
        .map_err(|why| Fail::Failed(why.to_string()))?;
    let key = sw_password::backup_key(&passphrase, &header.salt)
        .map_err(|_| Fail::Failed("the key of the passphrase could not be made".to_owned()))?;
    drop(passphrase);
    let opener = Opener::new(file, &header_bytes, &key).map_err(|e| Fail::Failed(e.to_string()))?;
    let mut body = Interruptible {
        inner: opener,
        stop,
    };
    if verify_only {
        let contents = read_contents(&mut body, Kind::Backup, None)?;
        out.line(&format!(
            "The file is whole and can be restored. It was {made}, for {}, with {}.",
            contents.config.address,
            servers(contents.records.len())
        ));
        return Ok(());
    }
    let staging = Staging::new(paths)?;
    let contents = read_contents(&mut body, Kind::Backup, Some(&staging.0))?;
    let Some(keys) = &contents.keys else {
        return Err(Fail::Failed("the file holds no CA keys".to_owned()));
    };
    let set_up = paths.layout.setup_done().exists();
    if set_up {
        out.line(&format!(
            "This Horizon is set up. The people, servers and settings of the backup, {made}, take the place of \
             those here. What this host removed stays removed. A snapshot of what is here is taken first."
        ));
        confirm(host, "Type yes to restore: ")?;
    } else {
        out.line(&format!(
            "Setup has not finished here, so the backup, {made}, takes its place."
        ));
        stop_setup(paths, host)?;
    }
    // Everything that writes stops, and stays stopped until the data is whole again.
    let ran = data::stop_writers(host)?;
    let before = stop_issuer(host).and_then(|()| {
        let held = if set_up {
            let taken = data::snapshot(paths, host, HERE, stop)?;
            out.line(&format!("A snapshot is in {}.", taken.display()));
            kept(paths, out)?
        } else {
            Kept::default()
        };
        let now = data::now();
        let list = merged(&contents.denylist, held.denylist.as_ref(), now)?;
        Ok((held, list, now))
    });
    let (held, list, now) = match before {
        Ok(ready) => ready,
        Err(why) => {
            // Nothing was written: Horizon runs again as it did.
            if set_up {
                let _ = start_issuer(host).and_then(|()| data::start(host, &ran));
            }
            return Err(why);
        }
    };
    let placed = apply(paths, host, &contents, &held, &list, now)
        .and_then(|()| seal_keys(paths, host, keys))
        .and_then(|()| {
            files::write(&paths.layout.setup_done(), b"", 0o644).map_err(failed("setup.done"))
        })
        .and_then(|()| remove_setup_folders(paths))
        .and_then(|()| start_issuer(host))
        .and_then(|()| {
            issuer::call(
                &paths.layout.issuer_root_socket(),
                Op::ServerCerts,
                &Icall::default(),
            )
            .map(drop)
            .map_err(|why| Fail::Failed(format!("the listeners' certificates: {why}")))
        })
        .and_then(|()| start_horizon(host));
    if let Err(why) = placed {
        return Err(Fail::Failed(format!(
            "{why}. The restore did not finish: run the same command again"
        )));
    }
    drop(staging);
    out.line(&format!(
        "Restored the backup {made}, with {}. Everyone signs in again.",
        servers(contents.records.len())
    ));
    let enrolled = this_machine(paths, host, &contents.config, out);
    let checked = doctor::doctor(paths, host, out);
    say_what_is_lost(&contents.config, header.created, set_up, out);
    enrolled.and(checked)
}
