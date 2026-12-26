//! The policy file on disk (C3 4) and what a node does when it cannot use it (C3 5). The owner
//! file is checked the same way (C4 3).
//!
//! The facts of a file come through a trait, so the rules run anywhere. The helper (step 1.2)
//! reads them from Linux.

use sw_docs::Policy;
use sw_docs::policy::SCHEMA;

/// The most bytes in a policy file (C3 4).
pub const MAX_POLICY_BYTES: u64 = 65_536;

/// The most bytes in an owner file (C4 3).
pub const MAX_OWNER_BYTES: u64 = 2_048;

/// What a name in a folder is, when it is opened without following links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A symbolic link.
    Link,
    /// Anything else: a folder, a pipe, a device.
    Other,
}

/// The facts of a file that C3 4 asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    /// What it is.
    pub kind: Kind,
    /// The user that owns it.
    pub uid: u32,
    /// The group that owns it.
    pub gid: u32,
    /// Its permission bits.
    pub mode: u32,
    /// Its size in bytes.
    pub len: u64,
}

/// The facts of one folder above a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Folder {
    /// The user that owns it.
    pub uid: u32,
    /// Its permission bits.
    pub mode: u32,
}

/// Why a file cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// There is no file.
    Missing,
    /// It is a link, a folder or something else.
    NotAFile,
    /// The owner or the group is not root.
    NotRootOwned,
    /// The group or others may write it.
    Writable,
    /// A folder above it is not root's, or the group or others may write it.
    Folder,
    /// It is over its limit.
    TooLarge,
}

/// The write bits of the group and of others.
const OTHERS_WRITE: u32 = 0o022;

/// The rules of C3 4 for a file that the helper reads: a regular file, root's, that only root can
/// write, in folders that only root can change, and no larger than `max` bytes.
///
/// # Errors
/// The first rule that fails.
pub fn usable(facts: &Facts, folders: &[Folder], max: u64) -> Result<(), Unusable> {
    if facts.kind != Kind::File {
        return Err(Unusable::NotAFile);
    }
    if facts.uid != 0 || facts.gid != 0 {
        return Err(Unusable::NotRootOwned);
    }
    if facts.mode & OTHERS_WRITE != 0 {
        return Err(Unusable::Writable);
    }
    if folders
        .iter()
        .any(|folder| folder.uid != 0 || folder.mode & OTHERS_WRITE != 0)
    {
        return Err(Unusable::Folder);
    }
    if facts.len > max {
        return Err(Unusable::TooLarge);
    }
    Ok(())
}

/// A file as it was read: its facts, the folders above it, and its bytes.
#[derive(Clone, Debug)]
pub struct Opened {
    /// The file's facts.
    pub facts: Facts,
    /// Every folder above it.
    pub folders: Vec<Folder>,
    /// Its bytes, read once into memory.
    pub bytes: Vec<u8>,
}

/// The two files that a policy can come from.
pub trait PolicyFiles {
    /// The policy file, or `None` when there is none.
    fn policy(&self) -> Option<Opened>;
    /// The bytes of the last policy that loaded, kept by the helper, root only.
    fn last_good(&self) -> Option<Vec<u8>>;
}

/// The policy in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InForce {
    /// The policy.
    pub policy: Policy,
    /// The bytes it was read from.
    pub bytes: Vec<u8>,
}

/// What a load found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// The policy to decide from, or none: then every intent is `policy_denied` (C3 5).
    pub in_force: Option<InForce>,
    /// The policy file cannot be used. Reports say `policy_invalid`.
    pub invalid: bool,
    /// The file loaded, so the helper keeps its bytes as the last good copy.
    pub keep_as_last_good: bool,
}

/// Loads the policy of a node: the file when it can be used, else the last good copy, else
/// nothing. It never guesses what a broken file meant.
#[must_use]
pub fn load(node: &str, files: &impl PolicyFiles) -> Loaded {
    let current = files.policy().and_then(|opened| {
        usable(&opened.facts, &opened.folders, MAX_POLICY_BYTES).ok()?;
        for_node(node, opened.bytes)
    });
    match current {
        Some(in_force) => Loaded {
            in_force: Some(in_force),
            invalid: false,
            keep_as_last_good: true,
        },
        None => Loaded {
            in_force: files.last_good().and_then(|bytes| for_node(node, bytes)),
            invalid: true,
            keep_as_last_good: false,
        },
    }
}

/// Why the policy file cannot be used, for the person who edits it, or `None` when it can. The words are ours: none
/// come from the file, so they are safe to print and to put in an answer (C10 4.3).
#[must_use]
pub fn explain(node: &str, file: Option<&Opened>) -> Option<String> {
    let Some(file) = file else {
        return Some("there is no file".to_owned());
    };
    if let Err(why) = usable(&file.facts, &file.folders, MAX_POLICY_BYTES) {
        let words = match why {
            Unusable::Missing => "there is no file",
            Unusable::NotAFile => "it is a link or not a regular file",
            Unusable::NotRootOwned => "it does not belong to root: run sudo chown root:root on it",
            Unusable::Writable => "others than root may write it: run sudo chmod 644 on it",
            Unusable::Folder => "others than root may write a folder above it",
            Unusable::TooLarge => "it is larger than 64 KiB",
        };
        return Some(words.to_owned());
    }
    explain_text(&file.bytes).or_else(|| {
        let policy = Policy::parse(&file.bytes).ok()?;
        (!policy.applies_to.contains(node))
            .then(|| format!("applies_to does not name this server, {node}"))
    })
}

/// Why these bytes are no policy, or `None` when they are one. The words are ours, as in [`explain`].
#[must_use]
pub fn explain_text(bytes: &[u8]) -> Option<String> {
    if let Some(number) = sw_text::refused_at(bytes, &SCHEMA) {
        return Some(format!("line {number}: {}", wrong_line(bytes, number)));
    }
    match sw_text::parse(bytes, &SCHEMA).and_then(|doc| Policy::from_document(&doc)) {
        // No one line is at fault.
        Err(_) if bytes.is_empty() => Some("it is empty".to_owned()),
        Err(_) if !bytes.ends_with(b"\n") => {
            Some("the last line has no end: press Enter after it".to_owned())
        }
        Err(_) => Some("it has a line that is too long".to_owned()),
        Ok(policy) => policy.broken_rule().map(str::to_owned),
    }
}

/// What is wrong with a line that the reader refused: the mistakes that people make by hand, and otherwise that it is
/// not what belongs there.
fn wrong_line(bytes: &[u8], number: usize) -> &'static str {
    let line = |n: usize| bytes.split(|b| *b == b'\n').nth(n.wrapping_sub(1));
    // Behind the last line there is one more, empty piece.
    let lines = bytes.iter().filter(|b| **b == b'\n').count();
    let Some(raw) = line(number).filter(|_| number <= lines) else {
        return "something is missing at the end";
    };
    let text = String::from_utf8_lossy(raw);
    if raw.ends_with(b"\r") {
        return "it ends as on Windows. Save the file with Unix line ends";
    }
    if !raw.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return "it has a tab, or a character that is not plain ASCII";
    }
    if text.is_empty() {
        return "an empty line belongs only before a section, one at a time";
    }
    if text.trim_start().starts_with('#') || text.trim_start().starts_with("//") {
        return "a comment. The file takes none";
    }
    if text.starts_with(' ') || text.ends_with(' ') {
        return "a space at the start or the end";
    }
    if text.starts_with('[') {
        let before = line(number.wrapping_sub(1)).unwrap_or_default();
        return if before.is_empty() {
            "a section that does not belong here. The order is environment, app, signer, and each kind is in alphabetical order"
        } else {
            "a section starts after one empty line, or a setting before it is missing"
        };
    }
    let name = |key: &str| key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let Some((key, value)) = text.split_once(" = ").filter(|(key, _)| name(key)) else {
        return "it is not a setting. A setting is a name, a space, an equals sign, a space and a value";
    };
    let known = SCHEMA
        .fields
        .iter()
        .chain(SCHEMA.sections.iter().flat_map(|s| s.fields))
        .find(|field| field.name == key);
    let Some(field) = known else {
        return "a setting that this file does not have";
    };
    if field.ty.check(value).is_ok() {
        return "a setting that does not belong here, or one before it is missing. The settings have a fixed order";
    }
    if key.starts_with("key_") {
        return "not a public key alone. Leave out the comment at its end";
    }
    if value.contains(", ") || value.contains(" ,") {
        return "a list with a space in it. Only commas go between";
    }
    if value.contains(',') {
        return "a list that is not in alphabetical order, or has something in it twice or of the wrong form";
    }
    "a value that this setting does not take"
}

/// The bytes as a policy for this node: they parse, keep the rules of C3 3.3, and name it.
fn for_node(node: &str, bytes: Vec<u8>) -> Option<InForce> {
    let policy = Policy::parse(&bytes).ok()?;
    policy
        .applies_to
        .contains(node)
        .then_some(InForce { policy, bytes })
}
