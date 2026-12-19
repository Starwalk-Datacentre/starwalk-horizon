//! The policy file on disk (C3 4) and what a node does when it cannot use it (C3 5). The owner
//! file is checked the same way (C4 3).
//!
//! The facts of a file come through a trait, so the rules run anywhere. The helper (step 1.2)
//! reads them from Linux.

use sw_docs::Policy;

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

/// The bytes as a policy for this node: they parse, keep the rules of C3 3.3, and name it.
fn for_node(node: &str, bytes: Vec<u8>) -> Option<InForce> {
    let policy = Policy::parse(&bytes).ok()?;
    policy
        .applies_to
        .contains(node)
        .then_some(InForce { policy, bytes })
}
