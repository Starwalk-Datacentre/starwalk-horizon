//! Passwords of Horizon's people (contract C7 7.2): the rules of a new one, argon2id, the check of a stored
//! hash, and the key of a backup (C9 10.2). The web process and the setup program use one copy, so that a
//! password that one accepts the other accepts.

use std::sync::{Condvar, Mutex, OnceLock};

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// The fewest and the most characters of a password.
pub const MIN: usize = 12;
pub const MAX: usize = 128;

/// argon2id: 64 MiB, 3 passes, 1 lane, a 32 byte result (C7 7.2).
const MEMORY_KIB: u32 = 65_536;
const PASSES: u32 = 3;
const LANES: u32 = 1;
const OUTPUT: usize = 32;
/// At most this many hashes run at once (C7 7.2): each takes 64 MiB.
const AT_ONCE: usize = 2;

/// The most common passwords, from SecLists (NOTICE says where). Only those of 12 characters or more can match
/// one that the length rule lets through.
pub const COMMON: &str = include_str!("../data/common-passwords.txt");

/// A rule that a new password breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// Fewer than 12 characters. It has this many.
    Short(usize),
    /// More than 128 characters.
    Long,
    /// On the list of common passwords, whatever its capitals.
    Common,
    /// The username, whatever its capitals.
    Username,
}

/// The rules that a new password of `username` breaks, all of them, so that a page can show each.
#[must_use]
pub fn broken(password: &str, username: &str) -> Vec<Broken> {
    let mut found = Vec::new();
    let length = password.chars().count();
    if length < MIN {
        found.push(Broken::Short(length));
    }
    if length > MAX {
        found.push(Broken::Long);
    }
    if is_common(password) {
        found.push(Broken::Common);
    }
    if password.eq_ignore_ascii_case(username) {
        found.push(Broken::Username);
    }
    found
}

fn is_common(password: &str) -> bool {
    COMMON
        .lines()
        .any(|line| line.eq_ignore_ascii_case(password))
}

/// Why a password could not be hashed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed;

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the password could not be hashed")
    }
}

impl std::error::Error for Failed {}

/// A place among the hashes that run at once, given back when dropped.
struct Slot;

static RUNNING: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());

impl Slot {
    fn take() -> Slot {
        let (count, freed) = &RUNNING;
        let mut running = count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *running >= AT_ONCE {
            running = freed
                .wait(running)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *running += 1;
        Slot
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let (count, freed) = &RUNNING;
        let mut running = count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *running = running.saturating_sub(1);
        freed.notify_one();
    }
}

fn argon2() -> Result<Argon2<'static>, Failed> {
    let params = Params::new(MEMORY_KIB, PASSES, LANES, Some(OUTPUT)).map_err(|_| Failed)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// The PHC string of a password, with a new 16 byte random salt. It takes about a second.
///
/// # Errors
/// [`Failed`] if the random source or the library fails.
pub fn hash(password: &str) -> Result<String, Failed> {
    let mut salt = [0u8; 16];
    aws_lc_rs::rand::fill(&mut salt).map_err(|_| Failed)?;
    let _slot = Slot::take();
    argon2()?
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| Failed)
}

/// The salt of a new backup, 16 random bytes.
///
/// # Errors
/// [`Failed`] if the random source fails.
pub fn backup_salt() -> Result<[u8; 16], Failed> {
    let mut salt = [0u8; 16];
    aws_lc_rs::rand::fill(&mut salt).map_err(|_| Failed)?;
    Ok(salt)
}

/// The key of a backup (C9 10.2): argon2id of the passphrase and the salt, at the costs of a password. It takes
/// about a second.
///
/// # Errors
/// [`Failed`] if the library refuses.
pub fn backup_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; OUTPUT]>, Failed> {
    let mut key = Zeroizing::new([0u8; OUTPUT]);
    let _slot = Slot::take();
    argon2()?
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| Failed)?;
    Ok(key)
}

/// Whether the password is the one of this stored hash. A hash with other costs than ours is refused: the
/// stored ones are ours, and a changed one must not make the check cheap or endless.
#[must_use]
pub fn verify(password: &str, stored: &str) -> bool {
    let Ok(hash) = PasswordHash::new(stored) else {
        return false;
    };
    let ours = format!("$argon2id$v=19$m={MEMORY_KIB},t={PASSES},p={LANES}$");
    if !stored.starts_with(&ours) {
        return false;
    }
    let Ok(argon2) = argon2() else {
        return false;
    };
    let _slot = Slot::take();
    argon2.verify_password(password.as_bytes(), &hash).is_ok()
}

/// Spends the time of one check against a hash that no password has, so that a sign in for someone with no
/// password takes as long as a wrong one (C7 7.2). The answer is always no.
#[must_use]
pub fn verify_nothing(password: &str) -> bool {
    static NOTHING: OnceLock<String> = OnceLock::new();
    let stored = NOTHING.get_or_init(|| {
        let mut random = Zeroizing::new([0u8; 32]);
        let _ = aws_lc_rs::rand::fill(&mut random[..]);
        let secret: Zeroizing<String> =
            Zeroizing::new(random.iter().map(|b| format!("{b:02x}")).collect());
        hash(&secret).unwrap_or_default()
    });
    let _ = verify(password, stored);
    false
}

/// The letters of Crockford base32, as activation codes are written.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A new activation code, such as `K7Q2-M9XP`, from 40 random bits (C7 6). The web process makes one for a
/// new person or a reset, and `swh recover` for a lost password.
///
/// # Errors
/// [`Failed`] if the random source fails.
pub fn new_code() -> Result<Zeroizing<String>, Failed> {
    let mut random = [0u8; 5];
    aws_lc_rs::rand::fill(&mut random).map_err(|_| Failed)?;
    let bits = random
        .iter()
        .fold(0u64, |all, b| (all << 8) | u64::from(*b));
    let mut code = Zeroizing::new(String::with_capacity(9));
    for at in (0..8).rev() {
        if at == 3 {
            code.push('-');
        }
        let five = usize::try_from((bits >> (at * 5)) & 31).map_err(|_| Failed)?;
        code.push(char::from(*CROCKFORD.get(five).ok_or(Failed)?));
    }
    Ok(code)
}

/// The SHA-256 of a code as it is compared: in capitals, without its hyphen and spaces.
#[must_use]
pub fn code_digest(typed: &str) -> [u8; 32] {
    let plain: Zeroizing<String> = Zeroizing::new(
        typed
            .chars()
            .filter(|c| *c != '-' && !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, plain.as_bytes()).as_ref(),
    );
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Broken, COMMON, broken, hash, verify, verify_nothing};

    #[test]
    fn a_new_password_keeps_every_rule() {
        assert_eq!(broken("correct horse battery", "admin-ops"), vec![]);
        assert_eq!(broken("short", "admin-ops"), vec![Broken::Short(5)]);
        assert_eq!(broken(&"a".repeat(129), "admin-ops"), vec![Broken::Long]);
        assert_eq!(
            broken("ADMIN-OPS-LAPTOP", "admin-ops-laptop"),
            vec![Broken::Username]
        );
        // The list, whatever the capitals; twelve characters are counted as characters.
        let long = COMMON.lines().find(|l| l.len() >= 12).unwrap();
        assert!(broken(&long.to_uppercase(), "admin-ops").contains(&Broken::Common));
        assert_eq!(broken(&"é".repeat(12), "admin-ops"), vec![]);
    }

    #[test]
    fn the_list_is_the_one_that_was_chosen() {
        // As downloaded from SecLists on 20 Dec 2026.
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, COMMON.as_bytes());
        let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "d9a018818f2357ac34c0534bdfd67826811859ae858bfd6398559085c7f4e925"
        );
        assert_eq!(COMMON.lines().count(), 10_000);
    }

    #[test]
    fn a_hash_is_argon2id_with_the_contracts_costs() {
        let stored = hash("correct horse battery").unwrap();
        assert!(
            stored.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"),
            "{stored}"
        );
        assert!(verify("correct horse battery", &stored));
        assert!(!verify("correct horse batterz", &stored));
        assert!(!verify("x", "not a hash"));
        let cheap = stored.replace("m=65536", "m=8");
        assert!(!verify("correct horse battery", &cheap));
        assert!(!verify_nothing("correct horse battery"));
    }

    #[test]
    fn a_backup_key_is_argon2id_at_the_same_costs() {
        use argon2::password_hash::PasswordHasher as _;

        let salt = [5u8; 16];
        let key = super::backup_key("correct horse battery", &salt).unwrap();
        // The PHC string of the same password and salt holds the same 32 bytes.
        let phc = super::argon2()
            .unwrap()
            .hash_password_with_salt(b"correct horse battery", &salt)
            .unwrap();
        assert_eq!(phc.hash.unwrap().as_bytes(), key.as_slice());
        assert_ne!(
            super::backup_key("correct horse battery", &[6u8; 16]).unwrap(),
            key
        );
    }

    #[test]
    fn a_code_is_two_groups_of_four_and_typed_in_any_case() {
        let code = super::new_code().unwrap();
        assert_eq!(code.len(), 9);
        assert_eq!(code.chars().nth(4), Some('-'));
        assert!(
            code.chars()
                .all(|c| c == '-' || super::CROCKFORD.contains(&u8::try_from(c).unwrap()))
        );
        let typed = code.to_lowercase().replace('-', " ");
        assert_eq!(super::code_digest(&typed), super::code_digest(&code));
        assert_ne!(
            super::code_digest("K7Q2-M9XP"),
            super::code_digest("K7Q2-M9XQ")
        );
    }
}
