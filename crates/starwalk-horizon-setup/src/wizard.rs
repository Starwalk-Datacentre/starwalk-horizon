//! The wizard's code, its session and its answers (C9 8). All of it is kept in memory only: a setup program
//! that is started again starts over, with a new code.

use aws_lc_rs::constant_time;
use sw_docs::config::Mode;
use sw_text::PublicKey;
use zeroize::Zeroizing;

/// Wrong codes before the program stops.
pub(crate) const CODE_TRIES: u32 = 5;
/// The letters of Crockford base32, as the code is written.
pub(crate) const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// How long a package waits to be downloaded (C7 5).
pub(crate) const OFFERED_FOR: u64 = 15 * 60;

/// What the steps have kept.
#[derive(Debug)]
pub(crate) struct Answers {
    pub org: Option<String>,
    pub name: Option<String>,
    /// The argon2id PHC string of the password.
    pub hash: Option<Zeroizing<String>>,
    pub address: Option<String>,
    pub people_port: u16,
    pub agent_port: u16,
    pub mode: Option<Mode>,
    pub node: String,
    pub key: Option<PublicKey>,
}

impl Default for Answers {
    fn default() -> Answers {
        Answers {
            org: None,
            name: None,
            hash: None,
            address: None,
            people_port: 8443,
            agent_port: 9443,
            mode: None,
            node: "this-machine".to_owned(),
            key: None,
        }
    }
}

/// The first person's package, made at step 5.
pub(crate) struct Made {
    pub serial: String,
    /// The size of the file.
    pub size: usize,
    /// The file, until it is downloaded.
    pub package: Option<Zeroizing<Vec<u8>>>,
    /// The passphrase, until it has been shown.
    pub passphrase: Option<Zeroizing<String>>,
    pub at: u64,
}

/// What a code that was given opens.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CodeAnswer {
    /// The session's token: every later page is under it.
    Opened(String),
    /// The wrong code, with this many tries left.
    Wrong(u32),
    /// The code opened the session already.
    Used,
    /// The fifth wrong code: the program stops.
    Stopped,
}

pub(crate) struct Wizard {
    code: Zeroizing<String>,
    tries_left: u32,
    token: Option<Zeroizing<String>>,
    pub answers: Answers,
    pub made: Option<Made>,
}

/// The code as typed: capitals, without spaces and hyphens.
fn plain(typed: &str) -> String {
    typed
        .chars()
        .filter(|c| *c != '-' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn same(a: &str, b: &str) -> bool {
    constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

/// A new code of 8 letters, 40 random bits.
pub(crate) fn new_code() -> Option<Zeroizing<String>> {
    let mut random = [0u8; 5];
    aws_lc_rs::rand::fill(&mut random).ok()?;
    let bits = random
        .iter()
        .fold(0u64, |all, b| (all << 8) | u64::from(*b));
    let mut code = Zeroizing::new(String::with_capacity(8));
    for at in (0..8).rev() {
        let five = usize::try_from((bits >> (at * 5)) & 31).ok()?;
        code.push(char::from(*CROCKFORD.get(five)?));
    }
    Some(code)
}

fn new_token() -> Option<Zeroizing<String>> {
    use std::fmt::Write as _;
    let mut random = [0u8; 16];
    aws_lc_rs::rand::fill(&mut random).ok()?;
    let mut token = Zeroizing::new(String::with_capacity(32));
    for byte in random {
        // Writing into a String cannot fail.
        let _ = write!(token, "{byte:02x}");
    }
    Some(token)
}

impl Wizard {
    pub(crate) fn new(code: Zeroizing<String>) -> Wizard {
        Wizard {
            code,
            tries_left: CODE_TRIES,
            token: None,
            answers: Answers::default(),
            made: None,
        }
    }

    /// Opens the session with the code. There is one session, and the code opens it once: the link with the
    /// token keeps working.
    pub(crate) fn enter(&mut self, typed: &str) -> CodeAnswer {
        if self.tries_left == 0 {
            return CodeAnswer::Stopped;
        }
        if !same(&plain(typed), &self.code) {
            self.tries_left -= 1;
            return if self.tries_left == 0 {
                CodeAnswer::Stopped
            } else {
                CodeAnswer::Wrong(self.tries_left)
            };
        }
        if self.token.is_some() {
            return CodeAnswer::Used;
        }
        match new_token() {
            Some(token) => {
                let given = token.to_string();
                self.token = Some(token);
                CodeAnswer::Opened(given)
            }
            None => CodeAnswer::Wrong(self.tries_left),
        }
    }

    pub(crate) fn holds(&self, token: &str) -> bool {
        self.token.as_ref().is_some_and(|held| same(held, token))
    }

    /// Whether a step's page may be shown: the steps before it are done.
    pub(crate) fn reachable(&self, step: usize) -> bool {
        let a = &self.answers;
        match step {
            1 => true,
            2 => a.org.is_some(),
            3 => a.org.is_some() && a.name.is_some() && a.hash.is_some(),
            4 => self.reachable(3) && a.address.is_some(),
            5 | 6 => self.reachable(4) && a.mode.is_some() && self.made.is_some(),
            _ => false,
        }
    }

    /// The furthest page that may be shown.
    pub(crate) fn furthest(&self) -> usize {
        (1..=6)
            .rev()
            .find(|step| self.reachable(*step))
            .unwrap_or(1)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use zeroize::Zeroizing;

    use super::{CodeAnswer, Wizard, new_code};

    #[test]
    fn the_code_opens_one_session_and_five_wrong_ones_stop_it() {
        let code = new_code().unwrap();
        assert_eq!(code.len(), 8);
        let mut wizard = Wizard::new(Zeroizing::new("7K2F9QXM".to_owned()));
        assert_eq!(wizard.enter("7K2F9QXN"), CodeAnswer::Wrong(4));
        let CodeAnswer::Opened(token) = wizard.enter("7k2f-9qxm") else {
            panic!("not opened")
        };
        assert_eq!(token.len(), 32);
        assert!(wizard.holds(&token) && !wizard.holds("0"));
        assert_eq!(wizard.enter("7K2F9QXM"), CodeAnswer::Used);
        for left in (1..4).rev() {
            assert_eq!(wizard.enter("AAAAAAAA"), CodeAnswer::Wrong(left));
        }
        assert_eq!(wizard.enter("AAAAAAAA"), CodeAnswer::Stopped);
        assert_eq!(wizard.enter("7K2F9QXM"), CodeAnswer::Stopped);
    }

    #[test]
    fn a_step_opens_when_the_ones_before_are_done() {
        let mut wizard = Wizard::new(Zeroizing::new("7K2F9QXM".to_owned()));
        assert_eq!(wizard.furthest(), 1);
        wizard.answers.org = Some("example-org".to_owned());
        assert_eq!(wizard.furthest(), 2);
        assert!(!wizard.reachable(5));
    }
}
