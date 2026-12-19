//! The refusal codes of contract C1 section 7.

use std::fmt;

/// A refusal is one fixed code. It never holds text from the sender, so it is safe to log.
///
/// These are the codes of C1 section 7. Each later contract adds codes of its own, and those
/// live in the crates that implement the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Refusal {
    /// `too_large`: a limit was passed.
    TooLarge,
    /// `bad_format`: not valid StarWalk text, or not canonical.
    BadFormat,
    /// `bad_version`: an unknown format or version.
    BadVersion,
    /// `bad_signature`: the signature file or its math is wrong, or the namespace is.
    BadSignature,
    /// `unknown_signer`: the signing key is not among the trusted keys.
    UnknownSigner,
    /// `expired`: `expires` has passed.
    Expired,
    /// `not_yet`: `created` is ahead of the reader's clock by more than the skew.
    NotYet,
    /// `clock`: the reader's clock is not synchronised.
    Clock,
    /// `busy`: the reader cannot take the work now.
    Busy,
    /// `internal`: a fault on the reader's side.
    Internal,
}

impl Refusal {
    /// Every code, in the order of the table in C1 section 7.
    pub const ALL: [Refusal; 10] = [
        Refusal::TooLarge,
        Refusal::BadFormat,
        Refusal::BadVersion,
        Refusal::BadSignature,
        Refusal::UnknownSigner,
        Refusal::Expired,
        Refusal::NotYet,
        Refusal::Clock,
        Refusal::Busy,
        Refusal::Internal,
    ];

    /// The code as it is written in logs, receipts and the contracts, such as `bad_format`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Refusal::TooLarge => "too_large",
            Refusal::BadFormat => "bad_format",
            Refusal::BadVersion => "bad_version",
            Refusal::BadSignature => "bad_signature",
            Refusal::UnknownSigner => "unknown_signer",
            Refusal::Expired => "expired",
            Refusal::NotYet => "not_yet",
            Refusal::Clock => "clock",
            Refusal::Busy => "busy",
            Refusal::Internal => "internal",
        }
    }

    /// The refusal that has this code, or `None` for any other text.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Refusal> {
        Refusal::ALL.into_iter().find(|r| r.code() == code)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Refusal {}

#[cfg(test)]
mod tests {
    use super::Refusal;

    #[test]
    fn codes_match_the_contract_table() {
        let expected = [
            "too_large",
            "bad_format",
            "bad_version",
            "bad_signature",
            "unknown_signer",
            "expired",
            "not_yet",
            "clock",
            "busy",
            "internal",
        ];
        let codes: Vec<&str> = Refusal::ALL.iter().map(|r| r.code()).collect();
        assert_eq!(codes, expected);
    }

    #[test]
    fn from_code_round_trips_and_refuses_other_text() {
        for r in Refusal::ALL {
            assert_eq!(Refusal::from_code(r.code()), Some(r));
            assert_eq!(r.to_string(), r.code());
        }
        assert_eq!(Refusal::from_code(""), None);
        assert_eq!(Refusal::from_code("Bad_Format"), None);
        assert_eq!(Refusal::from_code("bad_format "), None);
    }
}
