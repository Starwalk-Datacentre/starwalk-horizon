//! The refusal codes of the node's decisions: those of C1 7, of C2 5 and of C4 5.

use std::fmt;

use sw_text::Refusal;

/// Why something was refused. One fixed word, never text from the sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Code {
    /// A limit was passed.
    TooLarge,
    /// The signature file or its math is wrong, or the namespace is.
    BadSignature,
    /// The signing key is not among the trusted keys.
    UnknownSigner,
    /// Not valid StarWalk text, not canonical, or a rule of the document is broken.
    BadFormat,
    /// An unknown format or version.
    BadVersion,
    /// The node's clock is not synchronised.
    Clock,
    /// `created` is more than the skew ahead of the node's clock.
    NotYet,
    /// `expires` has passed.
    Expired,
    /// The intent is for another node, or the policy is for other nodes.
    WrongNode,
    /// The policy has no such environment.
    UnknownEnvironment,
    /// The app belongs to another environment.
    WrongEnvironment,
    /// A software key where the node wants a hardware key.
    KeyTypeDenied,
    /// A hardware key that was not touched.
    TouchRequired,
    /// The environment wants a PIN or a biometric, and there was none.
    VerifyRequired,
    /// The signer may not act on this app or this action.
    ScopeDenied,
    /// Fewer different people signed than the environment asks for.
    NotEnoughSigners,
    /// The intent's id was accepted before.
    Replayed,
    /// The generation is not higher than the app's.
    OldGeneration,
    /// The generation is more than 1000 above the app's.
    GenerationGap,
    /// The node lost its state and waits.
    StateLost,
    /// The policy does not allow it, or the node has no policy.
    PolicyDenied,
    /// The bundle is not newer than what the node has.
    OldVersion,
    /// The bundle turns a power on.
    PowerWidened,
    /// A fault on the node's side.
    Internal,
}

impl Code {
    /// The 21 refusals of an intent, in the order of C2 5.
    pub const INTENT: [Code; 21] = [
        Code::TooLarge,
        Code::BadSignature,
        Code::UnknownSigner,
        Code::BadFormat,
        Code::BadVersion,
        Code::Clock,
        Code::NotYet,
        Code::Expired,
        Code::WrongNode,
        Code::UnknownEnvironment,
        Code::WrongEnvironment,
        Code::KeyTypeDenied,
        Code::TouchRequired,
        Code::VerifyRequired,
        Code::ScopeDenied,
        Code::NotEnoughSigners,
        Code::Replayed,
        Code::OldGeneration,
        Code::GenerationGap,
        Code::StateLost,
        Code::PolicyDenied,
    ];

    /// The 9 refusals of a bundle, in the order of C4 5.
    pub const BUNDLE: [Code; 9] = [
        Code::TooLarge,
        Code::BadSignature,
        Code::UnknownSigner,
        Code::NotEnoughSigners,
        Code::BadFormat,
        Code::BadVersion,
        Code::WrongNode,
        Code::OldVersion,
        Code::PowerWidened,
    ];

    /// The code as receipts and the contracts write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Code::TooLarge => "too_large",
            Code::BadSignature => "bad_signature",
            Code::UnknownSigner => "unknown_signer",
            Code::BadFormat => "bad_format",
            Code::BadVersion => "bad_version",
            Code::Clock => "clock",
            Code::NotYet => "not_yet",
            Code::Expired => "expired",
            Code::WrongNode => "wrong_node",
            Code::UnknownEnvironment => "unknown_environment",
            Code::WrongEnvironment => "wrong_environment",
            Code::KeyTypeDenied => "key_type_denied",
            Code::TouchRequired => "touch_required",
            Code::VerifyRequired => "verify_required",
            Code::ScopeDenied => "scope_denied",
            Code::NotEnoughSigners => "not_enough_signers",
            Code::Replayed => "replayed",
            Code::OldGeneration => "old_generation",
            Code::GenerationGap => "generation_gap",
            Code::StateLost => "state_lost",
            Code::PolicyDenied => "policy_denied",
            Code::OldVersion => "old_version",
            Code::PowerWidened => "power_widened",
            Code::Internal => "internal",
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<Refusal> for Code {
    fn from(refusal: Refusal) -> Code {
        match refusal {
            Refusal::TooLarge => Code::TooLarge,
            Refusal::BadFormat => Code::BadFormat,
            Refusal::BadVersion => Code::BadVersion,
            Refusal::BadSignature => Code::BadSignature,
            Refusal::UnknownSigner => Code::UnknownSigner,
            Refusal::Expired => Code::Expired,
            Refusal::NotYet => Code::NotYet,
            Refusal::Clock => Code::Clock,
            // A reader never refuses a document as `busy`.
            Refusal::Busy | Refusal::Internal => Code::Internal,
        }
    }
}
