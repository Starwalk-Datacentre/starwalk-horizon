//! The entry points of the fuzz targets of this crate, and of the ordinary tests that share them.
//!
//! Not part of the documents. Each entry runs arbitrary bytes through one reader and checks what
//! must always hold:
//!
//! * the reader returns only `too_large`, `bad_format` or `bad_version`, and `too_large` for
//!   anything over the size limit of the format;
//! * whatever the reader accepts, the writer gives back byte for byte;
//! * reading the written bytes gives the same value.
//!
//! Each document is tried twice: with the bytes as they are, and with the bytes after the first
//! two lines of the format, so that the fuzzer reaches the rules behind the header.

use sw_text::Refusal;

use crate::api::{self, Challenge, Enrol, ErrorDoc, Keys, NodeConf, SwConf, SwNode};
use crate::config::{self, Config};
use crate::denylist::{self, Denylist};
use crate::hcall::{self, Direction, Hcall, Verb};
use crate::icall::{self, Icall, Op};
use crate::intent::{self, Intent};
use crate::internal::{self, IssuerState, NodeKey, NodeRecord, NodeSerials};
use crate::nodestate::{self, NodeState};
use crate::owner::{self, OwnerFile};
use crate::person::{self, Person};
use crate::policy::{self, Policy};
use crate::reports::{self, Logs, Receipt, Report};
use crate::v2;
use crate::wire::{self, Bye, Csr, Hello, Read, Stored, Welcome, Work, WorkAck};

/// An invariant that broke. The fuzz target turns it into a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The reader returned a code that it never returns, or the wrong one for the size.
    Code,
    /// The writer refused a value that the reader had accepted.
    WriteFailed,
    /// The writer's bytes differ from the bytes that were read.
    WriteDiffers,
    /// The reader refused the writer's bytes, or gave another value for them.
    ReparseDiffers,
    /// A rule that must hold for every value that was read did not hold.
    Rule,
}

/// Reads `data`, and checks the invariants for the reader and the writer of one document.
pub(crate) fn check<T: PartialEq>(
    data: &[u8],
    max_bytes: usize,
    parse: impl Fn(&[u8]) -> Result<T, Refusal>,
    write: impl Fn(&T) -> Result<Vec<u8>, Refusal>,
) -> Result<(), Fault> {
    let value = match parse(data) {
        Ok(value) => value,
        Err(Refusal::TooLarge) => return Ok(()),
        Err(Refusal::BadFormat | Refusal::BadVersion) if data.len() <= max_bytes => {
            return Ok(());
        }
        Err(_) => return Err(Fault::Code),
    };
    let written = write(&value).map_err(|_| Fault::WriteFailed)?;
    if written != data {
        return Err(Fault::WriteDiffers);
    }
    match parse(&written) {
        Ok(again) if again == value => Ok(()),
        _ => Err(Fault::ReparseDiffers),
    }
}

/// Runs `check` on `data` as it is, and on `data` after `header`.
pub(crate) fn both<T: PartialEq>(
    data: &[u8],
    header: &str,
    max_bytes: usize,
    parse: impl Fn(&[u8]) -> Result<T, Refusal>,
    write: impl Fn(&T) -> Result<Vec<u8>, Refusal>,
) -> Result<(), Fault> {
    check(data, max_bytes, &parse, &write)?;
    let mut prefixed = header.as_bytes().to_vec();
    prefixed.extend_from_slice(data);
    check(&prefixed, max_bytes, &parse, &write)
}

/// The fuzz target `intent_parse`: arbitrary bytes into the intent parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn intent_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-intent\nversion = 1\n",
        intent::SCHEMA.max_bytes,
        Intent::parse,
        Intent::to_bytes,
    )
}

/// The fuzz target `policy_parse`: arbitrary bytes into the policy parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn policy_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-policy\nversion = 1\n",
        policy::SCHEMA.max_bytes,
        Policy::parse,
        Policy::to_bytes,
    )
}

/// The fuzz target `owner_parse`: arbitrary bytes into the owner file parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn owner_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-owner\nversion = 1\n",
        owner::SCHEMA.max_bytes,
        OwnerFile::parse,
        OwnerFile::to_bytes,
    )
}

/// The fuzz target `hcall_parse`: arbitrary bytes into the helper call parser, then the rules of
/// every verb.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn hcall_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-hcall\nversion = 1\n",
        hcall::SCHEMA.max_bytes,
        Hcall::parse,
        Hcall::to_bytes,
    )?;
    // Each verb, in each direction, says yes or `bad_format`, and nothing else.
    for text in [
        data.to_vec(),
        [b"format = starwalk-hcall\nversion = 1\n", data].concat(),
    ] {
        if let Ok(call) = Hcall::parse(&text) {
            for verb in Verb::ALL {
                for direction in [Direction::Request, Direction::Answer] {
                    match call.check(verb, direction) {
                        Ok(()) | Err(Refusal::BadFormat) => {}
                        Err(_) => return Err(Fault::Rule),
                    }
                }
            }
        }
    }
    Ok(())
}

/// The fuzz target `icall_parse`: arbitrary bytes into the issuer call parser, then the rules of
/// every operation.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn icall_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-icall\nversion = 1\n",
        icall::SCHEMA.max_bytes,
        Icall::parse,
        Icall::to_bytes,
    )?;
    for text in [
        data.to_vec(),
        [b"format = starwalk-icall\nversion = 1\n", data].concat(),
    ] {
        if let Ok(call) = Icall::parse(&text) {
            for op in Op::ALL {
                for direction in [icall::Direction::Request, icall::Direction::Answer] {
                    match call.check(op, direction) {
                        Ok(()) | Err(Refusal::BadFormat) => {}
                        Err(_) => return Err(Fault::Rule),
                    }
                }
            }
        }
    }
    Ok(())
}

/// The fuzz target `nodestate_parse`: arbitrary bytes into the state parser and its rules.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn nodestate_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-nodestate\nversion = 1\n",
        nodestate::SCHEMA.max_bytes,
        NodeState::parse,
        NodeState::to_bytes,
    )
}

/// The fuzz target `denylist_parse`: arbitrary bytes into the parser of `starwalk-denylist` and its rules.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn denylist_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-denylist\nversion = 1\n",
        denylist::SCHEMA.max_bytes,
        Denylist::parse,
        Denylist::to_bytes,
    )
}

/// The fuzz target `internal_docs`: arbitrary bytes into the parsers of `starwalk-nodekey`,
/// `starwalk-noderecord`, `starwalk-issuerstate` and `starwalk-nodeserials`.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn internal_docs(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-nodekey\nversion = 1\n",
        internal::NODEKEY_SCHEMA.max_bytes,
        NodeKey::parse,
        |key: &NodeKey| key.to_bytes().map(|secret| secret.expose().to_vec()),
    )?;
    both(
        data,
        "format = starwalk-noderecord\nversion = 1\n",
        internal::NODERECORD_SCHEMA.max_bytes,
        NodeRecord::parse,
        NodeRecord::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-issuerstate\nversion = 1\n",
        internal::ISSUERSTATE_SCHEMA.max_bytes,
        IssuerState::parse,
        IssuerState::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-nodeserials\nversion = 1\n",
        internal::NODESERIALS_SCHEMA.max_bytes,
        NodeSerials::parse,
        NodeSerials::to_bytes,
    )
}

/// The fuzz target `hello_parse`: arbitrary bytes into the hello parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn hello_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-hello\nversion = 1\n",
        wire::HELLO_SCHEMA.max_bytes,
        Hello::parse,
        Hello::to_bytes,
    )
}

/// The fuzz target `welcome_parse`: arbitrary bytes into the welcome parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn welcome_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-welcome\nversion = 1\n",
        wire::WELCOME_SCHEMA.max_bytes,
        Welcome::parse,
        Welcome::to_bytes,
    )
}

/// The fuzz target `bye_parse`: arbitrary bytes into the bye parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn bye_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-bye\nversion = 1\n",
        wire::BYE_SCHEMA.max_bytes,
        Bye::parse,
        Bye::to_bytes,
    )
}

/// The fuzz target `work_parse`: arbitrary bytes into the work header parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn work_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-work\nversion = 1\n",
        wire::WORK_SCHEMA.max_bytes,
        Work::parse,
        Work::to_bytes,
    )
}

/// The fuzz target `workack_parse`: arbitrary bytes into the work answer parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn workack_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-workack\nversion = 1\n",
        wire::WORKACK_SCHEMA.max_bytes,
        WorkAck::parse,
        WorkAck::to_bytes,
    )
}

/// The fuzz target `read_parse`: arbitrary bytes into the read parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn read_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-read\nversion = 1\n",
        wire::READ_SCHEMA.max_bytes,
        Read::parse,
        Read::to_bytes,
    )
}

/// The fuzz target `stored_parse`: arbitrary bytes into the stored position parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn stored_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-stored\nversion = 1\n",
        wire::STORED_SCHEMA.max_bytes,
        Stored::parse,
        Stored::to_bytes,
    )
}

/// The fuzz target `csr_parse`: arbitrary bytes into the certificate request parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn csr_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-csr\nversion = 1\n",
        wire::CSR_SCHEMA.max_bytes,
        Csr::parse,
        Csr::to_bytes,
    )
}

/// The fuzz target `receipt_parse`: arbitrary bytes into the receipt parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn receipt_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-receipt\nversion = 1\n",
        reports::RECEIPT_SCHEMA.max_bytes,
        Receipt::parse,
        Receipt::to_bytes,
    )
}

/// The fuzz target `report_parse`: arbitrary bytes into the report parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn report_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-report\nversion = 1\n",
        reports::REPORT_SCHEMA.max_bytes,
        Report::parse,
        Report::to_bytes,
    )
}

/// The fuzz target `logs_parse`: arbitrary bytes into the logs header parser.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn logs_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-logs\nversion = 1\n",
        reports::LOGS_SCHEMA.max_bytes,
        Logs::parse,
        Logs::to_bytes,
    )
}

/// The documents of C8, checked by the test below.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn api_docs(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-ask\nversion = 1\n",
        v2::click::ASK_SCHEMA.max_bytes,
        v2::click::Ask::parse,
        v2::click::Ask::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-answer\nversion = 1\n",
        v2::click::ANSWER_SCHEMA.max_bytes,
        v2::click::Answer::parse,
        v2::click::Answer::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-enrol\nversion = 1\n",
        api::ENROL_SCHEMA.max_bytes,
        Enrol::parse,
        Enrol::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-nodeconf\nversion = 1\n",
        api::NODECONF_SCHEMA.max_bytes,
        NodeConf::parse,
        NodeConf::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-error\nversion = 1\n",
        api::ERROR_SCHEMA.max_bytes,
        ErrorDoc::parse,
        ErrorDoc::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-challenge\nversion = 1\n",
        api::CHALLENGE_SCHEMA.max_bytes,
        Challenge::parse,
        Challenge::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-session\nversion = 2\n",
        v2::open::SESSION_SCHEMA.max_bytes,
        v2::open::SessionDoc::parse,
        v2::open::SessionDoc::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-keys\nversion = 1\n",
        api::KEYS_SCHEMA.max_bytes,
        Keys::parse,
        Keys::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-proposals\nversion = 2\n",
        v2::sending::PROPOSALS_SCHEMA.max_bytes,
        v2::sending::Proposals::parse,
        v2::sending::Proposals::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-sending\nversion = 1\n",
        v2::sending::SENDING_SCHEMA.max_bytes,
        v2::sending::Sending::parse,
        v2::sending::Sending::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-work\nversion = 2\nkind = intent\n",
        v2::wire::WORK_SCHEMA.max_bytes,
        v2::wire::Work::parse_held,
        v2::wire::Work::to_held_bytes,
    )?;
    both(
        data,
        "format = starwalk-swconf\nversion = 1\n",
        api::SWCONF_SCHEMA.max_bytes,
        SwConf::parse,
        SwConf::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-swnode\nversion = 1\n",
        api::SWNODE_SCHEMA.max_bytes,
        SwNode::parse,
        SwNode::to_bytes,
    )
}

/// C9 `config_parse`: the config of Horizon, arbitrary bytes and the same behind a right first lines.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn config_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-config\nversion = 1\n",
        config::SCHEMA.max_bytes,
        Config::parse,
        Config::to_bytes,
    )
}

/// C7 and C9 `person_parse`: the first person that setup hands to the web process, arbitrary bytes and the same
/// behind a right first lines.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn person_parse(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-person\nversion = 1\n",
        person::SCHEMA.max_bytes,
        Person::parse,
        Person::to_bytes,
    )
}

/// The fuzz target `link`: arbitrary bytes into the readers of the address that opens the window (C8 4.1), of the document
/// with its code, and of the session that the code gives.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn link(data: &[u8]) -> Result<(), Fault> {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(address) = v2::open::Address::parse(text)
        && address.to_string() != text
    {
        return Err(Fault::WriteDiffers);
    }
    both(
        data,
        "format = starwalk-open\nversion = 1\n",
        v2::open::OPEN_SCHEMA.max_bytes,
        v2::open::Open::parse,
        v2::open::Open::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-session\nversion = 2\n",
        v2::open::SESSION_SCHEMA.max_bytes,
        v2::open::SessionDoc::parse,
        v2::open::SessionDoc::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-window\nversion = 1\n",
        v2::open::WINDOW_SCHEMA.max_bytes,
        v2::open::Window::parse,
        v2::open::Window::to_bytes,
    )
}

/// The fuzz target `click`: arbitrary bytes into the reader of a click.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn click(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-click\nversion = 1\n",
        v2::click::SCHEMA.max_bytes,
        v2::click::Click::parse,
        v2::click::Click::to_bytes,
    )
}

/// The fuzz target `policy_2`: arbitrary bytes into the reader of a policy of version 2, and into the one that reads
/// both versions.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn policy_2(data: &[u8]) -> Result<(), Fault> {
    use v2::policy::Policy as New;
    both(
        data,
        "format = starwalk-policy\nversion = 2\n",
        v2::policy::SCHEMA.max_bytes,
        New::parse,
        New::to_bytes,
    )?;
    // What only version 1 can say opens nothing.
    match (New::read(data), New::parse(data)) {
        (Ok(read), Ok(new)) if read == new => Ok(()),
        (Ok(read), Err(Refusal::BadVersion)) if read.opens_nothing_new() => Ok(()),
        (Err(read), Err(new)) if read == new || new == Refusal::BadVersion => Ok(()),
        _ => Err(Fault::Rule),
    }
}

/// The fuzz target `receipt_2`: arbitrary bytes into the reader of a receipt of version 2.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn receipt_2(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-receipt\nversion = 2\n",
        v2::receipt::SCHEMA.max_bytes,
        v2::receipt::Receipt::parse,
        v2::receipt::Receipt::to_bytes,
    )
}

/// The fuzz target `report_2`: arbitrary bytes into the readers of a report and of a logs header of version 2.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn report_2(data: &[u8]) -> Result<(), Fault> {
    use v2::{logs, logs::Logs, report, report::Report};
    both(
        data,
        "format = starwalk-report\nversion = 2\n",
        report::SCHEMA.max_bytes,
        Report::parse,
        Report::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-logs\nversion = 2\n",
        logs::SCHEMA.max_bytes,
        Logs::parse,
        Logs::to_bytes,
    )
}

/// The fuzz target `read_2`: arbitrary bytes into the reader of a read of version 2.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn read_2(data: &[u8]) -> Result<(), Fault> {
    both(
        data,
        "format = starwalk-read\nversion = 2\n",
        v2::wire::READ_SCHEMA.max_bytes,
        v2::wire::Read::parse,
        v2::wire::Read::to_bytes,
    )
}

/// The fuzz target `work_2`: arbitrary bytes into the readers of a work header and of its answer, version 2.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn work_2(data: &[u8]) -> Result<(), Fault> {
    use v2::wire::{WORK_SCHEMA, WORKACK_SCHEMA, Work, WorkAck};
    both(
        data,
        "format = starwalk-work\nversion = 2\n",
        WORK_SCHEMA.max_bytes,
        Work::parse,
        Work::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-workack\nversion = 2\n",
        WORKACK_SCHEMA.max_bytes,
        WorkAck::parse,
        WorkAck::to_bytes,
    )
}

/// The fuzz target `hcall_2`: arbitrary bytes into the reader of a helper call of version 2, for every verb in each
/// direction.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn hcall_2(data: &[u8]) -> Result<(), Fault> {
    use v2::hcall::{Hcall, SCHEMA, Verb};
    for verb in Verb::all() {
        for direction in [Direction::Request, Direction::Answer] {
            both(
                data,
                "format = starwalk-hcall\nversion = 2\n",
                SCHEMA.max_bytes,
                |bytes| Hcall::parse(bytes, verb, direction),
                |call| call.to_bytes(verb, direction),
            )?;
        }
    }
    Ok(())
}

/// The fuzz target `appstate`: arbitrary bytes into the readers of an app's state and of a server's, version 2.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn appstate(data: &[u8]) -> Result<(), Fault> {
    use v2::{appstate, appstate::AppState, nodestate, nodestate::NodeState};
    both(
        data,
        "format = starwalk-appstate\nversion = 1\n",
        appstate::SCHEMA.max_bytes,
        AppState::parse,
        AppState::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-nodestate\nversion = 2\n",
        nodestate::SCHEMA.max_bytes,
        NodeState::parse,
        NodeState::to_bytes,
    )
}

/// The fuzz target `approval`: arbitrary bytes into the reader of an approval, version 2.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn approval(data: &[u8]) -> Result<(), Fault> {
    use v2::approval::{Approval, SCHEMA};
    both(
        data,
        "format = starwalk-intent\nversion = 2\n",
        SCHEMA.max_bytes,
        Approval::parse,
        Approval::to_bytes,
    )
}

/// The fuzz target `list`: arbitrary bytes into the reader of a list of approvals.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn list(data: &[u8]) -> Result<(), Fault> {
    use v2::approval::{LIST_SCHEMA, List};
    both(
        data,
        "format = starwalk-list\nversion = 1\n",
        LIST_SCHEMA.max_bytes,
        List::parse,
        List::to_bytes,
    )
}

/// The fuzz target `facts`: arbitrary bytes into the reader of what a server found out.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn facts(data: &[u8]) -> Result<(), Fault> {
    use v2::facts::{Facts, SCHEMA};
    both(
        data,
        "format = starwalk-facts\nversion = 1\n",
        SCHEMA.max_bytes,
        Facts::parse,
        Facts::to_bytes,
    )
}

/// The fuzz target `changes`: arbitrary bytes into the reader of what a person chose for an app on a page.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn changes(data: &[u8]) -> Result<(), Fault> {
    use v2::changes::{Changes, SCHEMA};
    both(
        data,
        "format = starwalk-changes\nversion = 1\n",
        SCHEMA.max_bytes,
        Changes::parse,
        Changes::to_bytes,
    )
}

/// The fuzz target `versions`: arbitrary bytes into the readers of a question to the lookup, of its answer, and of what
/// a server saw.
///
/// # Errors
/// A [`Fault`] if an invariant broke.
pub fn versions(data: &[u8]) -> Result<(), Fault> {
    use v2::lookup::{FOUND_SCHEMA, Found, LOOKUP_SCHEMA, Lookup, VERSIONS_SCHEMA, Versions};
    both(
        data,
        "format = starwalk-lookup\nversion = 1\n",
        LOOKUP_SCHEMA.max_bytes,
        Lookup::parse,
        Lookup::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-found\nversion = 1\n",
        FOUND_SCHEMA.max_bytes,
        Found::parse,
        Found::to_bytes,
    )?;
    both(
        data,
        "format = starwalk-versions\nversion = 1\n",
        VERSIONS_SCHEMA.max_bytes,
        Versions::parse,
        Versions::to_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::intent_parse;

    #[test]
    fn a_few_intents_hold_the_invariants() {
        let remove = "id = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nnode = app-1\napp = shop\nenvironment = production\ngeneration = 42\ncreated = 1797603410\nexpires = 1797607010\nproposer = admin-dev\naction = remove\nreason = Retire the shop\n";
        let inputs = [
            String::new(),
            "format = starwalk-intent\n".to_owned(),
            format!("format = starwalk-intent\nversion = 1\n{remove}"),
            format!("format = starwalk-intent\nversion = 2\n{remove}"),
            format!(
                "format = starwalk-intent\nversion = 1\n{}",
                remove.replace("remove", "deploy")
            ),
            remove.to_owned(),
            "\u{0}\u{1}\u{ff}".to_owned(),
        ];
        for input in &inputs {
            assert_eq!(intent_parse(input.as_bytes()), Ok(()), "{input:?}");
        }
    }
}
