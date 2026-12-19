//! What a signer sees before signing (C2 7): the digest, the intent in full exactly as it will be
//! signed, and a few lines of help. `sw` (step 1.5) prints it.

use sw_docs::{Action, Intent};
use sw_sig::sha256;

use crate::Code;

/// The narrowest width that a line is wrapped to.
pub const MIN_WIDTH: usize = 40;

/// What the help lines say. It comes from the node's last report and from Horizon, so it is help
/// and nothing to rely on.
#[derive(Clone, Copy, Debug)]
pub struct Help<'a> {
    /// The version of the policy the node last reported, if it reported one.
    pub policy_version: Option<u32>,
    /// How many signers that policy asks for in the intent's environment.
    pub signers: Option<u32>,
    /// Who has signed so far.
    pub signed: &'a [&'a str],
    /// Seconds until the intent expires.
    pub seconds_left: u64,
    /// The person about to sign.
    pub signer: &'a str,
}

/// The view of an intent for its signer, wrapped to `width` columns. A line that does not fit is
/// cut into pieces that each end with a mark and continue on indented lines, so that no piece can
/// be read as a line of its own. Nothing is ever left out.
///
/// # Errors
/// The intent's own refusal when its bytes are not the canonical form: nothing is shown.
pub fn approval(intent: &[u8], help: &Help<'_>, width: usize) -> Result<String, Code> {
    let parsed = Intent::parse(intent)?;
    let text = std::str::from_utf8(intent).map_err(|_| Code::BadFormat)?;
    let digest: String = sha256(intent)?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let width = width.max(MIN_WIDTH);
    let toward = match parsed.action {
        Action::Deploy(_) => "to",
        Action::Remove => "from",
    };

    let mut lines = vec![
        format!(
            "Proposal {}: {} {} {toward} {} ({})",
            parsed.short_ref(),
            parsed.action.name(),
            parsed.app,
            parsed.node,
            parsed.environment
        ),
        format!(
            "Request digest {}\u{2026}{}",
            digest.get(..6).ok_or(Code::Internal)?,
            digest
                .get(digest.len().saturating_sub(4)..)
                .ok_or(Code::Internal)?
        ),
        format!("sha256:{digest}"),
        String::new(),
    ];
    for line in text.lines() {
        wrap(line, width, &mut lines);
    }
    lines.push(String::new());
    lines.push(match (help.policy_version, help.signers) {
        (Some(version), Some(signers)) => format!(
            "Help: {} reported policy v{version}, which asks for {signers} {} in {}.",
            parsed.node,
            if signers == 1 { "signer" } else { "signers" },
            parsed.environment
        ),
        _ => format!(
            "Help: {} has not reported how many signers it asks for.",
            parsed.node
        ),
    });
    let signed = if help.signed.is_empty() {
        "nobody".to_owned()
    } else {
        help.signed.join(", ")
    };
    let left = match help.seconds_left / 60 {
        0 => "less than a minute".to_owned(),
        1 => "1 minute".to_owned(),
        minutes => format!("{minutes} minutes"),
    };
    lines.push(format!("Signed so far: {signed}. Expires in {left}."));
    lines.push(format!(
        "Touch your key to sign as {}, or press Ctrl-C.",
        help.signer
    ));
    let mut view = lines.join("\n");
    view.push('\n');
    Ok(view)
}

/// Adds `line` to `out`, cut to `width`. A canonical line never starts with a space, so a piece
/// that does is read as what it is: the rest of the line above.
fn wrap(line: &str, width: usize, out: &mut Vec<String>) {
    const MARK: &str = " \\";
    const INDENT: &str = "  ";
    let mut rest = line;
    let mut indent = "";
    loop {
        let room = width.saturating_sub(indent.len());
        if rest.len() <= room {
            out.push(format!("{indent}{rest}"));
            return;
        }
        // The intent is ASCII, so any byte offset is a character boundary.
        let Some((piece, after)) = rest.split_at_checked(room.saturating_sub(MARK.len())) else {
            out.push(format!("{indent}{rest}"));
            return;
        };
        out.push(format!("{indent}{piece}{MARK}"));
        rest = after;
        indent = INDENT;
    }
}
