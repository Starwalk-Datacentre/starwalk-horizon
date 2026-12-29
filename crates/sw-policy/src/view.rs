//! What a signer sees before signing (C2 7): the digest, the approval in full exactly as it will be
//! signed, and a few lines of help. `sw` prints it.

use sw_docs::v2::Action;
use sw_docs::v2::approval::{Approval, Ask};
use sw_sig::sha256;

use crate::Code;
use crate::says::{Known, Said, Sentence, says};

/// The narrowest width that a line is wrapped to.
pub const MIN_WIDTH: usize = 40;

/// What the help lines say. It comes from the node's last report and from Horizon, so it is help
/// and nothing to rely on.
#[derive(Clone, Copy, Debug)]
pub struct Help<'a> {
    /// The version of the policy the node last reported, if it reported one.
    pub policy_version: Option<u32>,
    /// How many signers that policy asks for in the approval's environment.
    pub signers: Option<u32>,
    /// Who has signed so far.
    pub signed: &'a [&'a str],
    /// Seconds until the approval expires.
    pub seconds_left: u64,
    /// The person about to sign.
    pub signer: &'a str,
}

/// What an approval does and where, such as `deploy shop to app-1`.
#[must_use]
pub fn deed(it: &Approval) -> String {
    let node = &it.node;
    match &it.ask {
        Ask::App(app, _) => {
            let name = &app.name;
            match it.action() {
                Action::Deploy => format!("deploy {name} to {node}"),
                Action::Remove => format!("remove {name} from {node}"),
                Action::MoveBack => format!("move {name} back to Docker on {node}"),
                other => format!("{} {name} on {node}", other.as_str()),
            }
        }
        Ask::Docker {
            container, action, ..
        } => {
            let short: String = container
                .iter()
                .take(6)
                .map(|b| format!("{b:02x}"))
                .collect();
            format!("{} the Docker container {short} on {node}", action.as_str())
        }
        Ask::Unlock(_) => format!("unlock {node}"),
    }
}

/// The same with its reference, in one line.
fn title(it: &Approval) -> String {
    let of = deed(it);
    let short: String = it.id.chars().take(8).collect();
    match it.environment() {
        Some(environment) => format!("Proposal {short}: {of} ({environment})"),
        None => format!("Proposal {short}: {of}"),
    }
}

/// The digest of what is shown, short as the page has it and in full, and then all of it, wrapped.
fn in_full(bytes: &[u8], width: usize, out: &mut Vec<String>) -> Result<(), Code> {
    let text = std::str::from_utf8(bytes).map_err(|_| Code::BadFormat)?;
    let digest: String = sha256(bytes)?.iter().map(|b| format!("{b:02x}")).collect();
    out.push(format!(
        "Request digest {}\u{2026}{}",
        digest.get(..6).ok_or(Code::Internal)?,
        digest
            .get(digest.len().saturating_sub(4)..)
            .ok_or(Code::Internal)?
    ));
    out.push(format!("sha256:{digest}"));
    out.push(String::new());
    for line in text.lines() {
        wrap("", "  ", line, width, out);
    }
    out.push(String::new());
    Ok(())
}

/// Sentences of plain ASCII, broken between words. Every line of them is indented, so that none can be read as a line of
/// the document.
fn flow(first: &str, text: &str, width: usize, out: &mut Vec<String>) {
    let next = " ".repeat(first.len());
    let mut line = first.to_owned();
    let mut empty = true;
    for word in text.split(' ') {
        if !empty && line.len() + 1 + word.len() > width {
            out.push(std::mem::replace(&mut line, next.clone()));
            empty = true;
        }
        if !empty {
            line.push(' ');
        }
        // A word that is longer than a line, such as a path. All of it is ASCII.
        let mut word = word;
        while let Some((piece, rest)) = word.split_at_checked(width.saturating_sub(line.len()))
            && !rest.is_empty()
        {
            line.push_str(piece);
            out.push(std::mem::replace(&mut line, next.clone()));
            word = rest;
        }
        line.push_str(word);
        empty = false;
    }
    out.push(line);
}

fn listed(sentences: &[Sentence], width: usize, out: &mut Vec<String>) {
    for one in sentences {
        let note = one.note.as_ref().map(|note| format!(" {note}"));
        let mark = if one.care { "  ! " } else { "    " };
        let text = format!("{}{}", one.text, note.unwrap_or_default());
        flow(mark, &text, width, out);
    }
}

/// What stands before an approval that `sw` wrote for this person: what they have to know that is not in it, and what they
/// can still choose. Empty with nothing to say.
#[must_use]
pub fn beside(sentences: &[Sentence], width: usize) -> String {
    if sentences.is_empty() {
        return String::new();
    }
    let mut out = vec!["Before you sign:".to_owned()];
    listed(sentences, width.max(MIN_WIDTH), &mut out);
    out.push(String::new());
    out.push(String::new());
    out.join("\n")
}

/// What the approval says, before the document itself.
fn in_sentences(said: &Said, width: usize, out: &mut Vec<String>) {
    if !said.changes.is_empty() {
        out.push("What is new. A minus is what holds now, a plus is what will:".to_owned());
        for row in &said.changes {
            let of = row.of.as_ref().map(|of| format!("{of}: "));
            flow(
                "  ",
                &format!("{}{}", of.unwrap_or_default(), row.what),
                width,
                out,
            );
            for (mark, value) in [("    - ", &row.before), ("    + ", &row.after)] {
                for line in value.iter().flat_map(|value| value.lines()) {
                    wrap(mark, "      ", line, width, out);
                }
            }
        }
        out.push(String::new());
    }
    out.push("What it does and may do. Look twice at a line with an exclamation mark:".to_owned());
    listed(&said.sentences, width, out);
    if !said.left_out.is_empty() {
        out.push(String::new());
        out.push("In the file, and not in this app:".to_owned());
        for one in &said.left_out {
            flow("    ", one, width, out);
        }
    }
    out.push(String::new());
}

/// The view for the signer of one approval, or of the `list` that names all of them, wrapped to `width` columns. `known`
/// has one entry for each approval. First what it says, then all of it: a line that does not fit is cut into pieces that
/// each end with a mark and continue on indented lines, so that no piece can be read as a line of its own. Nothing is
/// ever left out.
///
/// # Errors
/// The refusal of an approval whose bytes are not the canonical form, and those of [`says`]: nothing is shown.
pub fn approval(
    approvals: &[&[u8]],
    known: &[Known<'_>],
    list: Option<&[u8]>,
    help: &Help<'_>,
    width: usize,
) -> Result<String, Code> {
    let width = width.max(MIN_WIDTH);
    if known.len() != approvals.len() {
        return Err(Code::Internal);
    }
    let mut lines = Vec::new();
    if list.is_some() {
        lines.push(format!(
            "One signature is for all {} of these.",
            approvals.len()
        ));
        lines.push(String::new());
    }
    let mut read = Vec::new();
    for (bytes, known) in approvals.iter().zip(known) {
        let one = Approval::parse(bytes)?;
        lines.push(title(&one));
        if let Some(reason) = &one.reason {
            flow("  Reason: ", reason, width, &mut lines);
        }
        lines.push(String::new());
        in_sentences(&says(bytes, known)?, width, &mut lines);
        in_full(bytes, width, &mut lines)?;
        read.push(one);
    }
    if let Some(list) = list {
        lines.push("The list that you sign, with the digest of each:".to_owned());
        in_full(list, width, &mut lines)?;
    }
    let mut nodes: Vec<&str> = read.iter().map(|one| one.node.as_str()).collect();
    nodes.sort_unstable();
    nodes.dedup();
    let nodes = nodes.join(", ");
    let environment = read.first().and_then(Approval::environment);
    lines.push(match (help.policy_version, help.signers, environment) {
        (Some(version), Some(signers), Some(environment)) => format!(
            "Help: {nodes} reported policy v{version}, which asks for {signers} {} in {environment}.",
            if signers == 1 { "signer" } else { "signers" },
        ),
        _ => format!("Help: this computer does not know how many signers are needed on {nodes}."),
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

/// Adds `line` to `out`, cut to `width`, with `first` before it and `next` before each piece after the first. A canonical line never starts with a space, so a piece
/// that does is read as what it is: the rest of the line above.
fn wrap(first: &str, next: &str, line: &str, width: usize, out: &mut Vec<String>) {
    const MARK: &str = " \\";
    let mut rest = line;
    let mut indent = first;
    loop {
        let room = width.saturating_sub(indent.len());
        if rest.len() <= room {
            out.push(format!("{indent}{rest}"));
            return;
        }
        // An approval is ASCII, so any byte offset is a character boundary.
        let Some((piece, after)) = rest.split_at_checked(room.saturating_sub(MARK.len())) else {
            out.push(format!("{indent}{rest}"));
            return;
        };
        out.push(format!("{indent}{piece}{MARK}"));
        rest = after;
        indent = next;
    }
}
