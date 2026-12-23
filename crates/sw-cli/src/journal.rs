//! `sw receipts` and `sw logs` (C8 5.3): what a server says it did, checked against the report key that was
//! pinned. Horizon carries it and is never believed.

use std::time::{Duration, Instant};

use sw_api::reply::Response;
use sw_api::{DEFAULT_LINES, Fail as Api, parts};
use sw_docs::{Logs, Receipt, ReceiptKind, Report, SwNode};
use sw_journal::chain::{Chain, FRESH_SECONDS, Word};
use sw_sig::{Namespace, Require, sha256, verify};
use sw_text::{PublicKey, Scalar};

use crate::Fail;
use crate::commands::{Cx, Live, call, ensure};
use crate::node::Wait;
use crate::{net, node};

/// The most a `--since` reaches back (C5 8).
const OLDEST: u64 = 7 * 86_400;
/// How often a call is made again when Horizon says that there were too many.
const WAITS: usize = 5;
/// A server reports every 30 seconds, so a newer report than the one seen last is looked for this long.
pub const NEXT_REPORT: Wait = Wait {
    every: Duration::from_secs(3),
    most: Duration::from_secs(40),
};

/// `15m`, `2h` or `3d`, at most 7 days, as seconds.
#[must_use]
pub fn age(text: &str) -> Option<u64> {
    let (digits, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seconds = digits.parse::<u64>().ok()?.checked_mul(unit)?;
    (1..=OLDEST).contains(&seconds).then_some(seconds)
}

/// A time in UTC, such as `22 Dec 2026 14:03 UTC`.
fn utc(time: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Howard Hinnant's `civil_from_days`.
    let z = time / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let name = usize::try_from(month)
        .ok()
        .and_then(|m| MONTHS.get(m.wrapping_sub(1)))
        .copied()
        .unwrap_or("");
    format!(
        "{day} {name} {year} {:02}:{:02} UTC",
        time / 3600 % 24,
        time / 60 % 60
    )
}

/// What a person can read of what a server sent: printable ASCII and line ends, and `?` for the rest.
fn printable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            b'\n' | 0x20..=0x7e => char::from(b),
            _ => '?',
        })
        .collect()
}

/// What `sw` pinned of a server. Without it nothing that Horizon shows of the server can be checked.
fn pinned(cx: &Cx<'_>, node: &str) -> Result<SwNode, Fail> {
    node::record(cx, node)?.ok_or_else(|| {
        Fail::Refused(format!(
            "sw has not pinned {node}, so it cannot check what Horizon shows of it. Run: sw node pin {node}"
        ))
    })
}

/// A call that waits when Horizon says that there were too many.
fn get(cx: &mut Cx<'_>, live: &Live, path: &str) -> Result<Response, Fail> {
    let mut response = call(cx, live, "GET", path, None)?;
    for _ in 0..WAITS {
        let Api::Rate(seconds) = response.refusal() else {
            break;
        };
        if response.status != 429 {
            break;
        }
        let seconds = u64::from(seconds.clamp(1, 60));
        if seconds > 5 {
            cx.tty.say(&format!(
                "Horizon limits how often sw asks. Waiting {seconds} seconds."
            ));
        }
        std::thread::sleep(Duration::from_secs(seconds));
        response = call(cx, live, "GET", path, None)?;
    }
    Ok(response)
}

fn not_logs() -> Fail {
    Fail::Failed("Horizon's answer is not logs.".to_owned())
}

/// What the server signed, and nothing else: the header is by the pinned key and is for this server and app,
/// and the body is the one that it gives the length and the digest of (C6 7 and 9).
///
/// # Errors
/// A [`Fail`] that says what does not hold.
pub fn check_logs(
    key: &PublicKey,
    node: &str,
    app: &str,
    header: &[u8],
    signature: &[u8],
    body: &[u8],
) -> Result<Logs, Fail> {
    verify(
        signature,
        header,
        Namespace::Report,
        &[key.blob()],
        Require::Software,
    )
    .map_err(|_| {
        Fail::Failed(format!(
            "forged: these logs are not signed by the key that you pinned for {node}. If an Admin added it again, sw node pin {node} shows the new key to compare on the server itself."
        ))
    })?;
    let said = Logs::parse(header).map_err(|_| not_logs())?;
    let length = u32::try_from(body.len()).map_err(|_| not_logs())?;
    let holds = said.node == node
        && said.app == app
        && said.bytes == length
        && sha256(body).is_ok_and(|digest| digest == said.body);
    if !holds {
        return Err(Fail::Failed(format!(
            "forged: what Horizon sent is not what {node} signed. Nothing is shown."
        )));
    }
    Ok(said)
}

/// `sw logs <node> <app> [--lines N] [--since AGE]`: `since` is the age in seconds.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn logs(
    cx: &mut Cx<'_>,
    node: &str,
    app: &str,
    lines: Option<u32>,
    since: Option<u64>,
) -> Result<(), Fail> {
    node::name(node)?;
    if Scalar::Name.parse(app).is_err() {
        return Err(Fail::Refused(format!("{app} is not an app's name.")));
    }
    let pin = pinned(cx, node)?;
    let live = ensure(cx, None)?;
    let lines = lines.unwrap_or(DEFAULT_LINES);
    let mut path = format!("/api/v1/nodes/{node}/apps/{app}/logs?lines={lines}");
    if let Some(age) = since {
        let from = (cx.now)().saturating_sub(age);
        path.push_str(&format!("&since={from}"));
    }
    let response = get(cx, &live, &path)?;
    match response.status {
        200 => {}
        404 => {
            return Err(Fail::Failed(format!(
                "Horizon knows no server {node} with an app {app} on it."
            )));
        }
        503 => {
            return Err(Fail::Failed(format!(
                "{node} has not reported for a while, so its logs cannot be read now."
            )));
        }
        504 => {
            return Err(Fail::Failed(format!(
                "{node} did not answer in time. Try again."
            )));
        }
        _ => return Err(Fail::Failed(net::explain(&response))),
    }
    let parts = parts::parse(&response.body).map_err(|_| not_logs())?;
    let [header, signature, body] = parts.as_slice() else {
        return Err(not_logs());
    };
    let said = check_logs(&pin.report_key, node, app, header, signature, body)?;
    if said.time.abs_diff((cx.now)()) > FRESH_SECONDS {
        return Err(Fail::Failed(format!(
            "stale: {node} signed these logs at {}, more than 10 minutes from now. Check the clocks of this machine and the server.",
            utc(said.time)
        )));
    }
    let count = match said.lines {
        0 => "no lines in that time".to_owned(),
        1 => "1 line".to_owned(),
        n => format!("{n} lines"),
    };
    let more = if said.truncated {
        ". There is more than this: the newest is shown"
    } else {
        ""
    };
    cx.tty.say(&format!(
        "{node}, {app}: {count}, signed by the server {}{more}.",
        utc(said.time)
    ));
    if said.lines > 0 {
        cx.tty.show(&printable(body));
    }
    Ok(())
}

fn not_a_report() -> Fail {
    Fail::Failed("Horizon's answer is not a report.".to_owned())
}

fn not_receipts() -> Fail {
    Fail::Failed("Horizon's answer is not receipts.".to_owned())
}

/// The newest report that Horizon holds, checked against the pinned key, with the bytes that were signed.
fn newest_report(cx: &mut Cx<'_>, live: &Live, pin: &SwNode) -> Result<(Report, node::Held), Fail> {
    let node = pin.node.as_str();
    let response = get(cx, live, &format!("/api/v1/nodes/{node}/report"))?;
    match response.status {
        200 => {}
        404 => {
            return Err(Fail::Failed(format!(
                "Horizon has no report from {node}. It has not connected yet, or there is no such server."
            )));
        }
        _ => return Err(Fail::Failed(net::explain(&response))),
    }
    let parts = parts::parse(&response.body).map_err(|_| not_a_report())?;
    let [document, signature] = parts.as_slice() else {
        return Err(not_a_report());
    };
    let held = node::Held {
        document: document.to_vec(),
        signature: signature.to_vec(),
    };
    // Signed by the pinned key, so nobody forged it: the server is newer than this sw.
    if node::unreadable(&held, &pin.report_key) {
        return Err(Fail::Failed(format!(
            "The report of {node} is signed by its key, and this sw cannot read it: the server has newer software. Install sw again, from the newest release."
        )));
    }
    let report = node::verified(&held, &pin.report_key, node).ok_or_else(|| {
        cx.tty.say(&explain(Word::Forged, node));
        Fail::Failed(format!("{node}: forged"))
    })?;
    Ok((report, held))
}

/// The report to check against. The one that `sw` saw last says nothing new, so while it is still fresh a
/// newer one is waited for.
fn report_to_check(
    cx: &mut Cx<'_>,
    live: &Live,
    pin: &SwNode,
    wait: Wait,
) -> Result<(Report, node::Held), Fail> {
    let (report, held) = newest_report(cx, live, pin)?;
    let seen = pin.epoch == Some(report.epoch) && pin.seq == Some(report.seq);
    if !seen || report.time.abs_diff((cx.now)()) > FRESH_SECONDS {
        return Ok((report, held));
    }
    cx.tty.say(&format!(
        "Waiting for the next report of {}, up to {} seconds.",
        pin.node,
        wait.most.as_secs()
    ));
    let until = Instant::now() + wait.most;
    let mut last = (report, held);
    while Instant::now() < until {
        std::thread::sleep(wait.every);
        last = newest_report(cx, live, pin)?;
        if (last.0.epoch, Some(last.0.seq)) != (pin.epoch.unwrap_or(0), pin.seq) {
            break;
        }
    }
    Ok(last)
}

/// What a word means for this server.
fn explain(word: Word, node: &str) -> String {
    match word {
        Word::Gap => {
            format!("gap: a receipt of {node} is missing. Horizon holds one back, or has lost it.")
        }
        Word::Restart => format!(
            "restart: the journal of {node} started again. It was added again, or the journal was lost. The receipts before cannot be linked to the new one."
        ),
        Word::Stale => format!(
            "stale: the newest report that Horizon shows of {node} is old. The server may be down or cut off, or a clock is wrong."
        ),
        Word::Behind => format!(
            "behind: {node} runs an older policy than the newest bundle that you sent. Its receipts say what it decided."
        ),
        Word::Forged => format!(
            "forged: what Horizon shows of {node} is not signed by the key that you pinned, or does not fit its journal. If an Admin added it again, sw node pin {node} shows the new key to compare on the server itself."
        ),
    }
}

/// One receipt as a line: its number, when, what was decided, about what, and who signed.
#[must_use]
pub fn line(receipt: &Receipt) -> String {
    let what = match receipt.kind {
        ReceiptKind::Intent => {
            let mut what = receipt.app.clone().unwrap_or_default();
            if let Some(generation) = receipt.generation {
                what.push_str(&format!(" generation {generation}"));
            }
            match &receipt.reference {
                Some(id) => {
                    let short: String = id.chars().take(8).collect();
                    what.push_str(&format!(" intent {short}"));
                }
                None => what.push_str(" an intent"),
            }
            what.trim_start().to_owned()
        }
        ReceiptKind::Bundle => format!("policy bundle, policy now {}", receipt.policy_version),
        ReceiptKind::Local => format!("on the server, policy now {}", receipt.policy_version),
    };
    let mut decided = receipt.result.clone();
    if receipt.code != "ok" {
        decided.push_str(&format!(": {}", receipt.code));
    }
    let mut who = Vec::new();
    let mut not = Vec::new();
    for signature in &receipt.signatures {
        // An owner's key has no person's name, so the key itself is shown.
        let name = signature.person.clone().or_else(|| {
            signature.key.map(|digest| {
                let text = sw_text::base64::encode(&digest);
                format!("SHA256:{}", text.trim_end_matches('='))
            })
        });
        let name = name.unwrap_or_else(|| "a file".to_owned());
        match signature.result.as_str() {
            "counted" | "verified" => who.push(name),
            result => not.push(format!("{name} {result}")),
        }
    }
    let mut line = format!(
        "{:>5}  {}  {decided}  {what}",
        receipt.rseq,
        utc(receipt.time)
    );
    if !who.is_empty() {
        line.push_str(&format!(", signed by {}", who.join(", ")));
    }
    if !not.is_empty() {
        line.push_str(&format!(", not counted: {}", not.join(", ")));
    }
    line.push('\n');
    line
}

/// The receipts that `sw` has not shown, each checked against the chain. The words for what is wrong.
fn read_chain(
    cx: &mut Cx<'_>,
    live: &Live,
    chain: &mut Chain,
    epoch: u32,
    from: u32,
    held: Option<(u32, [u8; 32])>,
    node: &str,
) -> Result<Vec<Word>, Fail> {
    let mut after = from;
    loop {
        let path = format!("/api/v1/nodes/{node}/receipts?epoch={epoch}&after={after}");
        let response = get(cx, live, &path)?;
        match response.status {
            200 => {}
            404 => {
                return Err(Fail::Failed(format!("Horizon has no server named {node}.")));
            }
            _ => return Err(Fail::Failed(net::explain(&response))),
        }
        if response.body.is_empty() {
            return Ok(Vec::new());
        }
        let list = parts::parse(&response.body).map_err(|_| not_receipts())?;
        for pair in list.chunks(2) {
            let [document, signature] = pair else {
                return Err(not_receipts());
            };
            let receipt = match chain.receipt(document, signature) {
                Ok(receipt) => receipt,
                Err(word) => {
                    cx.tty.say(&explain(word, node));
                    return Ok(vec![word]);
                }
            };
            // The receipt that `sw` saw at this place before is this one, or the journal was written again.
            if held.is_some_and(|(rseq, digest)| {
                rseq == receipt.rseq && sha256(document).ok() != Some(digest)
            }) {
                cx.tty.say(&explain(Word::Forged, node));
                return Ok(vec![Word::Forged]);
            }
            if receipt.rseq > after {
                cx.tty.show(&line(&receipt));
            }
        }
        let newest = chain.last().map_or(0, |(_, rseq, _)| rseq);
        if newest <= after {
            return Err(Fail::Failed(
                "Horizon sends the same receipts again and again. sw stopped.".to_owned(),
            ));
        }
        after = newest;
    }
}

/// `sw receipts <node> [--all]`.
///
/// # Errors
/// A [`Fail`] that says what to do. Its message names the words when the answer is not `ok`.
pub fn receipts(cx: &mut Cx<'_>, node: &str, all: bool, wait: Wait) -> Result<(), Fail> {
    node::name(node)?;
    let mut pin = pinned(cx, node)?;
    let live = ensure(cx, None)?;
    let (report, held) = report_to_check(cx, &live, &pin, wait)?;

    let same = pin.epoch == Some(report.epoch);
    if let Some(epoch) = pin.epoch {
        if report.epoch < epoch {
            cx.tty.say(&explain(Word::Forged, node));
            return Err(Fail::Failed(format!("{node}: forged")));
        }
        if report.epoch > epoch {
            cx.tty.say(&explain(Word::Restart, node));
            let typed = node::ask(cx, "Type the server's name to accept the new journal: ")?;
            if typed != node {
                return Err(Fail::Failed(format!("{node}: restart")));
            }
        }
    }
    // Where the journal was left. With `--all` it is read from its start, and must still pass that place.
    let left = pin.rseq.zip(pin.rdigest).filter(|_| same);
    let from = left.filter(|_| !all);
    let mut chain = Chain::resume(
        node,
        &pin.report_key,
        report.epoch,
        from,
        pin.seq.filter(|_| same),
    );
    let from_rseq = from.map_or(0, |(rseq, _)| rseq);
    let mut words = read_chain(
        cx,
        &live,
        &mut chain,
        report.epoch,
        from_rseq,
        left.filter(|_| all),
        node,
    )?;
    let newest = chain.last().map(|(_, rseq, digest)| (rseq, digest));
    if words.is_empty() && newest.is_none_or(|(rseq, _)| rseq == from_rseq) {
        cx.tty.say("No new receipts.");
    }

    match chain.report(
        &held.document,
        &held.signature,
        (cx.now)(),
        pin.bundle.unwrap_or(0),
    ) {
        Ok((_, more)) => {
            // After a chain that broke, the report names receipts that were not reached. That says nothing new.
            let broke = !words.is_empty();
            for word in more {
                if !(words.contains(&word) || broke && word == Word::Gap) {
                    cx.tty.say(&explain(word, node));
                    words.push(word);
                }
            }
        }
        Err(word) => {
            if !words.contains(&word) {
                cx.tty.say(&explain(word, node));
                words.push(word);
            }
        }
    }

    // Where the next look starts. It never goes back, and nothing is kept of what was forged.
    if !words.contains(&Word::Forged) {
        let further = newest.filter(|(rseq, _)| !same || pin.rseq.is_none_or(|old| *rseq >= old));
        if !same || further.is_some() {
            pin.rseq = further.map(|(rseq, _)| rseq);
            pin.rdigest = further.map(|(_, digest)| digest);
        }
        pin.seq = Some(match pin.seq.filter(|_| same) {
            Some(seq) => seq.max(report.seq),
            None => report.seq,
        });
        pin.epoch = Some(report.epoch);
        node::save(cx, &pin)?;
    }

    if words.is_empty() {
        cx.tty.show(&format!("{node}: ok\n"));
        Ok(())
    } else {
        let list: Vec<&str> = words.iter().map(|word| word.as_str()).collect();
        Err(Fail::Failed(format!("{node}: {}", list.join(", "))))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use sw_docs::Receipt;

    use super::{age, line, printable, utc};

    /// The worked examples of C6: an owner's signature on a bundle carries no person, and counts.
    #[test]
    fn a_line_names_who_signed() {
        let bundle = include_bytes!("../../../docs/contracts/examples/wire/receipt1");
        let shown = line(&Receipt::parse(bundle).unwrap());
        assert!(
            shown.ends_with(
                "installed  policy bundle, policy now 7, signed by SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c\n"
            ),
            "{shown}"
        );
        let intent = include_bytes!("../../../docs/contracts/examples/wire/receipt2");
        let shown = line(&Receipt::parse(intent).unwrap());
        assert!(
            shown.ends_with(
                "applied  shop generation 42 intent 7k2f9qxm, signed by admin-dev, admin-lead\n"
            ),
            "{shown}"
        );
    }

    #[test]
    fn ages_times_and_bytes() {
        assert_eq!(age("15m"), Some(900));
        assert_eq!(age("2h"), Some(7200));
        assert_eq!(age("3d"), Some(3 * 86_400));
        assert_eq!(age("7d"), Some(7 * 86_400));
        for bad in ["", "m", "0m", "8d", "15", "-1h", "1w", "1.5h", "é"] {
            assert_eq!(age(bad), None, "{bad}");
        }
        assert_eq!(utc(1_797_604_680), "18 Dec 2026 14:38 UTC");
        assert_eq!(utc(0), "1 Jan 1970 00:00 UTC");
        assert_eq!(printable(b"a \x1b[31m\tb\n\xff"), "a ?[31m?b\n?");
    }
}
