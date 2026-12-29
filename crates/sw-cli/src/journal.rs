//! `sw receipts` and `sw logs` (C8 5.3): what a server says it did, checked against the report key that was
//! pinned. Horizon carries it and is never believed.

use std::time::{Duration, Instant};

use sw_api::reply::Response;
use sw_api::{DEFAULT_LINES, Fail as Api, TEXT, parts};
use sw_docs::v2::click::Target;
use sw_docs::v2::receipt::Kind;
use sw_docs::v2::wire::{Lines, Read, ReadKind};
use sw_docs::v2::{self, LogPlace};
use sw_docs::{Logs, ReceiptKind, SwNode, reports};
use sw_journal::both::{Receipt, Report};
use sw_journal::chain::{Chain, FRESH_SECONDS, Word};
use sw_journal::lines::{self, Moment};
use sw_sig::{Namespace, Require, new_id, sha256, verify};
use sw_text::{PublicKey, Scalar};

use crate::Fail;
use crate::commands::{Cx, Live, call, ensure};
use crate::node::Wait;
use crate::{net, node};

/// The most that an age can be: about a hundred years.
const OLDEST: u64 = 36_500 * 86_400;
/// How often a call is made again when Horizon says that there were too many.
const WAITS: usize = 5;
/// A server reports every 30 seconds, so a newer report than the one seen last is looked for this long.
pub const NEXT_REPORT: Wait = Wait {
    every: Duration::from_secs(3),
    most: Duration::from_secs(40),
};

/// `15m`, `2h` or `30d`, as seconds.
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
pub(crate) fn utc(time: u64) -> String {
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

fn get(cx: &mut Cx<'_>, live: &Live, path: &str) -> Result<Response, Fail> {
    patient(cx, live, "GET", path, None)
}

/// A call that waits when Horizon says that there were too many.
fn patient(
    cx: &mut Cx<'_>,
    live: &Live,
    method: &str,
    path: &str,
    body: Option<(&str, &[u8])>,
) -> Result<Response, Fail> {
    let mut response = call(&cx.folder, live, method, path, body)?;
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
        response = call(&cx.folder, live, method, path, body)?;
    }
    Ok(response)
}

fn not_logs() -> Fail {
    Fail::Failed("Horizon's answer is not logs.".to_owned())
}

/// Which lines `sw logs` asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogsArgs {
    /// One container of the app.
    pub container: Option<String>,
    /// 1 to 1000.
    pub lines: Option<u32>,
    /// Not older than this, in seconds.
    pub since: Option<u64>,
    /// Older than this, in seconds.
    pub before: Option<u64>,
    /// Only lines with this in them.
    pub find: Option<String>,
    /// The lines of the try that failed.
    pub failed: bool,
}

/// Lines that a server signed, as they are shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// When it signed them.
    pub time: u64,
    /// How many.
    pub lines: u32,
    /// There are older ones, and from which moment on when the server says it.
    pub older: Option<Option<Moment>>,
    /// The lines, with nothing in them but printable ASCII and line ends.
    pub text: String,
}

/// The question of `sw logs`, with what does not fit together said in words.
///
/// # Errors
/// [`Fail::Usage`].
pub fn question(app: &str, args: &LogsArgs, now: u64) -> Result<Read, Fail> {
    let others = LogsArgs {
        container: args.container.clone(),
        failed: true,
        ..LogsArgs::default()
    };
    if args.failed && *args != others {
        return Err(Fail::Usage(
            "--failed shows the last lines of the try that failed. It goes with --container only."
                .to_owned(),
        ));
    }
    if let (Some(since), Some(before)) = (args.since, args.before)
        && since <= before
    {
        return Err(Fail::Usage(
            "--since has to reach further back than --before.".to_owned(),
        ));
    }
    if args
        .find
        .as_ref()
        .is_some_and(|t| Scalar::Text.parse(t).is_err())
    {
        return Err(Fail::Usage(
            "--find takes 1 to 200 characters of plain ASCII text, with no space at either end."
                .to_owned(),
        ));
    }
    let ago = |age: u64| now.saturating_sub(age).max(1);
    Ok(Read {
        id: new_id().map_err(|_| Fail::Failed("sw could not make an id.".to_owned()))?,
        kind: ReadKind::Logs,
        app: Some(app.to_owned()),
        container: args.container.clone(),
        docker: Vec::new(),
        image: None,
        lines: Lines {
            lines: (!args.failed).then(|| args.lines.unwrap_or(DEFAULT_LINES)),
            since: args.since.map(ago),
            before: args.before.map(|age| LogPlace {
                moment: (ago(age), 0),
                count: 0,
            }),
            find: args.find.clone(),
            failed: args.failed,
            ..Lines::default()
        },
    })
}

/// What the server signed, and nothing else: the header is by the pinned key, the body is the one that it gives the
/// length and the digest of, and the lines are an answer to this question about this server (C6 7 and 9). Horizon
/// makes the id of the question, so the id says nothing here.
///
/// # Errors
/// A [`Fail`] that says what does not hold.
pub fn check_logs(
    key: &PublicKey,
    node: &str,
    asked: &Read,
    header: &[u8],
    signature: &[u8],
    body: &[u8],
) -> Result<Signed, Fail> {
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
    let forged = || {
        Fail::Failed(format!(
            "forged: what Horizon sent is not what {node} signed. Nothing is shown."
        ))
    };
    let other = || {
        Fail::Failed(format!(
            "forged: {node} signed this as an answer to another question. Nothing is shown."
        ))
    };
    let app = asked.app.as_deref().unwrap_or_default();
    // A server with 0.1.0 signs version 1, which says nothing of a container or a search.
    if let Ok(said) = Logs::parse(header) {
        let length = u32::try_from(body.len()).map_err(|_| not_logs())?;
        if said.bytes != length || !sha256(body).is_ok_and(|digest| digest == said.body) {
            return Err(forged());
        }
        let simple = Lines {
            lines: asked.lines.lines,
            since: asked.lines.since,
            ..Lines::default()
        };
        let whole = asked.container.as_deref().is_none_or(|name| name == app);
        if said.node != node || said.app != app || asked.lines != simple || !whole {
            return Err(other());
        }
        return Ok(Signed {
            time: said.time,
            lines: said.lines,
            older: said.truncated.then_some(None),
            text: if said.lines == 0 {
                String::new()
            } else {
                printable(body)
            },
        });
    }
    let said = v2::logs::Logs::parse(header).map_err(|_| not_logs())?;
    let shown = lines::check(&said, body).map_err(|_| forged())?;
    let same = said.node == node
        && said.target == Target::App(app.to_owned())
        && said.container == asked.container
        && said.failed == asked.lines.failed;
    if !same || !lines::answers(&said, &shown, &asked.lines) {
        return Err(other());
    }
    Ok(Signed {
        time: said.time,
        lines: said.lines,
        older: said.next.map(|next| Some(next.moment)),
        text: lines::readable(&shown),
    })
}

/// Why there are no lines, in words.
fn no_logs(node: &str, app: &str, args: &LogsArgs, response: &Response) -> Fail {
    let why = match (response.status, response.refusal()) {
        (404, _) => match &args.container {
            Some(container) => format!(
                "Horizon knows no server {node} with an app {app} on it that has a container {container}."
            ),
            None => format!("Horizon knows no server {node} with an app {app} on it."),
        },
        (_, Api::NodeOffline) => {
            format!("{node} has not reported for a while, so its logs cannot be read now.")
        }
        (504, _) => format!("{node} did not answer in time. Try again."),
        (_, Api::BadVersion) => format!(
            "{node} has older software, which gives the newest lines and --since, and nothing else. Update that server."
        ),
        _ => net::explain(response),
    };
    Fail::Failed(why)
}

/// `sw logs <node> <app>` with its options.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn logs(cx: &mut Cx<'_>, node: &str, app: &str, args: &LogsArgs) -> Result<(), Fail> {
    node::name(node)?;
    if Scalar::Name.parse(app).is_err() {
        return Err(Fail::Refused(format!("{app} is not an app's name.")));
    }
    if let Some(name) = args
        .container
        .as_ref()
        .filter(|n| Scalar::Name.parse(n).is_err())
    {
        return Err(Fail::Refused(format!("{name} is not a container's name.")));
    }
    let asked = question(app, args, (cx.now)())?;
    let pin = pinned(cx, node)?;
    let live = ensure(cx, None)?;
    let bytes = asked
        .to_bytes()
        .map_err(|_| Fail::Failed("sw could not write its question.".to_owned()))?;
    let path = format!("/api/v1/nodes/{node}/logs");
    let response = patient(cx, &live, "POST", &path, Some((TEXT, &bytes)))?;
    if response.status != 200 {
        return Err(no_logs(node, app, args, &response));
    }
    let parts = parts::parse(&response.body).map_err(|_| not_logs())?;
    let [header, signature, body] = parts.as_slice() else {
        return Err(not_logs());
    };
    let said = check_logs(&pin.report_key, node, &asked, header, signature, body)?;
    let now = (cx.now)();
    if said.time.abs_diff(now) > FRESH_SECONDS {
        return Err(Fail::Failed(format!(
            "stale: {node} signed these logs at {}, more than 10 minutes from now. Check the clocks of this machine and the server.",
            utc(said.time)
        )));
    }
    let count = match said.lines {
        0 => "no lines".to_owned(),
        1 => "1 line".to_owned(),
        n => format!("{n} lines"),
    };
    let more = match said.older {
        None => String::new(),
        Some(None) => " There is more than this: the newest is shown.".to_owned(),
        // Counted down to whole seconds, and it grows until it is typed: a line may come twice, and none is left out.
        Some(Some(moment)) => format!(
            " For what is older than {}: --before {}s",
            lines::utc(moment),
            now.saturating_sub(moment.0).saturating_sub(1).max(1)
        ),
    };
    cx.tty.say(&format!(
        "{node}, {app}: {count}, signed by the server {}.{more}",
        utc(said.time)
    ));
    if !said.text.is_empty() {
        cx.tty.show(&said.text);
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
pub(crate) fn newest_report(
    cx: &mut Cx<'_>,
    live: &Live,
    pin: &SwNode,
) -> Result<(Report, node::Held), Fail> {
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
        cx.tty.alarm(&explain(Word::Forged, node));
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
pub(crate) fn explain(word: Word, node: &str) -> String {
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

/// What a receipt of version 1 is about.
fn about(receipt: &reports::Receipt) -> String {
    match receipt.kind {
        ReceiptKind::Intent => {
            let mut what = receipt.app.clone().unwrap_or_default();
            if let Some(generation) = receipt.generation {
                what.push_str(&format!(" generation {generation}"));
            }
            match &receipt.reference {
                Some(id) => what.push_str(&format!(" intent {}", short(id))),
                None => what.push_str(" an intent"),
            }
            what.trim_start().to_owned()
        }
        ReceiptKind::Bundle => format!("policy bundle, policy now {}", receipt.policy_version),
        ReceiptKind::Local => format!("on the server, policy now {}", receipt.policy_version),
    }
}

/// What a receipt of version 2 is about, and who asked for it. The name in a click is what Horizon said, so it is
/// not said as if the server had checked it.
fn about_2(receipt: &v2::receipt::Receipt) -> String {
    let policy = receipt.policy_version;
    let mut what = receipt.action.map_or("", |a| a.as_str()).to_owned();
    match &receipt.target {
        Target::App(app) => what.push_str(&format!(" {app}")),
        Target::Docker(id) => {
            let id: String = id.iter().take(6).map(|b| format!("{b:02x}")).collect();
            what.push_str(&format!(" container {id} in Docker"));
        }
        Target::Server => {}
    }
    if let Some(generation) = receipt.generation {
        what.push_str(&format!(" generation {generation}"));
    }
    let what = what.trim_start();
    let mut line = match receipt.kind {
        Kind::Intent => {
            let id = receipt.reference.as_deref().map_or("", short);
            format!("{what} approval {id}").trim().to_owned()
        }
        Kind::Click => match &receipt.by {
            Some(by) => format!("{what}, clicked in Horizon as {by}"),
            None => format!("{what}, clicked in Horizon"),
        },
        Kind::SelfDone => format!("{what}, by the server itself"),
        Kind::Bundle => format!("policy bundle, policy now {policy}"),
        Kind::Local if what.is_empty() => format!("on the server, policy now {policy}"),
        Kind::Local => format!("{what}, by root on the server"),
    };
    if let Some(container) = &receipt.container {
        line.push_str(&format!(", container {container}"));
    }
    if let Some(missing) = receipt.missing_mb {
        line.push_str(&format!(", {missing} MB missing"));
    }
    if let Some(until) = receipt.undo_until {
        line.push_str(&format!(", undo until {}", utc(until)));
    }
    line
}

/// The start of an id, as people read it.
fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// One receipt as a line: its number, when, what was decided, about what, and who signed.
#[must_use]
pub fn line(receipt: &Receipt) -> String {
    type Signed<'a> = (Option<&'a str>, Option<[u8; 32]>, &'a str);
    let (what, signatures): (String, Vec<Signed<'_>>) = match receipt {
        Receipt::One(r) => (
            about(r),
            r.signatures
                .iter()
                .map(|s| (s.person.as_deref(), s.key, s.result.as_str()))
                .collect(),
        ),
        Receipt::Two(r) => (
            about_2(r),
            r.signatures
                .iter()
                .map(|s| (s.person.as_deref(), s.key, s.result.as_str()))
                .collect(),
        ),
    };
    let mut decided = receipt.result().to_owned();
    if receipt.code() != "ok" {
        decided.push_str(&format!(": {}", receipt.code()));
    }
    let mut who = Vec::new();
    let mut not = Vec::new();
    for (person, key, result) in signatures {
        // An owner's key has no person's name, so the key itself is shown.
        let name = person.map(str::to_owned).or_else(|| {
            key.map(|digest| {
                let text = sw_text::base64::encode(&digest);
                format!("SHA256:{}", text.trim_end_matches('='))
            })
        });
        let name = name.unwrap_or_else(|| "a file".to_owned());
        match result {
            "counted" | "verified" => who.push(name),
            result => not.push(format!("{name} {result}")),
        }
    }
    let mut line = format!(
        "{:>5}  {}  {decided}  {what}",
        receipt.rseq(),
        utc(receipt.time())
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
                    let said = explain(word, node);
                    if word == Word::Forged {
                        cx.tty.alarm(&said);
                    } else {
                        cx.tty.say(&said);
                    }
                    return Ok(vec![word]);
                }
            };
            // The receipt that `sw` saw at this place before is this one, or the journal was written again.
            if held.is_some_and(|(rseq, digest)| {
                rseq == receipt.rseq() && sha256(document).ok() != Some(digest)
            }) {
                cx.tty.alarm(&explain(Word::Forged, node));
                return Ok(vec![Word::Forged]);
            }
            if receipt.rseq() > after {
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
            cx.tty.alarm(&explain(Word::Forged, node));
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
    use sw_docs::v2;
    use sw_journal::both::Receipt;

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

    /// Receipts of version 2: a click, root on the server, the server itself, and an approval that went back.
    #[test]
    fn a_line_of_version_2_says_who_asked() {
        let click = include_bytes!("../../../docs/contracts/examples/wire/receipt-click");
        let says = |receipt: &v2::receipt::Receipt, end: &str| {
            let bytes = receipt.to_bytes().unwrap();
            let shown = line(&Receipt::parse(&bytes).unwrap());
            assert!(shown.ends_with(&format!("{end}\n")), "{shown}");
        };
        let mut receipt = v2::receipt::Receipt::parse(click).unwrap();
        says(
            &receipt,
            "applied  update photos, clicked in Horizon as admin-lead, undo until 10 Jan 2027 20:00 UTC",
        );
        receipt.undo_until = None;
        (receipt.by, receipt.reference) = (None, None);
        receipt.kind = v2::receipt::Kind::SelfDone;
        says(&receipt, "applied  update photos, by the server itself");
        receipt.kind = v2::receipt::Kind::Local;
        receipt.action = Some(v2::Action::Stop);
        says(&receipt, "applied  stop photos, by root on the server");
        receipt.action = Some(v2::Action::Lock);
        receipt.target = v2::click::Target::Server;
        says(&receipt, "applied  lock, by root on the server");
        receipt.action = None;
        (receipt.result, receipt.code) = ("changed".to_owned(), "policy_changed".to_owned());
        says(
            &receipt,
            "changed: policy_changed  on the server, policy now 1",
        );

        let signed = include_bytes!("../../../tests/vectors/receipt-2/valid-signed.in");
        says(
            &v2::receipt::Receipt::parse(signed).unwrap(),
            "rolled_back: start_failed  deploy photos generation 4 approval 5q2w8r4t, container server, signed by admin-lead, not counted: a file bad_signature",
        );
        let docker = include_bytes!("../../../tests/vectors/receipt-2/valid-docker.in");
        says(
            &v2::receipt::Receipt::parse(docker).unwrap(),
            "applied  stop container aaaaaaaaaaaa in Docker, clicked in Horizon as admin-lead",
        );
    }

    #[test]
    fn ages_times_and_bytes() {
        assert_eq!(age("15m"), Some(900));
        assert_eq!(age("2h"), Some(7200));
        assert_eq!(age("3d"), Some(3 * 86_400));
        assert_eq!(age("30d"), Some(30 * 86_400));
        for bad in ["", "m", "0m", "36501d", "15", "-1h", "1w", "1.5h", "é"] {
            assert_eq!(age(bad), None, "{bad}");
        }
        assert_eq!(utc(1_797_604_680), "18 Dec 2026 14:38 UTC");
        assert_eq!(utc(0), "1 Jan 1970 00:00 UTC");
        assert_eq!(printable(b"a \x1b[31m\tb\n\xff"), "a ?[31m?b\n?");
    }
}
