//! Every fuzz target for a while, seeded from the test vectors (docs/phase1-plan.md section 8,
//! point 3: a minute each, on every change). `cargo xtask fuzz [--seconds N] [target...]`.
//!
//! It needs the nightly compiler that `fuzz/rust-toolchain.toml` pins and `cargo-fuzz`, so it is
//! apart from `cargo xtask ci`. It builds the targets once, then runs as many at a time as the
//! machine has cores. The first crash, hang or leak of a target fails the run, and libFuzzer
//! leaves the input in `fuzz/artifacts/<target>/`.

use crate::out::{say, warn};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

/// What seeds each target. A plain name is the `.in` files of that folder of `tests/vectors`,
/// `folder.ext` its files with that extension, and a path with a slash one file (the seeds that are made by
/// an example of the crate, see `tests/fuzz-seeds/README.md`).
const SEEDS: [(&str, &[&str]); 56] = [
    (
        "api_docs",
        &[
            "ask",
            "answer",
            "enrol",
            "nodeconf",
            "error",
            "challenge",
            "session",
            "keys",
            "proposals",
            "sending",
            "held",
            "docs/contracts/examples/api/sw.conf",
            "docs/contracts/examples/api/swnode",
        ],
    ),
    ("approval", &["intent-2"]),
    ("appstate", &["appstate", "nodestate-2"]),
    (
        "backup_parse",
        &[
            "tests/fuzz-seeds/backup_parse/backup-header",
            "tests/fuzz-seeds/backup_parse/snapshot-header",
            "tests/fuzz-seeds/backup_parse/body",
        ],
    ),
    ("bye_parse", &["bye"]),
    (
        "cert_read",
        &[
            "tests/fuzz-seeds/cert_read/access-root-ip.der",
            "tests/fuzz-seeds/cert_read/access-root.der",
            "tests/fuzz-seeds/cert_read/agent-listener.der",
            "tests/fuzz-seeds/cert_read/agent-root.der",
            "tests/fuzz-seeds/cert_read/node.der",
            "tests/fuzz-seeds/cert_read/people-listener.der",
            "tests/fuzz-seeds/cert_read/person-ip.der",
            "tests/fuzz-seeds/cert_read/person.der",
        ],
    ),
    ("changes", &["changes"]),
    ("click", &["click"]),
    ("config_parse", &["config"]),
    ("csr_parse", &["csr"]),
    ("denylist_parse", &["denylist"]),
    ("ecdsa_signature", &["sshsig-ecdsa"]),
    ("facts", &["facts"]),
    ("frame_parse", &["frame"]),
    ("hcall_2", &["hcall-2", "hcall-2-answer"]),
    ("hcall_parse", &["hcall", "hcall-answer"]),
    ("hello_parse", &["hello"]),
    (
        "http_parse",
        &[
            "tests/fuzz-seeds/http_parse/request-answer.txt",
            "tests/fuzz-seeds/http_parse/request-changes.txt",
            "tests/fuzz-seeds/http_parse/request-enrol.txt",
            "tests/fuzz-seeds/http_parse/request-facts.txt",
            "tests/fuzz-seeds/http_parse/request-keys.txt",
            "tests/fuzz-seeds/http_parse/request-login.txt",
            "tests/fuzz-seeds/http_parse/request-logs.txt",
            "tests/fuzz-seeds/http_parse/request-proposals.txt",
            "tests/fuzz-seeds/http_parse/request-receipts.txt",
            "tests/fuzz-seeds/http_parse/request-send.txt",
            "tests/fuzz-seeds/http_parse/response-error.bin",
            "tests/fuzz-seeds/http_parse/response-ok.bin",
            "tests/fuzz-seeds/http_parse/response-parts.bin",
        ],
    ),
    ("icall_parse", &["icall", "icall-answer"]),
    ("inbox_read", &["frame"]),
    ("intent_parse", &["intent", "intent-signed"]),
    (
        "internal_docs",
        &["nodekey", "noderecord", "issuerstate", "nodeserials"],
    ),
    (
        "journal_read",
        &["docs/contracts/examples/internal/journal.bin"],
    ),
    ("lframe_parse", &["lframe"]),
    (
        "line",
        &[
            "tests/fuzz-seeds/line/every-version",
            "tests/fuzz-seeds/line/one-tag",
            "tests/fuzz-seeds/line/version-16",
        ],
    ),
    ("link", &["open", "session", "window"]),
    ("list", &["list"]),
    (
        "log_file",
        &[
            "tests/fuzz-seeds/log_file/one-container.bin",
            "tests/fuzz-seeds/log_file/two-containers.bin",
        ],
    ),
    ("logs_parse", &["logs"]),
    ("nodestate_parse", &["nodestate"]),
    ("owner_parse", &["owner", "bundle.owner"]),
    (
        "package_parse",
        &[
            "tests/fuzz-seeds/package_parse/file-1.bin",
            "tests/fuzz-seeds/package_parse/file-2.bin",
            "tests/fuzz-seeds/package_parse/inner-1.bin",
        ],
    ),
    (
        "parts_parse",
        &[
            "tests/fuzz-seeds/parts_parse/four.bin",
            "tests/fuzz-seeds/parts_parse/one.bin",
            "tests/fuzz-seeds/parts_parse/two.bin",
        ],
    ),
    ("person_parse", &["person"]),
    ("policy_2", &["policy-2"]),
    ("policy_parse", &["policy", "bundle"]),
    ("read_2", &["read-2"]),
    ("read_parse", &["read"]),
    ("receipt_2", &["receipt-2"]),
    ("receipt_parse", &["receipt"]),
    ("receipt_position", &["receipt-position"]),
    (
        "registry_json",
        &[
            "tests/fuzz-seeds/registry_json/challenge.txt",
            "tests/fuzz-seeds/registry_json/config.json",
            "tests/fuzz-seeds/registry_json/index.json",
            "tests/fuzz-seeds/registry_json/manifest.json",
            "tests/fuzz-seeds/registry_json/tags.json",
            "tests/fuzz-seeds/registry_json/token.json",
        ],
    ),
    ("report_2", &["report-2", "logs-2"]),
    ("report_parse", &["report"]),
    ("sshsig_armor", &["sshsig-file", "sshsig.sig"]),
    ("sshsig_blob", &["sshsig-blob"]),
    ("stored_parse", &["stored"]),
    (
        "string",
        &[
            "tests/fuzz-seeds/string/any-text",
            "tests/fuzz-seeds/string/written",
        ],
    ),
    ("sums_parse", &["tests/fuzz-seeds/sums_parse/SHA256SUMS"]),
    (
        "text_parse",
        &["intent", "policy", "owner", "hello", "receipt", "report"],
    ),
    ("versions", &["found", "lookup", "versions"]),
    ("welcome_parse", &["welcome"]),
    (
        "window_frames",
        &[
            "tests/fuzz-seeds/window_frames/form.bin",
            "tests/fuzz-seeds/window_frames/open.bin",
            "tests/fuzz-seeds/window_frames/page.bin",
        ],
    ),
    ("work_2", &["work-2", "workack-2"]),
    ("work_parse", &["work"]),
    ("workack_parse", &["workack"]),
];

/// The options of every run: no input over 64 KiB is made, one that takes 10 seconds is a hang.
const LIBFUZZER: [&str; 4] = [
    "-max_len=65536",
    "-rss_limit_mb=2048",
    "-timeout=10",
    "-print_final_stats=1",
];

pub(crate) fn run(args: &[String]) -> u8 {
    let Some((seconds, wanted)) = parse(args) else {
        warn("usage: cargo xtask fuzz [--seconds N] [target...]");
        return 64;
    };
    match fuzz(seconds, &wanted) {
        Ok(code) => code,
        Err(why) => {
            warn(&format!("fuzz: {why}"));
            2
        }
    }
}

/// The seconds for each target, and the targets asked for (none: all).
fn parse(args: &[String]) -> Option<(u32, Vec<String>)> {
    let (seconds, targets) = match args {
        [flag, n, rest @ ..] if flag == "--seconds" => (n.parse().ok().filter(|&n| n > 0)?, rest),
        rest => (60, rest),
    };
    if targets.iter().any(|t| t.starts_with('-')) {
        return None;
    }
    Some((seconds, targets.to_vec()))
}

fn fuzz(seconds: u32, wanted: &[String]) -> Result<u8, String> {
    let root = std::env::current_dir().map_err(|e| format!("no current folder: {e}"))?;
    for name in wanted {
        if !SEEDS.iter().any(|(target, _)| target == name) {
            return Err(format!("no target is called {name}"));
        }
    }
    let targets: Vec<&str> = SEEDS
        .iter()
        .map(|(target, _)| *target)
        .filter(|target| wanted.is_empty() || wanted.iter().any(|w| w == target))
        .collect();

    let nightly = nightly(&root)?;
    let cargo = |rest: &[&str]| {
        let mut command = Command::new("rustup");
        command.args(["run", &nightly, "cargo"]).args(rest);
        command
    };
    let quiet = |mut command: Command| {
        command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    if !quiet(cargo(&["fuzz", "--version"])) {
        return Err(format!(
            "needs {nightly} and cargo-fuzz: `rustup toolchain install {nightly} --profile \
             minimal` and `cargo install --locked cargo-fuzz`"
        ));
    }
    // cargo-fuzz takes no --locked, so the lock file is checked before it builds.
    let mut locked = cargo(&["metadata", "--locked", "--format-version", "1"]);
    locked.args(["--manifest-path", "fuzz/Cargo.toml"]);
    if !locked
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Err("fuzz/Cargo.lock does not match fuzz/Cargo.toml".to_owned());
    }
    for target in &targets {
        seed(&root, target)?;
    }
    say(&format!("fuzz: building with {nightly}"));
    if !cargo(&["fuzz", "build"])
        .status()
        .is_ok_and(|s| s.success())
    {
        return Err("the targets did not build".to_owned());
    }

    let jobs = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(targets.len());
    say(&format!(
        "fuzz: {} targets, {seconds} s each, {jobs} at a time",
        targets.len()
    ));
    let next = AtomicUsize::new(0);
    let (send, receive) = mpsc::channel();
    let mut failed = Vec::new();
    let mut done = 0;
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            let send = send.clone();
            let (next, targets, cargo, root) = (&next, &targets, &cargo, &root);
            scope.spawn(move || {
                while let Some(&target) = targets.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let mut command = cargo(&["fuzz", "run", target]);
                    command
                        .arg(root.join("fuzz/corpus").join(target))
                        .arg(seeds(root, target))
                        .arg("--")
                        .arg(format!("-max_total_time={seconds}"))
                        .args(LIBFUZZER);
                    let outcome = std::fs::create_dir_all(root.join("fuzz/corpus").join(target))
                        .and_then(|()| command.output());
                    if send.send((target, outcome)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(send);
        for (target, outcome) in receive {
            done += 1;
            match outcome {
                Ok(output) if output.status.success() => {
                    let said = String::from_utf8_lossy(&output.stderr);
                    say(&format!(
                        "fuzz: {target:<18} clean, {} runs, coverage {}",
                        stat(&said, "stat::number_of_executed_units:"),
                        stat(&said, "cov:")
                    ));
                }
                Ok(output) => {
                    let said = String::from_utf8_lossy(&output.stderr);
                    let lines: Vec<&str> = said.lines().collect();
                    let tail = lines.iter().skip(lines.len().saturating_sub(60));
                    warn(&format!(
                        "fuzz: {target} FAILED\n{}",
                        tail.copied().collect::<Vec<_>>().join("\n")
                    ));
                    failed.push(target);
                }
                Err(e) => {
                    warn(&format!("fuzz: {target} did not run: {e}"));
                    failed.push(target);
                }
            }
        }
    });
    if !failed.is_empty() {
        warn(&format!("fuzz: failed: {}", failed.join(", ")));
        return Ok(1);
    }
    if done != targets.len() {
        return Err(format!("{done} of {} targets ran", targets.len()));
    }
    say(&format!("fuzz: all {done} targets clean"));
    Ok(0)
}

/// The compiler that `fuzz/rust-toolchain.toml` pins.
fn nightly(root: &Path) -> Result<String, String> {
    let path = root.join("fuzz/rust-toolchain.toml");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    text.lines()
        .find_map(|line| line.strip_prefix("channel = \"")?.strip_suffix('"'))
        .map(str::to_owned)
        .ok_or_else(|| format!("{}: no channel", path.display()))
}

/// The folder of one target's seeds, made new for each run.
fn seeds(root: &Path, target: &str) -> std::path::PathBuf {
    root.join("fuzz/target/seeds").join(target)
}

/// Copies the seeds of `target` into its folder, and says how many there are.
fn seed(root: &Path, target: &str) -> Result<usize, String> {
    let sources = SEEDS
        .iter()
        .find(|(name, _)| *name == target)
        .map(|(_, sources)| *sources)
        .ok_or_else(|| format!("{target} has no seeds"))?;
    let folder = seeds(root, target);
    let failed = |e: std::io::Error| format!("the seeds of {target}: {e}");
    match std::fs::remove_dir_all(&folder) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed(e)),
        _ => {}
    }
    std::fs::create_dir_all(&folder).map_err(failed)?;
    let mut count = 0;
    for source in sources {
        if source.contains('/') {
            std::fs::copy(root.join(source), folder.join(count.to_string())).map_err(failed)?;
            count += 1;
            continue;
        }
        let (group, extension) = source.split_once('.').unwrap_or((source, "in"));
        let before = count;
        let vectors = root.join("tests/vectors").join(group);
        for entry in std::fs::read_dir(&vectors).map_err(failed)? {
            let path = entry.map_err(failed)?.path();
            if path.extension().is_some_and(|e| e == extension) {
                std::fs::copy(&path, folder.join(count.to_string())).map_err(failed)?;
                count += 1;
            }
        }
        if count == before {
            return Err(format!("{}: no .{extension} file", vectors.display()));
        }
    }
    Ok(count)
}

/// The number after the last `name` in what libFuzzer said.
fn stat<'a>(said: &'a str, name: &str) -> &'a str {
    said.rsplit_once(name)
        .and_then(|(_, after)| after.split_whitespace().next())
        .unwrap_or("?")
}

#[cfg(test)]
mod tests {
    use super::{SEEDS, parse, seed, stat};

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn every_target_has_seeds() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files: Vec<String> = std::fs::read_dir(root.join("fuzz/fuzz_targets"))
            .unwrap()
            .map(|e| {
                let path = e.unwrap().path();
                path.file_stem().unwrap().to_string_lossy().into_owned()
            })
            .collect();
        files.sort();
        let listed: Vec<&str> = SEEDS.iter().map(|(target, _)| *target).collect();
        assert_eq!(files, listed, "SEEDS and fuzz/fuzz_targets differ");

        // A copy of the tree's vectors is not needed: the seeds are read from where they are, and
        // written under a folder of this test.
        let scratch = std::env::temp_dir().join(format!("sw-seeds-{}", std::process::id()));
        for part in ["tests", "docs"] {
            std::fs::create_dir_all(&scratch).unwrap();
            std::os::unix::fs::symlink(root.canonicalize().unwrap().join(part), scratch.join(part))
                .unwrap();
        }
        for target in listed {
            assert!(seed(&scratch, target).unwrap() > 0, "{target}");
        }
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    #[test]
    fn arguments() {
        assert_eq!(parse(&[]), Some((60, vec![])));
        assert_eq!(parse(&words("--seconds 5 a b")), Some((5, words("a b"))));
        assert_eq!(parse(&words("text_parse")), Some((60, words("text_parse"))));
        assert_eq!(parse(&words("--seconds 0")), None);
        assert_eq!(parse(&words("--seconds")), None);
        assert_eq!(parse(&words("a --seconds 5")), None);
    }

    #[test]
    fn statistics_are_read_from_the_log() {
        let said =
            "#10 NEW cov: 7 ft: 9\n#20 DONE cov: 12 ft: 9\nstat::number_of_executed_units: 20\n";
        assert_eq!(stat(said, "cov:"), "12");
        assert_eq!(stat(said, "stat::number_of_executed_units:"), "20");
        assert_eq!(stat(said, "stat::missing:"), "?");
    }
}
