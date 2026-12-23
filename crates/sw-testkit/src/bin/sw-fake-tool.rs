//! Made up system tools for the test of `get.sh` (contract C9 `installer_verify`): `id`, `uname`, `curl`,
//! `cosign` and the release's own `swh`, chosen by the name it is run as. Tests only.
//!
//! `SW_FAKE_LOG` is the file that each call is written to. `SW_FAKE_RELEASE` is the folder that `curl` serves.
//! `SW_FAKE_SIGNATURE=bad` makes `cosign` refuse, and `SW_FAKE_COSIGN` is the version that it says it is.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Writes one line to the log of calls.
fn log(line: &str) -> std::io::Result<()> {
    let Some(path) = std::env::var_os("SW_FAKE_LOG") else {
        return Ok(());
    };
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(file, "{line}")
}

fn say(line: &str) -> std::io::Result<()> {
    writeln!(std::io::stdout(), "{line}")
}

/// `curl ... [-o FILE] URL`, out of the folder that stands for the release.
fn curl(args: &[String]) -> std::io::Result<ExitCode> {
    let url = args.last().cloned().unwrap_or_default();
    log(&format!("curl {url}"))?;
    // Without these, one dead address or one stalled transfer holds an install up.
    let limits = [
        "--connect-timeout",
        "--speed-limit",
        "--speed-time",
        "--retry",
    ];
    if limits
        .iter()
        .any(|limit| !args.iter().any(|arg| arg == limit))
    {
        log(&format!("curl with no limit on time: {url}"))?;
    }
    let into = args
        .iter()
        .position(|arg| arg == "-o")
        .and_then(|at| args.get(at + 1));
    let served = PathBuf::from(std::env::var_os("SW_FAKE_RELEASE").unwrap_or_default());
    let file = if url.starts_with("https://api.github.com/") {
        served.join("latest.json")
    } else {
        served.join(url.rsplit('/').next().unwrap_or_default())
    };
    let Ok(bytes) = std::fs::read(file) else {
        writeln!(std::io::stderr(), "curl: (22) 404 for {url}")?;
        return Ok(ExitCode::from(22));
    };
    match into {
        Some(into) => std::fs::write(into, bytes)?,
        None => std::io::stdout().write_all(&bytes)?,
    }
    Ok(ExitCode::SUCCESS)
}

fn run(args: &[String]) -> std::io::Result<ExitCode> {
    let name = args
        .first()
        .and_then(|path| Path::new(path).file_name())
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    match name {
        "id" => say("0")?,
        "uname" if args.get(1).is_some_and(|arg| arg == "-s") => say("Linux")?,
        "uname" => say("x86_64")?,
        "curl" => return curl(args),
        "cosign" if args.get(1).is_some_and(|arg| arg == "version") => {
            let version = std::env::var("SW_FAKE_COSIGN").unwrap_or_else(|_| "v3.1.6".to_owned());
            say(&format!("GitVersion:    {version}"))?;
        }
        "cosign" => {
            log(&args.join(" "))?;
            if std::env::var_os("SW_FAKE_SIGNATURE").is_some_and(|value| value == "bad") {
                writeln!(std::io::stderr(), "Error: no matching signatures")?;
                return Ok(ExitCode::from(1));
            }
        }
        "swh" => log(&format!(
            "swh {}",
            args.get(1..).unwrap_or_default().join(" ")
        ))?,
        other => {
            writeln!(
                std::io::stderr(),
                "sw-fake-tool does not stand in for {other}"
            )?;
            return Ok(ExitCode::from(64));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    run(&args).unwrap_or_else(|_| ExitCode::from(70))
}
