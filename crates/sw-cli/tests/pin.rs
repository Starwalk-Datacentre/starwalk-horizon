//! How `ssh-keygen` asks for a PIN when `sw` runs behind the window (contract C8 5.2): with the real `ssh-keygen` and
//! the real `sw` as its helper.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sw_cli::ask::{Desk, Question};

/// Made up, and in no other file or argument.
const PASSPHRASE: &str = "quiet-lantern-orbit-seven";

fn ssh_keygen() -> &'static str {
    let places = [
        "/usr/bin/ssh-keygen",
        "/opt/homebrew/opt/openssh/bin/ssh-keygen",
    ];
    places.into_iter().find(|p| Path::new(p).is_file()).unwrap()
}

/// The arguments and the environment of every process of this user, as another program of theirs can read them.
fn processes() -> String {
    if cfg!(target_os = "linux") {
        let mut all = String::new();
        for entry in fs::read_dir("/proc").unwrap().flatten() {
            for file in ["cmdline", "environ"] {
                let bytes = fs::read(entry.path().join(file)).unwrap_or_default();
                all.push_str(&String::from_utf8_lossy(&bytes));
                all.push('\n');
            }
        }
        all
    } else {
        let seen = Command::new("ps")
            .args(["-axEww", "-o", "command"])
            .output();
        String::from_utf8_lossy(&seen.unwrap().stdout).into_owned()
    }
}

/// Every file below a folder, in one text.
fn files(folder: &Path) -> String {
    let mut all = String::new();
    for entry in fs::read_dir(folder).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            all.push_str(&files(&path));
        } else if path.is_file() {
            let bytes = fs::read(path).unwrap_or_default();
            all.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    all
}

struct Signing {
    work: PathBuf,
    desk: Desk,
    child: Child,
}

/// A key with a passphrase, and `ssh-keygen` that signs with it and asks at a desk.
fn signing(name: &str) -> Signing {
    let work = std::env::temp_dir().join(format!("sw-pin-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(work.join("tmp")).unwrap();
    let key = work.join("id_ed25519");
    let text = work.join("first");
    // The key is made with an empty passphrase, and gets its own over the same way of asking.
    let made = Command::new(ssh_keygen())
        .args(["-q", "-t", "ed25519", "-C", "", "-N", "", "-f"])
        .arg(&key)
        .status();
    assert!(made.unwrap().success());
    let desk = Desk::open().unwrap();
    let mut change = Command::new(ssh_keygen());
    change.args(["-q", "-p", "-P", "", "-f"]).arg(&key);
    let mut child = quiet(&desk, &mut change);
    for _ in 0..2 {
        wait_for(&desk).answer(PASSPHRASE).unwrap();
    }
    assert!(child.wait().unwrap().success());
    fs::write(&text, "the text").unwrap();
    let mut command = Command::new(ssh_keygen());
    command
        .args(["-Y", "sign", "-n", "starwalk-intent", "-f"])
        .arg(&key)
        .arg(&text)
        .env("TMPDIR", work.join("tmp"));
    let child = quiet(&desk, &mut command);
    Signing { work, desk, child }
}

/// Starts it without a terminal, with this desk to ask at.
fn quiet(desk: &Desk, command: &mut Command) -> Child {
    desk.serve(command, Path::new(env!("CARGO_BIN_EXE_sw")));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait_for(desk: &Desk) -> Question {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(question) = desk.question().unwrap() {
            return question;
        }
        assert!(Instant::now() < until, "nobody asked");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// C8 5.2: the answer stands in no argument, no environment and no file, from the question to the signature.
#[test]
fn pin_is_in_no_list_of_processes() {
    let mut it = signing("seen");
    let question = wait_for(&it.desk);
    assert!(question.text.contains("passphrase"), "{}", question.text);
    // The helper is there and waits. This also shows that the look would find something.
    let seen = processes();
    assert!(seen.contains("SW_ASK=") && seen.contains("id_ed25519"));
    assert!(!seen.contains(PASSPHRASE));
    question.answer(PASSPHRASE).unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    let status = loop {
        assert!(!processes().contains(PASSPHRASE));
        assert!(!files(&it.work).contains(PASSPHRASE));
        if let Some(status) = it.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < until);
    };
    assert!(status.success());
    let signature = fs::read_to_string(it.work.join("first.sig")).unwrap();
    assert!(signature.starts_with("-----BEGIN SSH SIGNATURE-----"));
    assert!(!files(&it.work).contains(PASSPHRASE));
    fs::remove_dir_all(&it.work).unwrap();
}

/// Nobody answers, and nothing is signed.
#[test]
fn no_answer_and_no_signature() {
    let mut it = signing("none");
    drop(wait_for(&it.desk));
    let until = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = it.child.try_wait().unwrap() {
            break status;
        }
        // `ssh-keygen` may ask again.
        drop(it.desk.question().unwrap());
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(!status.success());
    assert!(!it.work.join("first.sig").exists());
    fs::remove_dir_all(&it.work).unwrap();
}

/// The place where the helper asks is only for this user, and goes with the desk.
#[test]
fn the_desk_is_closed_to_others() {
    let desk = Desk::open().unwrap();
    let mut command = Command::new("true");
    desk.serve(&mut command, Path::new("/sw"));
    let socket = command
        .get_envs()
        .find(|(name, _)| *name == "SW_ASK")
        .and_then(|(_, value)| value.map(PathBuf::from))
        .unwrap();
    let folder = socket.parent().unwrap().to_owned();
    let mode = fs::metadata(&folder).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(desk.question().unwrap().is_none());
    drop(desk);
    assert!(!folder.exists());
}
