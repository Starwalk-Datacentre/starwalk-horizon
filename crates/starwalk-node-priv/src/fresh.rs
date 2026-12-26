//! What an app's user does before one of its containers starts: clearing what Podman kept, when all of it was killed.
//!
//! Podman holds the user's namespace open with a small process of its own. When everything of the user is killed at
//! once, as when memory runs out, its notes speak of processes that are gone. Podman 5 then refuses every command with
//! "invalid internal status" until the machine starts again. With its temporary state gone, it does what it does after a
//! restart of the machine: it begins anew. The images and the data are elsewhere and stay.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// The largest file of `/proc` that is read here.
const MOST: u64 = 16_384;

/// The programs that Podman's temporary state speaks of: Podman itself, the one that holds the namespace open, and the
/// one that watches over a container.
const PODMAN: [&str; 3] = ["podman", "catatonit", "conmon"];

/// The name of a process, and the user it runs as, from its `status`.
fn who(status: &str) -> Option<(&str, u32)> {
    let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name));
    let uid = field("Uid:")?.split_whitespace().next()?.parse().ok()?;
    Some((field("Name:")?.trim(), uid))
}

/// Whether a process of Podman runs as this user.
fn in_use(processes: &Path, uid: u32) -> io::Result<bool> {
    for entry in std::fs::read_dir(processes)? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let mut status = String::new();
        // A process may end while this looks.
        if File::open(entry.path().join("status"))
            .and_then(|file| file.take(MOST).read_to_string(&mut status))
            .is_err()
        {
            continue;
        }
        if let Some((name, of)) = who(&status)
            && of == uid
            // Podman may call itself "podman pause".
            && PODMAN.iter().any(|program| name.starts_with(program))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Clears Podman's temporary state in `runtime`, the user's own `/run/user/<uid>`, when no process of it is alive. Says
/// whether it did.
///
/// # Errors
/// A folder that cannot be read or removed.
pub fn clear(runtime: &Path, processes: &Path, uid: u32) -> io::Result<bool> {
    let state = runtime.join("libpod/tmp");
    // Two containers of one user can start at the same moment. The second one looks after the first is done.
    let lock = File::create(runtime.join("starwalk-fresh.lock"))?;
    lock.lock()?;
    if !state.exists() || in_use(processes, uid)? {
        return Ok(false);
    }
    std::fs::remove_dir_all(&state)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// A user's runtime folder with what Podman kept, and a `/proc` with these processes.
    fn stand(case: &str, processes: &[(u32, &str, u32)]) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("starwalk-fresh-{case}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (runtime, proc) = (dir.join("run"), dir.join("proc"));
        std::fs::create_dir_all(runtime.join("libpod/tmp/exits")).unwrap();
        std::fs::write(runtime.join("libpod/tmp/alive"), "").unwrap();
        std::fs::create_dir_all(proc.join("self")).unwrap();
        for (pid, name, uid) in processes {
            let of = proc.join(pid.to_string());
            std::fs::create_dir(&of).unwrap();
            let status = format!("Name:\t{name}\nPid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n");
            std::fs::write(of.join("status"), status).unwrap();
        }
        (runtime, proc)
    }

    #[test]
    fn state_of_a_killed_podman_is_cleared() {
        // The user's manager is back, and somebody else's container runs.
        let (runtime, proc) = stand("killed", &[(40, "systemd", 962), (41, "conmon", 1000)]);
        assert!(clear(&runtime, &proc, 962).unwrap());
        assert!(!runtime.join("libpod/tmp").exists());
        assert!(!clear(&runtime, &proc, 962).unwrap());
        std::fs::remove_dir_all(runtime.parent().unwrap()).unwrap();
    }

    #[test]
    fn state_in_use_stays() {
        for name in ["podman", "podman pause", "catatonit", "conmon"] {
            let (runtime, proc) = stand(&name.replace(' ', "-"), &[(57, name, 962)]);
            assert!(!clear(&runtime, &proc, 962).unwrap(), "{name}");
            assert!(runtime.join("libpod/tmp/alive").exists(), "{name}");
            std::fs::remove_dir_all(runtime.parent().unwrap()).unwrap();
        }
    }
}
