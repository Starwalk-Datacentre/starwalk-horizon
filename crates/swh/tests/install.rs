//! C9 `installer_preflight`, `installer_rerun` and `layout`: the installer against a stand-in machine.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::{Base, Machine, printed};
use swh::Fail;
use swh::install::{FOLDERS, GROUPS, UNITS, USERS, install, setup_again};

fn run(machine: &Machine, release: &Path) -> (Result<(), Fail>, String) {
    printed(|out| {
        install(
            &machine.paths,
            machine,
            release,
            "checksums match, a local file",
            out,
        )
    })
}

#[test]
fn installer_preflight() {
    let base = Base::new("preflight");
    let release = base.release();
    for (what, change) in [
        (
            "run it with sudo",
            (|m: &Machine| m.state.borrow_mut().root = false) as fn(&Machine),
        ),
        ("is not supported", |m| {
            std::fs::write(&m.paths.os_release, "ID=alpine\nVERSION_ID=3.20\n").unwrap()
        }),
        ("riscv64 is not supported", |m| {
            m.state.borrow_mut().arch = "riscv64".to_owned()
        }),
        ("systemd is not running", |m| {
            std::fs::remove_dir(&m.paths.systemd).unwrap()
        }),
        ("too old", |m| {
            m.state.borrow_mut().systemd = "systemd 245 (245.4)".to_owned()
        }),
        ("less than 1 GiB", |m| m.state.borrow_mut().free = 1 << 29),
        ("no time daemon", |m| m.state.borrow_mut().synced = false),
    ] {
        let machine = Machine::new(base.paths());
        change(&machine);
        let (result, said) = run(&machine, &release);
        let why = result.unwrap_err();
        assert_eq!(why.code(), 2, "{what}: {why}");
        assert!(why.to_string().contains(what), "{what}: {why} in {said}");
        assert!(
            !machine.ran().iter().any(|r| r.starts_with("useradd")),
            "{what}"
        );
    }
    // A port that another program holds, after the software is in place.
    let machine = Machine::new(base.paths());
    machine.state.borrow_mut().busy.insert(8443);
    let (result, _) = run(&machine, &release);
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("another program uses port 8443")
    );
    assert!(
        !machine
            .ran()
            .iter()
            .any(|r| r.contains("restart starwalk-horizon-setup"))
    );
    // Old systemd keeps the keys in files, and says so.
    let machine = Machine::new(base.paths());
    machine.state.borrow_mut().systemd = "systemd 249 (249.11)".to_owned();
    let (result, said) = run(&machine, &release);
    result.unwrap();
    assert!(said.contains("cannot seal keys"), "{said}");
}

#[test]
fn installer_rerun() {
    let base = Base::new("rerun");
    let release = base.release();
    let machine = Machine::new(base.paths());
    machine.state.borrow_mut().env.insert(
        "SSH_CONNECTION".to_owned(),
        "10.0.0.9 50000 203.0.113.7 22".to_owned(),
    );
    let (result, said) = run(&machine, &release);
    result.unwrap();
    for line in [
        "[1/6] ok Checking this host        Debian GNU/Linux 13 (trixie), x86_64, systemd 257",
        "[2/6] ok Checking the clock        in sync",
        &format!(
            "[3/6] ok {:<26}checksums match, a local file",
            format!("Downloading v{}", env!("CARGO_PKG_VERSION"))
        ),
        "[5/6] ok Checking ports            8443 and 9443 are free",
        "ssh -L 7443:127.0.0.1:7443 admin@203.0.113.7",
        "http://localhost:7443/setup?code=7K2F9QXM",
        "Stuck? https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/main/docs/guide/quick-start.md",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    let added = |m: &Machine| m.ran().iter().filter(|r| r.starts_with("useradd")).count();
    assert_eq!(added(&machine), USERS.len());

    // Again, while setup is unfinished: nothing is added twice, and setup starts with a new code. Ports held by
    // Horizon's own units are fine.
    machine.clear();
    machine.state.borrow_mut().busy.extend([8443, 9443, 7443]);
    machine.state.borrow_mut().active.extend(
        [
            "starwalk-horizon-web.service",
            "starwalk-horizon-agent.service",
            "starwalk-horizon-setup.service",
        ]
        .map(str::to_owned),
    );
    let (result, said) = run(&machine, &release);
    result.unwrap();
    assert!(said.contains("setup?code="));
    assert_eq!(added(&machine), 0);
    let (result, said) = printed(|out| setup_again(&machine.paths, &machine, out));
    result.unwrap();
    assert!(said.contains("setup?code=7K2F9QXM"));

    // Set up: exit 3.
    std::fs::write(machine.paths.layout.setup_done(), b"").unwrap();
    let (result, _) = run(&machine, &release);
    assert_eq!(result.unwrap_err(), Fail::SetUp);
    let (result, _) = printed(|out| setup_again(&machine.paths, &machine, out));
    assert_eq!(result.unwrap_err().code(), 3);
}

#[test]
fn layout() {
    let base = Base::new("layout");
    let release = base.release();
    let machine = Machine::new(base.paths());
    run(&machine, &release).0.unwrap();
    let state = machine.state.borrow();
    let ids = |name: &str| {
        state
            .groups
            .get(name)
            .or_else(|| state.users.get(name))
            .copied()
            .unwrap()
    };
    let user = |name: &str| state.users.get(name).copied().unwrap();
    for (name, owner, group, mode) in FOLDERS {
        let path = if name.is_empty() {
            machine.paths.layout.state.clone()
        } else {
            machine.paths.layout.state.join(name)
        };
        let found = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(found, mode, "{name}");
        assert_eq!(
            state.owners.get(&path),
            Some(&(user(owner), ids(group))),
            "{name}"
        );
    }
    // The groups and their members (C9 6 with revision 9).
    for (group, members) in GROUPS {
        for member in members {
            assert!(
                state
                    .ran
                    .contains(&format!("usermod -a -G {group} {member}")),
                "{group} {member}"
            );
        }
    }
    let current = std::fs::read_link(machine.paths.opt.join("current")).unwrap();
    let release = format!("releases/{}", env!("CARGO_PKG_VERSION"));
    assert_eq!(current, machine.paths.opt.join(release));
    for name in swh::install::PROGRAMS {
        let program = current.join("bin").join(name);
        assert_eq!(
            std::fs::metadata(&program).unwrap().permissions().mode() & 0o777,
            0o755,
            "{name}"
        );
    }
    assert_eq!(
        std::fs::read_link(machine.paths.bin.join("swh")).unwrap(),
        machine.paths.programs().join("swh")
    );
    for (name, text) in UNITS {
        assert_eq!(
            std::fs::read_to_string(machine.paths.units.join(name)).unwrap(),
            text,
            "{name}"
        );
    }
}
