//! C9 `node_install`, the part a test can show: the folders, files and sockets the installer
//! makes, and the two doors. That they are so on a node is shown in the step's transcript.
#![cfg(test)]

use starwalk_node_priv::install::{AGENT_FOLDER, FOLDERS, PROGRAMS, UNITS, USERS, settings};
use sw_frame::v2::{AGENT_DOOR, ROOT_DOOR};

fn unit(name: &str) -> &'static str {
    UNITS.iter().find(|(n, _)| *n == name).unwrap().1
}

fn has(text: &str, line: &str) -> bool {
    text.lines().any(|l| l == line)
}

#[test]
fn node_install() {
    let agent = unit("starwalk-node-priv.socket");
    for line in [
        "ListenStream=/run/starwalk-node/priv.sock",
        "SocketUser=root",
        "SocketGroup=swn-agent",
        "SocketMode=0660",
        "Accept=no",
    ] {
        assert!(has(agent, line), "{line}");
    }
    let root = unit("starwalk-node-priv-root.socket");
    for line in [
        "ListenStream=/run/starwalk-node/root.sock",
        "SocketUser=root",
        "SocketGroup=root",
        "SocketMode=0600",
        "Accept=no",
    ] {
        assert!(has(root, line), "{line}");
    }
    // The helper's own folders are closed to all but their owner.
    for (path, mode) in FOLDERS {
        let want = if path == "/var/lib/starwalk-node" || path == AGENT_FOLDER {
            0o700
        } else {
            0o755
        };
        assert_eq!(mode, want, "{path}");
    }
    // The helper may write where it has to, and never over its programs or templates.
    let helper = unit("starwalk-node-priv.service");
    let listed = |key: &str| -> Vec<&str> {
        helper
            .lines()
            .filter_map(|l| l.strip_prefix(key))
            .flat_map(str::split_ascii_whitespace)
            .collect()
    };
    let writes = listed("ReadWritePaths=");
    for path in [
        "/var/lib/starwalk-node",
        "/etc/starwalk-node",
        AGENT_FOLDER,
        "/etc/systemd/user",
        "/var/lib/starwalk-apps",
        "/usr/lib/starwalk-node",
        "/etc/systemd/system",
    ] {
        assert!(writes.contains(&path), "{path}");
    }
    let keeps = listed("ReadOnlyPaths=");
    for program in PROGRAMS {
        assert!(keeps.contains(&format!("/usr/lib/starwalk-node/{program}").as_str()));
    }
    assert!(keeps.contains(&"/usr/lib/starwalk-node/templates"));
    assert_eq!(
        listed("CapabilityBoundingSet="),
        ["CAP_CHOWN", "CAP_DAC_OVERRIDE"]
    );
    assert!(has(helper, "NoNewPrivileges=yes") && has(helper, "PrivateNetwork=yes"));
    // It guards the filter from the start of the server, whether the agent runs or not.
    assert!(has(helper, "WantedBy=multi-user.target"));
    // What loads the filter before any app has the right for that and no other. It never fails: the apps wait for it.
    let filter = unit("starwalk-node-filter.service");
    for line in [
        "ExecStart=/usr/lib/starwalk-node/starwalk-node-priv filter",
        "Type=oneshot",
        "RemainAfterExit=yes",
        "TimeoutStartSec=infinity",
        "RefuseManualStop=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=CAP_NET_ADMIN",
        "RestrictAddressFamilies=AF_NETLINK",
        "ProtectSystem=strict",
    ] {
        assert!(has(filter, line), "{line}");
    }
    assert!(!filter.contains("ReadWritePaths") && !filter.contains("WantedBy"));
    // The lookup answers root, and has a user of its own without rights, files or another way out than the internet.
    let door = unit("starwalk-node-lookup.socket");
    for line in [
        "ListenStream=/run/starwalk-node/lookup.sock",
        "SocketUser=root",
        "SocketGroup=root",
        "SocketMode=0600",
        "Accept=yes",
        "MaxConnections=16",
    ] {
        assert!(has(door, line), "{line}");
    }
    // systemd refuses a socket that takes each connection for itself and names one service.
    assert!(!door.contains("Service="));
    let lookup = unit("starwalk-node-lookup@.service");
    for line in [
        "StandardInput=socket",
        "StandardOutput=journal",
        "StandardError=journal",
        "CollectMode=inactive-or-failed",
        "User=swn-lookup",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "TemporaryFileSystem=/:ro",
        "RestrictAddressFamilies=AF_INET AF_INET6",
    ] {
        assert!(has(lookup, line), "{line}");
    }
    // Any of these would put the system back in place of the empty one, as systemd 252 to 257 do it.
    assert!(!lookup.lines().any(|l| l.starts_with("ProtectSystem=")));
    assert!(!lookup.contains("ReadWritePaths") && !lookup.contains("/var/lib"));
    assert_eq!(
        USERS,
        [("swn-agent", AGENT_FOLDER), ("swn-lookup", "/nonexistent")]
    );
    // The files beside the programs. Until a policy says otherwise, nothing may be pulled.
    let settings = settings();
    let text = |name: &str| &settings.iter().find(|(n, _)| *n == name).unwrap().1;
    assert!(text("containers-policy.json").starts_with("{\"default\":[{\"type\":\"reject\"}]"));
    assert!(text("containers-policy.json").contains("\"docker\":{}"));
    assert!(text("templates/app.service").contains("ExecStart=/usr/bin/podman run "));
    assert!(
        text("templates/container.service").contains("ExecStart={open}/usr/bin/podman run {flags}")
    );
    // A verb of one door is not of the other.
    for verb in 0x11..=0x19 {
        assert!(AGENT_DOOR.other_door.contains(&verb));
    }
    for verb in 0x01..=0x08 {
        assert!(ROOT_DOOR.other_door.contains(&verb));
    }
}
