//! C9 `node_install`, the part a test can show: the folders, files and sockets the installer
//! makes, and the two doors. That they are so on a node is shown in the step's transcript.
#![cfg(test)]

use starwalk_node_priv::install::{AGENT_FOLDER, FOLDERS, PROGRAMS, UNITS, settings};
use sw_frame::{AGENT_DOOR, ROOT_DOOR};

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
    // The files beside the programs. Until a policy says otherwise, nothing may be pulled.
    let settings = settings();
    let text = |name: &str| &settings.iter().find(|(n, _)| *n == name).unwrap().1;
    assert!(text("containers-policy.json").starts_with("{\"default\":[{\"type\":\"reject\"}]"));
    assert!(text("containers-policy.json").contains("\"docker\":{}"));
    assert!(text("templates/app.service").contains("ExecStart=/usr/bin/podman run "));
    // A verb of one door is not of the other.
    for verb in [0x11, 0x12, 0x13, 0x14, 0x15] {
        assert!(AGENT_DOOR.other_door.contains(&verb));
    }
    for verb in [0x01, 0x02, 0x03, 0x04, 0x05] {
        assert!(ROOT_DOOR.other_door.contains(&verb));
    }
}
