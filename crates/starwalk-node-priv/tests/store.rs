#![cfg(test)]
//! The state with one file for each app, on a real disk (C10 6 and 6.1), and the move from the state of 0.1.0
//! (C9 10.5), stopped after each of its steps.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use starwalk_node_priv::layout::{Layout, Owner};
use starwalk_node_priv::store::{self, Loaded, Old, load};
use starwalk_node_priv::unit::{APP_TEMPLATE, Network, Values, render};
use sw_docs::nodestate::app_user;
use sw_docs::v2::Action;
use sw_docs::v2::approval::{Approval, Ask};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::nodestate::NodeState;
use sw_docs::{AppRecord, Open};
use sw_policy::v2::state::Ended;
use sw_sig::sha256;
use sw_text::Image;

const NOW: u64 = 1_800_000_000;
const ID: &str = "7a4c2e9g1j5m8p3r6t0v4x7z2b";

fn quiet(_: &str) {}

/// A server in a folder of its own.
struct Disk {
    base: PathBuf,
    layout: Layout,
}

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.apps(), fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn user(app: &str) -> String {
    app_user(&sha256(app.as_bytes()).unwrap())
}

fn image(byte: u8) -> Image {
    Image {
        registry: "registry.example.com".to_owned(),
        path: "team/shop".to_owned(),
        digest: [byte; 32],
    }
}

fn record(name: &str, port: Option<u16>) -> AppRecord {
    AppRecord {
        name: name.to_owned(),
        environment: "production".to_owned(),
        generation: 7,
        port,
        user: user(name),
        removed: None,
        open: None,
    }
}

/// A server of 0.1.0: two apps that run, one whose first deploy failed, one that was removed, one in the middle of a
/// deploy.
fn old_state() -> sw_docs::NodeState {
    let mut gone = record("gone", None);
    gone.removed = Some(NOW - 100);
    let mut wiki = record("wiki", Some(20003));
    wiki.open = Some(Open {
        id: ID.to_owned(),
        digest: [9; 32],
        action: "deploy".to_owned(),
    });
    sw_docs::NodeState {
        node: "app-1".to_owned(),
        epoch: 1_798_100_000,
        seq: 1_798_100_400,
        bundle: Some((3, [5; 32])),
        quarantine_until: None,
        created: 1_798_000_000,
        apps: vec![
            record("blog", Some(20000)),
            record("failed", Some(20002)),
            gone,
            record("shop", Some(20001)),
            wiki,
        ],
        seen: Vec::new(),
    }
}

impl Disk {
    fn new() -> Disk {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!("sw-store-{}-{number}", std::process::id()));
        fs::create_dir_all(base.join("state/tmp")).unwrap();
        fs::create_dir_all(base.join("units")).unwrap();
        let layout = Layout::under(&base, Owner::current());
        Disk { base, layout }
    }

    /// The server of [`old_state`], with the units that 0.1.0 itself writes.
    fn old() -> Disk {
        let disk = Disk::new();
        fs::write(disk.state(), old_state().to_bytes().unwrap()).unwrap();
        for (app, port, inner) in [
            ("blog", 20000, 80),
            ("shop", 20001, 8080),
            ("wiki", 20003, 3000),
        ] {
            disk.unit(app, &user(app), port, inner);
        }
        disk
    }

    fn unit(&self, app: &str, user: &str, port: u16, container_port: u16) {
        let values = Values {
            app,
            user,
            image: &image(u8::try_from(port % 100).unwrap()),
            port,
            container_port,
            memory_mb: 256,
            cpu_millis: Some(500),
            network: Network::Pasta,
        };
        fs::write(self.unit_path(app), render(APP_TEMPLATE, &values).unwrap()).unwrap();
    }

    fn unit_path(&self, app: &str) -> PathBuf {
        self.base.join(format!("units/starwalk-{app}.service"))
    }

    fn state(&self) -> PathBuf {
        self.base.join("state/state")
    }

    fn apps(&self) -> PathBuf {
        self.base.join("state/apps")
    }

    fn before(&self) -> Old {
        Old {
            units: self.base.join("units"),
            endings: HashMap::new(),
            newest: 12,
            log: quiet,
        }
    }

    fn load(&self) -> Loaded {
        load(&self.layout, &self.before(), NOW, quiet).unwrap()
    }

    /// Every file below the helper's folder.
    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(folder: &Path, found: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                } else {
                    found.insert(path.clone(), fs::read(&path).unwrap());
                }
            }
        }
        let mut found = BTreeMap::new();
        walk(&self.base.join("state"), &mut found);
        found
    }

    fn units(&self) -> Vec<(PathBuf, Vec<u8>, i64)> {
        let mut units: Vec<_> = fs::read_dir(self.base.join("units"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| {
                (
                    path.clone(),
                    fs::read(&path).unwrap(),
                    fs::metadata(&path).unwrap().mtime_nsec(),
                )
            })
            .collect();
        units.sort();
        units
    }
}

#[test]
fn the_state_of_0_1_0_is_written_anew_once() {
    let disk = Disk::old();
    let (old, units) = (fs::read(disk.state()).unwrap(), disk.units());
    let first = disk.load();
    assert!(first.moved && first.damaged.is_empty());
    let node = first.node.clone().unwrap();
    assert_eq!(
        (node.epoch, node.seq, node.bundle),
        (1_798_100_000, 1_798_100_400, Some((3, [5; 32])))
    );
    assert_eq!(
        first.apps.keys().collect::<Vec<_>>(),
        ["blog", "failed", "gone", "shop", "wiki"]
    );
    let ports: Vec<_> = first
        .apps
        .values()
        .flat_map(|a| {
            a.ports
                .iter()
                .map(|p| (a.app.as_str(), p.inner.port, p.host))
        })
        .collect();
    assert_eq!(
        ports,
        [
            ("blog", 80, 20000),
            ("shop", 8080, 20001),
            ("wiki", 3000, 20003)
        ]
    );
    assert_eq!(first.apps["shop"].runs[0].digest, [1; 32]);
    assert_eq!(first.apps["gone"].removed, Some(NOW - 100));
    let open = first.apps["wiki"].open.clone().unwrap();
    assert_eq!(
        (open.action, open.id.as_deref(), open.rseq),
        (Action::Deploy, Some(ID), 12)
    );

    // The old state is kept as it was, no unit was touched, and all that was written is root's alone.
    assert_eq!(fs::read(disk.base.join("state/state.0.1.0")).unwrap(), old);
    assert_eq!(disk.units(), units);
    assert_eq!(fs::metadata(disk.apps()).unwrap().mode() & 0o777, 0o700);
    for path in disk.files().keys() {
        assert_eq!(
            fs::metadata(path).unwrap().mode() & 0o777,
            0o600,
            "{}",
            path.display()
        );
    }

    // The second start reads what the first one wrote, and writes nothing.
    let files = disk.files();
    let second = disk.load();
    assert!(!second.moved);
    assert_eq!((second.node, second.apps), (first.node, first.apps));
    assert_eq!(disk.files(), files);
}

#[test]
fn a_crash_after_any_step_starts_the_move_again() {
    let whole = Disk::old();
    let old = fs::read(whole.state()).unwrap();
    whole.load();
    let wanted = whole.files();
    let names: Vec<String> = ["blog", "failed", "gone", "shop", "wiki"]
        .map(str::to_owned)
        .to_vec();
    // After the copy of the old state, and after each app.
    for done in 0..=names.len() {
        let disk = Disk::old();
        fs::write(disk.base.join("state/state.0.1.0"), &old).unwrap();
        fs::create_dir(disk.apps()).unwrap();
        for name in &names[..done] {
            fs::copy(whole.apps().join(name), disk.apps().join(name)).unwrap();
        }
        // A file that was not finished lies in `tmp`, and is no app.
        fs::write(disk.base.join("state/tmp/.shop.new"), b"format = starw").unwrap();
        assert!(disk.load().moved, "{done}");
        fs::remove_file(disk.base.join("state/tmp/.shop.new")).ok();
        let same = |files: BTreeMap<PathBuf, Vec<u8>>, base: &Path| -> BTreeMap<PathBuf, Vec<u8>> {
            files
                .into_iter()
                .map(|(path, bytes)| (path.strip_prefix(base).unwrap().to_owned(), bytes))
                .collect()
        };
        assert_eq!(
            same(disk.files(), &disk.base),
            same(wanted.clone(), &whole.base),
            "{done}"
        );
    }
}

#[test]
fn a_disk_that_fails_leaves_the_old_state() {
    let disk = Disk::old();
    let old = fs::read(disk.state()).unwrap();
    fs::create_dir(disk.apps()).unwrap();
    fs::set_permissions(disk.apps(), fs::Permissions::from_mode(0o500)).unwrap();
    let failed = load(&disk.layout, &disk.before(), NOW, quiet);
    fs::set_permissions(disk.apps(), fs::Permissions::from_mode(0o700)).unwrap();
    if Owner::current().uid != 0 {
        assert!(failed.is_err());
        assert_eq!(fs::read(disk.state()).unwrap(), old);
    }
    assert!(disk.load().node.is_some());
}

#[test]
fn files_of_another_try_do_not_stay() {
    // Moved, back to 0.1.0, one app removed there and forgotten, and moved again.
    let disk = Disk::old();
    disk.load();
    let mut later = old_state();
    later.apps.retain(|app| app.name != "gone");
    later.apps[0].generation = 8;
    fs::write(disk.state(), later.to_bytes().unwrap()).unwrap();
    let again = disk.load();
    assert!(again.moved && !again.apps.contains_key("gone"));
    assert_eq!(again.apps["blog"].generation, 8);
}

#[test]
fn an_old_state_never_takes_the_place_of_new_approvals() {
    let disk = Disk::old();
    let mut shop = disk.load().apps["shop"].clone();
    // An app of today stands beside the approval that it runs under.
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/contracts/examples/intent-2"
    );
    let mut approval = Approval::parse(&fs::read(example).unwrap()).unwrap();
    let Ask::App(of, _) = &mut approval.ask else {
        panic!("the example is about an app");
    };
    "shop".clone_into(&mut of.name);
    let approval = approval.to_bytes().unwrap();
    let digest = sha256(&approval).unwrap();
    let name: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    fs::create_dir_all(disk.base.join("state/approvals")).unwrap();
    fs::write(disk.base.join("state/approvals").join(name), approval).unwrap();
    (shop.form, shop.approval, shop.generation) = (2, Some(digest), 8);
    store::save_app(&disk.layout, &shop).unwrap();
    fs::copy(disk.base.join("state/state.0.1.0"), disk.state()).unwrap();
    let loaded = disk.load();
    // The server's own part is lost, so approvals wait (C10 6.4). The apps are all there.
    assert!(loaded.node.is_none() && !loaded.moved);
    assert_eq!((loaded.apps.len(), &loaded.apps["shop"]), (5, &shop));
}

#[test]
fn a_damaged_file_costs_one_app() {
    let good = |disk: &Disk, name: &str| fs::read_to_string(disk.apps().join(name)).unwrap();
    type Break = fn(&Disk, &str) -> ();
    let breaks: [(&str, Break); 6] = [
        ("empty", |disk, _| {
            fs::write(disk.apps().join("shop"), b"").unwrap()
        }),
        ("cut", |disk, text| {
            fs::write(disk.apps().join("shop"), &text[..text.len() / 2]).unwrap()
        }),
        ("too long", |disk, text| {
            let long = text.to_owned() + &"x".repeat(131_072);
            fs::write(disk.apps().join("shop"), long).unwrap();
        }),
        ("about another app", |disk, _| {
            fs::copy(disk.apps().join("blog"), disk.apps().join("shop")).unwrap();
        }),
        ("another app's user", |disk, text| {
            let other = text.replace(&user("shop"), &user("other"));
            fs::write(disk.apps().join("shop"), other).unwrap();
        }),
        ("a link", |disk, _| {
            fs::rename(disk.apps().join("shop"), disk.base.join("moved")).unwrap();
            symlink(disk.base.join("moved"), disk.apps().join("shop")).unwrap();
        }),
    ];
    for (what, harm) in breaks {
        let disk = Disk::old();
        let all = disk.load().apps;
        let text = good(&disk, "shop");
        harm(&disk, &text);
        let loaded = disk.load();
        assert!(loaded.node.is_some(), "{what}");
        assert_eq!(
            loaded.damaged.iter().collect::<Vec<_>>(),
            ["shop"],
            "{what}"
        );
        let mut others = all.clone();
        others.remove("shop");
        assert_eq!(loaded.apps, others, "{what}");
        // A file written anew mends it.
        fs::remove_file(disk.apps().join("shop")).unwrap();
        store::save_app(&disk.layout, &all["shop"]).unwrap();
        assert_eq!(disk.load().apps, all, "{what}");
    }

    // One port for two apps: nobody can say who is right.
    let disk = Disk::old();
    let mut shop: AppState = disk.load().apps["shop"].clone();
    shop.ports[0].host = 20000;
    store::save_app(&disk.layout, &shop).unwrap();
    let loaded = disk.load();
    assert_eq!(loaded.damaged.iter().collect::<Vec<_>>(), ["blog", "shop"]);
    assert_eq!(
        loaded.apps.keys().collect::<Vec<_>>(),
        ["failed", "gone", "wiki"]
    );
}

#[test]
fn a_lost_state_does_not_lose_the_apps() {
    for bytes in [&b""[..], b"format = starwalk-nodestate\nversion = 3\n"] {
        let disk = Disk::old();
        let all = disk.load().apps;
        fs::write(disk.state(), bytes).unwrap();
        let loaded = disk.load();
        assert_eq!((loaded.node, loaded.moved), (None, false));
        assert_eq!(loaded.apps, all);
    }
    let nothing = Disk::new().load();
    assert!(nothing.node.is_none() && nothing.apps.is_empty() && nothing.damaged.is_empty());
}

#[test]
fn a_unit_that_is_not_the_apps_own_is_not_believed() {
    let disk = Disk::old();
    disk.unit("blog", &user("other"), 20000, 80);
    let real = disk.base.join("shop.service");
    fs::rename(disk.unit_path("shop"), &real).unwrap();
    symlink(&real, disk.unit_path("shop")).unwrap();
    let apps = disk.load().apps;
    for name in ["blog", "shop"] {
        assert!(
            apps[name].runs.is_empty() && apps[name].ports.is_empty(),
            "{name}"
        );
        assert_eq!(apps[name].generation, 7);
    }
    assert_eq!(apps["wiki"].runs.len(), 1);
}

#[test]
fn a_receipt_that_is_there_closes_the_action() {
    let disk = Disk::old();
    let mut before = disk.before();
    let ended = Ended {
        applied: true,
        time: NOW - 1,
    };
    before.endings.insert(ID.to_owned(), ended);
    let loaded = load(&disk.layout, &before, NOW, quiet).unwrap();
    assert_eq!(loaded.apps["wiki"].open, None);
}

#[test]
fn an_app_is_forgotten_alone() {
    let disk = Disk::old();
    disk.load();
    store::forget_app(&disk.layout, "gone").unwrap();
    store::forget_app(&disk.layout, "gone").unwrap();
    assert!(store::forget_app(&disk.layout, "../state").is_err());
    let left = disk.load();
    assert_eq!((left.apps.len(), left.node.is_some()), (4, true));
}

/// 200 apps, the most that 0.1.0 had.
#[test]
fn the_largest_old_state() {
    let disk = Disk::new();
    let mut state = old_state();
    state.apps = (0..200)
        .map(|i| record(&format!("app-{i:03}"), Some(20000 + i)))
        .collect();
    fs::write(disk.state(), state.to_bytes().unwrap()).unwrap();
    for i in 0..200 {
        let app = format!("app-{i:03}");
        disk.unit(&app, &user(&app), 20000 + i, 80);
    }
    let loaded = disk.load();
    assert!(loaded.moved && loaded.apps.len() == 200);
    assert!(
        loaded
            .apps
            .values()
            .all(|a| a.ports.len() == 1 && a.runs.len() == 1)
    );
    let node: NodeState = loaded.node.unwrap();
    assert_eq!(node.used.len(), 0);
}
