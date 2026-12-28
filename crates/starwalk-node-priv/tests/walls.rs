#![cfg(test)]
//! What stands around the apps: the memory of all of them (C9 9.3), and the filter between them and the server (C9 9.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{START, World, until, user};
use starwalk_node_priv::apps::{Apps, Folders};
use starwalk_node_priv::bounds::{self, Bound};
use starwalk_node_priv::commands::{Commands, Failed};
use starwalk_node_priv::filter::{Holds, Order, at_start, is_whole, kept_out, let_through, rules};
use starwalk_node_priv::home::Firewall;
use starwalk_node_priv::layout::Owner;
use starwalk_node_priv::plan::Approved;
use starwalk_node_priv::runs::Runs;
use starwalk_node_priv::server::Timing;
use starwalk_node_priv::walls::Walls;
use sw_docs::v2::approval::{Approval, Ask, Change, Deploy, Power};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::Policy;
use sw_docs::v2::report::Ability;
use sw_docs::v2::{Action, Published, Running};
use sw_sig::sha256;
use sw_text::{InnerPort, Subnet};

thread_local! {
    /// What this test was told. Each test has a thread of its own, and counts its own lines only.
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn log(line: &str) {
    LOG.with_borrow_mut(|lines| lines.push(line.to_owned()));
}

fn told() -> Vec<String> {
    LOG.with_borrow(Clone::clone)
}

/// The kernel's filter behind `nft`, which shows a rule in its own words, and never as it was written.
#[derive(Clone, Default)]
struct Kernel(Arc<Mutex<Inside>>);

#[derive(Default)]
struct Inside {
    table: Option<String>,
    broken: bool,
    meddles: Option<String>,
    loads: usize,
    looks: usize,
    reloads: usize,
}

impl Commands for Kernel {
    fn run_with(
        &self,
        program: &str,
        args: &[&str],
        input: &[u8],
        within: Duration,
    ) -> Result<Vec<u8>, Failed> {
        assert!(!within.is_zero());
        let failed = |said: &str| Failed {
            status: Some(1),
            said: said.to_owned(),
        };
        let mut inside = self.0.lock().unwrap();
        // The helper asks the system's manager, and the unit of the start runs it itself.
        let words = match program {
            "/usr/bin/systemd-run" => {
                assert!(args.contains(&"LogLevelMax=notice") && !args.contains(&"--user"));
                let at = args.iter().position(|a| a.starts_with('/')).unwrap();
                &args[at..]
            }
            "/usr/sbin/nft" => &[&["/usr/sbin/nft"], args].concat()[..],
            "/usr/bin/systemctl" => {
                assert_eq!(args, ["daemon-reload"]);
                inside.reloads += 1;
                return Ok(Vec::new());
            }
            other => panic!("{other}"),
        };
        if inside.broken {
            return Err(failed("Failed to find executable /usr/sbin/nft"));
        }
        match words {
            ["/usr/sbin/nft", "-f", "-"] => {
                inside.loads += 1;
                inside.table = Some(String::from_utf8(input.to_vec()).unwrap());
                // Another program is quicker than the helper's next look.
                if let Some(other) = inside.meddles.take() {
                    inside.table = Some(other);
                }
                Ok(Vec::new())
            }
            ["/usr/sbin/nft", "-s", "list", "table", "inet", "starwalk"] => {
                inside.looks += 1;
                let table = inside.table.as_ref();
                let shown = table.map(|text| text.replace("\n  ", "\n\t").into_bytes());
                shown.ok_or_else(|| failed("Error: No such file or directory"))
            }
            other => panic!("{other:?}"),
        }
    }
}

/// The filter that keeps these users out and knows of no page.
fn kept(users: &[u32]) -> String {
    rules(&Holds {
        apps: users.iter().copied().collect(),
        ..Holds::default()
    })
}

fn through(users: &[String]) -> Order {
    Order {
        let_through: users.to_vec(),
        home_card: None,
    }
}

fn home(address: &str, bits: u8) -> Subnet {
    Subnet {
        address: address.parse().unwrap(),
        bits,
    }
}

/// What the helper reads of the unit of a page at home.
fn page(user: &str, port: u16) -> String {
    format!(
        "[Unit]\nConditionUser={user}\n[Service]\n\
         ExecStart=/usr/lib/starwalk-node/starwalk-node-priv open {port} 80 - /usr/bin/podman run x\n"
    )
}

const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
    swn-agent:x:990:990::/var/lib/starwalk-agent:/usr/sbin/nologin\n\
    swa-0123456789abcdef:x:991:991::/var/lib/starwalk-apps/a:/usr/sbin/nologin\n\
    swa-fedcba9876543210:x:992:992::/var/lib/starwalk-apps/b:/usr/sbin/nologin\n\
    swa-FEDCBA9876543210:x:993:993::/home/c:/bin/bash\n\
    swa-0123:x:994:994::/home/d:/bin/bash\n\
    postgres:x:995:995::/var/lib/postgresql:/bin/bash\n";

struct Place {
    folders: Folders,
    kernel: Kernel,
    apps: Apps<Kernel>,
}

fn place() -> Place {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let number = NEXT.fetch_add(1, Ordering::SeqCst);
    let base = std::env::temp_dir().join(format!("sww{}-{number}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let folders = Folders {
        units: base.join("units"),
        lib: base.join("lib"),
        homes: base.join("homes"),
        etc: base.join("etc"),
        groups: base.join("groups"),
        system: base.join("system"),
        horizon: base.join("horizon"),
        tables: base.join("tables"),
        catatonit: Vec::new(),
    };
    for folder in [
        &folders.etc,
        &folders.system,
        &folders.units,
        &folders.tables,
    ] {
        fs::create_dir_all(folder).unwrap();
    }
    fs::write(folders.etc.join("passwd"), PASSWD).unwrap();
    let kernel = Kernel::default();
    let apps = Apps::new(kernel.clone(), folders.clone(), Owner::current(), log);
    Place {
        folders,
        kernel,
        apps,
    }
}

fn example() -> Deploy {
    let file =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/intent-2");
    match Approval::parse(&fs::read(file).unwrap()).unwrap().ask {
        Ask::App(_, Change::Deploy(deploy)) => *deploy,
        _ => panic!("the example is a deploy"),
    }
}

fn app(name: &str, form: u32) -> AppState {
    AppState {
        app: name.to_owned(),
        environment: "production".to_owned(),
        generation: 1,
        user: user(name),
        form,
        approval: None,
        removed: None,
        data_kept: false,
        stopped: false,
        self_off: false,
        undo_until: None,
        docker_until: None,
        open: None,
        ports: Vec::new(),
        runs: Vec::new(),
        before: Vec::new(),
        not_again: Vec::new(),
        copies: Vec::new(),
        clicked: Vec::new(),
        used: Vec::new(),
    }
}

/// Lays an app of today down, as a deploy will leave it.
fn lay(world: &World, name: &str, access: Vec<Power>) {
    lay_with(world, name, Vec::new(), |deploy| {
        deploy.containers[0].access = access;
    });
}

/// The same with a page on the port 20050 or 20060, which opens at home or does not.
fn lay_open(world: &World, name: &str, open: bool) {
    let port = |host| Published {
        container: "web".to_owned(),
        inner: InnerPort {
            port: 80,
            udp: false,
        },
        host,
    };
    let ports = vec![port(if open { 20_050 } else { 20_060 })];
    lay_with(world, name, ports, |deploy| deploy.open_home = open);
}

fn lay_with(world: &World, name: &str, ports: Vec<Published>, change: impl FnOnce(&mut Deploy)) {
    let file =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/intent-2");
    let mut approval = Approval::parse(&fs::read(file).unwrap()).unwrap();
    let Ask::App(of, Change::Deploy(deploy)) = &mut approval.ask else {
        panic!("the example is a deploy");
    };
    name.clone_into(&mut of.name);
    change(deploy);
    let runs = vec![Running {
        container: deploy.containers[0].name.clone(),
        source: deploy.containers[0].image.clone(),
        tag: deploy.containers[0].version.clone(),
        digest: [1; 32],
        seen: START - 1,
    }];
    let bytes = approval.to_bytes().unwrap();
    let digest = sha256(&bytes).unwrap();
    let state = AppState {
        approval: Some(digest),
        runs,
        ports,
        ..app(name, 2)
    };
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    fs::create_dir_all(world.layout.state_dir.join("approvals")).unwrap();
    fs::write(world.layout.state_dir.join("approvals").join(hex), bytes).unwrap();
    fs::write(
        world.layout.state_dir.join("apps").join(name),
        state.to_bytes().unwrap(),
    )
    .unwrap();
    world.ground.set(name, true);
}

/// The rule of C9 9.4, for every user of an app but the ones that are known to be let through.
#[test]
fn app_does_not_reach_the_server() {
    let text = rules(&Holds {
        apps: BTreeSet::from([992, 991]),
        opened: BTreeSet::from([20_003, 20_001]),
        near: Some(home("192.168.1.20", 24)),
    });
    let expected = "\
table inet starwalk
delete table inet starwalk
table inet starwalk {
  set apps {
    type uid
    elements = { 991, 992 }
  }
  set opened {
    type inet_service
    elements = { 20001, 20003 }
  }
  set near {
    type ipv4_addr
    flags interval
    elements = { 192.168.1.0/24 }
  }
  chain out {
    type filter hook output priority 0; policy accept;
    meta skuid @apps ct state established,related accept
    meta skuid @apps fib daddr type local meta l4proto { tcp, udp } th dport 53 accept
    meta skuid @apps fib daddr type local counter reject
  }
  chain in {
    type filter hook input priority 0; policy accept;
    iif lo accept
    tcp dport @opened ip saddr @near accept
    tcp dport @opened counter drop
  }
}
";
    assert_eq!(text, expected);
    // `nft` takes no empty list.
    assert!(!rules(&Holds::default()).contains("elements"));
    // Only names that the helper gives, and nobody is let through whom nobody named.
    assert_eq!(kept_out(PASSWD, &[]), BTreeSet::from([991, 992]));
    let open = ["swa-fedcba9876543210".to_owned()];
    assert_eq!(kept_out(PASSWD, &open), BTreeSet::from([991]));
    assert_eq!(
        kept_out("swa-0123456789abcdef:x:none:1::/:/\n\n", &[]),
        BTreeSet::new()
    );

    // Let through: an app that 0.1.0 started, and one that people allowed the server's network.
    let mut allowed = example();
    allowed.containers[0].access = vec![Power::AllRights, Power::ServerNetwork];
    let mut other = example();
    other.containers[0].access = vec![Power::AllRights, Power::ServerDocker];
    let approved = |deploy| Approved {
        generation: 1,
        deploy,
    };
    let deploys = BTreeMap::from([
        ("net".to_owned(), approved(allowed)),
        ("other".to_owned(), approved(other)),
    ]);
    let apps = [app("old", 1), app("new", 2), app("net", 2), app("other", 2)];
    assert_eq!(let_through(&apps, &deploys), [user("old"), user("net")]);
}

/// How three versions of `nft` show the rule, as they printed it on the test servers, with a long list of users.
#[test]
fn the_rule_is_known_in_the_words_of_nft() {
    let shown = "table inet starwalk {
\tset apps {
\t\ttype uid
\t\telements = { 987, 988, 989,
\t\t\t     990 }
\t}

\tset opened {
\t\ttype inet_service
\t\telements = { 20001, 20003 }
\t}

\tset near {
\t\ttype ipv4_addr
\t\tflags interval
\t\telements = { 192.168.1.0/24 }
\t}

\tchain out {
\t\ttype filter hook output priority filter; policy accept;
\t\tmeta skuid @apps ct state established,related accept
\t\tmeta skuid @apps fib daddr type local meta l4proto { tcp, udp } th dport 53 accept
\t\tmeta skuid @apps fib daddr type local counter reject
\t}

\tchain in {
\t\ttype filter hook input priority filter; policy accept;
\t\tiif \"lo\" accept
\t\ttcp dport @opened ip saddr @near accept
\t\ttcp dport @opened counter drop
\t}
}
";
    let users = Holds {
        apps: (987..=990).collect(),
        opened: BTreeSet::from([20_001, 20_003]),
        near: Some(home("192.168.1.20", 24)),
    };
    assert!(is_whole(shown.as_bytes(), &users));
    let others: [fn(&mut Holds); 7] = [
        |holds| assert!(holds.apps.insert(991)),
        |holds| assert!(holds.apps.remove(&990)),
        |holds| assert!(holds.opened.insert(20_002)),
        |holds| assert!(holds.opened.remove(&20_003)),
        |holds| holds.opened.clear(),
        |holds| holds.near = None,
        |holds| holds.near = Some(home("192.168.2.20", 24)),
    ];
    for change in others {
        let mut other = users.clone();
        change(&mut other);
        assert!(!is_whole(shown.as_bytes(), &other), "{other:?}");
    }
    for line in shown.lines().filter(|line| {
        ["skuid", "hook", "iif", "dport @opened"]
            .iter()
            .any(|part| line.contains(part))
    }) {
        assert!(
            !is_whole(shown.replace(line, "").as_bytes(), &users),
            "{line}"
        );
    }
    assert!(is_whole(
        rules(&Holds::default()).as_bytes(),
        &Holds::default()
    ));
    assert!(!is_whole(b"", &Holds::default()));
}

/// Whatever another program does to the filter, the next look puts it back (C9 9.4).
#[test]
fn filter_comes_back() {
    let place = place();
    let looks = |let_through: &[String]| place.apps.walls(0, &through(let_through)).filter;
    let kernel = || place.kernel.0.lock().unwrap();
    let whole = kept(&[991, 992]);
    assert!(looks(&[]));
    {
        let now = kernel();
        assert_eq!((now.loads, now.table.as_ref()), (1, Some(&whole)));
    }
    // While all is well nothing is loaded.
    assert!(looks(&[]) && looks(&[]));
    assert_eq!(kernel().loads, 1);
    // Emptied, changed, and with one user less: each is noticed.
    let changes: [Option<String>; 3] = [
        None,
        Some(whole.replace("reject", "accept")),
        Some(whole.replace("991, ", "")),
    ];
    for (count, change) in changes.into_iter().enumerate() {
        kernel().table = change;
        assert!(looks(&[]));
        let now = kernel();
        assert_eq!((now.loads, now.table.as_ref()), (count + 2, Some(&whole)));
    }
    // Changed in the moment after a load: what is there then is never taken for the rule.
    for change in [
        whole.replace("    elements = { 991, 992 }\n", ""),
        whole.replace("reject", "accept"),
        whole.replace(", 992", ""),
    ] {
        kernel().table = None;
        kernel().meddles = Some(change);
        assert!(!looks(&[]));
        assert!(looks(&[]));
        assert_eq!(kernel().table.as_ref(), Some(&whole));
    }
    // A new user is kept out at once, and one that is let through is so.
    let more = format!("{PASSWD}swa-00000000000000aa:x:996:996::/:/usr/sbin/nologin\n");
    fs::write(place.folders.etc.join("passwd"), more).unwrap();
    assert!(looks(&["swa-0123456789abcdef".to_owned()]));
    let now = kernel().table.clone().unwrap();
    assert!(now.contains("elements = { 992, 996 }"), "{now}");
    // Without `nft` it is said that the filter is not there, once, and it comes when `nft` does.
    let count = |words: &str| told().iter().filter(|l| l.contains(words)).count();
    let said = || count("is not in place");
    let (before, blamed) = (said(), count("somebody changed the filter"));
    kernel().broken = true;
    kernel().table = None;
    assert!(!looks(&[]) && !looks(&[]));
    assert_eq!(said(), before + 1);
    kernel().broken = false;
    assert!(looks(&["swa-0123456789abcdef".to_owned()]));
    assert!(kernel().table.is_some());
    // Nobody is said to have changed what was not there.
    assert_eq!(count("somebody changed the filter"), blamed);
    // Nobody knows the users: no rule can be said to hold.
    fs::remove_file(place.folders.etc.join("passwd")).unwrap();
    assert!(!looks(&[]));
}

/// The kernel's tables of a server with this address on `eth0`, where these ports are listened on by these users.
fn tables(place: &Place, address: &str, listen: &[(u16, u32)]) {
    let hex = |address: &str| {
        let address: std::net::Ipv4Addr = address.parse().unwrap();
        format!("{:08X}", u32::from_ne_bytes(address.octets()))
    };
    let network = format!("{}.0", address.rsplit_once('.').unwrap().0);
    let route = format!(
        "head\neth0 00000000 {} 0003 0 0 0 00000000\neth0 {} 00000000 0001 0 0 0 {}\n",
        hex(address),
        hex(&network),
        hex("255.255.255.0")
    );
    let line = |(port, uid): &(u16, u32)| {
        format!(
            "0: {}:{port:04X} 0:0 0A 0:0 0:0 0 {uid} 0 1\n",
            hex(address)
        )
    };
    let tcp: String = listen.iter().map(line).collect();
    let folder = &place.folders.tables;
    fs::write(folder.join("route"), route).unwrap();
    fs::write(
        folder.join("fib_trie"),
        format!("|-- {address}\n/32 host LOCAL\n"),
    )
    .unwrap();
    fs::write(folder.join("tcp"), format!("head\n{tcp}")).unwrap();
}

/// The pages at home: the filter follows the units and the address, and the server says where a page opens (C9 9.4).
#[test]
fn page_opens_for_the_home_network_only() {
    let place = place();
    let one = "swa-0123456789abcdef";
    let look = || place.apps.walls(0, &Order::default());
    let set = |name: &str| {
        let text = place.kernel.0.lock().unwrap().table.clone().unwrap();
        let rest = text.split_once(&format!("set {name} {{")).unwrap().1;
        let set = rest.split_once("  }").unwrap().0.to_owned();
        let list = set.split_once("elements = { ")?.1.split_once(" }")?;
        Some(list.0.to_owned())
    };
    let unit = |name: &str| place.folders.units.join(name);
    // Without an address nothing opens, and the filter is there.
    let now = look();
    assert!(now.filter && now.home.is_none() && now.open.is_empty());
    assert_eq!((set("opened"), set("near")), (None, None));
    // A page is there before the address is: it is closed for everybody.
    fs::write(unit("starwalk-web.web.service"), page(one, 20_003)).unwrap();
    fs::write(unit("other.service"), page(one, 20_009)).unwrap();
    assert!(look().open.is_empty());
    assert_eq!(
        (set("opened"), set("near")),
        (Some("20003".to_owned()), None)
    );

    tables(&place, "192.168.1.20", &[(20_003, 991)]);
    let now = look();
    let at = "192.168.1.20:20003".parse().unwrap();
    assert_eq!(now.open, BTreeMap::from([(one.to_owned(), at)]));
    assert_eq!(now.home, Some(home("192.168.1.20", 24)));
    assert_eq!(set("near").as_deref(), Some("192.168.1.0/24"));
    // Somebody else listens there: that is not the page of the app.
    tables(&place, "192.168.1.20", &[(20_003, 992), (20_004, 991)]);
    assert!(look().open.is_empty());
    // The address is another one, and the app listens at the old one still.
    tables(&place, "192.168.1.20", &[(20_003, 991)]);
    let old = fs::read(place.folders.tables.join("tcp")).unwrap();
    tables(&place, "10.0.0.7", &[]);
    fs::write(place.folders.tables.join("tcp"), old).unwrap();
    let loads = place.kernel.0.lock().unwrap().loads;
    let now = look();
    assert_eq!((now.home, now.open.len()), (Some(home("10.0.0.7", 24)), 0));
    assert_eq!(set("near").as_deref(), Some("10.0.0.0/24"));
    assert_eq!(place.kernel.0.lock().unwrap().loads, loads + 1);
    let said = told()
        .iter()
        .any(|line| line.contains("is 10.0.0.7 at home now"));
    assert!(said);
    // Also one in the same network, where the filter stays as it is. It is said once.
    tables(&place, "10.0.0.8", &[]);
    assert_eq!(look().home, Some(home("10.0.0.8", 24)));
    look();
    let lines = told();
    let said = lines
        .iter()
        .filter(|line| line.contains("is 10.0.0.8 at home now"));
    assert_eq!(said.count(), 1);
    assert_eq!(place.kernel.0.lock().unwrap().loads, loads + 1);
    // Another card, when the rules name it.
    let order = Order {
        home_card: Some("eth1".to_owned()),
        ..Order::default()
    };
    assert_eq!(place.apps.walls(0, &order).home, None);
    // Somebody takes the way in out of the filter.
    look();
    let whole = place.kernel.0.lock().unwrap().table.clone().unwrap();
    place.kernel.0.lock().unwrap().table = Some(whole.replace("counter drop", "accept"));
    look();
    assert_eq!(place.kernel.0.lock().unwrap().table.as_ref(), Some(&whole));
    // Gone with the unit.
    fs::remove_file(unit("starwalk-web.web.service")).unwrap();
    look();
    assert_eq!(set("opened"), None);
    // The other firewalls that people run.
    assert_eq!(look().firewall, None);
    let firewalld = place.folders.groups.join("system.slice/firewalld.service");
    fs::create_dir_all(firewalld).unwrap();
    assert_eq!(look().firewall, Some(Firewall::Firewalld));
    let ufw = place.folders.etc.join("ufw");
    fs::create_dir_all(&ufw).unwrap();
    for (text, on) in [
        ("ENABLED=no\n", Firewall::Firewalld),
        ("# x\nENABLED=yes\n", Firewall::Ufw),
    ] {
        fs::write(ufw.join("ufw.conf"), text).unwrap();
        assert_eq!(look().firewall, Some(on));
    }
}

/// The memory of all apps, written when the server's memory is another one (C9 9.3).
#[test]
fn the_server_keeps_some_memory_for_itself() {
    let most = |memory, horizon| {
        let text = bounds::slice(memory, horizon);
        let line = text.lines().find_map(|l| l.strip_prefix("MemoryMax="));
        line.unwrap()
            .strip_suffix('M')
            .unwrap()
            .parse::<u32>()
            .unwrap()
    };
    assert_eq!([most(16_000, false), most(16_000, true)], [14_400, 14_400]);
    assert_eq!([most(4000, false), most(4000, true)], [3600, 3488]);
    assert_eq!([most(1000, false), most(1000, true)], [744, 500]);
    assert_eq!(most(300, false), 150);

    let place = place();
    let file = place.folders.system.join("starwalk-apps.slice");
    let reloads = || place.kernel.0.lock().unwrap().reloads;
    place.apps.walls(0, &Order::default());
    assert!(!file.exists());
    for (memory, count) in [(4000, 1), (4000, 1), (8000, 2)] {
        place.apps.walls(memory, &Order::default());
        let text = fs::read_to_string(&file).unwrap();
        assert_eq!((text, reloads()), (bounds::slice(memory, false), count));
    }
    fs::create_dir_all(&place.folders.horizon).unwrap();
    place.apps.walls(4000, &Order::default());
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        bounds::slice(4000, true)
    );
}

/// What root sets for the manager of an app's user, which the user cannot raise (C9 9.3).
#[test]
fn the_user_of_an_app_has_a_bound() {
    let free = "[Unit]\nRequires=starwalk-node-filter.service\nAfter=starwalk-node-filter.service\n\n\
        [Service]\nSlice=starwalk-apps.slice\nDelegate=cpu memory pids\nLimitNOFILE=1048576\n\
        LimitMEMLOCK=infinity\nLimitNPROC=infinity\nTasksMax=16384\n";
    let text = bounds::manager(Bound::default());
    assert_eq!(text.split_once('\n').unwrap().1, free);
    let bound = Bound {
        memory_mb: Some(576),
        cpu_millis: Some(1255),
    };
    let text = bounds::manager(bound);
    let limits = "MemoryMax=576M\nMemorySwapMax=0\nCPUQuota=126%\n";
    assert_eq!(text.split_once('\n').unwrap().1, format!("{free}{limits}"));
    assert_eq!(
        bounds::manager_file(991),
        "user@991.service.d/starwalk.conf"
    );

    let file =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/policy-2");
    let mut policy = Policy::parse(&fs::read(file).unwrap()).unwrap();
    (policy.memory_mb_per_app, policy.cpu_millis_per_app) = (None, None);
    let mut deploy = example();
    let bound = |policy: &Policy, deploy: &Deploy, twice| {
        let bound = bounds::of(policy, deploy, twice);
        (bound.memory_mb, bound.cpu_millis)
    };
    assert_eq!(bound(&policy, &deploy, false), (None, None));
    // The sum of the containers, only when each of them has one.
    deploy.containers[0].memory_mb = Some(300);
    deploy.containers[0].cpu_millis = Some(500);
    deploy.containers.push(deploy.containers[0].clone());
    assert_eq!(bound(&policy, &deploy, false), (Some(728), Some(1000)));
    assert_eq!(bound(&policy, &deploy, true), (Some(1456), Some(2000)));
    deploy.containers[1].memory_mb = None;
    assert_eq!(bound(&policy, &deploy, false), (None, Some(1000)));
    // The number for the whole app: the lower one of the rules and the approval.
    (policy.memory_mb_per_app, policy.cpu_millis_per_app) = (Some(1024), Some(4000));
    assert_eq!(bound(&policy, &deploy, false), (Some(1152), Some(4000)));
    (deploy.memory_mb, deploy.cpu_millis) = (Some(512), Some(6000));
    assert_eq!(bound(&policy, &deploy, true), (Some(1280), Some(8000)));
}

/// When the server starts, the rule is there before the helper runs, made from the files alone.
#[test]
fn the_rule_is_there_before_any_app() {
    let mut world = World::of_0_1_0();
    world.write_policy(&common::policy());
    let names = ["blog", "shop", "wiki", "net", "new", "lost"];
    let units = world.base.join("their-units");
    fs::create_dir_all(&units).unwrap();
    let line = |(at, name): (usize, &&str)| format!("{}:x:{}:1::/:/\n", user(name), 900 + at);
    let passwd: String = names.iter().enumerate().map(line).collect();
    let loaded = |world: &World| {
        let kernel = Kernel::default();
        at_start(&world.layout, &units, &passwd, &kernel, log).unwrap();
        let inside = kernel.0.lock().unwrap();
        inside.table.clone().unwrap()
    };
    // The state is one of 0.1.0 until the helper ran: no app of it is kept out.
    assert_eq!(loaded(&world), kept(&[]));
    world.start();
    world.stop();
    assert_eq!(loaded(&world), kept(&[903, 904, 905]));
    // One that may use the server's network, one that may not, and one whose approval is lost.
    for (name, access) in [
        ("net", vec![Power::ServerNetwork]),
        ("new", Vec::new()),
        ("lost", vec![Power::ServerNetwork]),
    ] {
        lay(&world, name, access);
        if name == "lost" {
            let approval =
                AppState::parse(&fs::read(world.layout.state_dir.join("apps").join(name)).unwrap())
                    .unwrap();
            let hex: String = approval
                .approval
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            fs::rename(
                world.layout.state_dir.join("approvals").join(hex),
                world.base.join("lost"),
            )
            .unwrap();
        }
    }
    assert_eq!(loaded(&world), kept(&[904, 905]));
    // The files cannot be read: everybody is kept out.
    let apps = world.layout.state_dir.join("apps");
    fs::rename(&apps, world.layout.state_dir.join("away")).unwrap();
    fs::write(&apps, "a file and no folder").unwrap();
    assert_eq!(loaded(&world), kept(&[900, 901, 902, 903, 904, 905]));
    // A page that opened at home is closed until the helper has found the address.
    fs::write(
        units.join("starwalk-new.web.service"),
        page(&user("new"), 20_003),
    )
    .unwrap();
    let text = loaded(&world);
    assert!(text.contains("elements = { 20003 }") && !text.contains("192.168"));
    // Nobody can say which ports open, or there is no `nft`: the unit fails, so that no app starts.
    let no_folder = world.base.join("lost");
    let started = at_start(&world.layout, &no_folder, &passwd, &Kernel::default(), log);
    assert!(started.is_err());
    let kernel = Kernel::default();
    kernel.0.lock().unwrap().broken = true;
    assert!(at_start(&world.layout, &units, &passwd, &kernel, log).is_err());
}

/// The report says whether the filter is there, and the monitor looks again and again.
#[test]
fn the_report_says_whether_the_filter_is_there() {
    let mut world = World::updated();
    world.stop();
    lay(&world, "new", Vec::new());
    world.timing = Timing {
        walls: Duration::from_millis(20),
        ..world.timing
    };
    world.start();
    assert_eq!(world.report().can, [Ability::Lock]);
    let (memory, mut open) = world.ground.walls.lock().unwrap().clone();
    open.sort();
    let mut expected = ["blog", "shop", "wiki"].map(user).to_vec();
    expected.sort();
    assert_eq!((memory, open), (7941, expected));
    world.ground.no_filter.store(true, Ordering::SeqCst);
    until("the report says that it is gone", || {
        world.report().can.is_empty()
    });
    // Nothing of today starts then, and it can be stopped. An app of 0.1.0 goes on.
    let on = |verb, app: &str| world.act(verb, Target::App(app.to_owned()));
    assert_eq!(
        on(Action::Restart, "new").err().as_deref(),
        Some("no_filter")
    );
    assert!(on(Action::Stop, "new").is_ok());
    assert_eq!(on(Action::Start, "new").err().as_deref(), Some("no_filter"));
    assert!(on(Action::Restart, "blog").is_ok());
    world.ground.no_filter.store(false, Ordering::SeqCst);
    until("the report says that it is back", || {
        world.report().can == [Ability::Lock]
    });
    assert!(on(Action::Start, "new").is_ok());
}

/// The report says where a page opens at home right now, and only for an app whose approval has that (C6 6).
#[test]
fn the_report_says_where_a_page_opens() {
    let mut world = World::updated();
    world.stop();
    lay_open(&world, "new", true);
    lay_open(&world, "shut", false);
    let mut rules = common::policy();
    rules.home_card = Some("eth1".to_owned());
    world.write_policy(&rules);
    let at = |address: &str| address.parse().unwrap();
    let walls = Walls {
        home: Some(home("192.168.1.20", 24)),
        open: BTreeMap::from([
            (user("new"), at("192.168.1.20:20050")),
            (user("shut"), at("192.168.1.20:20060")),
        ]),
        ..Walls::default()
    };
    *world.ground.stands.lock().unwrap() = walls.clone();
    world.timing = Timing {
        walls: Duration::from_millis(20),
        ..world.timing
    };
    world.start();
    let said = |world: &mut World| {
        // A report is given only so often.
        std::thread::sleep(Duration::from_millis(200));
        let report = world.report();
        let of = |name: &str| {
            report
                .apps
                .iter()
                .find(|app| app.name == name)
                .unwrap()
                .open
        };
        (report.home_address, of("new"), of("shut"))
    };
    let first = (walls.home, Some(at("192.168.1.20:20050")), None);
    assert_eq!(said(&mut world), first);
    assert_eq!(
        world.ground.home_card.lock().unwrap().as_deref(),
        Some("eth1")
    );
    // Another port of the same user is not the page.
    let other = BTreeMap::from([(user("new"), at("192.168.1.20:20051"))]);
    world.ground.stands.lock().unwrap().open = other;
    until("the page is said still", || {
        said(&mut world) == (walls.home, None, None)
    });
    *world.ground.stands.lock().unwrap() = Walls::default();
    until("the address is said still", || {
        said(&mut world) == (None, None, None)
    });
    // Root names another card, and the next look asks for it.
    rules.home_card = None;
    world.write_policy(&rules);
    until("the old card is asked for", || {
        world.report();
        world.ground.home_card.lock().unwrap().is_none()
    });
}

/// `swn apps` says where a page opens, and what to do about one that does not (C9 9.4).
#[test]
fn the_list_on_the_server_says_where_a_page_opens() {
    let mut world = World::updated();
    world.stop();
    lay_open(&world, "new", true);
    lay_open(&world, "shut", false);
    world.timing = Timing {
        walls: Duration::from_millis(20),
        ..world.timing
    };
    world.start();
    let list = |world: &World| {
        // The root's door answers "busy" when it is asked too often in a minute.
        std::thread::sleep(Duration::from_millis(200));
        let parts = world.root(Verb::Apps, &Hcall::default(), Vec::new());
        parts.map_or_else(
            |_| String::new(),
            |parts| String::from_utf8(parts[1].clone()).unwrap(),
        )
    };
    let says = |world: &World, line: &str| {
        until(line, || list(world).lines().any(|l| l == line));
    };
    says(&world, "  new: not now, this server has no address there");
    let walls = |open: bool, firewall| {
        let at = (user("new"), "192.168.1.20:20050".parse().unwrap());
        *world.ground.stands.lock().unwrap() = Walls {
            home: Some(home("192.168.1.20", 24)),
            open: open.then_some(at).into_iter().collect(),
            firewall,
            ..Walls::default()
        };
    };
    walls(false, Some(Firewall::Ufw));
    says(&world, "  new: not now. To open it: sudo swn restart new");
    walls(true, None);
    says(&world, "  new: http://192.168.1.20:20050");
    let text = list(&world);
    assert!(
        !text.contains("shut:") && !text.contains("firewall"),
        "{text}"
    );
    walls(true, Some(Firewall::Ufw));
    says(
        &world,
        "  sudo ufw allow proto tcp from 192.168.1.0/24 to any port 20050",
    );
}
