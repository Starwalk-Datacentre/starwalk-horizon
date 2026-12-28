#![cfg(test)]
//! The formats of version 2 (contracts revisions 23 and 24): the rules that a contract names a test for, the worked
//! examples, and what the writers refuse to write. The cases that both readers share are in `tests/vectors/`.

mod common;

use common::{Cases, Verdict, change, example, example_bytes};
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{self, Access, Environment, Policy, Rights, Set};
use sw_docs::v2::receipt::Receipt;
use sw_docs::v2::report::{
    DataFolder, DockerContainer, MAX_APPS, MAX_BYTES, MAX_CONTAINERS, MAX_LINES, MAX_REMOVED,
    RemovedApp, Report,
};
use sw_docs::v2::{Action, CopyReason, DataCopy, State, Step};
use sw_text::Refusal;

fn environments(policy: &Policy) -> Vec<&str> {
    policy
        .environments
        .iter()
        .map(|e| e.name.as_str())
        .collect()
}

/// C3 3.5: what a policy of version 1 does not say is closed, and its limits hold.
#[test]
fn old_policy_allows_nothing_new() {
    let old = example_bytes("policy");
    assert_eq!(Policy::parse(&old), Err(Refusal::BadVersion));
    let policy = Policy::read(&old).unwrap();
    assert!(policy.opens_nothing_new());
    assert_eq!(environments(&policy), ["production", "staging"]);
    for environment in &policy.environments {
        assert!(environment.clicks.is_empty() && environment.accesses.is_empty());
        assert!(environment.lend.is_empty() && environment.rights == Rights::None);
        assert_eq!(
            (environment.wait_days_min, environment.memory_named),
            (0, false)
        );
        assert_eq!(environment.set(), None);
    }
    assert_eq!((policy.docker.as_deref(), policy.devices.len()), (None, 0));
    assert!(!policy.power_server_docker && !policy.power_server_network);
    let limits = (
        policy.memory_mb_per_app,
        policy.cpu_millis_per_app,
        policy.apps_max,
    );
    assert_eq!(limits, (Some(512), Some(2000), Some(20)));
    let signers: Vec<u32> = policy.environments.iter().map(|e| e.signers).collect();
    assert_eq!((policy.signers.len(), signers), (3, vec![2, 1]));

    // The same rules written in the new form open nothing either, and each thing that is opened is seen.
    let text = String::from_utf8(policy.to_bytes().unwrap()).unwrap();
    assert!(Policy::parse(text.as_bytes()).unwrap().opens_nothing_new());
    for (from, to) in [
        ("clicks = none", "clicks = stop"),
        ("accesses = none", "accesses = home"),
        ("rights = none", "rights = usual"),
        ("lend = none", "lend = /srv"),
        ("devices = none", "devices = serial"),
        ("docker = none", "docker = staging"),
        ("power_server_docker = no", "power_server_docker = yes"),
        ("power_server_network = no", "power_server_network = yes"),
    ] {
        let opened = Policy::parse(change(&text, from, to).as_bytes()).unwrap();
        assert!(!opened.opens_nothing_new(), "{to}");
    }
}

/// C3 3.4, the table.
#[test]
fn the_three_sets_as_written() {
    let small = "all-rights,containers,device,docker,home,open,vpn";
    let folders = "/media,/mnt,/srv";
    let all = "backup,restart,start,stop,undo,update";
    let rows = [
        (Set::Normal, 1, all, small, "usual", folders, 0, "no"),
        (
            Set::Careful,
            1,
            "backup,restart,start,stop,undo",
            small,
            "usual",
            folders,
            0,
            "no",
        ),
        (Set::Strict, 2, "none", "none", "none", "none", 3, "yes"),
    ];
    let example = example("policy-2");
    let mut policy = Policy::parse(example.as_bytes()).unwrap();
    for (set, signers, clicks, accesses, rights, lend, wait, memory) in rows {
        let environment = Environment::new("production", set);
        assert_eq!(environment.set(), Some(set));
        policy.environments[0] = environment;
        let text = String::from_utf8(policy.to_bytes().unwrap()).unwrap();
        let written = format!(
            "[environment production]\nsigners = {signers}\nverify_required = no\nclicks = {clicks}\n\
             accesses = {accesses}\nrights = {rights}\nlend = {lend}\nwait_days_min = {wait}\n\
             memory_named = {memory}\n"
        );
        assert!(text.contains(&written), "{set:?}\n{text}");
        // The question for a second factor is in none of the sets. Any other line that root changes leaves it.
        let changed = &mut policy.environments[0];
        changed.verify_required = true;
        assert_eq!(changed.set(), Some(set));
        changed.wait_days_min = 7;
        assert_eq!(changed.set(), None);
    }
}

/// The worked example of C3 9 is what a new server gets: the Normal set for each environment.
#[test]
fn the_policy_of_a_new_server() {
    let bytes = example_bytes("policy-2");
    let policy = Policy::parse(&bytes).unwrap();
    assert_eq!(policy.to_bytes(), Ok(bytes.clone()));
    assert_eq!(Policy::read(&bytes), Ok(policy.clone()));
    assert_eq!(environments(&policy), ["production", "staging"]);
    for environment in &policy.environments {
        assert_eq!(environment.set(), Some(Set::Normal));
        // The two accesses that give away the server are not among the small ones.
        assert!(!environment.accesses.contains(&Access::ServerDocker));
        assert!(!environment.accesses.contains(&Access::ServerNetwork));
    }
    assert_eq!(policy.ports(), (20000, 20999));
    assert_eq!(policy.broken_rule(), None);

    // What the installers write is the same, but for its people and for Docker, which wants a yes (C3 8).
    let mut first = Policy::first("app-1", "admin-ops", None);
    assert_eq!((first.docker.take(), first.signers.len()), (None, 0));
    first.docker.clone_from(&policy.docker);
    first.signers.clone_from(&policy.signers);
    assert_eq!(first, policy);
    let key = policy.signers[0].keys[0].clone();
    let with_key = Policy::first("app-1", "admin-ops", Some(&key));
    assert_eq!(with_key.signers[0].keys, [key]);
    assert_eq!(Policy::parse(&with_key.to_bytes().unwrap()), Ok(with_key));
}

/// C3 6.1: a program that writes a policy cannot write one that lends what is never lent.
#[test]
fn a_policy_that_lends_too_much_is_not_written() {
    let policy = Policy::parse(&example_bytes("policy-2")).unwrap();
    let mut cases = Cases::default();
    for (folder, good) in [
        ("/srv/data", true),
        ("/home/ana", true),
        ("/home", false),
        ("/", false),
        ("/var", false),
        ("/usr/local", false),
        ("/var/lib/docker", false),
        ("/var/lib/starwalk-node/state", false),
    ] {
        cases.is(folder, policy::never_lent_folder(folder) != good);
        let mut other = policy.clone();
        other.environments[1].lend = vec![folder.to_owned()];
        cases.is(folder, other.to_bytes().is_ok() == good);
        cases.is(folder, other.broken_rule().is_none() == good);
    }
    cases.done();
}

/// C2 9.1 and C6 10: the click and its receipt belong together.
#[test]
fn a_click_and_its_receipt() {
    let bytes = example_bytes("wire/click");
    let click = Click::parse(&bytes).unwrap();
    assert_eq!(click.to_bytes(), Ok(bytes));
    assert_eq!(click.verb, Action::Update);
    assert_eq!(click.target, Target::App("photos".to_owned()));

    let bytes = example_bytes("wire/receipt-click");
    let receipt = Receipt::parse(&bytes).unwrap();
    assert_eq!(receipt.to_bytes(), Ok(bytes));
    assert_eq!(receipt.reference.as_deref(), Some(click.id.as_str()));
    assert_eq!(receipt.action, Some(click.verb));
    assert_eq!(receipt.by.as_deref(), Some(click.by.as_str()));

    // A verb and a target that do not go together are not written.
    for (verb, target, good) in [
        (Action::Lock, Target::Server, true),
        (Action::Lock, Target::App("photos".to_owned()), false),
        (Action::Stop, Target::Docker([7; 32]), true),
        (Action::Update, Target::Docker([7; 32]), false),
        (Action::Update, Target::Server, false),
        (Action::Deploy, Target::App("photos".to_owned()), false),
        (Action::Unlock, Target::Server, false),
    ] {
        let other = Click {
            verb,
            target,
            ..click.clone()
        };
        assert_eq!(other.to_bytes().is_ok(), good, "{other:?}");
    }
}

/// The text of a report with every name as long as it may be: `steps` of its apps have numbers beside their step.
fn largest(apps: usize, containers: usize, ports: usize, steps: usize) -> String {
    let name = |i: usize| format!("{i:03}{}", "x".repeat(37));
    let digest = format!("sha256:{}", "f".repeat(64));
    let label = "a".repeat(63);
    let source = format!("{label}.{label}.example/{}", "b".repeat(47));
    assert_eq!(source.len(), 183);
    let (time, most) = ("99999999999", u32::MAX);
    let registry = "r".repeat(60);
    let list: Vec<String> = (0..16)
        .map(|i| format!("{i:02}{}", "r".repeat(61)))
        .collect();
    let list = format!(
        "{},{}",
        list[..15].join(","),
        format_args!("{}.s", "s".repeat(62))
    );
    let mut text = format!(
        "format = starwalk-report\nversion = 2\nnode = {n}\nepoch = {most}\nseq = {most}\ntime = {time}\n\
         rseq = {most}\nrdigest = {digest}\nagent_version = 9999.9999.9999\npolicy_version = {most}\n\
         policy_digest = {digest}\npolicy_source = bundle\nmax_validity = 86400\nstate = policy_invalid\n\
         clock_synced = yes\ncert_expires = {time}\nuptime = {most}\nos = {o}\nkernel = {o}\narch = {o}\n\
         runtime = {o}\ncpu_percent = 100\nmemory_percent = 100\ndisk_percent = 100\ncores = {most}\n\
         memory_mb = {most}\ndisk_free_mb = {most}\ncan = home,lend,lock\nlocked = {time}\n\
         home_address = 192.168.255.255/32\n\
         clicks_refused = {most}\nlooked = {time}\n",
        n = name(1),
        o = "o".repeat(200),
    );
    for i in 0..64 {
        text += &format!("registry = {registry}{i:03} registry_limit\n");
    }
    text += &format!("registries = {list}\ndevices = graphics,serial,tuner\n");
    for i in 0..64 {
        text += &format!("device = {} /dev/{}\n", name(i), "e".repeat(250));
    }
    for i in 0..MAX_REMOVED {
        text += &format!("removed = z{} {} {most} {time}\n", &name(i)[..39], name(1));
    }
    text += &format!(
        "docker = shown\ndocker_environment = {}\ndocker_left_out = {most}\ncut = yes\n",
        name(1)
    );
    for i in 0..16 {
        text += &format!(
            "\n[environment {}]\nsigners = 8\nverify_required = yes\nclicks = backup,restart,start,stop,undo,update\n\
             accesses = all-rights,containers,device,docker,home,open,server-docker,server-network,vpn\nrights = usual\n\
             lend = /{}\nwait_days_min = 30\nmemory_named = yes\n",
            name(i),
            "m".repeat(1023),
        );
    }
    for app in 0..apps {
        text += &format!(
            "\n[app {}]\nenvironment = {}\ngeneration = {most}\nform = 2\napproval = {digest}\nfits = yes\n\
             state = unhealthy\nsince = {time}\naction = move-back\nstep = fetch\n",
            name(app),
            name(1),
        );
        if app < steps {
            text += &format!("step_mb = {most} {most}\n");
        }
        text += &format!(
            "updates = touch\nwait_days = 30\nundo_until = {time}\ndocker_until = {time}\n"
        );
        for i in 0..containers {
            text += &format!(
                "container = {} unhealthy {time} {most} {most} {most} {source} {i:03}{} {digest}\n",
                name(i),
                "v".repeat(125),
            );
        }
        for i in 0..ports {
            text += &format!("port = {} 65535/udp {}\n", name(i), 65535 - i);
        }
        if ports > 0 {
            text += "open = 192.168.255.255:65535\n";
        }
    }
    text
}

/// C6 6: 500 apps and 1,000 containers with the longest names fit, and the size is the one the contract states.
/// One container more does not pass.
#[test]
fn largest_report_fits() {
    let text = largest(MAX_APPS, MAX_CONTAINERS / MAX_APPS, 4, MAX_APPS);
    let report = Report::parse(text.as_bytes()).unwrap();
    assert_eq!(report.apps.len(), 500);
    assert_eq!(
        report
            .apps
            .iter()
            .map(|a| a.containers.len())
            .sum::<usize>(),
        1000
    );
    assert_eq!(report.to_bytes().as_deref(), Ok(text.as_bytes()));
    assert!(text.len() <= MAX_BYTES && text.lines().count() <= MAX_LINES);
    assert_eq!((text.len(), text.lines().count()), (915_128, 12_026));

    let mut more = report.clone();
    let mut container = more.apps[0].containers[0].clone();
    container.name = "one-more".to_owned();
    more.apps[0].containers.push(container);
    assert_eq!(more.to_bytes(), Err(Refusal::TooLarge));
    let many = largest(MAX_APPS + 1, 1, 0, 0);
    assert_eq!(Report::parse(many.as_bytes()), Err(Refusal::TooLarge));
}

/// C6 6: the sizes of folders go first, then the oldest copies, then Docker's containers, and no more than it takes.
#[test]
fn cut_report_says_so() {
    let whole = |folders: usize, copies: usize, docker: usize| {
        let text = largest(MAX_APPS, MAX_CONTAINERS / MAX_APPS, 4, MAX_APPS);
        let mut report = Report::parse(text.as_bytes()).unwrap();
        (report.cut, report.docker_left_out) = (false, None);
        for (i, app) in (0..).zip(&mut report.apps) {
            app.data = (0..folders)
                .map(|n| DataFolder {
                    name: format!("{n:03}{}", "d".repeat(37)),
                    mb: u32::MAX,
                    counted: 99_999_999_999,
                })
                .collect();
            // The first copy of each app is older than the second copy of any.
            app.copies = (0..copies)
                .map(|n| DataCopy {
                    time: 10_000_000_000 + u64::try_from(n * 1000).unwrap() + i,
                    why: CopyReason::Restore,
                    mb: u32::MAX,
                    approval: [255; 32],
                })
                .collect();
        }
        report.docker_containers = (0..docker)
            .map(|n| {
                let mut id = [7; 32];
                id[..8].copy_from_slice(&n.to_be_bytes());
                DockerContainer {
                    id,
                    name: "n".repeat(128),
                    image: "i".repeat(200),
                    state: State::Unhealthy,
                    since: 99_999_999_999,
                    project: None,
                    moved_to: None,
                    cpu_millis: u32::MAX,
                    memory_mb: u32::MAX,
                    ports: Vec::new(),
                }
            })
            .collect();
        report
    };
    let count = |r: &Report| {
        let folders: usize = r.apps.iter().map(|a| a.data.len()).sum();
        let copies: usize = r.apps.iter().map(|a| a.copies.len()).sum();
        (folders, copies, r.docker_containers.len())
    };
    let cut = |report: Report| {
        let bytes = report.to_bytes_that_fit().unwrap();
        (bytes.len(), Report::parse(&bytes).unwrap())
    };

    // What fits stays whole, byte for byte.
    let small = whole(1, 1, 0);
    assert_eq!(small.clone().to_bytes_that_fit(), small.to_bytes());
    assert!(!cut(small).1.cut);

    // Some sizes of folders are enough. One more of them would not fit.
    let (len, read) = cut(whole(6, 0, 10));
    let (folders, _, docker) = count(&read);
    assert!(read.cut && folders > 0 && folders < 3000 && docker == 10);
    assert_eq!(read.docker_left_out, None);
    let line = "data =  4294967295 99999999999\n".len() + 40;
    assert!(len <= MAX_BYTES && len + line > MAX_BYTES, "{len}");

    // Then the oldest copies: every one that is left is younger than every one that went.
    let (_, read) = cut(whole(1, 4, 10));
    let (folders, copies, docker) = count(&read);
    assert!(folders == 0 && copies > 0 && copies < 2000 && docker == 10);
    let mut times: Vec<u64> = read
        .apps
        .iter()
        .flat_map(|a| a.copies.iter().map(|c| c.time))
        .collect();
    times.sort_unstable();
    let all = (0..4).flat_map(|n| (0..500).map(move |i| 10_000_000_000 + n * 1000 + i));
    assert_eq!(times, all.skip(2000 - copies).collect::<Vec<u64>>());

    // Then Docker's containers, with their number.
    let (_, read) = cut(whole(1, 1, 1000));
    let (folders, copies, docker) = count(&read);
    assert!(folders == 0 && copies == 0 && docker > 0 && docker < 1000);
    assert_eq!(read.docker_left_out, u32::try_from(1000 - docker).ok());
    assert!(read.cut && read.apps.len() == MAX_APPS);

    // More of Docker's than a report may hold, though the bytes would do.
    let mut many = whole(0, 0, 1003);
    many.apps.truncate(1);
    let (_, read) = cut(many);
    assert_eq!((count(&read).2, read.docker_left_out), (1000, Some(3)));

    // Of too many removed apps those that went last stay.
    let mut many = whole(0, 0, 0);
    many.removed = (0..203)
        .map(|n| RemovedApp {
            app: format!("gone-{n:03}"),
            environment: "lab".to_owned(),
            generation: 1,
            time: 20_000_000_000 - n,
        })
        .collect();
    assert_eq!(many.to_bytes(), Err(Refusal::TooLarge));
    let (_, read) = cut(many);
    assert!(read.cut && read.removed.len() == MAX_REMOVED);
    assert_eq!(read.removed[199].app, "gone-199");

    // The apps are never left out here, and a wrong value is not cut away.
    let mut wrong = whole(6, 0, 0);
    wrong.cpu_percent = 101;
    assert_eq!(wrong.to_bytes_that_fit(), Err(Refusal::BadFormat));
}

/// C6 6: the five words, a sixth, and numbers beside the wrong step.
#[test]
fn step_only_beside_an_action() {
    let text = largest(1, 1, 0, 1);
    let read = |text: &str| -> Verdict {
        let report = Report::parse(text.as_bytes())?;
        match report.to_bytes() {
            Ok(bytes) if bytes == text.as_bytes() => Ok(()),
            _ => Err(Refusal::Internal),
        }
    };
    let numbers = "step_mb = 4294967295 4294967295\n";
    let mut cases = Cases::default();
    for step in Step::ALL {
        let line = format!("step = {}\n", step.as_str());
        let with = change(&text, "step = fetch\n", &line);
        cases.accept(&line, read(&change(&with, numbers, "")));
        match step {
            Step::Fetch | Step::Copy => cases.accept(&line, read(&with)),
            _ => cases.refuse(&line, read(&with), Refusal::BadFormat),
        }
    }
    let plain = change(&text, numbers, "");
    for (what, from, to) in [
        ("a sixth word", "step = fetch\n", "step = wait\n"),
        ("a step without an action", "action = move-back\n", ""),
    ] {
        cases.refuse(what, read(&change(&plain, from, to)), Refusal::BadFormat);
    }
    for (what, to) in [
        ("numbers without a step", "step_mb = 1 2\n"),
        ("more done than all", "step = fetch\nstep_mb = 3 2\n"),
        ("one number", "step = fetch\nstep_mb = 2\n"),
    ] {
        cases.refuse(
            what,
            read(&change(&plain, "step = fetch\n", to)),
            Refusal::BadFormat,
        );
    }
    cases.done();

    // Nor is one written that says it.
    let mut report = Report::parse(text.as_bytes()).unwrap();
    report.apps[0].doing.as_mut().unwrap().step_mb = Some((3, 2));
    assert_eq!(report.to_bytes(), Err(Refusal::BadFormat));
}

/// C10 4.3: the words of `swn rules` reach the helper whatever they hold. The first version of this reader lost them.
#[test]
fn the_words_of_a_rule_come_through() {
    use sw_docs::hcall::Direction::Request;
    for words in [
        "lend production /srv/data",
        "lend production /srv/my photos",
        "two\nlines \u{2192} \"x\"",
    ] {
        let call = Hcall {
            rule: Some(words.to_owned()),
            ..Hcall::default()
        };
        let bytes = call.to_bytes(Verb::Rules, Request).unwrap();
        assert_eq!(Hcall::parse(&bytes, Verb::Rules, Request), Ok(call));
    }
}
