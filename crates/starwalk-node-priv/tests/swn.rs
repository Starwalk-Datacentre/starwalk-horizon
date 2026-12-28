//! `swn`, root's command on a server (contract C10 4.6), against a helper that runs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::{World, policy};
use starwalk_node_priv::client::ROOT_SOCKET;
use starwalk_node_priv::swn::{self, Server, USAGE};
use sw_docs::hcall::Direction;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Policy, Set};
use sw_docs::v2::receipt::Kind;
use sw_docs::v2::{Action, Step};

/// Runs one command, with `yes` or `no` as the answer to a question. Gives what it printed, and what it asked.
fn swn(world: &World, words: &str, yes: bool) -> (Result<String, String>, Vec<String>) {
    let words: Vec<&str> = words.split(' ').collect();
    let server = Server {
        policy: &world.layout.etc_dir.join("policy"),
        socket: &world.layout.run_dir.join(ROOT_SOCKET),
    };
    let (mut out, mut asked) = (Vec::new(), Vec::new());
    let mut confirm = |question: &str| {
        asked.push(question.to_owned());
        Ok(yes)
    };
    let done = swn::run(&words, &server, &mut confirm, &mut out);
    (done.map(|()| String::from_utf8(out).unwrap()), asked)
}

fn works(world: &World, words: &str) -> String {
    let (done, asked) = swn(world, words, false);
    assert!(asked.is_empty(), "{words}: {asked:?}");
    done.expect(words)
}

fn fails(world: &World, words: &str) -> String {
    swn(world, words, true).0.expect_err(words)
}

fn file(world: &World) -> Policy {
    Policy::parse(&fs::read(world.layout.etc_dir.join("policy")).unwrap()).unwrap()
}

/// The words after `swn rules`, straight to the helper, as if the command had not looked at them.
fn straight(world: &World, rule: &str) -> Result<Vec<Vec<u8>>, String> {
    let call = Hcall {
        rule: Some(rule.to_owned()),
        ..Hcall::default()
    };
    world.root(Verb::Rules, &call, Vec::new())
}

/// Each change is one version more in a file that root alone may write, one receipt of the kind `local`, and in force
/// at once.
#[test]
fn a_change_of_the_rules() {
    let world = World::enrolled();
    let before = world.report();
    let text = works(&world, "rules set production careful");
    assert_eq!(
        text,
        "production has the set Careful now.\nRules version 3.\n"
    );
    let rules = file(&world);
    assert_eq!(rules.environments[0].set(), Some(Set::Careful));
    let mut same = policy();
    same.policy_version = 3;
    same.environments.clone_from(&rules.environments);
    assert_eq!(rules, same, "only the environment changed");
    let meta = fs::metadata(world.layout.etc_dir.join("policy")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o644);

    let after = world.report();
    assert_eq!(after.rseq, before.rseq + 1);
    assert_eq!(after.environments, rules.environments);
    assert_eq!(after.policy_source, "local");
    let receipt = world.newest();
    assert_eq!(
        (receipt.kind, receipt.result.as_str(), receipt.code.as_str()),
        (Kind::Local, "changed", "policy_changed")
    );
    assert_eq!(
        (receipt.policy_version, receipt.digest),
        (3, after.policy_digest)
    );

    // The same again changes nothing, and writes no receipt.
    assert_eq!(
        fails(&world, "rules set production careful"),
        "It is so already. Nothing was changed."
    );
    assert_eq!(world.report().rseq, after.rseq);
}

/// A click that root takes away is refused from then on, and one that root allows works.
#[test]
fn the_rules_hold_for_the_next_click() {
    let mut world = World::updated();
    let app = common::APPS[0];
    works(&world, "rules deny production restart");
    assert_eq!(
        world.press(Action::Restart, app).unwrap_err(),
        "click_denied"
    );
    works(&world, "rules allow production restart");
    world.press(Action::Restart, app).unwrap();
    world.ends(app);
    assert_eq!(world.newest().result, "applied");
}

/// A server from 0.1.0 takes no click until root says so, with one command (C3 3.5).
#[test]
fn a_server_from_before_gets_the_daily_clicks() {
    let mut world = World::of_0_1_0();
    world.start();
    assert!(world.report().environments[0].clicks.is_empty());
    works(&world, "rules set production normal");
    let rules = file(&world);
    assert_eq!(rules.environments[0].set(), Some(Set::Normal));
    let old = common::old_policy();
    assert_eq!(rules.registries, old.registries);
    assert_eq!(rules.signers, old.signers);
    assert_eq!(rules.memory_mb_per_app, Some(old.memory_mb_per_app));
    // It is in force after a start too.
    world.restart();
    assert_eq!(world.report().environments, rules.environments);
}

/// The helper decides by itself, whatever the command said before (C10 4.2).
#[test]
fn the_helper_checks_the_words_too() {
    let world = World::enrolled();
    let before = fs::read(world.layout.etc_dir.join("policy")).unwrap();
    for (rule, code) in [
        ("set production everything", "bad_format"),
        ("set shop normal", "bad_format"),
        ("set production strict", "not_enough_signers"),
        ("allow production server-docker", "bad_format"),
        ("lend production /etc", "bad_format"),
        ("server-docker off", "nothing_to_do"),
        ("docker none", "nothing_to_do"),
    ] {
        assert_eq!(straight(&world, rule).unwrap_err(), code, "{rule}");
    }
    assert_eq!(
        fs::read(world.layout.etc_dir.join("policy")).unwrap(),
        before
    );
}

/// What root wrote by hand is taken first, and a file that is broken is never written over.
#[test]
fn an_edit_by_hand_is_kept() {
    let world = World::enrolled();
    let path = world.layout.etc_dir.join("policy");
    let mut edited = policy();
    edited.policy_version = 9;
    edited.log_mb = Some(77);
    world.write_policy(&edited);
    works(&world, "rules registry quay.io");
    let rules = file(&world);
    assert_eq!((rules.policy_version, rules.log_mb), (10, Some(77)));
    assert!(rules.registries.iter().any(|r| r == "quay.io"));
    // One receipt for the edit, one for the command.
    let last: Vec<_> = world.journal().into_iter().rev().take(2).collect();
    let versions = last
        .iter()
        .map(|r| sw_docs::v2::receipt::Receipt::parse(r).unwrap());
    let versions: Vec<_> = versions.map(|r| r.policy_version).collect();
    assert_eq!(versions, [10, 9]);

    let broken = String::from_utf8(fs::read(&path).unwrap()).unwrap() + "# my note\n";
    fs::write(&path, &broken).unwrap();
    assert!(fails(&world, "rules log 20").contains("cannot be used"));
    assert!(fails(&world, "rules show").contains("cannot be used"));
    assert_eq!(straight(&world, "log 20").unwrap_err(), "bad_format");
    assert_eq!(fs::read_to_string(&path).unwrap(), broken);
}

/// The two switches that give away the server ask, and only a yes counts. Going off asks nothing, and takes the access
/// out of the environments.
#[test]
fn root_is_asked_before_the_server_is_given_away() {
    let world = World::enrolled();
    let first = fails(&world, "rules allow production server-docker");
    assert!(first.contains("sudo swn rules server-docker on"), "{first}");
    for word in ["server-docker", "server-network"] {
        let (no, asked) = swn(&world, &format!("rules {word} on"), false);
        assert_eq!(no, Err("Nothing was changed.".to_owned()));
        assert_eq!(asked.len(), 1);
        let (yes, _) = swn(&world, &format!("rules {word} on"), true);
        assert!(yes.unwrap().contains("No environment has it yet"));
        works(&world, &format!("rules allow production {word}"));
        assert_eq!(file(&world).environments[0].accesses.len(), 1);
        works(&world, &format!("rules {word} off"));
        assert!(file(&world).environments[0].accesses.is_empty());
    }
}

/// A lent folder is the real one (C3 6.1): it exists, and no link leads to it.
#[test]
fn a_lent_folder_is_a_real_one() {
    let world = World::enrolled();
    let base = fs::canonicalize(&world.base).unwrap();
    let (films, link) = (base.join("films"), base.join("link"));
    let words = |path: &std::path::Path| format!("rules lend production {}", path.display());
    let missing = fails(&world, &words(&films));
    fs::create_dir(&films).unwrap();
    std::os::unix::fs::symlink(&films, &link).unwrap();
    let linked = fails(&world, &words(&link));
    if sw_docs::v2::policy::never_lent_folder(&films.display().to_string()) {
        // Where the tests run in a folder that is never lent, that comes first.
        assert!(missing.contains("never lent") && linked.contains("never lent"));
        return;
    }
    assert!(missing.contains("There is no folder"), "{missing}");
    assert!(linked.contains("Lend that one"), "{linked}");
    works(&world, &words(&films));
    assert_eq!(
        file(&world).environments[0].lend,
        [films.display().to_string()]
    );
}

#[test]
fn the_rules_in_words() {
    let world = World::enrolled();
    let shown = works(&world, "rules show");
    for line in [
        "Rules version 2, for app-1",
        "production: rules of its own",
        "  A new app or change   1 person signs",
        "  With a click          restart, start, stop",
        "  Access                none",
        "  admin-lead            deploy, remove for every app, 1 key",
        "  Images from           registry.example.com",
        "  Memory of one app     512 MB",
        "  Log of a container    10 MB",
        "  Server's Docker       off",
    ] {
        assert!(shown.lines().any(|l| l == line), "{line}\n{shown}");
    }
    works(&world, "rules set production careful");
    assert!(works(&world, "rules show").contains("production: Careful"));
}

/// Start, stop and restart without Horizon, also on a locked server.
#[test]
fn apps_by_hand() {
    let world = World::updated();
    let app = common::APPS[0];
    assert!(works(&world, "lock").contains("takes no click"));
    assert_eq!(fails(&world, "lock"), "This server is locked already.");
    assert!(works(&world, &format!("stop {app}")).contains("is stopped"));
    assert_eq!(
        fails(&world, &format!("stop {app}")),
        format!("{app} is stopped already.")
    );
    assert!(fails(&world, &format!("restart {app}")).contains("swn start"));
    let list = works(&world, "apps");
    let line = |list: &str| {
        list.lines()
            .find(|l| l.starts_with(app))
            .unwrap()
            .to_owned()
    };
    assert!(line(&list).contains("stopped"), "{list}");
    assert_eq!(
        works(&world, &format!("start {app}")),
        format!("{app} runs.\n")
    );
    works(&world, &format!("restart {app}"));
    let list = works(&world, "apps");
    assert!(line(&list).contains("running"), "{list}");
    assert!(line(&list).contains("production"), "{list}");
    works(&world, "unlock");
    assert_eq!(fails(&world, "unlock"), "This server is not locked.");
    assert!(fails(&world, "stop nothing").contains("no app nothing"));
    assert!(fails(&world, "stop Not/A/Name").contains("not the name"));
}

/// The compose file says what runs, by its content, with the limits that hold.
#[test]
fn a_plain_compose_file() {
    let world = World::updated();
    let app = common::APPS[0];
    let text = works(&world, &format!("export {app}"));
    let state = world.app(app);
    let runs = &state.runs[0];
    let digest = sw_text::Value::Digest(runs.digest);
    for line in [
        "services:".to_owned(),
        format!("  \"{}\":", runs.container),
        format!("    image: \"{}@{digest}\"", runs.source),
        "    cap_drop: [ALL]".to_owned(),
        "    mem_limit: 256m".to_owned(),
        "    cpus: 0.500".to_owned(),
        format!("      - \"127.0.0.1:{}:8080\"", state.ports[0].host),
    ] {
        assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    }
    assert!(fails(&world, "export nothing").contains("no app nothing"));
}

#[test]
fn an_empty_server_and_a_damaged_app() {
    let mut world = World::enrolled();
    assert!(works(&world, "apps").contains("No app of StarWalk"));
    drop(world);
    world = World::updated();
    let app = common::APPS[1];
    fs::write(world.layout.state_dir.join("apps").join(app), "damaged").unwrap();
    let list = works(&world, "apps");
    let line = list.lines().find(|l| l.starts_with(app)).unwrap();
    assert!(line.contains("damaged"), "{list}");
}

/// While an action runs, the list says so, and not how the app was before.
#[test]
fn the_list_says_what_is_being_done() {
    let mut world = World::updated();
    let app = common::APPS[0];
    for (verb, word) in [(Action::Stop, "stopping"), (Action::Start, "starting")] {
        world.ground.shut(Step::Start);
        world.press(verb, app).unwrap();
        world.waits_at_the_gate();
        let list = works(&world, "apps");
        let line = list.lines().find(|l| l.starts_with(app)).unwrap();
        assert!(line.contains(word), "{list}");
        world.ground.open();
        world.ends(app);
    }
}

/// A first deploy that failed leaves an app without a container (C10 6), here in the file that the update from
/// 0.1.0 wrote on a real server.
#[test]
fn an_app_that_never_ran() {
    let mut world = World::updated();
    let app = common::APPS[1];
    let mut state = world.app(app);
    state.ports.clear();
    state.runs.clear();
    world.stop();
    let file = world.layout.state_dir.join("apps").join(app);
    fs::write(file, state.to_bytes().unwrap()).unwrap();
    world.ground.forget(app);
    world.start();
    let list = works(&world, "apps");
    let line = list.lines().find(|l| l.starts_with(app)).unwrap();
    assert!(line.contains("never ran"), "{list}");
    // Nothing is there that could start or stop, so nothing is tried and there is no receipt.
    for verb in ["start", "stop", "restart"] {
        let said = fails(&world, &format!("{verb} {app}"));
        assert!(said.contains("or it never ran"), "{verb}: {said}");
    }
    // The report has it with its generation, so that somebody can add it again (C2 6).
    let reported = world.reported(app);
    assert_eq!(reported.generation, state.generation);
    assert_eq!((reported.approval, reported.fits), (None, true));
    assert!(reported.containers.is_empty() && reported.ports.is_empty());
}

#[test]
fn words_that_it_does_not_have() {
    let world = World::enrolled();
    for words in [
        "",
        "help",
        "start",
        "delete blog",
        "rules",
        "rules set production",
        "apps now",
    ] {
        assert_eq!(fails(&world, words), USAGE, "{words:?}");
    }
    // The helper answers root's door only with the words of the contract.
    let call = Hcall::default().to_bytes(Verb::Rules, Direction::Request);
    assert!(call.is_err());
}

/// The program answers to its short name, which is a link to it (C9 9.1), and to its own name as before.
#[test]
fn one_program_with_two_names() {
    let world = World::empty();
    let program = env!("CARGO_BIN_EXE_starwalk-node-priv");
    let short = world.base.join("swn");
    std::os::unix::fs::symlink(program, &short).unwrap();
    let run = |name: &std::path::Path| {
        let out = std::process::Command::new(name).output().unwrap();
        (out.status.code(), String::from_utf8(out.stderr).unwrap())
    };
    assert_eq!(run(&short), (Some(64), format!("{USAGE}\n")));
    let (code, said) = run(std::path::Path::new(program));
    assert_eq!(code, Some(64));
    assert!(said.starts_with("usage: starwalk-node-priv"), "{said}");
}

/// Whom the socket does not let in is told to use sudo. The rules may be read by everyone.
#[test]
fn without_root() {
    let world = World::enrolled();
    if sw_files::Owner::current().uid == 0 {
        return;
    }
    let socket = world.layout.run_dir.join(ROOT_SOCKET);
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o000)).unwrap();
    for words in ["apps", "lock", "stop blog", "rules set production careful"] {
        assert!(fails(&world, words).contains("with sudo"), "{words}");
    }
    works(&world, "rules show");
}
