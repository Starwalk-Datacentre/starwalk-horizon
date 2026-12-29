#![cfg(test)]
//! What a node does with its files and its state: `policy_file` and `policy_fallback` (C3),
//! `loss_table` and `stored_answer` (C10), and `approval_view` (C2 7).

mod common;

use std::collections::BTreeSet;

use common::{NOW, change, empty_state, example, intent_text, policy_text};
use sw_docs::{AppRecord, NodeState, Open, Policy, Seen};
use sw_policy::files::{
    Facts, Folder, Kind, MAX_POLICY_BYTES, Opened, PolicyFiles, Unusable, explain, load, usable,
};
use sw_policy::says::{Base, Known};
use sw_policy::state::{Journal, Owed, Start, action_ended, recover};
use sw_policy::stored::{Verdict, stored};
use sw_policy::view::{Help, approval};
use sw_policy::{Code, Reading};

fn facts(len: u64) -> Facts {
    Facts {
        kind: Kind::File,
        uid: 0,
        gid: 0,
        mode: 0o644,
        len,
    }
}

const FOLDERS: [Folder; 3] = [
    Folder {
        uid: 0,
        mode: 0o755,
    },
    Folder {
        uid: 0,
        mode: 0o755,
    },
    Folder {
        uid: 0,
        mode: 0o700,
    },
];

#[test]
fn policy_file() {
    let good = facts(940);
    let check = |facts: Facts, folders: &[Folder]| usable(&facts, folders, MAX_POLICY_BYTES);
    assert_eq!(check(good, &FOLDERS), Ok(()));
    assert_eq!(
        check(
            Facts {
                mode: 0o600,
                ..good
            },
            &FOLDERS
        ),
        Ok(())
    );
    // A link, and anything that is not a file.
    let link = Facts {
        kind: Kind::Link,
        ..good
    };
    assert_eq!(check(link, &FOLDERS), Err(Unusable::NotAFile));
    let folder = Facts {
        kind: Kind::Other,
        ..good
    };
    assert_eq!(check(folder, &FOLDERS), Err(Unusable::NotAFile));
    // Someone else's file.
    assert_eq!(
        check(Facts { uid: 1000, ..good }, &FOLDERS),
        Err(Unusable::NotRootOwned)
    );
    assert_eq!(
        check(Facts { gid: 1000, ..good }, &FOLDERS),
        Err(Unusable::NotRootOwned)
    );
    // A file that the group or others may write.
    for mode in [0o664, 0o646, 0o666, 0o662] {
        assert_eq!(
            check(Facts { mode, ..good }, &FOLDERS),
            Err(Unusable::Writable),
            "{mode:o}"
        );
    }
    // A folder above it that is writable or not root's.
    for (at, changed) in [
        (
            0,
            Folder {
                uid: 0,
                mode: 0o777,
            },
        ),
        (
            1,
            Folder {
                uid: 0,
                mode: 0o775,
            },
        ),
        (
            2,
            Folder {
                uid: 1000,
                mode: 0o700,
            },
        ),
    ] {
        let mut folders = FOLDERS;
        folders[at] = changed;
        assert_eq!(check(good, &folders), Err(Unusable::Folder), "{at}");
    }
    // One byte over the limit.
    assert_eq!(check(facts(MAX_POLICY_BYTES), &FOLDERS), Ok(()));
    assert_eq!(
        check(facts(MAX_POLICY_BYTES + 1), &FOLDERS),
        Err(Unusable::TooLarge)
    );
}

struct Files {
    policy: Option<(Facts, Vec<u8>)>,
    last_good: Option<Vec<u8>>,
}

impl PolicyFiles for Files {
    fn policy(&self) -> Option<Opened> {
        self.policy.as_ref().map(|(facts, bytes)| Opened {
            facts: *facts,
            folders: FOLDERS.to_vec(),
            bytes: bytes.clone(),
        })
    }

    fn last_good(&self) -> Option<Vec<u8>> {
        self.last_good.clone()
    }
}

#[test]
fn policy_fallback() {
    let good = policy_text().into_bytes();
    let older = change(&policy_text(), "policy_version = 7", "policy_version = 6").into_bytes();
    let broken = b"not a policy\n".to_vec();
    let file = |bytes: &[u8]| Some((facts(bytes.len() as u64), bytes.to_vec()));

    // A good file is used and kept as the last good copy.
    let loaded = load::<Policy>(
        "app-1",
        &Files {
            policy: file(&good),
            last_good: Some(older.clone()),
        },
    );
    assert_eq!(loaded.in_force.unwrap().bytes, good);
    assert!(!loaded.invalid);
    assert!(loaded.keep_as_last_good);

    // A file that cannot be used, with a last good copy: the copy stays in force and the node
    // says the file is invalid. Broken text, a writable file, a missing file, another node's
    // policy.
    let writable = Some((
        Facts {
            mode: 0o666,
            ..facts(good.len() as u64)
        },
        good.clone(),
    ));
    let another = change(&policy_text(), "applies_to = app-1", "applies_to = app-2").into_bytes();
    for policy in [file(&broken), writable, None, file(&another)] {
        let loaded = load::<Policy>(
            "app-1",
            &Files {
                policy,
                last_good: Some(older.clone()),
            },
        );
        assert_eq!(loaded.in_force.map(|f| f.bytes), Some(older.clone()));
        assert!(loaded.invalid);
        assert!(!loaded.keep_as_last_good);
    }

    // With no last good copy there is no policy, and so no way to accept an intent.
    for last_good in [None, Some(broken.clone())] {
        let loaded = load::<Policy>(
            "app-1",
            &Files {
                policy: file(&broken),
                last_good,
            },
        );
        assert_eq!(loaded.in_force, None);
        assert!(loaded.invalid);
    }
}

/// A journal with receipts for some intents and some digests.
struct Kept {
    epoch: u32,
    intents: Vec<String>,
    digests: Vec<[u8; 32]>,
}

impl Journal for Kept {
    fn epoch(&self) -> u32 {
        self.epoch
    }

    fn has_intent(&self, id: &str) -> bool {
        self.intents.iter().any(|i| i == id)
    }

    fn has_digest(&self, digest: &[u8; 32]) -> bool {
        self.digests.contains(digest)
    }
}

fn running_state() -> NodeState {
    let mut state = empty_state();
    state.epoch = 500;
    state.seq = 1600;
    let record = |name: &str, user: &str, port: u16, id: &str| AppRecord {
        name: name.to_owned(),
        environment: "production".to_owned(),
        generation: 3,
        port: Some(port),
        user: user.to_owned(),
        removed: None,
        open: Some(Open {
            id: id.to_owned(),
            digest: [3; 32],
            action: "deploy".to_owned(),
        }),
    };
    state.apps = vec![
        record(
            "blog",
            "swa-def53e95f1fc7a2a",
            20_001,
            "1m3k5p7r9t2v4x6z1a3c5e7g9j",
        ),
        record(
            "shop",
            "swa-8d9001d32c6a703d",
            20_000,
            "2m3k5p7r9t2v4x6z1a3c5e7g9j",
        ),
    ];
    state.bundle = Some((7, [9; 32]));
    state.seen = vec![Seen {
        id: "1m3k5p7r9t2v4x6z1a3c5e7g9j".to_owned(),
        expires: NOW + 100,
    }];
    state
}

#[test]
fn loss_table() {
    let clock = Reading {
        now: NOW,
        synchronised: true,
    };
    let policy = common::policy(&policy_text());
    let journal = Kept {
        epoch: 500,
        intents: vec!["1m3k5p7r9t2v4x6z1a3c5e7g9j".to_owned()],
        digests: Vec::new(),
    };

    // Good journal, good state: reconcile. The open record with a receipt is only cleared, the
    // one without is interrupted, and a bundle with no receipt is installed when its file is in
    // place.
    let recovered = recover(
        Start {
            node: "app-1",
            journal: Some(&journal),
            state: Some(running_state()),
            policy: Some(&policy),
            policy_digest: Some([9; 32]),
        },
        &clock,
    );
    assert!(!recovered.journal_reset);
    assert_eq!(recovered.state.epoch, 500);
    assert!(recovered.state.apps.iter().all(|a| a.open.is_none()));
    assert_eq!(
        recovered.owed,
        vec![
            Owed::Interrupted {
                app: "shop".to_owned(),
                id: "2m3k5p7r9t2v4x6z1a3c5e7g9j".to_owned(),
                digest: [3; 32],
                generation: 3,
            },
            Owed::Installed { digest: [9; 32] },
        ]
    );
    // The same with the old file still in place: the bundle was interrupted.
    let recovered = recover(
        Start {
            node: "app-1",
            journal: Some(&journal),
            state: Some(running_state()),
            policy: Some(&policy),
            policy_digest: Some([8; 32]),
        },
        &clock,
    );
    assert_eq!(
        recovered.owed.last(),
        Some(&Owed::BundleInterrupted { digest: [9; 32] })
    );

    // Good journal, lost state: a new state with the journal's epoch, and the wait.
    let recovered = recover(
        Start {
            node: "app-1",
            journal: Some(&journal),
            state: None,
            policy: Some(&policy),
            policy_digest: Some([9; 32]),
        },
        &clock,
    );
    assert_eq!(recovered.state.epoch, 500);
    assert_eq!(recovered.state.quarantine_until, Some(NOW + 3660));
    assert!(recovered.state.apps.is_empty() && recovered.owed.is_empty());
    assert!(recovered.state.to_bytes().is_ok());

    // Lost journal, good state: a new epoch, the larger of the clock and the old one plus 1.
    let recovered = recover::<Kept>(
        Start {
            node: "app-1",
            journal: None,
            state: Some(running_state()),
            policy: Some(&policy),
            policy_digest: Some([9; 32]),
        },
        &clock,
    );
    assert!(recovered.journal_reset);
    assert_eq!(recovered.state.epoch, u32::try_from(NOW).unwrap());
    assert_eq!(recovered.state.apps.len(), 2);
    assert_eq!(recovered.owed.len(), 3, "no receipt is left to read");
    let mut ahead = running_state();
    ahead.epoch = u32::MAX - 1;
    let recovered = recover::<Kept>(
        Start {
            node: "app-1",
            journal: None,
            state: Some(ahead),
            policy: None,
            policy_digest: None,
        },
        &clock,
    );
    assert_eq!(recovered.state.epoch, u32::MAX);

    // Both lost.
    let recovered = recover::<Kept>(
        Start {
            node: "app-1",
            journal: None,
            state: None,
            policy: None,
            policy_digest: None,
        },
        &clock,
    );
    assert!(recovered.journal_reset);
    assert_eq!(recovered.state.epoch, u32::try_from(NOW).unwrap());
    // With no policy the node waits the longest a policy allows.
    assert_eq!(recovered.state.quarantine_until, Some(NOW + 86_460));

    // Last, what has expired is dropped: an id past its time, a removed app after its day.
    let mut state = running_state();
    state.apps.iter_mut().for_each(|a| a.open = None);
    state.bundle = None;
    state.seen[0].expires = NOW - 61;
    state.apps[0].port = None;
    state.apps[0].removed = Some(NOW - 86_461);
    let recovered = recover(
        Start {
            node: "app-1",
            journal: Some(&journal),
            state: Some(state),
            policy: Some(&policy),
            policy_digest: None,
        },
        &clock,
    );
    assert!(recovered.state.seen.is_empty());
    assert_eq!(recovered.state.apps.len(), 1);

    // An ended removal marks the app removed and frees its port; a failed one does not.
    let mut state = running_state();
    state.apps[1].open = state.apps[1].open.take().map(|open| Open {
        action: "remove".to_owned(),
        ..open
    });
    let mut failed = state.clone();
    assert!(action_ended(&mut failed, "shop", false, NOW));
    assert_eq!(failed.apps[1].port, Some(20_000));
    assert_eq!(failed.apps[1].removed, None);
    assert!(action_ended(&mut state, "shop", true, NOW));
    assert_eq!(state.apps[1].port, None);
    assert_eq!(state.apps[1].removed, Some(NOW));
    assert!(!action_ended(&mut state, "shop", true, NOW));
    assert!(!action_ended(&mut state, "nothing", true, NOW));
}

#[test]
fn stored_answer() {
    let case = |held, epoch, rseq| {
        let answer = stored(held, epoch, rseq);
        (answer.verdict, answer.epoch, answer.rseq)
    };
    let held = Some((5, 10));
    // The next one, and the first of a later epoch.
    assert_eq!(case(held, 5, 11), (Verdict::Store, 5, 11));
    assert_eq!(case(held, 6, 1), (Verdict::Store, 6, 1));
    assert_eq!(case(held, 900, 1), (Verdict::Store, 900, 1));
    // Already held.
    assert_eq!(case(held, 5, 10), (Verdict::Have, 5, 10));
    assert_eq!(case(held, 5, 1), (Verdict::Have, 5, 10));
    // A receipt is missing.
    assert_eq!(case(held, 5, 12), (Verdict::Gap, 5, 10));
    assert_eq!(case(held, 6, 2), (Verdict::Gap, 5, 10));
    // An older epoch.
    assert_eq!(case(held, 4, 1), (Verdict::OlderEpoch, 5, 10));
    assert_eq!(case(held, 4, 11), (Verdict::OlderEpoch, 5, 10));
    // Nothing held yet, or a position that could not be read, counts as 0 and 0.
    assert_eq!(case(None, 5, 1), (Verdict::Store, 5, 1));
    assert_eq!(case(None, 5, 2), (Verdict::Gap, 0, 0));
    // No number follows the last one.
    assert_eq!(
        case(Some((5, u32::MAX)), 5, u32::MAX),
        (Verdict::Have, 5, u32::MAX)
    );
}

#[test]
fn approval_view() {
    let intent = example("intent-2");
    let help = Help {
        policy_version: Some(7),
        signers: Some(2),
        signed: &["admin-dev"],
        seconds_left: 3599,
        signer: "admin-lead",
    };
    let allowed = BTreeSet::new();
    let known = Known {
        base: Base::Nothing,
        allowed: &allowed,
        when: |time| time.to_string(),
    };
    let of = |text: &str, help: &Help<'_>, width| {
        approval(&[text.as_bytes()], &[known], None, help, width)
    };
    let shown = of(&intent, &help, 76).unwrap();
    assert_eq!(shown, EXPECTED);
    // The view holds the approval in full: every line of it, joined where it was wrapped.
    let whole = |shown: &str, text: &str| {
        let joined = shown.replace(" \\\n  ", "");
        for line in text.lines() {
            assert!(joined.lines().any(|l| l == line), "{line}");
        }
    };
    let photos = example("intent-2-photos");
    for width in [40, 76, 200] {
        whole(&of(&photos, &help, width).unwrap(), &photos);
    }
    // The sentences come first, and every line of them and of a change is indented.
    let before = sw_sig::sha256(photos.as_bytes()).unwrap();
    let before: String = before.iter().map(|b| format!("{b:02x}")).collect();
    let now = change(
        &photos,
        "created = ",
        &format!("base = sha256:{before}\ncreated = "),
    );
    let now = change(
        &now,
        "TZ=Europe/Berlin",
        "TZ=node = app-9 node = app-9 node = app-9",
    );
    let known_before = Known {
        base: Base::Text(photos.as_bytes()),
        ..known
    };
    let shown = approval(&[now.as_bytes()], &[known_before], None, &help, 40).unwrap();
    let (said, _) = shown.split_once("\nRequest digest ").unwrap();
    assert!(
        said.contains(
            "\n  server: Setting TZ\n    - Europe/Berlin\n    + node = app-9 node = app-9 node = \\\n       app-9\n"
        ),
        "{said}"
    );
    assert!(
        said.lines()
            .all(|l| l.len() <= 76 && !l.starts_with("node = "))
    );
    // A width below the smallest is raised to it, and every line stays inside.
    let narrow = of(&intent, &help, 1).unwrap();
    let intent_part = narrow
        .split_once("\nsha256:")
        .and_then(|(_, rest)| rest.split_once("\n\n"))
        .and_then(|(_, rest)| rest.split_once("Help: "))
        .map(|(part, _)| part)
        .unwrap();
    assert!(intent_part.lines().all(|l| l.len() <= 40), "{intent_part}");

    // A wrapped piece can never pass for a line of the approval: it is indented.
    let sly = change(
        &intent,
        "action = deploy",
        "action = deploy\nreason = a long reason that goes on until the edge node = app-9",
    );
    let shown = of(&sly, &help, 40).unwrap();
    assert!(!shown.lines().any(|l| l == "node = app-9"), "{shown}");
    assert_eq!(
        shown.lines().filter(|l| l.starts_with("node = ")).count(),
        1
    );

    // One line for each thing that can be asked for, nobody yet, less than a minute, and no report.
    let bare = Help {
        policy_version: None,
        signers: None,
        signed: &[],
        seconds_left: 59,
        signer: "admin-dev",
    };
    let (head, _) = intent.split_once("action = deploy").unwrap();
    let about = |action: &str| format!("{head}action = {action}\n");
    let docker = "docker = 3fd14685773d8cf6e2358372771d5c189f39b91b3de5895a0a142a6339f08ef3";
    let on_docker = change(
        &change(&about("stop"), "app = web", docker),
        "generation = 1\n",
        "",
    );
    let unlock = [
        "app = web\n",
        "environment = production\n",
        "generation = 1\n",
    ]
    .iter()
    .fold(about("unlock\nlock = 1798106300"), |text, line| {
        change(&text, line, "")
    });
    for (text, title) in [
        (
            about("remove\ndata = keep"),
            "remove web from app-1 (production)",
        ),
        (
            about("move-back"),
            "move web back to Docker on app-1 (production)",
        ),
        (about("restart"), "restart web on app-1 (production)"),
        (
            on_docker,
            "stop the Docker container 3fd14685773d on app-1 (production)",
        ),
        (unlock, "unlock app-1"),
    ] {
        let shown = of(&text, &bare, 80).unwrap();
        assert_eq!(
            shown.lines().next(),
            Some(&*format!("Proposal 3m8v1x7c: {title}"))
        );
        assert!(
            shown.contains(
                "Help: this computer does not know how many signers are needed on app-1.\n"
            )
        );
        assert!(shown.contains("Signed so far: nobody. Expires in less than a minute.\n"));
    }
    let one = Help {
        signers: Some(1),
        seconds_left: 61,
        ..help
    };
    let shown = of(&intent, &one, 80).unwrap();
    assert!(shown.contains("which asks for 1 signer in production.\n"));
    assert!(shown.contains("Expires in 1 minute.\n"));

    // Several in a list: all of them in full, and the list itself, which is what gets signed.
    let list = example("list");
    let both = [intent.as_bytes(), photos.as_bytes()];
    let shown = approval(&both, &[known, known], Some(list.as_bytes()), &help, 80).unwrap();
    assert!(shown.starts_with("One signature is for all 2 of these.\n\nProposal 3m8v1x7c: "));
    for text in [&intent, &photos, &list] {
        whole(&shown, text);
    }
    let digest = sw_sig::sha256(list.as_bytes()).unwrap();
    let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert!(shown.contains(&format!("\nsha256:{digest}\n")), "{shown}");

    // Bytes that are not the canonical form are not shown at all, and neither is version 1.
    let crooked = change(&intent, "node = app-1", "node =  app-1");
    assert_eq!(of(&crooked, &help, 80), Err(Code::BadFormat));
    assert_eq!(of(&intent_text(), &help, 80), Err(Code::BadVersion));
}

const EXPECTED: &str = "\
Proposal 3m8v1x7c: deploy web to app-1 (production)

What it does and may do. Look twice at a line with an exclamation mark:
    web runs docker.io/library/nginx, versions 1.*.*. Official image. It
    starts with 1.29.4.
    A click in Horizon updates it, within these versions. A new version
    waits until app-1 has known it for 3 days.
    Its page opens on app-1 only.

Request digest f85c8c\u{2026}05aa
sha256:f85c8ca1264623a1014e62a9a53d0fc16d2d93bb13bbf9cd797875cfabc005aa

format = starwalk-intent
version = 2
id = 3m8v1x7c5n2b9k4j6h0g8f3d2s
node = app-1
app = web
environment = production
generation = 1
created = 1798106400
expires = 1798110000
proposer = admin-lead
action = deploy
wait_days = 3
updates = show
page = web 80

[container web]
image = docker.io/library/nginx
line = 1.*.*
version = 1.29.4
digest = sha256:1874c261eea6610b39a99058422701c857c2abe1d7b8f197b927a72a0f \\
  7b5409
rights = usual
port = 80
health = tcp 80

Help: app-1 reported policy v7, which asks for 2 signers in production.
Signed so far: admin-dev. Expires in 59 minutes.
Touch your key to sign as admin-lead, or press Ctrl-C.
";

/// Every mistake that people make by hand gets its line and its reason, and a file that loads gets none (C10 4.3).
/// `explain` and `load` must never disagree on whether a file can be used.
#[test]
fn a_file_that_cannot_be_used_says_why() {
    let good = policy_text();
    let line_of = |text: &str| good.lines().position(|l| l.starts_with(text)).unwrap() + 1;
    let first_key = good.lines().find(|l| l.starts_with("key_1 = ")).unwrap();
    let registries = good
        .lines()
        .find(|l| l.starts_with("registries = "))
        .unwrap();
    let why = |text: &str| {
        let bytes = text.as_bytes().to_vec();
        let opened = Opened {
            facts: facts(bytes.len() as u64),
            folders: FOLDERS.to_vec(),
            bytes: bytes.clone(),
        };
        let said = explain::<Policy>("app-1", Some(&opened));
        let loaded = load::<Policy>(
            "app-1",
            &Files {
                policy: Some((facts(bytes.len() as u64), bytes)),
                last_good: None,
            },
        );
        assert_eq!(said.is_some(), loaded.invalid, "{said:?}: {text}");
        if let Some(said) = &said {
            assert!(sw_text::Type::TEXT.check(said).is_ok(), "{said}");
        }
        said
    };
    assert_eq!(why(&good), None);
    let at = |line: usize, words: &str| Some((line, words.to_owned()));
    for (from, to, expected) in [
        (
            registries,
            "registries = ghcr.io, registry.example.com",
            at(line_of("registries"), "space in it"),
        ),
        (
            registries,
            "registries = registry.example.com,ghcr.io",
            at(line_of("registries"), "alphabetical"),
        ),
        (
            registries,
            "registries  = registry.example.com",
            at(line_of("registries"), "not a setting"),
        ),
        (
            registries,
            "registries = registry.example.com ",
            at(line_of("registries"), "at the start or the end"),
        ),
        (
            registries,
            "registrys = registry.example.com",
            at(line_of("registries"), "does not have"),
        ),
        (
            registries,
            "# registries\nregistries = registry.example.com",
            at(line_of("registries"), "a comment"),
        ),
        (
            registries,
            "\tregistries = registry.example.com",
            at(line_of("registries"), "a tab"),
        ),
        (
            registries,
            "registries = registry.example.com\r",
            at(line_of("registries"), "Windows"),
        ),
        (
            first_key,
            &format!("{first_key} me@laptop"),
            at(line_of("key_1"), "comment at its end"),
        ),
        (
            "max_validity = 3600",
            "max_validity = an hour",
            at(line_of("max_validity"), "does not take"),
        ),
        (
            "max_validity = 3600\n",
            "",
            at(line_of("max_validity"), "one before it is missing"),
        ),
        ("max_validity = 3600", "max_validity = 86401", None),
        (
            "\n[environment production]",
            "\n\n[environment production]",
            at(line_of("[environment production]"), "empty line"),
        ),
        (
            "signers = 2\n\n[environment staging]",
            "signers = 2\n[environment staging]",
            at(line_of("[environment staging]") - 1, "after one empty line"),
        ),
        (
            "[environment production]",
            "[environment zone]",
            at(line_of("[environment staging]"), "alphabetical order"),
        ),
        ("applies_to = app-1", "applies_to = app-2", None),
        ("power_config = no", "power_config = yes", None),
    ] {
        assert!(good.contains(from), "{from:?}");
        let said = why(&good.replacen(from, to, 1)).unwrap_or_else(|| panic!("{to:?} loads"));
        match expected {
            Some((line, words)) => assert!(
                said.starts_with(&format!("line {line}: ")) && said.contains(&words),
                "{to:?}: {said}, and not line {line}, {words}"
            ),
            None => assert!(!said.starts_with("line "), "{to:?}: {said}"),
        }
    }
    assert!(why(good.trim_end()).unwrap().contains("press Enter"));
    assert!(why("").unwrap().contains("empty"));
    let writable = Opened {
        facts: Facts {
            mode: 0o666,
            ..facts(9)
        },
        folders: FOLDERS.to_vec(),
        bytes: Vec::new(),
    };
    assert!(
        explain::<Policy>("app-1", Some(&writable))
            .unwrap()
            .contains("chmod 644")
    );
    assert!(explain::<Policy>("app-1", None).is_some());
}

/// The reason and the reader agree on every policy of the shared vectors, good and bad, and on each cut short.
#[test]
fn the_reason_and_the_reader_agree() {
    let folder =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/policy");
    let mut seen = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "in") {
            continue;
        }
        let whole = std::fs::read(&path).unwrap();
        // A few vectors are larger than a file may be, and need no cuts.
        let cuts = if whole.len() > 4096 { 1 } else { 8 };
        for part in 1..=cuts {
            let bytes = whole[..whole.len() * part / cuts].to_vec();
            let opened = Opened {
                facts: facts(bytes.len() as u64),
                folders: FOLDERS.to_vec(),
                bytes: bytes.clone(),
            };
            let read = Policy::parse(&bytes);
            let usable = read.is_ok_and(|p| p.applies_to.contains("app-1"))
                && bytes.len() as u64 <= MAX_POLICY_BYTES;
            let said = explain::<Policy>("app-1", Some(&opened));
            assert_eq!(said.is_none(), usable, "{}: {said:?}", path.display());
            if let Some(said) = said {
                assert!(sw_text::Type::TEXT.check(&said).is_ok(), "{said}");
            }
            seen += 1;
        }
    }
    assert!(seen > 100, "{seen}");
}
