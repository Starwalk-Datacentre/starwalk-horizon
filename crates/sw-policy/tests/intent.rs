#![cfg(test)]
//! The tests of C2 that a node's decision needs: `intent_order`, `quorum` and `replay`, and the
//! lock rule of C10 5.

mod common;

use common::{
    Case, DEV, DEV_SECOND, LEAD, NOW, OPS, Outcome, STRANGER, change, hardware_line, key,
};
use common::{intent_text, signed, signed_with};
use sw_docs::{AppRecord, Open, Seen};
use sw_policy::Code;
use sw_policy::intent::Decision;
use sw_policy::state::{Journal, Start, recover};
use sw_sig::Namespace;

/// The id of the example intent.
const ID: &str = "7k2f9qxm4a8b6c3d5e1g0h2j4n";

fn refused(code: Code) -> Outcome {
    Outcome::Refused(code)
}

fn app(name: &str, generation: u32, environment: &str) -> AppRecord {
    AppRecord {
        name: name.to_owned(),
        environment: environment.to_owned(),
        generation,
        port: Some(20_000),
        user: format!("swa-{:016x}", name.len()),
        removed: None,
        open: None,
    }
}

fn open(id: u32) -> Open {
    Open {
        id: format!("{id:026}"),
        digest: [7; 32],
        action: "deploy".to_owned(),
    }
}

/// An app record named `a<n>` with its own port and user.
fn filler(n: usize) -> AppRecord {
    AppRecord {
        name: format!("a{n:03}"),
        environment: "production".to_owned(),
        generation: 1,
        port: Some(u16::try_from(20_100 + n).unwrap()),
        user: format!("swa-{n:016x}"),
        removed: None,
        open: None,
    }
}

fn software_signature(seed: u8, intent: &str) -> Vec<u8> {
    key(seed)
        .sign_software(Namespace::Intent, intent.as_bytes())
        .unwrap()
}

/// One case for each of the 21 refusals of C2 5, in the order of the table.
fn each_refusal() -> Vec<(Code, Case)> {
    let good = Case::good;
    let nine = vec![signed(DEV, &intent_text()); 9];
    let mut unsynchronised = good();
    unsynchronised.clock.synchronised = false;
    let mut early = good();
    early.clock.now = 1_797_603_410 - 61;
    let mut late = good();
    late.clock.now = 1_797_607_010;
    let mut replayed = good();
    replayed.state.seen.push(Seen {
        id: ID.to_owned(),
        expires: 1_797_607_010,
    });
    let mut old = good();
    old.state.apps.push(app("shop", 42, "production"));
    let mut lost = good();
    lost.state.quarantine_until = Some(NOW + 100);

    vec![
        (Code::TooLarge, good().signed_by(nine)),
        (
            Code::BadSignature,
            good().signed_by(vec![signed(LEAD, "something else")]),
        ),
        (
            Code::UnknownSigner,
            good().signed_by(vec![signed(STRANGER, &intent_text())]),
        ),
        (
            Code::BadFormat,
            good().intent_changed("node = app-1", "node =  app-1"),
        ),
        (
            Code::BadVersion,
            good().intent_changed("version = 1", "version = 2"),
        ),
        (Code::Clock, unsynchronised),
        (Code::NotYet, early),
        (Code::Expired, late),
        (
            Code::WrongNode,
            good().intent_changed("node = app-1", "node = app-2"),
        ),
        (
            Code::UnknownEnvironment,
            good().intent_changed("environment = production", "environment = qa"),
        ),
        (
            Code::WrongEnvironment,
            good().intent_changed("environment = production", "environment = staging"),
        ),
        (
            Code::KeyTypeDenied,
            good().signed_by(vec![software_signature(DEV, &intent_text())]),
        ),
        (
            Code::TouchRequired,
            good().signed_by(vec![
                signed_with(LEAD, &intent_text(), 0x00),
                signed_with(DEV, &intent_text(), 0x00),
            ]),
        ),
        (
            Code::VerifyRequired,
            good().policy_changed("signers = 2", "signers = 2\nverify_required = yes"),
        ),
        (
            Code::ScopeDenied,
            good()
                .intent_changed("app = shop", "app = blog")
                .signed_by(vec![signed(
                    DEV,
                    &change(&intent_text(), "app = shop", "app = blog"),
                )]),
        ),
        (
            Code::NotEnoughSigners,
            good().signed_by(vec![signed(DEV, &intent_text())]),
        ),
        (Code::Replayed, replayed),
        (Code::OldGeneration, old),
        (
            Code::GenerationGap,
            good().intent_changed("generation = 42", "generation = 1001"),
        ),
        (Code::StateLost, lost),
        (
            Code::PolicyDenied,
            good().policy_changed(
                "registries = registry.example.com",
                "registries = other.example.com",
            ),
        ),
    ]
}

#[test]
fn intent_order() {
    assert_eq!(Case::good().outcome(), Outcome::Accepted);

    // Every refusal of C2 5, each from a case that differs from the accepted one in one thing.
    let cases = each_refusal();
    let reached: Vec<Code> = cases.iter().map(|(code, _)| *code).collect();
    assert_eq!(reached, Code::INTENT);
    for (code, case) in &cases {
        assert_eq!(case.outcome(), refused(*code), "{code}");
    }

    // The checks run in the listed order: with two things wrong, the earlier one is named.
    let good = Case::good;
    let stranger = vec![signed(STRANGER, &intent_text())];
    let mut bad_policy_and_size = good().signed_by(vec![signed(DEV, "x"); 9]);
    bad_policy_and_size.policy = None;
    assert_eq!(bad_policy_and_size.outcome(), refused(Code::TooLarge));
    let mut no_policy = good().signed_by(stranger.clone());
    no_policy.policy = None;
    assert_eq!(no_policy.outcome(), refused(Code::PolicyDenied));
    // Step 2 before step 3: the intent is not read without a signature that passes.
    let mut unread = good();
    unread.intent = "not an intent\n".to_owned();
    unread.signatures = stranger;
    assert_eq!(unread.outcome(), refused(Code::UnknownSigner));
    // Step 3 before step 5.
    let mut format_first = good().intent_changed("version = 1", "version = 2");
    format_first.clock.synchronised = false;
    assert_eq!(format_first.outcome(), refused(Code::BadVersion));
    // Step 4 before step 5: longer than the policy allows.
    let mut long = good().intent_changed("expires = 1797607010", "expires = 1797607011");
    long.clock.synchronised = false;
    assert_eq!(long.outcome(), refused(Code::BadFormat));
    // Inside step 5: the clock, then not yet, then expired.
    let mut unsure = good();
    unsure.clock.synchronised = false;
    unsure.clock.now = 1_797_607_010;
    assert_eq!(unsure.outcome(), refused(Code::Clock));
    // Step 5 before step 6.
    let mut late_elsewhere = good().intent_changed("node = app-1", "node = app-2");
    late_elsewhere.clock.now = 1_797_607_010;
    assert_eq!(late_elsewhere.outcome(), refused(Code::Expired));
    // Inside step 6: the node, then the environment, then the pin.
    let both = good()
        .intent_changed("node = app-1", "node = app-2")
        .intent_changed("environment = production", "environment = qa");
    assert_eq!(both.outcome(), refused(Code::WrongNode));
    // Step 6 before step 7.
    let lone = good().intent_changed("environment = production", "environment = staging");
    let lone_signatures = vec![signed_with(DEV, &lone.intent, 0x00)];
    assert_eq!(
        lone.signed_by(lone_signatures).outcome(),
        refused(Code::WrongEnvironment)
    );
    // Step 7 before step 8.
    let mut few = good().signed_by(vec![signed(DEV, &intent_text())]);
    few.state.seen.push(Seen {
        id: ID.to_owned(),
        expires: 1_797_607_010,
    });
    assert_eq!(few.outcome(), refused(Code::NotEnoughSigners));
    // Inside step 8: lost, then replayed, then old.
    let mut lost = good();
    lost.state.quarantine_until = Some(NOW + 1);
    lost.state.apps.push(app("shop", 42, "production"));
    lost.state.seen.push(Seen {
        id: ID.to_owned(),
        expires: 1_797_607_010,
    });
    assert_eq!(lost.outcome(), refused(Code::StateLost));
    lost.state.quarantine_until = None;
    assert_eq!(lost.outcome(), refused(Code::Replayed));
    lost.state.seen.clear();
    assert_eq!(lost.outcome(), refused(Code::OldGeneration));
    // Step 8 before step 9.
    let mut old_and_denied = good().policy_changed(
        "registries = registry.example.com",
        "registries = other.example.com",
    );
    old_and_denied
        .state
        .apps
        .push(app("shop", 42, "production"));
    assert_eq!(old_and_denied.outcome(), refused(Code::OldGeneration));
    // Step 9 before the caps.
    let mut denied_and_busy = good().policy_changed(
        "registries = registry.example.com",
        "registries = other.example.com",
    );
    let mut busy_app = app("shop", 1, "production");
    busy_app.open = Some(open(1));
    denied_and_busy.state.apps.push(busy_app);
    assert_eq!(denied_and_busy.outcome(), refused(Code::PolicyDenied));
}

#[test]
fn quorum() {
    // Two keys of one person count once.
    let two_keys = policy_with_second_dev_key();
    let case = two_keys.signed_by(vec![
        signed(DEV, &intent_text()),
        signed(DEV_SECOND, &intent_text()),
    ]);
    assert_eq!(case.outcome(), refused(Code::NotEnoughSigners));
    // The same file twice is one person too.
    let twice = Case::good().signed_by(vec![signed(DEV, &intent_text()); 2]);
    assert_eq!(twice.outcome(), refused(Code::NotEnoughSigners));

    // A software key where the node wants hardware: set aside, and the two others still count.
    let mixed = Case::good().signed_by(vec![
        software_signature(OPS, &intent_text()),
        signed(LEAD, &intent_text()),
        signed(DEV, &intent_text()),
    ]);
    let Decision::Accepted(accepted) = mixed.decide() else {
        panic!("accepted");
    };
    assert_eq!(
        accepted.signatures[0].weight,
        sw_policy::Weight::NotCounted(Code::KeyTypeDenied)
    );
    assert_eq!(accepted.signatures[0].person, None);
    assert_eq!(accepted.signatures[1].person.as_deref(), Some("admin-lead"));

    // With software keys on, a software key counts, and it cannot meet a PIN rule.
    let mut software = Case::good();
    software.policy = Some(change(
        &software_policy(),
        "power_software_keys = no",
        "power_software_keys = yes",
    ));
    software.signatures = vec![
        software_signature(OPS, &intent_text()),
        signed(DEV, &intent_text()),
    ];
    assert_eq!(software.outcome(), Outcome::Accepted);
    let pin = software.policy_changed("signers = 2", "signers = 2\nverify_required = yes");
    assert_eq!(pin.outcome(), refused(Code::VerifyRequired));

    // A missing touch flag does not count, and says so only when nobody counted.
    let one_untouched = Case::good().signed_by(vec![
        signed(LEAD, &intent_text()),
        signed_with(DEV, &intent_text(), 0x00),
    ]);
    assert_eq!(one_untouched.outcome(), refused(Code::NotEnoughSigners));

    // A signer out of scope: DEV may sign for shop only.
    let blog = change(&intent_text(), "app = shop", "app = blog");
    let mut scope = Case::good();
    scope.intent = blog.clone();
    scope.signatures = vec![signed(LEAD, &blog), signed(DEV, &blog)];
    assert_eq!(scope.outcome(), refused(Code::NotEnoughSigners));
    scope.signatures = vec![signed(LEAD, &blog), signed(OPS, &blog)];
    assert_eq!(scope.outcome(), Outcome::Accepted);

    // An environment that wants user verification counts a PIN and not only a touch.
    let verified = Case::good()
        .policy_changed("signers = 2", "signers = 2\nverify_required = yes")
        .signed_by(vec![
            signed_with(LEAD, &intent_text(), 0x05),
            signed_with(DEV, &intent_text(), 0x05),
        ]);
    assert_eq!(verified.outcome(), Outcome::Accepted);
}

/// The policy with a second hardware key for admin-dev.
fn policy_with_second_dev_key() -> Case {
    let line = hardware_line(DEV);
    Case::good().policy_changed(
        &format!("key_1 = {line}\n"),
        &format!("key_1 = {line}\nkey_2 = {}\n", hardware_line(DEV_SECOND)),
    )
}

/// The policy with OPS's software key in place of the hardware key, and the power off. It is
/// refused as a file until the power is on.
fn software_policy() -> String {
    let mut text = common::policy_text();
    let line = hardware_line(OPS);
    let software = key(OPS).software().unwrap().to_string();
    text = change(&text, &line, &software);
    text
}

#[test]
fn replay() {
    // The same intent twice.
    let first = Case::good();
    let Decision::Accepted(accepted) = first.decide() else {
        panic!("accepted");
    };
    assert_eq!(accepted.state.seen.len(), 1);
    assert_eq!(accepted.state.apps[0].generation, 42);
    let mut again = Case::good();
    again.state = accepted.state.clone();
    assert_eq!(again.outcome(), refused(Code::Replayed));

    // A lower generation, under a new id.
    let fresh_id = |case: Case| case.intent_changed(ID, "7k2f9qxm4a8b6c3d5e1g0h2j4p");
    let mut lower = fresh_id(Case::good()).intent_changed("generation = 42", "generation = 41");
    lower.state = accepted.state.clone();
    assert_eq!(lower.outcome(), refused(Code::OldGeneration));
    // The same generation is old too.
    let mut same = fresh_id(Case::good());
    same.state = accepted.state.clone();
    assert_eq!(same.outcome(), refused(Code::OldGeneration));
    // A gap: more than 1000 above the app's.
    let mut gap = fresh_id(Case::good()).intent_changed("generation = 42", "generation = 1043");
    gap.state = accepted.state.clone();
    assert_eq!(gap.outcome(), refused(Code::GenerationGap));
    let mut far = fresh_id(Case::good()).intent_changed("generation = 42", "generation = 1042");
    far.state = accepted.state.clone();
    far.state.apps[0].open = None;
    assert_eq!(far.outcome(), Outcome::Accepted);

    // A restart between the state write and the action: the open record has no receipt, so the
    // start owes one that says `interrupted`, and the intent is never run again.
    let recovered = recover(
        Start {
            node: "app-1",
            journal: Some(&NoReceipts),
            state: Some(accepted.state.clone()),
            policy: None,
            policy_digest: None,
        },
        &first.clock,
    );
    assert_eq!(recovered.owed.len(), 1);
    assert!(recovered.state.apps[0].open.is_none());
    let mut after = Case::good();
    after.state = recovered.state;
    assert_eq!(after.outcome(), refused(Code::Replayed));

    // Lost state: every intent waits `max_validity` and the skew, then the node takes new ones.
    let lost = recover(
        Start {
            node: "app-1",
            journal: Some(&NoReceipts),
            state: None,
            policy: Some(&common::policy(&common::policy_text())),
            policy_digest: None,
        },
        &first.clock,
    );
    assert_eq!(lost.state.quarantine_until, Some(NOW + 3600 + 60));
    let mut waiting = Case::good();
    waiting.state = lost.state.clone();
    assert_eq!(waiting.outcome(), refused(Code::StateLost));
    let mut later = Case::good();
    later.state = lost.state;
    later.clock.now = NOW + 3660;
    // The example intent has expired by then, which is the point of the wait.
    assert_eq!(later.outcome(), refused(Code::Expired));
    let renewed = later
        .intent_changed("created = 1797603410", "created = 1797607100")
        .intent_changed("expires = 1797607010", "expires = 1797610700");
    assert_eq!(renewed.outcome(), Outcome::Accepted);

    // A clock that is not synchronised refuses everything.
    let mut unsure = Case::good();
    unsure.clock.synchronised = false;
    assert_eq!(unsure.outcome(), refused(Code::Clock));

    // Ids are forgotten 60 seconds past their expiry, and by then the intent has expired.
    let mut forgotten = Case::good();
    forgotten.state = accepted.state;
    forgotten.clock.now = 1_797_607_010 + 61;
    assert_eq!(forgotten.outcome(), refused(Code::Expired));
}

/// A journal with no receipt in it.
struct NoReceipts;

impl Journal for NoReceipts {
    fn epoch(&self) -> u32 {
        1_797_599_000
    }

    fn has_intent(&self, _id: &str) -> bool {
        false
    }

    fn has_digest(&self, _digest: &[u8; 32]) -> bool {
        false
    }
}

#[test]
fn lock_rule() {
    // An app with an open record.
    let mut open_app = Case::good();
    let mut record = app("shop", 1, "production");
    record.open = Some(open(1));
    open_app.state.apps.push(record);
    assert_eq!(open_app.outcome(), Outcome::Busy);

    // A fifth action at once. Four is fine.
    let mut five = Case::good();
    five.state.apps = (0..4)
        .map(|n| {
            let mut record = filler(n);
            record.open = Some(open(u32::try_from(n).unwrap()));
            record
        })
        .collect();
    assert_eq!(five.outcome(), Outcome::Busy);
    five.state.apps.pop();
    assert_eq!(five.outcome(), Outcome::Accepted);

    // A 201st app record. A removed app's record counts. The policy allows 200 apps.
    let mut many = Case::good().policy_changed("apps_max = 20", "apps_max = 200");
    many.state.apps = (0..200)
        .map(|n| {
            let mut record = filler(n);
            record.port = None;
            record.removed = Some(NOW);
            record
        })
        .collect();
    assert_eq!(many.outcome(), Outcome::Busy);
    many.state.apps.pop();
    assert_eq!(many.outcome(), Outcome::Accepted);

    // A 251st remembered id.
    let mut full = Case::good();
    full.state.seen = (0..250)
        .map(|n| Seen {
            id: format!("{n:026}"),
            expires: NOW + 10,
        })
        .collect();
    assert_eq!(full.outcome(), Outcome::Busy);
    full.state.seen.pop();
    assert_eq!(full.outcome(), Outcome::Accepted);

    // The policy's `apps_max` is a refusal, not `busy`.
    let mut over = Case::good().policy_changed("apps_max = 20", "apps_max = 1");
    over.state.apps.push(filler(0));
    assert_eq!(over.outcome(), refused(Code::PolicyDenied));
}
