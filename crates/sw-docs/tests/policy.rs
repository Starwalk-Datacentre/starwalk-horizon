#![cfg(test)]
//! The tests of C3 that one policy decides on its own: `policy_rules` and `policy_example`.
//! `policy_file` and `policy_fallback` need files and state, and are `sw-policy`'s.

mod common;

use common::{Cases, Verdict, change, example, example_bytes};
use sw_docs::fuzz::policy_parse;
use sw_docs::{AppPin, Environment, Policy, Signer, Star};
use sw_text::{PublicKey, Refusal};

/// The text in the example, the value to put there, and whether that is read.
type Bound<'a> = (&'a str, &'a str, &'a [(&'a str, bool)]);

/// A policy was read, and writing it gives back the same bytes.
fn verdict(text: &str) -> Verdict {
    let policy = Policy::parse(text.as_bytes())?;
    match policy.to_bytes() {
        Ok(bytes) if bytes == text.as_bytes() => Ok(()),
        _ => Err(Refusal::Internal),
    }
}

fn key(i: u8) -> PublicKey {
    PublicKey::hardware([i; 32], "ssh:").unwrap()
}

/// The example policy with every list of sections empty.
fn bare() -> Policy {
    let mut policy = Policy::parse(&example_bytes("policy")).unwrap();
    policy.environments.clear();
    policy.apps.clear();
    policy.signers.clear();
    policy
}

fn environment(name: &str) -> Environment {
    Environment {
        name: name.to_owned(),
        signers: 1,
        verify_required: None,
    }
}

#[test]
fn policy_example() {
    let bytes = example_bytes("policy");
    assert_eq!(bytes.len(), 940);
    let policy = Policy::parse(&bytes).unwrap();
    assert_eq!(policy.to_bytes(), Ok(bytes.clone()));

    assert_eq!(policy.policy_version, 7);
    assert_eq!(policy.applies_to, Star::Only(vec!["app-1".to_owned()]));
    assert!(policy.applies_to.contains("app-1") && !policy.applies_to.contains("app-2"));
    assert_eq!(policy.max_validity, 3600);
    assert_eq!(policy.registries, ["registry.example.com"]);
    assert_eq!(
        (
            policy.memory_mb_per_app,
            policy.cpu_millis_per_app,
            policy.apps_max
        ),
        (512, Some(2000), 20)
    );
    assert_eq!(
        policy.ports(),
        (20_000, 20_999),
        "the defaults when the range is left out"
    );
    assert!(!policy.power_config && !policy.power_self_update && !policy.power_software_keys);
    assert_eq!(policy.environments.len(), 2);
    assert_eq!(policy.environment("production").map(|e| e.signers), Some(2));
    assert_eq!(
        policy
            .environment("staging")
            .map(|e| (e.signers, e.verify_required)),
        Some((1, None))
    );
    assert_eq!(
        policy.apps,
        [AppPin {
            app: "shop".to_owned(),
            environment: "production".to_owned()
        }]
    );
    let people: Vec<&str> = policy.signers.iter().map(|s| s.person.as_str()).collect();
    assert_eq!(people, ["admin-dev", "admin-lead", "admin-ops"]);
    let dev: &Signer = &policy.signers[0];
    assert_eq!(dev.apps, Star::Only(vec!["shop".to_owned()]));
    assert!(dev.apps.contains("shop") && !dev.apps.contains("blog"));
    assert_eq!(
        dev.actions,
        Star::Only(vec!["deploy".to_owned(), "remove".to_owned()])
    );
    assert_eq!(policy.signers[1].apps, Star::All);
    assert!(policy.signers[1].apps.contains("anything"));
    assert!(policy.signers.iter().all(|s| s.keys.len() == 1));

    // The text is the same as the typed policy gives, and the fuzz entry holds on it.
    assert_eq!(
        sw_text::write(&policy.to_document(), &sw_docs::policy::SCHEMA).unwrap(),
        bytes
    );
    assert_eq!(policy_parse(&bytes), Ok(()));
    assert_eq!(policy_parse(example("owner").as_bytes()), Ok(()));
}

#[test]
fn policy_rules() {
    let good = example("policy");
    let mut c = Cases::default();
    c.accept("the example", verdict(&good));

    // Every field of 3.1 at its boundary.
    let bounds: &[Bound<'_>] = &[
        (
            "policy_version = 7",
            "policy_version = ",
            &[("0", false), ("1", true), ("4294967295", true)],
        ),
        (
            "max_validity = 3600",
            "max_validity = ",
            &[
                ("59", false),
                ("60", true),
                ("86400", true),
                ("86401", false),
            ],
        ),
        (
            "memory_mb_per_app = 512",
            "memory_mb_per_app = ",
            &[
                ("15", false),
                ("16", true),
                ("65536", true),
                ("65537", false),
            ],
        ),
        (
            "cpu_millis_per_app = 2000",
            "cpu_millis_per_app = ",
            &[
                ("49", false),
                ("50", true),
                ("64000", true),
                ("64001", false),
            ],
        ),
        (
            "apps_max = 20",
            "apps_max = ",
            &[("0", false), ("1", true), ("200", true), ("201", false)],
        ),
    ];
    for (found, prefix, values) in bounds {
        for (value, ok) in *values {
            let text = change(&good, found, &format!("{prefix}{value}"));
            let what = format!("{prefix}{value}");
            if *ok {
                c.accept(&what, verdict(&text))
            } else {
                c.refuse(&what, verdict(&text), Refusal::BadFormat)
            }
        }
    }
    c.accept(
        "no cpu ceiling",
        verdict(&change(&good, "cpu_millis_per_app = 2000\n", "")),
    );
    c.accept(
        "applies to every node",
        verdict(&change(&good, "applies_to = app-1", "applies_to = *")),
    );
    c.accept(
        "applies to two nodes",
        verdict(&change(
            &good,
            "applies_to = app-1",
            "applies_to = app-1,app-2",
        )),
    );
    c.refuse(
        "applies_to not sorted",
        verdict(&change(
            &good,
            "applies_to = app-1",
            "applies_to = app-2,app-1",
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "applies_to repeats",
        verdict(&change(
            &good,
            "applies_to = app-1",
            "applies_to = app-1,app-1",
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "registries not sorted",
        verdict(&change(
            &good,
            "registries = registry.example.com",
            "registries = registry.example.com,docker.io",
        )),
        Refusal::BadFormat,
    );
    c.accept(
        "two registries",
        verdict(&change(
            &good,
            "registries = registry.example.com",
            "registries = docker.io,registry.example.com:5000",
        )),
    );
    c.refuse(
        "a registry that is an address",
        verdict(&change(
            &good,
            "registries = registry.example.com",
            "registries = 10.0.0.5",
        )),
        Refusal::BadFormat,
    );

    // The port range of 3.3, with its defaults filled in: one stable port for each app and 8 more.
    // With `apps_max = 20` that is 28 ports.
    let ports = |first: Option<u32>, last: Option<u32>| {
        let mut lines = String::new();
        if let Some(f) = first {
            lines.push_str(&format!("app_ports_first = {f}\n"))
        }
        if let Some(l) = last {
            lines.push_str(&format!("app_ports_last = {l}\n"))
        }
        change(&good, "apps_max = 20\n", &format!("apps_max = 20\n{lines}"))
    };
    for (what, first, last, ok) in [
        ("28 ports from 1024", Some(1024), Some(1051), true),
        ("27 ports", Some(1024), Some(1050), false),
        ("a first port under 1024", Some(1023), Some(1100), false),
        ("a first port of 1", Some(1), Some(100), false),
        ("last below first", Some(20_000), Some(19_999), false),
        ("one port", Some(20_000), Some(20_000), false),
        ("the top of the range", Some(65_500), Some(65_535), true),
        (
            "only a first, 28 ports to the default last",
            Some(20_972),
            None,
            true,
        ),
        (
            "only a first, 27 ports to the default last",
            Some(20_973),
            None,
            false,
        ),
        (
            "only a first above the default last",
            Some(21_000),
            None,
            false,
        ),
        (
            "only a last, 28 ports from the default first",
            None,
            Some(20_027),
            true,
        ),
        ("only a last, 27 ports", None, Some(20_026), false),
        (
            "only a last below the default first",
            None,
            Some(19_999),
            false,
        ),
        ("the defaults written out", Some(20_000), Some(20_999), true),
    ] {
        let verdict = verdict(&ports(first, last));
        if ok {
            c.accept(what, verdict)
        } else {
            c.refuse(what, verdict, Refusal::BadFormat)
        }
    }
    // `apps_max` at 200 needs 208 ports. The default range has 1000.
    let big = |last: u32| {
        change(
            &change(
                &good,
                "apps_max = 20\n",
                &format!("apps_max = 200\napp_ports_first = 20000\napp_ports_last = {last}\n"),
            ),
            "",
            "",
        )
    };
    c.accept("200 apps and 208 ports", verdict(&big(20_207)));
    c.refuse(
        "200 apps and 207 ports",
        verdict(&big(20_206)),
        Refusal::BadFormat,
    );
    c.refuse(
        "a port that is 0",
        verdict(&ports(Some(0), None)),
        Refusal::BadFormat,
    );
    c.refuse(
        "a port over 65535",
        verdict(&ports(None, Some(65_536))),
        Refusal::BadFormat,
    );

    // The powers: all three are written out, and the first two must be `no`.
    for line in ["power_config", "power_self_update", "power_software_keys"] {
        c.refuse(
            &format!("{line} left out"),
            verdict(&change(&good, &format!("{line} = no\n"), "")),
            Refusal::BadFormat,
        );
    }
    c.refuse(
        "power_config yes",
        verdict(&change(&good, "power_config = no", "power_config = yes")),
        Refusal::BadFormat,
    );
    c.refuse(
        "power_self_update yes",
        verdict(&change(
            &good,
            "power_self_update = no",
            "power_self_update = yes",
        )),
        Refusal::BadFormat,
    );
    c.accept(
        "power_software_keys yes",
        verdict(&change(
            &good,
            "power_software_keys = no",
            "power_software_keys = yes",
        )),
    );
    c.refuse(
        "a power that is not yes or no",
        verdict(&change(&good, "power_config = no", "power_config = false")),
        Refusal::BadFormat,
    );
    c.refuse(
        "an address to publish on, which the format does not list",
        verdict(&change(
            &good,
            "apps_max = 20\n",
            "apps_max = 20\npublish_address = 0.0.0.0\n",
        )),
        Refusal::BadFormat,
    );

    // The environments: `signers` is 1 to 8, and `verify_required` is optional.
    for (value, ok) in [("0", false), ("1", true), ("8", true), ("9", false)] {
        let text = change(
            &good,
            "[environment staging]\nsigners = 1",
            &format!("[environment staging]\nsigners = {value}"),
        );
        let what = format!("environment signers {value}");
        if ok {
            c.accept(&what, verdict(&text))
        } else {
            c.refuse(&what, verdict(&text), Refusal::BadFormat)
        }
    }
    c.accept(
        "verify_required yes",
        verdict(&change(
            &good,
            "[environment staging]\nsigners = 1\n",
            "[environment staging]\nsigners = 1\nverify_required = yes\n",
        )),
    );
    c.accept(
        "verify_required no",
        verdict(&change(
            &good,
            "[environment staging]\nsigners = 1\n",
            "[environment staging]\nsigners = 1\nverify_required = no\n",
        )),
    );
    c.refuse(
        "an environment without signers",
        verdict(&change(
            &good,
            "[environment staging]\nsigners = 1\n",
            "[environment staging]\n",
        )),
        Refusal::BadFormat,
    );

    // 3.3: every `[app]` names an environment that exists.
    c.refuse(
        "an app in an environment that does not exist",
        verdict(&change(
            &good,
            "environment = production\n\n[signer",
            "environment = qa\n\n[signer",
        )),
        Refusal::BadFormat,
    );
    c.accept(
        "an app in the other environment",
        verdict(&change(
            &good,
            "environment = production\n\n[signer",
            "environment = staging\n\n[signer",
        )),
    );

    // 3.3: a key appears once in the whole file, under two people or twice under one.
    let dev_key = good
        .lines()
        .find(|l| l.starts_with("key_1 = "))
        .unwrap()
        .to_owned();
    let lead_key = good
        .lines()
        .filter(|l| l.starts_with("key_1 = "))
        .nth(1)
        .unwrap()
        .to_owned();
    c.refuse(
        "the same key under two people",
        verdict(&change(&good, &lead_key, &dev_key)),
        Refusal::BadFormat,
    );
    let key_2 = dev_key.replace("key_1", "key_2");
    c.refuse(
        "the same key twice under one person",
        verdict(&change(
            &good,
            &format!("{dev_key}\n"),
            &format!("{dev_key}\n{key_2}\n"),
        )),
        Refusal::BadFormat,
    );
    let other = format!("key_2 = {}", key(200));
    c.accept(
        "two keys of one person",
        verdict(&change(
            &good,
            &format!("{dev_key}\n"),
            &format!("{dev_key}\n{other}\n"),
        )),
    );
    let (k3, k4) = (
        format!("key_3 = {}", key(201)),
        format!("key_4 = {}", key(202)),
    );
    c.accept(
        "four keys of one person",
        verdict(&change(
            &good,
            &format!("{dev_key}\n"),
            &format!("{dev_key}\n{other}\n{k3}\n{k4}\n"),
        )),
    );
    c.refuse(
        "key_3 without key_2",
        verdict(&change(
            &good,
            &format!("{dev_key}\n"),
            &format!("{dev_key}\n{k3}\n"),
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "key_4 without key_3",
        verdict(&change(
            &good,
            &format!("{dev_key}\n"),
            &format!("{dev_key}\n{other}\n{k4}\n"),
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "a person without a key",
        verdict(&change(&good, &format!("{dev_key}\n"), "")),
        Refusal::BadFormat,
    );
    c.refuse(
        "a fifth key",
        verdict(&change(
            &good,
            &format!("{dev_key}\n"),
            &format!("{dev_key}\n{other}\n{k3}\n{k4}\nkey_5 = {}\n", key(203)),
        )),
        Refusal::BadFormat,
    );

    // 3.3: with `power_software_keys = no`, no signer has a software key. The file is refused, not
    // quietly ignored in part. With the power on, a software key is accepted.
    let software = format!("key_2 = {}", PublicKey::software([9; 32]).unwrap());
    let with_software = change(
        &good,
        &format!("{dev_key}\n"),
        &format!("{dev_key}\n{software}\n"),
    );
    c.refuse(
        "a software key while the power is off",
        verdict(&with_software),
        Refusal::BadFormat,
    );
    c.accept(
        "a software key while the power is on",
        verdict(&change(
            &with_software,
            "power_software_keys = no",
            "power_software_keys = yes",
        )),
    );

    // 3.3: every action named is one that version 1 knows.
    for (actions, ok) in [
        ("deploy", true),
        ("remove", true),
        ("deploy,remove", true),
        ("*", true),
        ("restart", false),
        ("deploy,scale", false),
        ("Deploy", false),
        ("remove,deploy", false),
        ("deploy,deploy", false),
    ] {
        let text = change(
            &good,
            "apps = shop\nactions = deploy,remove",
            &format!("apps = shop\nactions = {actions}"),
        );
        let what = format!("actions = {actions}");
        if ok {
            c.accept(&what, verdict(&text))
        } else {
            c.refuse(&what, verdict(&text), Refusal::BadFormat)
        }
    }
    c.refuse(
        "apps with a capital",
        verdict(&change(&good, "apps = shop", "apps = Shop")),
        Refusal::BadFormat,
    );

    // The order of the keys and of the sections is part of the format.
    c.refuse(
        "the registries after the ceilings",
        verdict(&change(
            &change(&good, "registries = registry.example.com\n", ""),
            "cpu_millis_per_app = 2000\n",
            "cpu_millis_per_app = 2000\nregistries = registry.example.com\n",
        )),
        Refusal::BadFormat,
    );
    c.refuse("an app before the environments", verdict(&change(&good, "[environment production]\nsigners = 2\n\n[environment staging]\nsigners = 1\n\n[app shop]\nenvironment = production\n", "[app shop]\nenvironment = production\n\n[environment production]\nsigners = 2\n\n[environment staging]\nsigners = 1\n")), Refusal::BadFormat);
    c.refuse(
        "environments not sorted",
        verdict(&change(
            &good,
            "[environment production]\nsigners = 2\n\n[environment staging]\nsigners = 1\n",
            "[environment staging]\nsigners = 1\n\n[environment production]\nsigners = 2\n",
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "a signer named with a capital",
        verdict(&change(&good, "[signer admin-ops]", "[signer Admin-ops]")),
        Refusal::BadFormat,
    );
    c.refuse(
        "an unknown section",
        verdict(&format!("{good}\n[owner x]\nkey_1 = y\n")),
        Refusal::BadFormat,
    );
    c.refuse(
        "version 2",
        verdict(&change(&good, "version = 1", "version = 2")),
        Refusal::BadVersion,
    );
    c.refuse(
        "another format",
        verdict(&change(&good, "starwalk-policy", "starwalk-owner")),
        Refusal::BadVersion,
    );

    // The caps on sections: 16 environments, 256 app pins, 64 signers. At the cap, and one over.
    let mut envs = bare();
    envs.environments = (0..16).map(|i| environment(&format!("e{i:02}"))).collect();
    let text16 = String::from_utf8(envs.to_bytes().unwrap()).unwrap();
    c.accept("16 environments", verdict(&text16));
    c.refuse(
        "17 environments",
        verdict(&format!("{text16}\n[environment e16]\nsigners = 1\n")),
        Refusal::TooLarge,
    );
    envs.environments.push(environment("e16"));
    c.is(
        "17 environments cannot be written",
        envs.to_bytes() == Err(Refusal::TooLarge),
    );

    let mut pins = bare();
    pins.environments = vec![environment("production")];
    pins.apps = (0..256)
        .map(|i| AppPin {
            app: format!("a{i:03}"),
            environment: "production".to_owned(),
        })
        .collect();
    let text256 = String::from_utf8(pins.to_bytes().unwrap()).unwrap();
    c.accept("256 app pins", verdict(&text256));
    c.refuse(
        "257 app pins",
        verdict(&format!(
            "{text256}\n[app a256]\nenvironment = production\n"
        )),
        Refusal::TooLarge,
    );

    let mut people = bare();
    people.signers = (0..64u8)
        .map(|i| Signer {
            person: format!("p{i:02}"),
            keys: vec![key(i)],
            apps: Star::All,
            actions: Star::All,
        })
        .collect();
    let text64 = String::from_utf8(people.to_bytes().unwrap()).unwrap();
    c.accept("64 signers", verdict(&text64));
    c.refuse(
        "65 signers",
        verdict(&format!(
            "{text64}\n[signer p64]\nkey_1 = {}\napps = *\nactions = *\n",
            key(64)
        )),
        Refusal::TooLarge,
    );
    c.refuse(
        "one byte over 65536",
        verdict(&"x".repeat(65_537)),
        Refusal::TooLarge,
    );

    // Duplicates that the typed policy can hold and the format cannot: the writer refuses them.
    let mut twice = Policy::parse(good.as_bytes()).unwrap();
    twice.environments.push(twice.environments[0].clone());
    c.is(
        "an environment twice cannot be written",
        twice.to_bytes().is_err(),
    );
    let mut twice = Policy::parse(good.as_bytes()).unwrap();
    twice.signers[1].keys = vec![twice.signers[0].keys[0].clone()];
    c.is(
        "a key under two people cannot be written",
        twice.to_bytes() == Err(Refusal::BadFormat),
    );
    let mut backwards = Policy::parse(good.as_bytes()).unwrap();
    backwards.app_ports_first = Some(30_000);
    backwards.app_ports_last = Some(29_000);
    c.is(
        "a backwards range cannot be written",
        backwards.to_bytes() == Err(Refusal::BadFormat),
    );
    let mut unsorted = Policy::parse(good.as_bytes()).unwrap();
    unsorted.registries = vec!["b.example.com".to_owned(), "a.example.com".to_owned()];
    c.is(
        "unsorted registries cannot be written",
        unsorted.to_bytes() == Err(Refusal::BadFormat),
    );

    // The fuzz entry holds on every text above that is a policy of any kind.
    c.is(
        "the fuzz entry on the cases",
        [&good, &text16, &text256, &text64, &with_software]
            .iter()
            .all(|t| policy_parse(t.as_bytes()).is_ok()),
    );
    c.done();
}
