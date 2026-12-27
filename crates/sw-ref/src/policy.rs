//! The rules of C2, C3 and C4 that belong to a document itself, applied after it parses: the
//! ranges of the fields of an intent, the rules the whole policy file must satisfy, the owner
//! file, and the checks a node makes on a bundle up to and including `applies_to` (C4 5 steps 1
//! to 4). What needs the node's clock, its state or the policy in force is not here.
//!
//! A rule that is broken is `bad_format` (C2 5 step 4, C3 3.3). A count of sections over the
//! number a contract allows is `too_large`: a limit was passed.

use std::collections::BTreeSet;

use crate::schemas::{INTENT, OWNER, POLICY};
use crate::sshsig;
use crate::text::{self, Code, Doc, Refuse};
use crate::types::{time_value, uint_value};

/// Is this the line of a hardware key (C1 6.5)?
fn is_hardware(key: &str) -> bool {
    [
        "sk-ssh-ed25519@openssh.com ",
        "sk-ecdsa-sha2-nistp256@openssh.com ",
    ]
    .iter()
    .any(|name| key.starts_with(name))
}

/// The value of a key as a number, if it is there.
fn number(doc: &Doc, key: &str) -> Option<u64> {
    doc.get(key).and_then(uint_value)
}

/// Is the key either absent, or a number in `low..=high`?
fn optional_in(doc: &Doc, key: &str, low: u64, high: u64) -> bool {
    doc.get(key).is_none() || number(doc, key).is_some_and(|v| (low..=high).contains(&v))
}

/// An intent: parses under C2 3 and meets the field rules of that section. The rules that need a
/// clock, a node or a policy are the node's (C2 5 steps 5 to 9).
///
/// # Errors
///
/// `too_large`, `bad_format`, `bad_version`.
pub fn check_intent(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &INTENT)?;
    if number(&doc, "generation").is_none_or(|g| g < 1) {
        return Err(Refuse::bad("generation is at least 1"));
    }
    let created = doc.get("created").and_then(time_value);
    let expires = doc.get("expires").and_then(time_value);
    match (created, expires) {
        (Some(created), Some(expires)) if expires > created && expires - created <= 86400 => {}
        _ => {
            return Err(Refuse::bad(
                "expires is after created and at most 86400 seconds",
            ));
        }
    }
    if !optional_in(&doc, "health_wait", 1, 600)
        || !optional_in(&doc, "memory_mb", 16, 65536)
        || !optional_in(&doc, "cpu_millis", 50, 64000)
    {
        return Err(Refuse::bad(
            "health_wait, memory_mb or cpu_millis out of range",
        ));
    }
    Ok(doc)
}

/// The most signature files that come with an intent (C1 3.6, C2 5 step 1).
pub const MAX_INTENT_SIGNATURES: usize = 8;

/// C2 5 steps 1 to 4, in order: the sizes; each signature against all the signer keys of the
/// policy, with at least one that passes; the intent under C2 3; and its field rules. What needs
/// the clock, the node, the policy or the state (steps 5 to 9) is not made here.
///
/// If no signature passes, the code is that of the first one that failed, and `bad_signature`
/// if there was none.
///
/// # Errors
///
/// `too_large`, `bad_signature`, `unknown_signer`, `bad_format`, `bad_version`.
pub fn check_signed_intent(
    intent: &[u8],
    signatures: &[Vec<u8>],
    signer_keys: &[Vec<u8>],
) -> Result<Doc, Refuse> {
    if intent.len() > INTENT.max_bytes
        || signatures.len() > MAX_INTENT_SIGNATURES
        || signatures.iter().any(|s| s.len() > sshsig::MAX_FILE)
    {
        return Err(Refuse::large(
            "an intent or its signatures over their limits",
        ));
    }
    let mut passed = false;
    let mut first_failure = None;
    for file in signatures {
        match sshsig::verify(file, intent, b"starwalk-intent", signer_keys) {
            Ok(_) => passed = true,
            Err(e) => {
                first_failure.get_or_insert(e);
            }
        }
    }
    if !passed {
        return Err(first_failure.unwrap_or(Refuse::new(Code::BadSignature, "no signature file")));
    }
    check_intent(intent)
}

/// Most `[environment]` sections of a policy (C3 3.2).
pub const MAX_ENVIRONMENTS: usize = 16;
/// Most `[app]` sections of a policy (C3 3.2).
pub const MAX_APPS: usize = 256;
/// Most `[signer]` sections of a policy (C3 3.2).
pub const MAX_SIGNERS: usize = 64;
/// The default first and last port of the range for apps (C3 3.1).
pub const DEFAULT_PORTS: (u64, u64) = (20000, 20999);
/// The actions that version 1 knows (C2 3).
pub const ACTIONS: [&str; 2] = ["deploy", "remove"];

fn bad(why: &'static str) -> Refuse {
    Refuse::bad(why)
}

/// The keys `key_1` to `key_n` that are present, in order, with no gap: a key is used only if the
/// one before it is there (C3 3.2, C4 3).
fn keys_in_order<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
    names: &[&str],
) -> Option<Vec<&'a str>> {
    let present: Vec<Option<&str>> = names.iter().map(|n| get(n)).collect();
    let count = present.iter().take_while(|k| k.is_some()).count();
    if present.iter().skip(count).any(Option::is_some) {
        return None;
    }
    Some(present.into_iter().flatten().collect())
}

/// A policy: parses under C3 3 and satisfies the rules of C3 3.1, 3.2 and 3.3, except that
/// `applies_to` includes the node's own name, which only a node can check.
///
/// # Errors
///
/// `too_large`, `bad_format`, `bad_version`.
pub fn check_policy(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &POLICY)?;
    if number(&doc, "policy_version").is_none_or(|v| v < 1)
        || number(&doc, "max_validity").is_none_or(|v| !(60..=86400).contains(&v))
        || number(&doc, "memory_mb_per_app").is_none_or(|v| !(16..=65536).contains(&v))
        || !optional_in(&doc, "cpu_millis_per_app", 50, 64000)
    {
        return Err(bad("a limit of the policy is out of range"));
    }
    let apps_max = number(&doc, "apps_max").unwrap_or(0);
    if !(1..=200).contains(&apps_max) {
        return Err(bad("apps_max is 1 to 200"));
    }
    let first = number(&doc, "app_ports_first").unwrap_or(DEFAULT_PORTS.0);
    let last = number(&doc, "app_ports_last").unwrap_or(DEFAULT_PORTS.1);
    if first < 1024 || last < first {
        return Err(bad(
            "the port range starts under 1024 or ends before it starts",
        ));
    }
    if last - first + 1 < apps_max + 8 {
        return Err(bad("the port range holds fewer than apps_max plus 8 ports"));
    }
    if doc.get("power_config") != Some("no") || doc.get("power_self_update") != Some("no") {
        return Err(bad(
            "power_config and power_self_update must be no in version 1",
        ));
    }

    let environments: Vec<_> = doc.sections_of("environment").collect();
    let apps: Vec<_> = doc.sections_of("app").collect();
    for environment in &environments {
        let signers = environment.get("signers").and_then(uint_value);
        if signers.is_none_or(|n| !(1..=8).contains(&n)) {
            return Err(bad("signers is 1 to 8"));
        }
    }
    let names: BTreeSet<&str> = environments.iter().map(|e| e.name.as_str()).collect();
    if apps
        .iter()
        .any(|a| !a.get("environment").is_some_and(|e| names.contains(e)))
    {
        return Err(bad("an app names an environment that does not exist"));
    }
    signers_hold(&doc)?;
    Ok(doc)
}

/// The rules of the signers, which are the same in both versions (C3 3.2, 3.3): the keys are used in order, each is in
/// the file once, none is a software key unless the power says so, and the actions are the two that there are.
///
/// # Errors
///
/// `bad_format`.
pub fn signers_hold(doc: &Doc) -> Result<(), Refuse> {
    let software_allowed = doc.get("power_software_keys") == Some("yes");
    let mut seen_keys = BTreeSet::new();
    for signer in doc.sections_of("signer") {
        let keys = keys_in_order(|k| signer.get(k), &["key_1", "key_2", "key_3", "key_4"])
            .ok_or(bad("a key is used before the one in front of it"))?;
        for key in keys {
            if !seen_keys.insert(key) {
                return Err(bad("a key appears twice in the file"));
            }
            if !software_allowed && !is_hardware(key) {
                return Err(bad("a software key while power_software_keys is no"));
            }
        }
        let actions = signer.get("actions").unwrap_or("");
        if actions != "*" && !actions.split(',').all(|a| ACTIONS.contains(&a)) {
            return Err(bad("an action that version 1 does not know"));
        }
    }
    Ok(())
}

/// An owner file: parses under C4 3 and meets its rules.
///
/// # Errors
///
/// `too_large`, `bad_format`, `bad_version`.
pub fn check_owner(raw: &[u8]) -> Result<Doc, Refuse> {
    let doc = text::check(raw, &OWNER)?;
    let required = number(&doc, "required").unwrap_or(0);
    if !(1..=3).contains(&required) {
        return Err(bad("required is 1 to 3"));
    }
    let keys = keys_in_order(|k| doc.get(k), &["key_1", "key_2", "key_3"])
        .ok_or(bad("a key is used before the one in front of it"))?;
    if usize::try_from(required).is_ok_and(|r| r > keys.len()) {
        return Err(bad("required is more than the number of keys"));
    }
    if keys.iter().any(|k| !is_hardware(k)) {
        return Err(bad("an owner key that is not a hardware key"));
    }
    // A key counts once toward `required`, so a key may appear once, as in a policy (C3 3.2).
    let twice = keys
        .iter()
        .enumerate()
        .any(|(i, k)| keys.iter().take(i).any(|e| e == k));
    if twice {
        return Err(bad("an owner key that is listed twice"));
    }
    Ok(doc)
}

/// The most signature files a bundle has (C4 4).
pub const MAX_BUNDLE_SIGNATURES: usize = 3;

/// What a node is given with a bundle, and what it knows.
#[derive(Debug, Clone, Copy)]
pub struct Bundle<'a> {
    /// The policy file, the bytes that are signed.
    pub policy: &'a [u8],
    /// The signature files, as they came.
    pub signatures: &'a [Vec<u8>],
    /// The node's own owner file.
    pub owner: &'a [u8],
    /// The node's own name.
    pub node: &'a str,
}

/// C4 5 steps 1 to 4, in order: the sizes; the signatures against the owner keys, with at least
/// `required` different keys; the policy under C3; and `applies_to`. The checks against the
/// versions and the powers in force (steps 5 and 6) need the node's state and are not made.
///
/// An owner signature counts when it verifies and the key was touched. If none counts and one
/// failed to verify, the code is that of the first that failed. In every other case of too few
/// keys it is `not_enough_signers`.
///
/// # Errors
///
/// `too_large`, `bad_signature`, `unknown_signer`, `not_enough_signers`, `bad_format`,
/// `bad_version`, `wrong_node`.
pub fn check_bundle(bundle: &Bundle<'_>) -> Result<Doc, Refuse> {
    if bundle.policy.len() > POLICY.max_bytes
        || bundle.signatures.len() > MAX_BUNDLE_SIGNATURES
        || bundle.signatures.iter().any(|s| s.len() > sshsig::MAX_FILE)
    {
        return Err(Refuse::large("a bundle over its limits"));
    }
    let owner = check_owner(bundle.owner)
        .map_err(|_| Refuse::new(Code::Internal, "the node's own owner file is bad"))?;
    let required = usize::try_from(number(&owner, "required").unwrap_or(1)).unwrap_or(1);
    let trusted: Vec<Vec<u8>> = ["key_1", "key_2", "key_3"]
        .iter()
        .filter_map(|k| owner.get(k).and_then(sshsig::key_from_line))
        .collect();
    let mut passed = BTreeSet::new();
    let mut first_failure = None;
    for file in bundle.signatures {
        match sshsig::verify(file, bundle.policy, b"starwalk-policy", &trusted) {
            // Bit 0x01 of the flags is the touch (C1 6.4).
            Ok(v) if v.flags.is_some_and(|flags| flags & 0x01 != 0) => {
                passed.insert(v.key);
            }
            Ok(_) => {}
            Err(e) => {
                first_failure.get_or_insert(e);
            }
        }
    }
    if passed.len() < required {
        return Err(match first_failure {
            Some(e) if passed.is_empty() => e,
            _ => Refuse::new(
                Code::NotEnoughSigners,
                "fewer owner keys signed than required",
            ),
        });
    }
    let doc = check_policy(bundle.policy)?;
    let applies_to = doc.get("applies_to").unwrap_or("");
    if applies_to != "*" && !applies_to.split(',').any(|n| n == bundle.node) {
        return Err(Refuse::new(
            Code::WrongNode,
            "the policy is for other nodes",
        ));
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_1: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFqvdmVvnQ2ufAmbwrCPz75xr5EExQQLslHrgPNnSZ9DAAAABHNzaDo=";
    const KEY_2: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJ6B12kiBwAVITkJ3mfNuvQsZUrt//qKtehhz8AmABQkAAAABHNzaDo=";
    const KEY_3: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=";
    const KEY_4: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=";
    const SOFT: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILuzMYltmBY1OIbmW8lqVJZ5ffUDnWEGXHCWigqCHfIX";

    fn policy_text() -> String {
        format!(
            "format = starwalk-policy\nversion = 1\npolicy_version = 7\napplies_to = app-1\nmax_validity = 3600\nregistries = registry.example.com\nmemory_mb_per_app = 512\ncpu_millis_per_app = 2000\napps_max = 20\npower_config = no\npower_self_update = no\npower_software_keys = no\n\n[environment production]\nsigners = 2\n\n[environment staging]\nsigners = 1\n\n[app shop]\nenvironment = production\n\n[signer admin-dev]\nkey_1 = {KEY_1}\napps = shop\nactions = deploy,remove\n\n[signer admin-lead]\nkey_1 = {KEY_2}\napps = *\nactions = deploy,remove\n"
        )
    }

    fn code(text: &str) -> Option<Code> {
        check_policy(text.as_bytes()).err().map(|r| r.code)
    }

    fn with(from: &str, to: &str) -> String {
        let text = policy_text();
        assert!(text.contains(from), "{from:?}");
        text.replacen(from, to, 1)
    }

    #[test]
    fn the_base_policy_is_good() {
        assert!(check_policy(policy_text().as_bytes()).is_ok());
    }

    #[test]
    fn fields_of_a_policy_at_their_boundaries() {
        for (key, low, high) in [
            ("policy_version", 1u64, 4_294_967_295u64),
            ("max_validity", 60, 86400),
            ("memory_mb_per_app", 16, 65536),
            ("cpu_millis_per_app", 50, 64000),
            ("apps_max", 1, 200),
        ] {
            let current = {
                let text = policy_text();
                text.lines()
                    .find(|l| l.starts_with(key))
                    .unwrap()
                    .to_string()
            };
            for (value, good) in [
                (low, true),
                (high, true),
                (low - 1, false),
                (high + 1, false),
            ] {
                let text = with(&current, &format!("{key} = {value}"));
                assert_eq!(code(&text).is_none(), good, "{key} = {value}");
            }
        }
    }

    #[test]
    fn the_rules_of_section_3_3() {
        assert_eq!(
            code(&with("power_config = no", "power_config = yes")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&with("power_self_update = no", "power_self_update = yes")),
            Some(Code::BadFormat)
        );
        // a software key needs power_software_keys = yes, and then it is fine
        let soft = with(&format!("key_1 = {KEY_2}"), &format!("key_1 = {SOFT}"));
        assert_eq!(code(&soft), Some(Code::BadFormat));
        let allowed = soft.replace("power_software_keys = no", "power_software_keys = yes");
        assert_eq!(code(&allowed), None);
        // the same key under two people
        assert_eq!(
            code(&with(
                &format!("key_1 = {KEY_2}"),
                &format!("key_1 = {KEY_1}")
            )),
            Some(Code::BadFormat)
        );
        // an app pinned to an environment that does not exist
        assert_eq!(
            code(&with(
                "environment = production\n\n[signer",
                "environment = qa\n\n[signer"
            )),
            Some(Code::BadFormat)
        );
        // an action that is not known
        assert_eq!(
            code(&with(
                "actions = deploy,remove\n\n[signer admin-lead]",
                "actions = deploy,restart\n\n[signer admin-lead]"
            )),
            Some(Code::BadFormat)
        );
        // keys are used in order
        assert_eq!(
            code(&with(
                &format!("key_1 = {KEY_2}"),
                &format!("key_1 = {KEY_2}\nkey_3 = {KEY_3}")
            )),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&with(
                &format!("key_1 = {KEY_2}"),
                &format!("key_1 = {KEY_2}\nkey_2 = {KEY_3}\nkey_3 = {KEY_4}")
            )),
            None
        );
        // signers 1 to 8
        assert_eq!(
            code(&with("signers = 2", "signers = 0")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&with("signers = 2", "signers = 9")),
            Some(Code::BadFormat)
        );
        assert_eq!(code(&with("signers = 2", "signers = 8")), None);
    }

    #[test]
    fn the_port_range() {
        // the defaults hold 1000 ports, and apps_max is at most 200
        assert_eq!(
            code(&with(
                "apps_max = 20",
                "apps_max = 200\napp_ports_first = 20000\napp_ports_last = 20207"
            )),
            None
        );
        assert_eq!(
            code(&with(
                "apps_max = 20",
                "apps_max = 200\napp_ports_first = 20000\napp_ports_last = 20206"
            )),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&with(
                "apps_max = 20",
                "apps_max = 20\napp_ports_first = 1023\napp_ports_last = 1100"
            )),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&with(
                "apps_max = 20",
                "apps_max = 20\napp_ports_first = 1024\napp_ports_last = 1051"
            )),
            None
        );
        assert_eq!(
            code(&with(
                "apps_max = 20",
                "apps_max = 20\napp_ports_first = 1024\napp_ports_last = 1050"
            )),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&with(
                "apps_max = 20",
                "apps_max = 20\napp_ports_first = 30000\napp_ports_last = 29999"
            )),
            Some(Code::BadFormat)
        );
        // only the first given: the default last port, 20999, must still be at or above it
        assert_eq!(
            code(&with(
                "apps_max = 20",
                "apps_max = 20\napp_ports_first = 21000"
            )),
            Some(Code::BadFormat)
        );
    }

    #[test]
    fn more_sections_than_allowed_is_too_large() {
        let environments = |n: usize| -> String {
            let mut names: Vec<String> = (0..n - 1).map(|i| format!("e{i:02}")).collect();
            names.push("production".to_string());
            names
                .iter()
                .map(|name| format!("[environment {name}]\nsigners = 1\n\n"))
                .collect()
        };
        let two = "[environment production]\nsigners = 2\n\n[environment staging]\nsigners = 1\n\n";
        let make = |n: usize| with(two, &environments(n));
        assert_eq!(code(&make(MAX_ENVIRONMENTS)), None);
        assert_eq!(code(&make(MAX_ENVIRONMENTS + 1)), Some(Code::TooLarge));
    }

    fn intent_text() -> String {
        "format = starwalk-intent\nversion = 1\nid = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nnode = app-1\napp = shop\nenvironment = production\ngeneration = 42\ncreated = 1797603410\nexpires = 1797607010\nproposer = admin-dev\naction = deploy\nreason = Release 2026.12.3: checkout fix\nimage = registry.example.com/shop@sha256:3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3\nport = 8080\nhealth = http:/healthz\nhealth_wait = 30\nmemory_mb = 256\n".to_string()
    }

    fn intent_code(text: &str) -> Option<Code> {
        check_intent(text.as_bytes()).err().map(|r| r.code)
    }

    #[test]
    fn the_fields_of_an_intent() {
        assert_eq!(intent_code(&intent_text()), None);
        let with = |from: &str, to: &str| intent_text().replacen(from, to, 1);
        // generation at least 1
        assert_eq!(
            intent_code(&with("generation = 42", "generation = 0")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            intent_code(&with("generation = 42", "generation = 1")),
            None
        );
        // expires after created, and at most 86400 later
        assert_eq!(
            intent_code(&with("expires = 1797607010", "expires = 1797603410")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            intent_code(&with("expires = 1797607010", "expires = 1797603411")),
            None
        );
        assert_eq!(
            intent_code(&with("expires = 1797607010", "expires = 1797689810")),
            None
        );
        assert_eq!(
            intent_code(&with("expires = 1797607010", "expires = 1797689811")),
            Some(Code::BadFormat)
        );
        // health_wait 1 to 600, memory_mb 16 to 65536
        for (field, low, high) in [
            ("health_wait = 30", 1u32, 600u32),
            ("memory_mb = 256", 16, 65536),
        ] {
            let key = field.split(' ').next().unwrap();
            for (v, good) in [
                (low, true),
                (high, true),
                (low - 1, false),
                (high + 1, false),
            ] {
                assert_eq!(
                    intent_code(&with(field, &format!("{key} = {v}"))).is_none(),
                    good,
                    "{key} = {v}"
                );
            }
        }
        let cpu = with("memory_mb = 256", "memory_mb = 256\ncpu_millis = 49");
        assert_eq!(intent_code(&cpu), Some(Code::BadFormat));
        assert_eq!(
            intent_code(&with(
                "memory_mb = 256",
                "memory_mb = 256\ncpu_millis = 64000"
            )),
            None
        );
        // a remove has no further keys
        let remove = "format = starwalk-intent\nversion = 1\nid = 7k2f9qxm4a8b6c3d5e1g0h2j4n\nnode = app-1\napp = shop\nenvironment = production\ngeneration = 43\ncreated = 1797603410\nexpires = 1797607010\nproposer = admin-dev\naction = remove\nreason = old\n";
        assert_eq!(intent_code(remove), None);
        assert_eq!(
            intent_code(&format!("{remove}port = 8080\n")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            intent_code(&remove.replace("remove", "restart")),
            Some(Code::BadFormat)
        );
    }

    #[test]
    fn the_owner_file() {
        let base = format!("format = starwalk-owner\nversion = 1\nrequired = 1\nkey_1 = {KEY_4}\n");
        let code = |t: &str| check_owner(t.as_bytes()).err().map(|r| r.code);
        assert_eq!(code(&base), None);
        assert_eq!(
            code(&base.replace("required = 1", "required = 0")),
            Some(Code::BadFormat)
        );
        assert_eq!(
            code(&base.replace("required = 1", "required = 2")),
            Some(Code::BadFormat)
        );
        let two = format!("{base}key_2 = {KEY_3}\n").replace("required = 1", "required = 2");
        assert_eq!(code(&two), None);
        let three = format!("{two}key_3 = {KEY_2}\n").replace("required = 2", "required = 3");
        assert_eq!(code(&three), None);
        assert_eq!(
            code(&three.replace("required = 3", "required = 4")),
            Some(Code::BadFormat)
        );
        let gap = format!("{base}key_3 = {KEY_3}\n");
        assert_eq!(code(&gap), Some(Code::BadFormat));
        let soft = base.replace(KEY_4, SOFT);
        assert_eq!(code(&soft), Some(Code::BadFormat));
    }
}
