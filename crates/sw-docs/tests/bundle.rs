#![cfg(test)]
//! The tests of C4 that the bytes of the documents decide: `bundle_example`, and the rules of the
//! owner file. The signatures, the quorum, the floors and the install are `sw-policy`'s.

mod common;

use common::{Cases, Verdict, change, example, example_bytes};
use sw_docs::fuzz::owner_parse;
use sw_docs::{Bundle, OwnerFile, Policy};
use sw_text::{PublicKey, Refusal};

fn verdict(text: &str) -> Verdict {
    let owner = OwnerFile::parse(text.as_bytes())?;
    match owner.to_bytes() {
        Ok(bytes) if bytes == text.as_bytes() => Ok(()),
        _ => Err(Refusal::Internal),
    }
}

fn key(i: u8) -> PublicKey {
    PublicKey::hardware([i; 32], "ssh:").unwrap()
}

/// An owner file of `required` and these keys.
fn owner_text(required: u32, keys: &[PublicKey]) -> String {
    let mut text = format!("format = starwalk-owner\nversion = 1\nrequired = {required}\n");
    for (i, key) in keys.iter().enumerate() {
        text.push_str(&format!("key_{} = {key}\n", i + 1));
    }
    text
}

#[test]
fn bundle_example() {
    // The files of the worked example (C4 11): the policy of C3 9, its signature by the owner key,
    // and the owner file of C1 3.7.
    let policy = example_bytes("policy");
    let signature = example_bytes("policy.sig");
    let owner = example_bytes("owner");
    assert_eq!(
        (policy.len(), signature.len(), owner.len()),
        (940, 367, 185)
    );

    // Step 1: the sizes pass. Nothing is read yet.
    let bundle = Bundle::new(policy.clone(), vec![signature.clone()]).unwrap();
    assert_eq!(bundle.policy_bytes(), policy.as_slice());
    assert_eq!(bundle.signature_files(), std::slice::from_ref(&signature));

    // Step 3, after the signatures: the policy parses under C3 and is the policy of the example.
    let parsed = bundle.policy().unwrap();
    assert_eq!(parsed.policy_version, 7);
    assert!(parsed.applies_to.contains("app-1"));
    assert!(!parsed.power_config && !parsed.power_self_update && !parsed.power_software_keys);
    assert_eq!(parsed.to_bytes(), Ok(policy.clone()));

    // The owner file: one hardware key, and the key is the one that the example lists for the
    // namespace `starwalk-policy`.
    let owner_file = OwnerFile::parse(&owner).unwrap();
    assert_eq!(owner_file.required, 1);
    assert_eq!(owner_file.keys.len(), 1);
    assert_eq!(owner_file.to_bytes(), Ok(owner.clone()));
    let listed = example("allowed_signers_owner");
    assert!(
        listed.contains(&owner_file.keys[0].to_string()),
        "the owner key is the listed key"
    );
    assert!(listed.contains("namespaces=\"starwalk-policy\""));
    assert_eq!(owner_parse(&owner), Ok(()));

    // Step 1 at its limits: the policy 65536 bytes, 3 signature files, 4096 bytes each. One over
    // is `too_large`. No signature file passes this step too, and is `not_enough_signers` later.
    let file = |n: usize| vec![b'x'; n];
    assert_eq!(Bundle::check_sizes(&file(65_536), &[file(4096)]), Ok(()));
    assert_eq!(
        Bundle::check_sizes(&file(65_537), &[file(1)]),
        Err(Refusal::TooLarge)
    );
    assert_eq!(
        Bundle::check_sizes(&file(1), &[file(1), file(2), file(4096)]),
        Ok(())
    );
    assert_eq!(
        Bundle::check_sizes(&file(1), &[file(1), file(1), file(1), file(1)]),
        Err(Refusal::TooLarge)
    );
    assert_eq!(
        Bundle::check_sizes(&file(1), &[file(4097)]),
        Err(Refusal::TooLarge)
    );
    assert_eq!(
        Bundle::check_sizes(&file(1), &Vec::<Vec<u8>>::new()),
        Ok(())
    );
    assert_eq!(Bundle::new(file(65_537), vec![]), Err(Refusal::TooLarge));

    // The steps are apart: a bundle with bytes that are not a policy passes step 1, and the policy
    // is refused when it is read at step 3.
    let junk = Bundle::new(b"not a policy\n".to_vec(), vec![signature.clone()]).unwrap();
    assert_eq!(junk.policy(), Err(Refusal::BadFormat));

    // What C4 6 says a bundle cannot do, as far as the bytes of the policy show it: a
    // `max_validity` above 86400 is a break of C3. Widening a power is `sw-policy`'s, because it
    // needs the policy in force.
    let text = String::from_utf8(policy.clone()).unwrap();
    let long_lived = change(&text, "max_validity = 3600", "max_validity = 86401");
    let bundle = Bundle::new(long_lived.into_bytes(), vec![signature.clone()]).unwrap();
    assert_eq!(bundle.policy().map(|_| ()), Err(Refusal::BadFormat));
    let other_format = change(&text, "starwalk-policy", "starwalk-owner");
    assert_eq!(
        Bundle::new(other_format.into_bytes(), vec![])
            .unwrap()
            .policy()
            .map(|_| ()),
        Err(Refusal::BadVersion)
    );
    let v2 = Bundle::new(
        change(&text, "version = 1", "version = 2").into_bytes(),
        vec![],
    )
    .unwrap();
    assert_eq!(v2.policy().map(|_| ()), Err(Refusal::BadVersion));
    let parsed: Policy = Bundle::new(policy, vec![signature])
        .unwrap()
        .policy()
        .unwrap();
    assert_eq!(parsed.signers.len(), 3);
}

#[test]
fn owner_rules() {
    let good = example("owner");
    let mut c = Cases::default();
    c.accept("the example", verdict(&good));

    let (k1, k2, k3, k4) = (key(1), key(2), key(3), key(4));
    // `required` is 1 to 3 and not more than the number of keys.
    for (required, keys, ok) in [
        (0, vec![k1.clone()], false),
        (1, vec![k1.clone()], true),
        (2, vec![k1.clone()], false),
        (2, vec![k1.clone(), k2.clone()], true),
        (1, vec![k1.clone(), k2.clone()], true),
        (3, vec![k1.clone(), k2.clone()], false),
        (3, vec![k1.clone(), k2.clone(), k3.clone()], true),
        (4, vec![k1.clone(), k2.clone(), k3.clone()], false),
        (1, vec![k1.clone(), k2.clone(), k3.clone()], true),
        (1, vec![], false),
    ] {
        let what = format!("required {required} with {} keys", keys.len());
        let v = verdict(&owner_text(required, &keys));
        if ok {
            c.accept(&what, v)
        } else {
            c.refuse(&what, v, Refusal::BadFormat)
        }
    }
    // A fourth key is a key that the format does not list.
    let four = owner_text(1, &[k1.clone(), k2.clone(), k3.clone()]) + &format!("key_4 = {k4}\n");
    c.refuse("a fourth key", verdict(&four), Refusal::BadFormat);
    // The keys are used in order.
    let gap =
        format!("format = starwalk-owner\nversion = 1\nrequired = 1\nkey_1 = {k1}\nkey_3 = {k3}\n");
    c.refuse("key_3 without key_2", verdict(&gap), Refusal::BadFormat);
    let no_first = format!("format = starwalk-owner\nversion = 1\nrequired = 1\nkey_2 = {k2}\n");
    c.refuse(
        "key_2 without key_1",
        verdict(&no_first),
        Refusal::BadFormat,
    );
    let swapped =
        format!("format = starwalk-owner\nversion = 1\nrequired = 2\nkey_2 = {k2}\nkey_1 = {k1}\n");
    c.refuse(
        "keys in the wrong order",
        verdict(&swapped),
        Refusal::BadFormat,
    );
    let late = format!("format = starwalk-owner\nversion = 1\nkey_1 = {k1}\nrequired = 1\n");
    c.refuse(
        "required after the keys",
        verdict(&late),
        Refusal::BadFormat,
    );

    // Owner keys are hardware keys. A software owner key is refused, with no power to allow it.
    let software = PublicKey::software([9; 32]).unwrap();
    c.refuse(
        "a software key alone",
        verdict(&owner_text(1, std::slice::from_ref(&software))),
        Refusal::BadFormat,
    );
    c.refuse(
        "a software key among hardware keys",
        verdict(&owner_text(1, &[k1.clone(), software])),
        Refusal::BadFormat,
    );
    // The same key twice would make `required` mean less than it says.
    c.refuse(
        "one key twice",
        verdict(&owner_text(2, &[k1.clone(), k1.clone()])),
        Refusal::BadFormat,
    );
    c.refuse(
        "one key three times",
        verdict(&owner_text(2, &[k1.clone(), k2.clone(), k1.clone()])),
        Refusal::BadFormat,
    );

    // Other defects: another version, another format, an unknown key, no keys, the size.
    c.refuse(
        "version 2",
        verdict(&change(&good, "version = 1", "version = 2")),
        Refusal::BadVersion,
    );
    c.refuse(
        "another format",
        verdict(&change(&good, "starwalk-owner", "starwalk-policy")),
        Refusal::BadVersion,
    );
    c.refuse(
        "an unknown key",
        verdict(&format!("{good}extra = 1\n")),
        Refusal::BadFormat,
    );
    c.refuse(
        "a section",
        verdict(&format!("{good}\n[x y]\n")),
        Refusal::BadFormat,
    );
    c.refuse("2049 bytes", verdict(&"x".repeat(2049)), Refusal::TooLarge);
    c.is(
        "the fuzz entry on the cases",
        [good.as_str(), &four, &gap, &swapped]
            .iter()
            .all(|t| owner_parse(t.as_bytes()).is_ok()),
    );

    // The writer holds the same rules.
    let mut file = OwnerFile::parse(good.as_bytes()).unwrap();
    file.required = 2;
    c.is(
        "required over the keys cannot be written",
        file.to_bytes() == Err(Refusal::BadFormat),
    );
    file.required = 1;
    file.keys.push(file.keys[0].clone());
    c.is(
        "a key twice cannot be written",
        file.to_bytes() == Err(Refusal::BadFormat),
    );
    c.done();
}
