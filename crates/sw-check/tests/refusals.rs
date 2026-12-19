#![cfg(test)]
//! `sw-check refusals`: the example intent accepted, then each refusal of C2 5 once.

use std::path::PathBuf;

use sw_check::refusals::{all_shown, run};

#[test]
fn the_example_is_accepted_and_refused_for_each_reason() {
    let examples = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples");
    let table = run(&examples).unwrap();
    assert_eq!(table.len(), 22);
    let wrong: Vec<String> = table
        .iter()
        .filter(|s| s.got != s.wanted.map_or("accepted".to_owned(), |c| c.to_string()))
        .map(|s| format!("{}: wanted {:?}, got {}", s.change, s.wanted, s.got))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(all_shown(&table));
}
