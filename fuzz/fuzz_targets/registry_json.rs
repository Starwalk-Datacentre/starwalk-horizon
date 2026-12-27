//! C10 `registry_json`: arbitrary bytes as each document that a registry sends to the lookup (C10 5.1).
//!
//! One call to a public function of `starwalk-node-lookup`. Only a panic, a hang or too much memory is a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| starwalk_node_lookup::registry::fuzz(data));
