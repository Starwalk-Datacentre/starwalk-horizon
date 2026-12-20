//! Writes the seeds of the fuzz target `package_parse` (contract C7 14).
//!
//! The target reads its input twice (see `sw_pkcs12::fuzz`): as a file, and as the inside of an authentic
//! package, cut in two at the place that the first byte names. So there are two kinds of seed. The files are
//! packages that are well formed and made with another passphrase than the target's, so that they pass the
//! shape and stop at the MAC. The inner seed is a cut byte, the certificates and then the key bag.
//!
//! Nothing here is a key. The reader wants a DER sequence where a key and a certificate go and looks no
//! further, so the "key" is a sequence that holds a line of text, and the "certificates" are short ones. Few
//! iterations, so that a mutated copy reads in microseconds.
//!
//! `cargo run -p sw-pkcs12 --example package_parse_seeds -- tests/fuzz-seeds/package_parse`
#![allow(clippy::print_stderr)]

use std::path::PathBuf;
use std::process::ExitCode;

use sw_pkcs12::{Material, Params, bmp_password, contents, write_with};

const QUICK: Params = Params {
    iterations: 3,
    salt_len: 8,
};

/// A DER sequence of one octet string of the text. The text is short, so the lengths are one byte each.
fn fake(text: &[u8]) -> Result<Vec<u8>, String> {
    let inner = u8::try_from(text.len()).map_err(|_| "text too long".to_owned())?;
    let outer = inner
        .checked_add(2)
        .filter(|n| *n < 0x80)
        .ok_or("text too long")?;
    Ok([&[0x30, outer, 0x04, inner][..], text].concat())
}

fn run(dir: &std::path::Path) -> Result<(), String> {
    let pw = bmp_password("a-passphrase-that-is-not-the-targets").map_err(|e| e.to_string())?;
    let key = fake(b"this is a fuzz seed and not a key")?;
    let ca = fake(b"the access CA root, as text of the same use")?;
    let leaf_1 = fake(b"a person's certificate")?;
    let leaf_2 = fake(b"another one, a little longer than the first")?;
    let one = Material {
        key_pkcs8: &key,
        leaf_cert: &leaf_1,
        ca_cert: &ca,
        friendly_name: "StarWalk example-org admin-ops",
    };
    let two = Material {
        key_pkcs8: &key,
        leaf_cert: &leaf_2,
        ca_cert: &ca,
        friendly_name: "StarWalk example-org",
    };
    let write_file = |name: &str, bytes: &[u8]| {
        std::fs::write(dir.join(name), bytes).map_err(|e| format!("{name}: {e}"))
    };
    for (name, m) in [("file-1.bin", &one), ("file-2.bin", &two)] {
        write_file(name, &write_with(&pw, m, QUICK).map_err(|e| e.to_string())?)?;
    }
    // The inner seed has short parts, so that the certificates fit the cut byte.
    let short = Material {
        key_pkcs8: &key,
        leaf_cert: &fake(b"c")?,
        ca_cert: &fake(b"r")?,
        friendly_name: "x",
    };
    let (certs, keys) = contents(&pw, &short, QUICK).map_err(|e| e.to_string())?;
    let cut = u8::try_from(certs.len())
        .map_err(|_| "the certificates do not fit a cut byte".to_owned())?;
    write_file("inner-1.bin", &[&[cut][..], &certs, &keys].concat())
}

fn main() -> ExitCode {
    let Some(dir) = std::env::args().nth(1).map(PathBuf::from) else {
        eprintln!("usage: package_parse_seeds <folder>");
        return ExitCode::from(64);
    };
    match run(&dir) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
