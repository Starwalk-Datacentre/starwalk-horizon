//! The entry of the fuzz target `package_parse` (contract C7 14) on what the fuzzer starts from, and on a few
//! thousand changed copies of it that are the same on every run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use sw_pkcs12::fuzz::package_parse;
use sw_pkcs12::{bmp_password, read_with};

/// A small xorshift, so that the changes are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }
}

fn changed(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut data = seed.to_vec();
    for _ in 0..=rng.below(3) {
        if data.is_empty() {
            data.push(rng.byte());
            continue;
        }
        let at = rng.below(data.len());
        match rng.below(7) {
            0 => data[at] ^= 1 << rng.below(8),
            1 => data[at] = rng.byte(),
            2 => {
                data.remove(at);
            }
            3 => data.insert(at, rng.byte()),
            4 => data.truncate(at),
            5 => {
                let n = rng.below(16).min(data.len() - at);
                let piece = data[at..at + n].to_vec();
                data.splice(at..at, piece);
            }
            _ => {
                let other = rng.below(data.len());
                data.swap(at, other);
            }
        }
    }
    data
}

fn seeds() -> Vec<(String, Vec<u8>)> {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fuzz-seeds/package_parse");
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&path).unwrap(),
            )
        })
        .collect();
    found.sort();
    assert!(found.len() >= 3, "the seeds are in {}", dir.display());
    found
}

#[test]
fn the_seeds_are_packages_that_pass_the_shape_and_stop_at_the_mac() {
    // Made with another passphrase than the target's, so the file half ends at the MAC, as a file from a
    // thief would, and a read with the seed's own passphrase opens it.
    let own = bmp_password("a-passphrase-that-is-not-the-targets").unwrap();
    for (name, bytes) in seeds() {
        assert_eq!(package_parse(&bytes), Ok(()), "{name}");
        if name.starts_with("file") {
            let opened = read_with(&bytes, &own).unwrap();
            // A sequence that holds a line of text: nothing here is a key.
            assert_eq!(
                &opened.key_pkcs8[4..],
                b"this is a fuzz seed and not a key",
                "{name}"
            );
        }
    }
}

#[test]
fn the_reader_holds_on_changed_packages() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for (name, bytes) in seeds() {
        for _ in 0..1500 {
            let data = changed(&mut rng, &bytes);
            assert_eq!(package_parse(&data), Ok(()), "{name}: {data:02x?}");
        }
    }
}

#[test]
fn the_entry_takes_what_is_not_a_package() {
    for data in [
        &b""[..],
        b"\x30",
        b"\x30\x00",
        &[0u8; 64],
        &[0xffu8; 64],
        &[0x30u8; 300],
    ] {
        assert_eq!(package_parse(data), Ok(()));
    }
}
