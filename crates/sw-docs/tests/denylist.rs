#![cfg(test)]
//! `denylist_parse` (contract C7 14): the entry of the fuzz target on every case of `tests/vectors/denylist`
//! and on a few hundred changed copies of each, the same on every run. What the readers say about each case is
//! checked against the second reader by `sw-check vectors`; this holds the invariants of the entry: a code that
//! the reader never gives, a list that the writer does not give back byte for byte, a rule that breaks.

use std::path::PathBuf;

use sw_docs::Denylist;
use sw_docs::fuzz::denylist_parse;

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

fn cases() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/denylist");
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let path = e.unwrap().path();
            (path.extension().is_some_and(|x| x == "in")).then(|| {
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read(&path).unwrap(),
                )
            })
        })
        .collect();
    found.sort();
    assert!(found.len() >= 10, "the cases are in {}", dir.display());
    found
}

#[test]
fn the_entry_holds_on_every_vector() {
    for (name, bytes) in cases() {
        assert_eq!(denylist_parse(&bytes), Ok(()), "{name}");
    }
}

#[test]
fn the_entry_holds_on_changed_copies_of_every_vector() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let mut read = 0usize;
    let mut total = 0usize;
    for (name, bytes) in cases() {
        let copies = if bytes.len() > 20_000 { 40 } else { 400 };
        for _ in 0..copies {
            let data = changed(&mut rng, &bytes);
            assert_eq!(denylist_parse(&data), Ok(()), "{name}");
            total += 1;
            read += usize::from(Denylist::parse(&data).is_ok());
        }
    }
    assert!(read > 0 && read < total, "{read} of {total}");
}
