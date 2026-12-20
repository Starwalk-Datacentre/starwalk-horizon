//! The entry of the fuzz target `cert_read` (contract C7 14) on what the fuzzer starts from, and on a few
//! thousand changed copies of it that are the same on every run. The fuzz target runs the same entry for a minute
//! on every change, and for hours before a step is signed off; this keeps a broken invariant from waiting that long.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use sw_pki::fuzz::cert_read;
use sw_pki::{Serial, inspect, read_client};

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

/// One to four edits of a copy: a bit flipped, a byte set, a byte taken out or put in, the end cut off, a piece
/// repeated, two bytes swapped.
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
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fuzz-seeds/cert_read");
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
    assert!(found.len() >= 8, "the seeds are in {}", dir.display());
    found
}

#[test]
fn the_seeds_are_certificates_that_the_reader_takes() {
    for (name, der) in seeds() {
        let seen = inspect(&der).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(seen.not_before < seen.not_after, "{name}");
        // The roots have no `clientAuth` only reading of interest to the listeners, but every kind is read whole.
        assert_eq!(cert_read(&der), Ok(()), "{name}");
        // What a listener sees after the handshake: a client certificate has a serial, a name and a digest.
        if ["person", "node"].iter().any(|kind| name.starts_with(kind)) {
            let client = read_client(&der).unwrap();
            assert_eq!(Serial::from_hex(&client.serial.to_hex()), Ok(client.serial));
        }
    }
}

#[test]
fn the_reader_holds_on_changed_certificates() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut taken = 0usize;
    let mut total = 0usize;
    for (name, der) in seeds() {
        for _ in 0..5000 {
            let data = changed(&mut rng, &der);
            assert_eq!(cert_read(&data), Ok(()), "{name}: {data:02x?}");
            total += 1;
            taken += usize::from(read_client(&data).is_ok());
        }
    }
    // Some of the changes leave a certificate that is still read, and most do not: both ends are looked at.
    assert!(taken > 0 && taken < total, "{taken} of {total}");
}

#[test]
fn the_entry_refuses_what_is_not_a_certificate() {
    for data in [
        &b""[..],
        b"\x30",
        b"\x30\x00",
        &[0u8; 64],
        &[0xffu8; 64],
        b"-----BEGIN CERTIFICATE-----",
    ] {
        assert_eq!(cert_read(data), Ok(()));
        assert!(read_client(data).is_err());
    }
}
