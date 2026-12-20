//! RFC 7292 appendix B.2, the PKCS#12 key derivation, with SHA-1 (u = 20, v = 64).
//! It is plain hashing: no key derivation function from a library is involved.

use zeroize::Zeroizing;

use crate::{Error, legacy};

const U: usize = legacy::SHA1_LEN;
const V: usize = 64;

pub(crate) const ID_KEY: u8 = 1;
pub(crate) const ID_IV: u8 = 2;
pub(crate) const ID_MAC: u8 = 3;

/// Fills `out` with derived bytes. `pw` is the BMPString form of the passphrase, terminator
/// included (empty stays empty). Costs `iterations` hashes for each 20 bytes of output.
pub(crate) fn derive(
    id: u8,
    pw: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    if iterations == 0 {
        return Err(Error::Iterations);
    }
    // I = S || P, each repeated to a whole number of V byte blocks. It holds the passphrase.
    let mut i_buf = Zeroizing::new(Vec::with_capacity(rounded(salt.len()) + rounded(pw.len())));
    extend_cycled(&mut i_buf, salt);
    extend_cycled(&mut i_buf, pw);
    let mut input = Zeroizing::new(Vec::with_capacity(V + i_buf.len()));
    let mut chunks = out.chunks_mut(U).peekable();
    while let Some(chunk) = chunks.next() {
        input.clear();
        input.extend(core::iter::repeat_n(id, V));
        input.extend_from_slice(&i_buf);
        let mut a = legacy::sha1(&input);
        for _ in 1..iterations {
            a = legacy::sha1(a.as_ref());
        }
        let wanted = a.as_ref().get(..chunk.len()).ok_or(Error::Crypto)?;
        chunk.copy_from_slice(wanted);
        if chunks.peek().is_none() {
            break;
        }
        // B = A repeated to V bytes. Each V byte block of I becomes (block + B + 1) mod 2^(8V).
        let mut b = Zeroizing::new(Vec::with_capacity(V));
        extend_cycled(&mut b, a.as_ref());
        b.truncate(V);
        for block in i_buf.as_chunks_mut::<V>().0 {
            add_with_carry(block, &b);
        }
    }
    Ok(())
}

fn rounded(len: usize) -> usize {
    len.div_ceil(V) * V
}

fn extend_cycled(dst: &mut Vec<u8>, src: &[u8]) {
    dst.extend(src.iter().cycle().take(rounded(src.len())));
}

fn add_with_carry(block: &mut [u8], b: &[u8]) {
    let mut carry: u16 = 1;
    for (x, y) in block.iter_mut().rev().zip(b.iter().rev()) {
        let sum = u16::from(*x) + u16::from(*y) + carry;
        *x = u8::try_from(sum & 0xff).unwrap_or(0);
        carry = sum >> 8;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn bmp(text: &str) -> Vec<u8> {
        let mut v: Vec<u8> = text.bytes().flat_map(|b| [0, b]).collect();
        v.extend_from_slice(&[0, 0]);
        v
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn run(id: u8, pw: &[u8], salt_hex: &str, iterations: u32, n: usize) -> String {
        let salt: Vec<u8> = (0..salt_hex.len() / 2)
            .map(|i| u8::from_str_radix(&salt_hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let mut out = vec![0u8; n];
        derive(id, pw, &salt, iterations, &mut out).unwrap();
        hex(&out)
    }

    /// The published "smeg" vectors (key and IV, one iteration), and two values made by OpenSSL 4.1.1's own
    /// `openssl kdf PKCS12KDF`: a MAC key at 100000 iterations, and a 24 byte key from a 72 byte password and
    /// a 16 byte salt, which needs two blocks of password and two output chunks.
    #[test]
    fn agrees_with_published_and_openssl_values() {
        let smeg = bmp("smeg");
        assert_eq!(
            run(ID_KEY, &smeg, "0a58cf64530d823f", 1, 24),
            "8aaae6297b6cb04642ab5b077851284eb7128f1a2a7fbca3"
        );
        assert_eq!(
            run(ID_IV, &smeg, "0a58cf64530d823f", 1, 8),
            "79993dfe048d3b76"
        );
        assert_eq!(
            run(ID_MAC, &smeg, "0a58cf64530d823f", 100_000, 20),
            "aaf2d308a2c0a5398813cc2f2eb79d57eec65639"
        );
        let long = bmp("cobalt-meadow-lantern-orbit-velvet");
        assert_eq!(
            run(
                ID_KEY,
                &long,
                "000102030405060708090a0b0c0d0e0f",
                100_000,
                24
            ),
            "1357cf84fff69309f6c0e89d7574520f0b7cdf01fe505b00"
        );
    }

    #[test]
    fn zero_iterations_are_refused() {
        assert_eq!(
            derive(ID_KEY, &bmp("x"), &[0; 8], 0, &mut [0u8; 8]),
            Err(Error::Iterations)
        );
    }
}
