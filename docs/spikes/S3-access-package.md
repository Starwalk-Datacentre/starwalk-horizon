# Spike S3: the access package on aws-lc-rs

Run on 19 Dec 2026 by the platform agent. The spike code is throwaway and lives outside the repo.

## Answer

1. **Holds as written.** aws-lc-rs 1.20.0 with `legacy-des` has Triple DES CBC, SHA-1 and HMAC-SHA1. No second crypto library.
2. **Holds as written.** A writer of about 320 lines makes the C7 profile. macOS 27.2.1 imported it and listed the identity. OpenSSL 4.1.1 (with and without `-legacy`) and LibreSSL 3.3.6 read it.
3. **Holds.** Our reader, about 420 lines, refuses every case asked for. 100,600 mutated files caused no panic.
4. **Holds.** A full read takes 29 ms at 100000 iterations. A wrong passphrase takes 4 ms.
5. **Holds with a change.** The BMPString form matters even for ASCII. An empty passphrase is two things to macOS, so C7 must say never empty.
6. **Holds as written.** After the writer and after the reader, a scan of process memory found no passphrase, key or derived key, only 8 byte IVs. The scan ran on Linux, not macOS.

## What the contract must change

- **C7 section 5, profile line.** State what was built, so two programs make one file: the algorithm by OID `1.2.840.113549.1.12.1.3` (RFC 7292 `pbeWithSHAAnd3-KeyTripleDES-CBC`, OpenSSL `pbeWithSHA1And3-KeyTripleDES-CBC`); 100000 iterations in the MAC and both encryptions; 16 byte salts; the key as one shrouded key bag; both certificates in one encrypted data content; the MAC over the whole authenticated safe; `localKeyID` the SHA-1 of the person's certificate; `friendlyName` on the key and that certificate; DER throughout.
- **C7 section 5, passphrase line.** Add: ASCII only, never empty, hashed as UTF-16BE with a terminating zero pair.
- **C7 section 5, new paragraph on reading.** `sw` refuses a file over 64 KiB, iterations outside 1 to 1,000,000, a salt outside 8 to 64 bytes, more than 4 contents or 8 bags, no MAC, any other algorithm or bag type, and bytes left over. It checks the MAC before it decrypts.
- **Plan section 4.** The items are named `SHA1_FOR_LEGACY_USE_ONLY` and `HMAC_SHA1_FOR_LEGACY_USE_ONLY`, and all legacy items are `#[deprecated]`. Cargo unifies features inside one build, as aws-lc-rs warns. So "only that crate turns the feature on" holds only if each program is built with `cargo build -p <program>`.

## Method and numbers

Rust 1.100.1, macOS 27.2.1 arm64, aws-lc-rs 1.20.0, aws-lc-sys 0.48.0, zeroize 1.9.2, OpenSSL 4.1.1, LibreSSL 3.3.6. The memory scan ran the same crate on Debian 13 aarch64 in a local container.

**1. Items.** `cipher::DES_EDE3_FOR_LEGACY_USE_ONLY`, `UnboundCipherKey::new`, `PaddedBlockEncryptingKey::cbc_pkcs7` and `less_safe_encrypt`, `PaddedBlockDecryptingKey::cbc_pkcs7` and `decrypt`, `EncryptionContext::Iv64`, `DecryptionContext::Iv64`, `iv::FixedLength<8>`; `digest::SHA1_FOR_LEGACY_USE_ONLY`, `digest::digest`; `hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY`, `hmac::Key::new`, `hmac::sign`, `hmac::verify` (constant time). The RFC 7292 key derivation is 58 lines of plain hashing in our code. It matches the published vectors and OpenSSL's `kdf PKCS12KDF`. Pregenerated bindings exist for `aarch64-apple-darwin` and both `linux-musl` targets, so `legacy-des` needs no `bindgen`. The crate has no `unsafe` and passes the workspace lints.

**2. Commands.**

```
security create-keychain -p <test> <scratch>/t.keychain-db      # then unlock-keychain
security import s3.p12 -k <scratch>/t.keychain-db -f pkcs12 -P <passphrase>   # then find-identity, delete-keychain
openssl pkcs12 -info -in s3.p12 -passin file:pass.txt -noout    # 4.1.1 with and without -legacy, and LibreSSL
```

macOS: import exit 0 in 0.5 s, `1 identities found`, `0 valid identities found` (not trusted yet, as C7 says). No dialog appeared, the search list and default keychain were unchanged, and the keychain was deleted. OpenSSL extracted a certificate, root and key equal to the inputs.

**3. Reader.**

| Input | Result |
|---|---|
| Wrong passphrase; one flipped bit in the MAC or the body | `Mac` |
| Every prefix of a valid file; one byte added at the end | refused; `trailing bytes` |
| Length fields `84 ff ff ff ff`, `83 ff ff ff`, `82 ff ff`, `80` | refused in under 5 ms, nothing allocated from a length |
| 1,000,001 iterations in the MAC; 2,000,000 in the key bag | `Iterations`, before any hashing |
| An algorithm OID or a bag type changed | `Unsupported` |
| OpenSSL 4.1.1 default; its `-legacy` (RC2 certificates); LibreSSL default | refused: MAC algorithm, then encryption algorithm twice |
| OpenSSL or LibreSSL with 3DES, SHA-1, 100000 iterations | accepted, contents equal |

Seeded mutations with unwinding on, so a panic would be counted: 600 on the real file, 40,000 on a 100 iteration file, and 30,000 each on the certificate and key bag contents (changed, re-encrypted and re-MACed, so the inner parsers run). 0 panics, slowest read 5.8 ms. Accepted cases changed nothing, or changed bytes inside a certificate or PKCS#8, which the reader leaves to the TLS stack.

**4. Time** (30 runs, release build, this Mac).

| Work | Median |
|---|---|
| Write (two encryptions and the MAC: 7 derived blocks) | 29.6 ms |
| Read, right passphrase | 28.8 ms |
| Read, wrong passphrase (MAC block only) | 4.1 ms |
| Read of a package at the cap, 1,000,000 iterations | 287 ms |
| `security import` of the same file | 480 ms |

**5. Passphrase form.** One package, with the passphrase hashed in different forms.

| Form hashed | macOS | OpenSSL 4.1.1 | LibreSSL | Ours |
|---|---|---|---|---|
| UTF-16BE and `00 00` (the profile) | imports | reads | reads | reads |
| No terminator; raw ASCII; UTF-16LE | refused | refused | refused | refused |
| Empty, as `00 00` | refused (`-P ""`) | accepts | accepts | that form only |
| Empty, as zero bytes | imports (`-P ""`) | accepts | accepts | that form only |

**6. Hygiene.**

| Secret | Held in | Wiped by |
|---|---|---|
| Passphrase text | the caller | the caller, as `Zeroizing<String>` |
| Passphrase as BMPString and the derivation buffers that repeat it | `Zeroizing<Vec<u8>>` | our code |
| PKCS#8 plaintext | the library's `Document`, then one `Zeroizing<Vec<u8>>` sized first so padding cannot move it | the library, our code |
| 3DES key, IV, MAC key | `Zeroizing<[u8; N]>` | our code. The library's copies wipe on drop (source read) |
| SHA-1 `Digest` values in the loop | the stack, a `Copy` type | nothing: no way |
| The key `sw` reads | `Opened.key_pkcs8`, `Zeroizing<Vec<u8>>` | our code. rustls keeps its own copy (S2) |

The harness writes a package, reads it back, and stops at four points. A separate `dd` process took the memory from `/proc`, and Python computed the patterns outside the process (its key derivation reproduced the file's MAC, and OpenSSL decrypted the key bag with its key). A first dump taken from inside the process added copies and was dropped. Counts:

| Searched for | cp0 inputs loaded | cp1 package written | cp2 inputs wiped | cp3 package read, all wiped |
|---|---|---|---|---|
| Passphrase text; PKCS#8 and its scalar | 1 | 1 | 0 | 0 |
| Passphrase as BMPString; MAC key; both 3DES keys | 0 | 0 | 0 | 0 |
| The two IVs, 8 bytes, derived | 0 | 2 | 2 | 3 |

The copy at cp0 and cp1 is the harness's own buffer. The IVs are stale `Digest` values and add nothing an attacker with the file lacks. Not searched: the DES key schedule and HMAC context. The library wipes both on drop, but keeps the schedule inline, so a move may leave a copy on the stack.

**The alternative.** `p12-keystore` 0.4.3 would add 83 locked packages (110 tree entries against 14) to the issuer and `sw`, among them release candidates (`cms 0.3.0-rc.2`, `pkcs12 0.2.0-rc.0`), `x509-parser` and the RustCrypto `des`, `cbc`, `rc2`, `aes`, `sha1`, `sha2`, `hmac` and `pbkdf2` crates. It needs a written exception to the one crypto library rule, on top of argon2. It has no `ring` or OpenSSL. I did not test whether it writes this profile or reads hostile files safely.

## What I could not test

- Windows, Firefox, Chrome and Linux desktops, and a double click import or browser use on macOS. Only `security import` ran.
- Builds for the `linux-musl` targets and x86_64. Only macOS arm64 and Debian 13 aarch64 (glibc) were built.
- A memory scan on macOS: `gcore` answered "insufficient privilege".

## Again on x86_64, with NSS, 20 Dec 2026

Debian 13 on x86_64, built for `x86_64-unknown-linux-musl`: the 13 tests pass. A package written there imported with `pk12util`, key and all, into NSS 3.110 (Debian 13) and NSS 3.98 (Ubuntu 24.04). NSS is what Chrome and Firefox use on Linux, and it judged the person certificate valid for a TLS client. OpenSSL 3.5.10 and 3.0.13 read the package without `-legacy`. Not tested: the import screens of the browsers, and Windows.


## What an attacker gets

| If this goes wrong | An attacker gets |
|---|---|
| A package is stolen without its passphrase | An encrypted file. 100000 iterations of SHA-1 and 3DES, with 64 bits of passphrase, stand in the way |
| A hostile file is given to `sw` | A refusal. Size, counts, algorithms and MAC are checked before real work |
| The writer or reader differs from C7 by one byte | A package one system imports and another refuses |
| A memory dump of the issuer or `sw` after the work | No passphrase, key or derived key from this code, only IVs. Copies the caller or rustls keep are outside this test |
| `legacy-des` is unified into the node programs | Triple DES code in a program that never calls it |
