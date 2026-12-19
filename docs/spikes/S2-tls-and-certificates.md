# Spike S2: mutual TLS and certificates

Run on 19 Dec 2026 by the platform agent, on one Mac. The code is throwaway and kept out of the repository. This note says what worked on these versions, and nothing more.

## Answer

| # | Question | Answer |
|---|---|---|
| 1 | Can rcgen 0.14 (AWS-LC, default features off) build every C7 profile? | **Holds with a change.** All five come out. The name constraints are raw DER and equal OpenSSL's extension byte for byte. C7 4 needs two clarifications |
| 2 | Do they verify with OpenSSL and macOS, and is a name outside refused? | **Holds as written.** The eight `openssl verify` lines of C7 4.1 give the listed results, also with `-x509_strict`. Names outside (DNS, IPv4, IPv6, email, URI) are refused by OpenSSL 4.1.1 and macOS 27.2.1. LibreSSL has one gap (change 4) |
| 3 | Does rustls (AWS-LC only, TLS 1.3 only) do mutual TLS with them? | **Holds as written.** 28 cases, on an IP address and on a DNS name: 26 asserted and as expected, 2 informational. webpki enforces the name constraints on client chains |
| 4 | Can the server read serial and name after the handshake? | **Holds with a change.** Three small readers work, with no ring and no OpenSSL. A serial check alone does not stop a thief with the access CA key (change 1) |
| 5 | Size and build time | **Inside the budgets, with one condition.** The node's TLS client alone is 82 percent of 3 MiB at opt level 3, so node programs need the size profile |

## What the contract must change

1. **C7 7.1 (second check), 12 (`issue-person`), 14 (`serials`).** After the handshake, compare the SHA-256 of the certificate with the one recorded at issue, not only the serial. `issue-person` returns it. `serials` adds: a certificate signed by the CA with a recorded serial and another key. Serials are not secret. Such a certificate got through on the serial alone (test P21) and was refused with the hash (P22). Without this, the "leaked access CA key" row of C7 15 does not hold.
2. **C7 4, first sentence.** Add: the serial is a positive DER INTEGER, so its content is 1 to 17 bytes (a leading zero byte is dropped, or added when the top bit is set). Readers pad to 16 bytes, refuse zero, negative, not minimal and over 128 bits, and never cut. webpki's `serial()` accepts all those bad forms, so the rule lives in our code.
3. **C7 4, table.** Add `subjectKeyIdentifier` (all certificates) and `authorityKeyIdentifier` (all but the roots), not critical. The examples and rcgen have both, and `profiles` says "no others".
4. **C7 3.1, tested table.** Add rustls-webpki 0.103.17: refused for all five kinds, and also for any email or URI name when the CA constrains that kind, even a permitted value. Add: LibreSSL 3.3.6 accepts `xhorizon.example.com` under a permitted `horizon.example.com`. The others refuse it.
5. **phase1-plan 4 (not a contract).** `x509-cert` is not needed in the web process or the agent listener. `time` becomes a direct dependency of the issuer.

## Method and numbers

Resolved by cargo: rustc 1.100.1, rcgen 0.14.12, rustls 0.23.49 (no `tls12` feature), rustls-webpki 0.103.17, aws-lc-rs 1.20.0 (aws-lc-sys 0.48.0, built by Apple clang, no cmake), x509-cert 0.2.5, tokio 1.54.2, tokio-rustls 0.26.6. macOS: `security verify-cert -c leaf -r root -p ssl -N -L`, a root file and no keychain. Clippy with `unwrap`, `expect` and `panic` denied is clean, and there is no `unsafe`.

**Q1.** OID, critical flag and value bytes match the OpenSSL files for basicConstraints, keyUsage, extendedKeyUsage, subjectAltName and nameConstraints. Key identifiers match in OID and length only (rcgen cuts SHA-256 to 20 bytes, OpenSSL uses SHA-1). Extension order differs. rcgen has no URI subtree, so the whole nameConstraints value is hand written. A node certificate is built from 32 public key bytes (a `PublicKeyData` impl), and the node's own key worked at the agent listener. rcgen's `KeyPair` is not zeroized on drop, so the issuer wraps it.

**Q2.** A common name with no alternative name: OpenSSL and macOS accept, LibreSSL refuses, as C7 3.1 says. macOS's SSL server policy refuses an Ed25519 server certificate (the OpenSSL example too), and LibreSSL 3.3.6 has no Ed25519. Only the agent tree is touched, and only rustls programs use it. Control: a CA with no constraints accepts the evil name everywhere, so the constraints do the refusing.

**Q3.** `with_protocol_versions(&[&TLS13])`, a mandatory `WebPkiClientVerifier`, no tickets. Each listener names its own CA as accepted issuer. Refused at the handshake: no certificate, another tree, expired, not yet valid, serverAuth only, a name outside, a node at the people listener and the reverse. webpki ignores the common name, so a certificate with no alternative name passes TLS and the serial check stops it. The client sees a TLS 1.3 refusal on its first read. OpenSSL 4.1.1 as client: accepted with a person certificate, refused with none or with a node certificate, and refused when limited to TLS 1.2.

**Q4.** A: x509-cert, parse only. B: webpki's `EndEntityCert` plus 25 lines for the common name. C: 90 lines of strict DER. All three read the same on 8 certificates (the OpenSSL examples included), refuse the same 12 crafted serials, and did not panic on 4132 damaged inputs each. A adds 10 crates, four of them the `syn` stack. B and C add none, and read only what webpki already parsed and chained. `cargo tree -i ring` prints "nothing to print", and `-i openssl-sys` finds no package. But `Cargo.lock` lists `ring`, from a weak feature of rustls-webpki (`ring?/alloc`). It is never compiled, and `cargo audit` reads that file.

**Q5.** macOS arm64, stripped, `lto = "fat"`, one codegen unit, `panic = "abort"`:

| Binary | opt level 3 | opt level z | `release-agent` |
|---|---|---|---|
| Server, std I/O, reader A | 2.52 MiB | 1.36 MiB | 1.57 MiB |
| Same, reader C | 2.45 MiB | 1.31 MiB | not built |
| Server on tokio and tokio-rustls | 2.58 MiB | 1.42 MiB | not built |
| Node style client (rustls only) | 2.47 MiB | 1.31 MiB | 1.53 MiB |

`release-agent` is the plan's profile: level 3, aws-lc-sys at `s`. Budgets: 12 MiB per Horizon program, 3 MiB per node program. Clean build of the std server: 30 to 42 s at level 3, 28 to 40 s at z (59 to 80 CPU seconds on 8 cores, two runs each, other jobs on the Mac). A further binary adds 4 to 9 s.

## What I could not test

`cargo deny` and `cargo audit` (not installed). Windows, Firefox, Chrome. Linux and musl static builds, so sizes are macOS arm64 only. What rustls does on a resumed session (off here). A certificate that ends while a connection is open. The 253 character limit of `<name>.<address>`.

## Again on x86_64, with Linux clients, 20 Dec 2026

Debian 13 on x86_64, built for `x86_64-unknown-linux-musl`.

- The mutual TLS matrix: 28 cases on an address and 28 on a name, none unexpected.
- The three serial readers: no panic on about 4100 damaged inputs each.
- A real login: the key of an access package (S3), held by NSS, over TLS 1.3. A client with no certificate and a TLS 1.2 client were refused.
- NSS 3.110 (Debian 13) and 3.98 (Ubuntu 24.04), and OpenSSL 3.5.10 and 3.0.13, accept a server certificate from the access CA only for its address and for names under `.invalid`. Another address, a DNS name, IPv6, an email, a URI and a name in the common name alone were refused.
- OpenSSL's default serial is 159 bits, and our reader refuses it as C7 4 says. The issuer makes its own serials.
- Sizes of the node style TLS client: 3.6 MiB at the release profile, 2.1 MiB at `release-agent`, 2.0 MiB with all code at level z. On the Mac above they were 2.47 and 1.53 MiB. The node budget is 3 MiB, so on x86_64 about 1 MiB is left for the rest of a node program.


## What an attacker gets

| If this goes wrong | An attacker gets |
|---|---|
| Only the serial is checked after the handshake | With a leaked access CA key and one known serial: a certificate Horizon accepts, and the login page |
| The name constraints are left out, or a URI entry is dropped | A certificate that people who imported the root would trust for other names |
| A serial is read with webpki's `serial()` as it is | A serial that looks like a recorded one, or a denylist entry that is missed |
| rcgen's key stays in memory after use | A person's private key from a dump of the issuer |
| TLS 1.2 or session tickets are switched on | A session that may skip the checks of 7.1 (not tested) |
