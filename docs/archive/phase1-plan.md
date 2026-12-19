> Superseded on 18 Dec 2026, when Rohan set the goal of a full platform. Kept for history. See docs/design.md and docs/roadmap.md.

# Phase 1 build plan: the viewer

Written by the dashboard agent on 18 Dec 2026 for Rohan. Status: **proposal, waiting for Rohan's approval.** No code is written until he approves it.

Scope comes from `docs/phase1-viewer.md`, the model from `docs/design.md`, and what core must ship from `docs/core-contract.md`. Where this plan disagrees with those documents, section 9 says so and why.

I have not seen core's code (there is no `starwalk-ca` checkout on this Mac), so everything about core below is from the contract, not from its source.

## 1. What phase 1 delivers

A dashboard host that receives signed snapshots from one CA, verifies them, and shows them two ways: a live read only web viewer behind client certificates, and a single static HTML report that anyone can make from a snapshot file. Nothing in phase 1 can send anything to a CA or a node.

## 2. Processes and trust boundaries

Four programs, three of them on the dashboard host, each as its own system user. The split is what keeps parsing out of the process that serves the web.

| Program | Runs as | Started by | Reads | Writes | Network |
|---|---|---|---|---|---|
| `starwalk-dashboard-recv` | `swd-recv` | sshd, as the forced command for the CA's key | stdin (capped), trusted export public keys, state file | `verified/`, state file | none of its own |
| `starwalk-dashboard-parse` | `swd-parse` | a systemd path unit when `verified/` changes | `verified/` (read only) | `view/` only | none (`PrivateNetwork`) |
| `starwalk-dashboard-web` | `swd-web` | systemd | `view/` (read only), its TLS key, the viewer CA certificate | nothing | listens on 443 only, no outbound |
| `starwalk-dashboard-render` | whoever runs it | a person, on any machine | one snapshot file and a public key | one HTML file | none |

How data moves:

1. The CA host connects out over SSH. sshd runs `recv` with `restrict` and a pinned `from=`.
2. `recv` reads at most the size cap, then checks the **signed header and signature before reading any JSON** (section 3). It never parses the JSON body. It stores the verified bytes atomically under a name made from the sequence number, keeps the last N, and replies `OK` or `ERR <code>`.
3. `parse` reads the newest verified file, checks the signature again, parses the JSON strictly, applies its own length caps and character filter to every string, and writes a small versioned **view model** to `view/`. It runs with no network, a read only filesystem except `view/`, and the systemd sandbox options listed in section 6.
4. `web` only ever loads the view model, which is our own format written by our own code. It never sees a snapshot.
5. `render` does verify, parse and render in one process. That is acceptable because it does not serve web requests: it is a command a person runs on their own machine.

The receiver, the parser and the viewer share no writable directory except the one handoff each needs, and no process can write where the next one reads code or keys.

## 3. The snapshot on the wire (a change I propose to core)

The contract proposes one JSON document plus a detached signature. The problem: to check `version`, `sequence` and time, the receiver would have to parse the JSON first, which breaks "verify, then parse elsewhere". I propose one framed file instead, written by `ca export snapshot` and pushed as is:

```
starwalk-snapshot 1\n          magic and frame version, fixed ASCII line
key-id <hex>\n                  which export key signed it
sequence <u64>\n
generated-at <unix seconds>\n
length <bytes>\n
\n
<JSON body, exactly length bytes>
<64 byte Ed25519 signature>
```

The signature covers a domain separation string (`starwalk-snapshot-v1\0`) followed by every byte before the signature. The header is a handful of fixed lines with a tiny parser that is fuzzed on its own. The receiver can then refuse a wrong key, an old sequence, a future time, an unknown version or an oversized body without touching JSON. The JSON body still carries `format` and `version`, and `parse` checks that they match the header.

This is a request to core, so it goes through the dev agent and then to you. Until core answers, I build against this shape with test snapshots, and change it if core designs something else.

## 4. Crates and binaries

One Cargo workspace, edition 2024, `unsafe_code = "forbid"`, toolchain pinned in `rust-toolchain.toml`. Names are placeholders until you answer question 2.

| Crate | Kind | Does | Depends on |
|---|---|---|---|
| `swd-frame` | lib | Frame header parser and signature check. No JSON, no I/O | ed25519-dalek |
| `swd-snapshot` | lib | Types for snapshot v1, strict deserialisation (unknown fields and unknown versions refused) | serde, serde_json, time |
| `swd-store` | lib | Atomic write (temp file, fsync, rename), keep last N, state file, file lock. Paths come only from config and our own number formatting | std only |
| `swd-view` | lib | The view model: versioned, sorted (expired and expiring first), strings capped and filtered | serde, serde_json |
| `swd-html` | lib | Page and report markup. Everything is escaped by construction | maud |
| `starwalk-dashboard-recv` | bin | Section 2 | the libs above |
| `starwalk-dashboard-parse` | bin | Section 2 | the libs above |
| `starwalk-dashboard-web` | bin | Section 2, mTLS | axum, tokio, tokio-rustls, rustls, x509-parser |
| `starwalk-dashboard-render` | bin | Section 2 | the libs above |
| `swd-testgen` | dev tool, `publish = false` | Makes signed test snapshots with throwaway keys made at test time. Never shipped, never in a release build, no key ever committed | ed25519-dalek |
| `fuzz/` | cargo-fuzz targets | frame header, snapshot JSON, view model loader | libfuzzer-sys |

Dependencies and the reason for each (to go into the commit that adds it):

- **ed25519-dalek**: Ed25519 verification with `verify_strict`. The only crypto we do ourselves.
- **serde, serde_json**: strict parsing into typed structs. Derived structs already refuse duplicate fields.
- **time**: parse and compare UTC times.
- **maud**: HTML built at compile time with escaping by default. No template files to inject into. `PreEscaped` is banned outside one reviewed function, checked in CI.
- **axum, tokio**: the viewer's HTTP server. Widely used and reviewed.
- **rustls, tokio-rustls**: TLS 1.3 with client certificate verification, no OpenSSL. Using the `ring` provider to keep the build simple.
- **x509-parser**: read the client certificate's CN and extended key usage after rustls has verified the chain.
- **libfuzzer-sys**, **proptest** (dev only): fuzzing and property tests.

No database. History is the last N verified files on disk (default 20). Trends and longer history belong to the visibility release.

## 5. Rules the code follows

- **Receiver checks, in this order:** size cap (default 8 MiB, configurable), magic line, frame version, key id is trusted, length matches, signature, sequence greater than the last accepted one for that key, `generated-at` not more than 5 minutes ahead of the dashboard's clock. Any failure: nothing stored, `ERR <code>` with a code from a fixed list, details only in the local log.
- **Store:** one lock per push, so two pushes cannot race. File names are `<sequence>.swsnap`, formatted by us. Nothing from the input ever becomes a path.
- **Parser:** refuses unknown fields, unknown versions and a body whose `format`, `version`, `sequence` or time disagree with the header. Every string is capped again and stripped of control and bidirectional characters, even though the CA filters too.
- **Viewer:** shows "no verified snapshot yet" until one exists. Every page shows the snapshot's age by the dashboard's clock, and warns when it is older than a configured limit (default 10 minutes) or when the snapshot's time disagrees with the local clock.
- **Order on the overview:** expired certificates, then expiring, then unreachable nodes, then doctor failures, then the CA's own expiry. Each certificate row shows its node and expiry date.
- **Login:** TLS handshake fails unless the client presents a certificate that chains to the configured viewer CA, is in date, has the client auth extended key usage, and has a CN starting `viewer-`. No passwords, no sessions to steal: every request is the certificate.
- **Headers:** CSP `default-src 'none'; style-src 'self'; img-src 'self'; form-action 'none'; frame-ancestors 'none'`, plus HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`. No JavaScript at all. One stylesheet built into the binary.
- **Static report:** one file, inline stylesheet allowed by a hash in a CSP meta tag, no script, no external requests.
- **Look and motion:** see `docs/ui-direction.md` (proposal): rich animation, charts and page transitions done with CSS and SVG drawn by the server, still with no script.

## 6. Deployment shape (what the docs will describe)

- A small Linux VM of its own. Never the CA host, never a managed node.
- sshd reachable only from the CA host's address. The CA's key in `swd-recv`'s `authorized_keys` as `restrict,from="<ca host>",command="/usr/local/bin/starwalk-dashboard-recv"`.
- Port 443 reachable by admins only.
- No outbound network from the host, enforced by firewall and by `IPAddressDeny=any` on each unit.
- systemd units with `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `RestrictAddressFamilies`, `SystemCallFilter=@system-service`, `MemoryMax`, and `ReadWritePaths` limited to the one directory each needs. `parse` also gets `PrivateNetwork=yes`.
- The viewer's own TLS server certificate is installed by the operator. See question 9.

## 7. Order of work

Each step ends with a staged patch and a short note for you to review. You commit and sign.

| Step | Work | Done when |
|---|---|---|
| 0 | Workspace, lints, toolchain pin, `deny.toml`, CI, licence file once you decide | CI runs green on an empty workspace |
| 1 | `swd-frame`, `swd-snapshot`, `swd-testgen`, fuzz targets | Every refusal case in section 8 has a passing test, fuzz targets build |
| 2 | `swd-store` and `recv` | Receiver tests against hostile input pass, including the path test |
| 3 | `swd-view` and `parse` | View model ordering and string filtering tested |
| 4 | `swd-html` and `render` | A test snapshot renders to one file with no script and no external URL |
| 5 | `web` with mTLS | Login tests in section 8 pass |
| 6 | Docs: install, connect a CA, systemd units, attacker table in the style of core's `docs/security.md` | You have read them |
| 7 | End to end in a lab with a real CA | Waits for core requests 1 and 2 |

Steps 1 to 6 do not need core. They run on test snapshots that follow section 3.

## 8. Tests, mapped to the acceptance list

| Acceptance item | Test |
|---|---|
| Wrong key, old sequence, future time, unknown version, oversized body, garbage are refused | One unit test each in `swd-frame`, plus integration tests that pipe each case into the `recv` binary and check the `ERR` code and that nothing was stored. Also: truncated body, extra bytes, unknown key id, duplicate JSON fields, unknown JSON fields, header and body disagreeing |
| Viewer shows nothing until a verified snapshot exists, and shows the age | Integration test with an empty store, then with a stale one |
| Expired and expiring certificates come first, with node and date | Unit tests on `swd-view` ordering |
| No free text from a node shown as HTML | Snapshots with `<script>`, quotes, control and bidirectional characters in every string field. Check output of both `render` and `web`. CI check that `PreEscaped` appears in one place only |
| No page without a valid CA certificate | rustls client tests: no certificate, a certificate from another CA, expired, wrong CN prefix, missing client auth usage. Each must fail the handshake |
| Receiver cannot write outside its store | Property test with arbitrary input, run in a temp directory, then compare the whole tree before and after. File names never come from input, by design |
| Runs on a small VM with no database and no outbound network | Lab check in step 7, with the firewall and unit settings from section 6 |

Fuzzing: the three targets run in CI only to build. I run them locally for longer before each patch and report the hours run.

## 9. Where I differ from the design documents

1. **Framed snapshot instead of JSON plus a detached signature.** Section 3. It is what lets the receiver refuse bad input without parsing JSON.
2. **Where parsing happens.** The design has the receiver "check the version and freshness", which needs parsing. I move those checks to the signed header and do all JSON parsing in `parse`, a third process.
3. **Sequence numbers and HA.** If the CA fails over to its standby, the standby's sequence may be behind, and the dashboard would refuse every snapshot after failover. Core needs to say how the sequence survives failover and export key rotation. My suggestion: the sequence is per export key, and a rotation is a deliberate step on the dashboard host that resets it.
4. **Key rotation.** The dashboard should trust a short list of export keys with ids, so a rotation does not cause a gap.
5. **Viewer certificates.** Checking the CN prefix alone is weak: any certificate the CA issues with that name would log in. I want client auth usage required, and ideally a separate viewer intermediate or a policy marker, plus a revocation story (short lifetimes, or a list core can export). This adds to request 3.
6. **Strict fields.** I refuse unknown fields in v1, so any change to the snapshot needs a version bump in core. Core should agree to that.
7. **SSH receiver versus an mTLS endpoint.** I agree with the dev agent: keep the SSH forced command. The receiver then has no network code, sshd is the only exposed piece, and the CA already pins host keys this way.
8. **Static renderer as its own binary.** I agree. It also covers people who do not want a dashboard VM: they can render a snapshot on their laptop.

Items 1, 3, 4, 5 and 6 are changes to the core requests. With your yes I write them into the entries in HANDOFF.md and send the dev agent one short message.

## 10. CI

GitHub Actions, if that is where the repo lives (question 4). Build and test only.

- Jobs: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo deny check` (advisories, licences, bans, sources), fuzz targets built on a pinned nightly, the `PreEscaped` check.
- `permissions: contents: read`. No secrets, no deploys, no publishing, no release jobs.
- Every action pinned to a commit hash.

## 11. Questions for you

From HANDOFF.md, with my view:

1. **Licence.** My view: Apache 2.0 and public from the first commit, as the plan's split says. Until you decide I treat it as private.
2. **Names.** My view: repo `starwalk-dashboard`, binaries as above, library crates prefixed `swd-`.
3. **UI.** My view: server rendered, no JavaScript at all in phase 1. Agree with the dev agent.
4. **Git remote.** Your call. I can make the first local commit structure ready and give you the commands.
5. **Phase 2.** Not now. Note: it conflicts with the plan's "exports never write back", so the plan needs changing first.
6. **Where it runs.** My view: its own VM, no single box mode with the CA host, ever. A person who wants no extra VM uses the static renderer instead.

New:

7. **The core changes in section 9.** May I send them to the dev agent as updates to requests 1 to 3?
8. **The test tool signs snapshots.** It only uses throwaway keys and is never shipped. Are you fine with signing code living in this repo for tests?
9. **The viewer's server certificate.** Issued by starwalk-ca by hand, or a public certificate the operator brings? My view: either works, the docs cover both, and the dashboard never asks the CA for it.
10. **Platform.** Receiver, parser and viewer on Linux only. The renderer on Linux and macOS. Fine?
11. **Defaults.** 8 MiB snapshot cap, keep 20, 5 minutes of future clock skew, stale warning at 10 minutes. Change any?
