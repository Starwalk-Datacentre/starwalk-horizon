# Phase 1 build plan: the spine

Status: **approved.** Rohan, 18 Dec 2026, asked "Approve the phase 1 plan?": "Approve it". That accepts the six decisions in section 12 as I proposed them. Written by the platform agent, 18 Dec 2026. It expands the phase 1 row of `docs/roadmap.md`. The contracts C1 to C9 are frozen, so this plan builds them. An independent review of this plan against the contracts found that they are not yet complete enough to build from. Section 6 lists what is missing, and step 1.0 settles it as a fourth review batch before any library is written. Order, not dates.

## 1. What this phase delivers

The first running platform, small and strict. One installer, a wizard, a web interface that only certificates reach, a node that connects out, and one verb end to end: an admin approves the deploy of a container by digest with a hardware key and a touch, the node checks it against its own policy, runs it, health checks it, rolls back if the check fails, and signs a receipt. Plus the read verbs: status, inventory and bounded logs.

It turns the nine contracts into nine programs and the libraries under them (section 3). It is the largest phase, so it is cut into seven steps. Each ends with something Rohan can run or read, and each is approved in his own words, as phase 0's batches were.

**Done when** (the roadmap's line, made checkable):

1. A deploy signed on Rohan's security key runs on a lab node.
2. Every refusal the contracts define is produced by a test that runs against the real node programs: 21 for intents (C2), 9 for bundles (C4), and those of C3, C5 and C6. All 133 tests and fuzz targets the contracts name, those of C10 included, exist and pass. 34 of the 133 are fuzz targets.
3. A new user with one fresh server reaches the sample app by following only the wizard, in single machine mode and in the two machine setup, in about ten minutes (C9 `first_run_time`).
4. A hostile Horizon, written as a test tool, tries every row of the attacker tables that concerns a taken Horizon, and none of them gets a deploy.
5. The static binaries are inside their size budgets. `cargo deny`, `cargo audit`, `clippy` and `rustfmt` are clean. Every fuzz target has run for at least 4 hours without a crash.
6. A release is built for both architectures in CI, signed with Sigstore on a pre release tag, and `get.sh` verifies it.

## 2. How the work is done

- **The rules in `CLAUDE.md` bind every crate.** No `unsafe` (the workspace forbids it). No `unwrap`, `expect` or `panic` outside tests (clippy denies them). Release builds abort on panic. Secrets are zeroized and never in argv, the environment or a log. One crypto library, AWS-LC. `Cargo.lock` is committed and `--locked` is used everywhere. `cargo deny` and `cargo audit` run on every change.
- **Core's shape.** The workspace layout, the toolchain pin, the lints, the release profiles, the supply chain policy, the CI jobs and the size budgets follow starwalk-ca (`~/CA-Control-Plane`, read only), so the two tools feel like one. I copy practices. I copy no code unless this plan lists it. Sharing crates with core is a phase 2 question, when the CA is built in.
- **The contract is the specification.** Where code and contract disagree, the code is wrong. If code meets a flaw in a contract, I stop and write a dated revision in that contract. If the revision changes what the contract means, I show it to Rohan first. A clarification goes in the maintainer's notes and work goes on.
- **Hostile data.** Everything from a node, from the CA or from the network is verified first, bounded, stripped of control characters, and then parsed in the separate low privilege process. Every parser has a fuzz target.
- **Dependencies are decisions.** Section 4 is the reason for the first set. A later one gets a written reason before it is added.
- **Signing and pushing.** I never push, tag or add a remote. At the end of each step I leave the work staged and give the commit commands. Rohan signs.
- **Reports.** Each step ends with what was built, which tests passed by name, what the demo shows, what was not verified, and the decisions that wait on Rohan.

## 3. What gets built

Working names, until the founder confirms them. The libraries live under `crates/`.

| Library | What it holds | Contracts | Used by |
|---|---|---|---|
| `sw-text` | The text format: strict parser and writer, every type, limits, the canonical form | C1 | all |
| `sw-sig` | SSHSIG reading and verification, key blobs, hardware and software keys | C1 6 | helper, agent listener, web, `sw` |
| `sw-docs` | The typed documents of C2 to C9 on top of `sw-text`, one schema each | C2 to C9 | all |
| `sw-policy` | The node's decisions as pure functions: order of checks, refusal codes, quorum, replay state, policy and bundle rules | C2, C3, C4 | helper, `sw`, tests |
| `sw-journal` | Receipts, the chain, building and verifying reports | C6 | helper, `sw`, parse |
| `sw-frame` | Agent protocol frames, limits and session rules | C5 | agent, agent listener |
| `sw-pkcs12` | Writing and reading the access package | C7 5 | issuer, `sw` |
| `sw-pki` | The certificate profiles and issuing | C7 3 and 4 | issuer |
| `sw-ui` | The HTML parts and the stylesheet of the design, no script | design | web, setup |
| `sw-testkit` | A software authenticator, document builders, a fake Horizon, a fake node, the hostile Horizon. Tests only, never in a release | all | tests |
| `sw-ref` | The second reader: a separate Rust reading of the contracts, written from their text, that shares no code with the product. It also makes the worked examples and the test vectors. Tests only, never in a release. It depends on `aws-lc-rs` and on nothing else, and `cargo xtask deps` checks that | all | tests |

| Program | Runs as | Contracts |
|---|---|---|
| `sw` | The admin, on their own machine | C8, C2 7, C6 9 |
| `swh` | Root, on the Horizon host | C9 10, C7 11 |
| `starwalk-horizon-web` | `swh-web` | C7, C8 |
| `starwalk-horizon-agent` | `swh-agent` | C5, C6 |
| `starwalk-horizon-parse` | `swh-parse` | C6 |
| `starwalk-horizon-issuer` | `swh-issuer` | C7 |
| `starwalk-horizon-setup` | `swh-setup` | C9 8 |
| `starwalk-node` | `swn-agent` | C5, C6 |
| `starwalk-node-priv` | Root, started by systemd for each connection | C2 to C6, C9 9 |

Everything we write is Rust (Rohan, 19 Dec 2026). The checks of the repository are in `xtask/`, which has no dependencies: `cargo xtask ci` runs locally what CI runs, and `docs-style`, `no-secrets`, `names`, `budgets` and `deps` are its parts. The only script files are the two installer stubs, `get.sh` and `node-install.sh`: a few lines of POSIX shell that download the Rust installer, check it and start it. Rohan agreed this exception, with SQLite and a browser side of HTML and CSS only, on 19 Dec 2026. On 22 Dec 2026 he agreed a fourth: the shell commands `sw node add` sends over SSH (`docs/design.md` section 15).

```
crates/             the libraries and programs above, and sw-ref, the second reader
xtask/              the checks of the repository, in Rust, no dependencies
fuzz/               one fuzz target for each fuzz name in the contracts
tests/vectors/      inputs with the verdicts the second reader gives, used by every Rust test
tests/rust/         names.tsv, the table of the tests and fuzz targets that the contracts name
tests/lab/          the scripts that make the Linux machines for testing
packaging/          release tarball, installer scripts, unit files, templates
.github/workflows/  rust.yml and release.yml, actions pinned by commit as core does
docs/               as now, plus docs/spikes/
```

## 4. Dependencies

A proposal. The PKI rows are confirmed or changed by spikes S2 and S3. Everything not listed is `std`. `x509-cert` only reads certificates here, and its builder is not used.

| Crate | Used by | Why |
|---|---|---|
| `aws-lc-rs` | all | The one crypto library: SHA-2, Ed25519, ECDSA P-256, HMAC, random. SHA-1 and HMAC-SHA1 only for the package profile (C7 5) |
| `rustls`, AWS-LC provider, TLS 1.3 only | node agent, web, agent listener, `sw` | Mutual TLS (C5, C7). Core uses it the same way |
| `tokio` (few features), `tokio-rustls` | the Horizon programs | Asynchronous I/O. Core's feature set is the start. The node programs use threads and no runtime, to stay small |
| `hyper`, `hyper-util`, `http-body-util` | web | The HTTP/1.1 server. The request parser is hyper's, not ours. Header size and count limits are set in its builder. Our own check refuses any `Transfer-Encoding` and requires `Content-Length`, and a timeout wraps reading the body, because hyper has neither |
| `maud` | web, setup | HTML templates: escaped by default, checked at compile time, no script. Version 0.28 is a week old and a rewrite, so 1.0 pins the version it uses |
| `rusqlite`, bundled SQLite | web, parse | `app.db` and `view.db`. Defensive mode, no trusted schema and no symlinks are set through its safe API. The static build needs a musl C compiler in CI, as core's AWS-LC build already does |
| `argon2` | web, setup | argon2id. The exception Rohan approved with batch C |
| `x509-cert` | issuer, `sw` | Strict DER reading of certificates. Core's choice. The web process and the agent listener do not need it: spike S2 read the serial and the name with `rustls-webpki`'s own types and a few lines of strict DER, with no extra crates |
| `rustix` | node programs, `swh`, web, agent listener, issuer | Safe system calls: sockets, peer credentials, file owners and modes, terminal. It lets our crates keep `unsafe_code = "forbid"`. As core. It has no `adjtimex`, see G12 |
| `listenfd` | the helper, issuer | Takes over the socket systemd hands in, which needs `unsafe` that the crate keeps inside itself |
| `zeroize` | everything with secrets | As core |
| `lexopt` | `sw`, `swh`, the helper | Argument parsing with no framework: 37 KiB where `clap` adds about 400 to 570 KiB |
| `rcgen`, AWS-LC backend, default features off | issuer, `sw-testkit` | Building certificates with name constraints. It has no URI constraint, so that one extension is written as raw DER. Spike S2 confirmed it on rcgen 0.14.12: the five profiles build, and the name constraints equal OpenSSL's byte for byte. The issuer wraps rcgen's key so that it is wiped, because rcgen does not. `time` becomes a direct dependency of the issuer. `ring` is banned in `deny.toml`, because rcgen defaults to it |

**No second crypto library is needed for the access package.** `aws-lc-rs` 1.20 has Triple DES behind its opt in `legacy-des` feature, and SHA-1 and HMAC-SHA1 without a feature. `sw-pkcs12` is our own small writer and reader on those, and only that crate turns the feature on, and the node programs must never carry it. Cargo unifies the features of one build, so every program is built on its own, with `cargo build -p <program>`, and the budgets script measures each one that way. Spike S3 confirmed the profile: macOS 27.2.1 imports the file, OpenSSL 4.1.1 and LibreSSL 3.3.6 read it, a reader of about 420 lines refused every hostile file in 100,600 mutations with no panic, and a read takes 29 ms. The alternative, the `p12-keystore` crate, uses RustCrypto's `des` and `cbc` and would need a written exception. Spike S3 counted it: `p12-keystore` would add 83 locked packages against 14, among them release candidates.

Test only: `libfuzzer-sys` through `cargo-fuzz`. There is no test framework crate. The second reader, `sw-ref`, may use `aws-lc-rs` and nothing else. The checks in `xtask` use `std` only. Tests use `std` and a seeded mutation helper in `sw-testkit`.

All programs are static musl binaries, built natively on x86_64 and aarch64 in CI, as core does. The node programs get `aws-lc-rs`, `rustls`, `rustix`, `zeroize`, `lexopt` and `std`, which keeps them near core's budget.

## 5. The seven steps

| Step | The question it answers | Size | Rohan sees or does |
|---|---|---|---|
| 1.0 Foundation, spikes and contract completion | Can the hard parts be built as the contracts say, and do the contracts say enough? | M | Five spike results, and batch D of the contracts, which he approves before 1.1 |
| 1.1 Verify | Does our verifier agree with OpenSSH and with the second reading, on every input? | M | The test list, fuzz hours, one real key touch |
| 1.2 The node, decisions | Does a real node refuse everything it must, keep honest state and sign true reports? | M | A transcript of the refusals on a Linux VM |
| 1.3 The node, actions | Does it deploy by digest, health check, switch and roll back? | L | A transcript of one deploy and one rollback |
| 1.4 The Horizon host | Can a first user install, set up, sign in, and see their own machine report? | L to XL | He does the single machine journey himself, with a stopwatch |
| 1.5 Change | Does a signed deploy reach a node through the whole system? | L | He signs a deploy with his security key from his Mac |
| 1.6 Release, harden, prove | Can anyone install it, and is it as strict as we say? | M to L | A signed pre release, the docs, the claims text |

Size is effort relative to the other steps. It is not a time. A step ends when its tests pass, never on a date.

### 1.0 Foundation, spikes and contract completion

**Builds.**
- A local git repository in this folder. Rohan adds the remote later. `.gitignore` has no rule for `*.pem`, because `docs/contracts/examples/access/` holds public certificates, and a check refuses any file with a private key. `.gitattributes` marks `docs/contracts/examples/**` as `-text`, as the contracts index asks.
- The workspace in core's shape: resolver 3, edition 2024, Rust 1.100.1 pinned in `rust-toolchain.toml`, the lints of `CLAUDE.md` as workspace lints, the `release` profile with abort on panic and the small `release-agent` profile, `clippy.toml`, `deny.toml` (bans OpenSSL bindings, `native-tls` and `ring`, allows only crates.io), the `fuzz/` crate.
- `cargo xtask ci` with its parts `budgets`, `names`, `docs-style`, `no-secrets` and `deps`, `cargo xtask fuzz` (apart from `ci`, because it needs the pinned nightly and `cargo-fuzz`), and `rust.yml` (the release workflow follows in 1.6). They were first written as shell and Python scripts, and became Rust on 19 Dec 2026, when Rohan decided that everything we write is Rust. `names` reads the test lists in the contracts and fails when a named test does not exist. Where core's CI is loose, ours is tighter: checkouts with `persist-credentials: false`, every tool pinned by version (cargo-fuzz and cosign included), and release tarballs that are reproducible (sorted, fixed time and owner).
- `tests/vectors/` (a few thousand mutated documents per contract with the verdicts of the second reader, which step 1.1 builds). `sw-testkit` with the software authenticator, and test certificates made with `rcgen`, so the fake Horizon does not wait for `sw-pki`.
- Five spikes. Each is throwaway code and a written result in `docs/spikes/`, no more than two pages:
  - **S1, rootless Podman from a root helper**, on Debian 13 and Ubuntu 24.04: how a system user runs a container from root owned templates, the memory and CPU limits, the health check, publishing on loopback only, the switch and the rollback, the registry allowlist, removal, and how one root helper serves a report while a long deploy runs. Research on 19 Dec says to expect this: Debian 13 ships Podman 5.4.2 with pasta and Ubuntu 24.04 ships 4.9.3 with slirp4netns, so the two differ. The likeliest design is Quadlet unit files that root places under `/etc/containers/systemd/users/<uid>/`, with lingering switched on for each app user. Memory and CPU limits go through `PodmanArgs` because Quadlet's `Memory=` needs Podman 5.5. Ubuntu 24.04 restricts user namespaces through AppArmor and has profiles by path, so the helper must call `/usr/bin/podman` exactly. A user's own containers policy overrides the system one, so the helper checks the registry itself and keeps that directory root owned. Containers may reach the host by default under pasta. All of this is reasoned or read from documents, and S1 tests each point on real machines. Result (19 Dec 2026, `docs/spikes/S1-rootless-podman.md` and `S1-recipe.txt`): plain user units, every Podman call through the user's manager, a slice bound set by root, a health check by the helper that survives the port forwarder, and a switch with a gap of 61 to 162 ms for a small app. It worked on both machines. An idle user manager costs 5.5 MiB and a small container 43 to 71 MiB, so 20 apps cost about 1 GiB.
  - **S2, mutual TLS and certificates**: rustls on AWS-LC with the C7 profiles. Build the certificates of `docs/contracts/examples/access/` in Rust and compare them with the OpenSSL ones, including the name constraints, the URI constraint as raw DER, and the 128 bit serial. Read the serial and name from a client certificate.
  - **S3, the access package**: write the legacy PKCS#12 profile on `aws-lc-rs` with `legacy-des`, import it on macOS, and read it back in `sw`.
  - **S4, the real security key**: Rohan runs `docs/spikes/s4-run.sh`, which makes one throwaway credential and three signatures, with four touches. The signatures verify with OpenSSH and with the second reader, and the product's verifier is checked against the same files in 1.1. Only the public key and the signatures are kept. This is the touch promised in phase 0. On a Mac it needs OpenSSH from Homebrew, because Apple's own `ssh-keygen` cannot use a security key (found at the first run, 19 Dec 2026).
  - **S5, sealing the CA keys** with `systemd-creds` when the issuer is an unprivileged user: who encrypts, who decrypts, and what happens on a host with systemd older than 250.
- **Batch D of the contracts** (section 6): the revisions and the new internal contract, written, checked as phase 0 checked its batches, and shown to Rohan. He approves them before 1.1 starts.

**Proves.** The CI commands run clean on an empty workspace on this Mac and on a Linux VM. The budgets check runs on a hello world binary. Each spike answers its question, or the decision list changes. Batch D passes the phase 0 checks.

**Rohan sees.** The five results and batch D. I then update this plan with what the spikes found, and show it before 1.1 starts.

**Result (19 Dec 2026).** Spikes S1, S2, S3 and S5 are done, and their results are in `docs/spikes/`. S4, the real security key, waits for Rohan to run `docs/spikes/s4-run.sh`. Batch D was approved on 19 Dec 2026 with "Approve it": twelve gaps closed in revision 4 of C1 to C9, and C10 added. The spikes changed this plan in these places. The web process and the agent listener need no `x509-cert`. Every program is built on its own with `cargo build -p`, because `legacy-des` must not reach the node programs. The node programs need the `release-agent` profile: a TLS client alone is 82 percent of 3 MiB at the normal profile, and 1.53 MiB at that one. Rootless Podman works as C9 9 now says, on Debian 13 and Ubuntu 24.04. `cargo deny` may flag `ring` in `Cargo.lock`, where a weak feature of rustls-webpki names it, although it is never compiled. The tests and fuzz targets the contracts name are 133, in `tests/rust/names.tsv`.

### 1.1 Verify

**Builds.** `sw-text`, `sw-sig`, `sw-docs` (the documents of C2 to C4 and of the new contract), `sw-policy` (the node's decisions for intents, policies and bundles, written against traits for files, state and the clock, so they run on this Mac), and a development tool, `sw-check`, that applies them to files. Also `sw-ref`, the second reader, which replaces the Python tools of phase 0.

**Proves.** The 26 named tests of C1 to C4 pass in their logic form (6 of them fuzz targets: `text_parse`, `sshsig_armor`, `sshsig_blob`, `intent_parse`, `policy_parse`, `owner_parse`). The parts of `policy_file`, `bundle_install` and `replay` that need real files, owners and restarts run in 1.2 on Linux, and the command behind `approval_view` is built in 1.5. The product and the second reader agree on every vector: accept or refuse, and the canonical bytes. `ssh-keygen -Y verify` agrees with our verifier on every signature vector, and on the real key signatures from S4. Each fuzz target has run 30 minutes.

**The second reader.** Rohan decided on 19 Dec 2026 that everything we write is Rust, so the Python tools of phase 0 are ported to `crates/sw-ref` and then deleted. A second reading is only worth something if it shares nothing with the first. So `sw-ref` depends on `aws-lc-rs` for raw hashes and for signing from fixed test seeds, and on nothing else. It is written from the contract text, not from the product, and `cargo xtask deps` fails the build if it ever depends on a product crate. The port is proven by building every worked example in `docs/contracts/examples/` again, byte for byte. Two outside checks stay independent of both readers: `ssh-keygen -Y verify` on every signature, and OpenSSL and LibreSSL on the certificates. The vectors are plain files in `tests/vectors/`, so any implementation can use them. The cost of the change: the second reader is now the same language as the first, and its independence rests on that rule and on the outside checks.

**Rohan sees.** The test list with results. `sw-check` run on the example intent and policy: accepted with two signers, then the same intent refused once for each of the 21 reasons, with its code.

### 1.2 The node, decisions

**Builds.** `sw-frame`, `sw-journal`, the documents of C5 and C6, `starwalk-node-priv` (two doors, one writer for state and the journal, verifies, signs reports and receipts; the deploy actions are a stub that records the decision), `starwalk-node` (connects out, frames, delivery, renewal, its own state directory), `node-install.sh` and the node layout, and the fake Horizon in `sw-testkit`. Linux only parts sit behind `cfg(target_os = "linux")`.

**Proves.** On Debian 13 and Ubuntu 24.04 virtual machines: the C5 and C6 lists against the fake Horizon (all their names except `replaced` and `rate_limits`, which belong to the real listener), the C2 to C4 lists through the real helper including the parts that were logic only in 1.1, all 21 intent codes and 9 bundle codes produced through the real helper, a report answered while a long action runs, and a receipt chain that `sw-check` verifies on the Mac. Both node binaries are measured against their budgets (section 8).

**Rohan sees.** A recorded transcript of the install and the refusal table.

### 1.3 The node, actions

**Builds.** The deploy actions of the helper with rootless Podman: pull by digest, health check, the switch of section 6 (G1), rollback, `remove`, bounded and cleaned logs. The rest of `node_install`.

**Proves.** Deploy of the sample image by digest. A failed first health check changes nothing. A failure after the switch is rolled back, and the old image is kept until the new version has passed its second check. `remove`. `logs_clean` on real container output. The registry allowlist holds against a user's own containers configuration. Limits for memory and CPU apply. An app container cannot reach the node's own loopback services (by the network option of C9 9). The helper makes the health checks itself from the host: it holds a TCP connection briefly, because the port forwarder can accept before the app listens, reads a real status line for http, and checks that the listener on the port belongs to the app's user.

**Rohan sees.** A transcript of one deploy, one refused image, one rollback.

**Needs from Rohan.** The Linux machines of section 7.

### 1.4 The Horizon host

**Builds.** `sw-pki`, `sw-pkcs12`, the issuer (with sealed keys), the web process with the people pages (section 9), the setup program, `swh` (golive, finish-setup, recover, enrol-local, setup, doctor basics), `sw-ui`, `get.sh` reading a local tarball, the agent listener and the parse process, and the SQLite schema.

**Proves.** The C7 list (10 names), C5 `replaced` and `rate_limits`, the C5 and C6 lists run again against the real listener and parse process, and from C9: `config_parse`, `person_parse`, `installer_preflight`, `installer_rerun`, `layout`, `setup_code`, `setup_golive` (three real units start), `setup_back`, `setup_finish` and `enrol_local`. A scripted TLS client checks a valid certificate, none, a wrong tree, an expired one, a revoked one, a serial Horizon never recorded. A revoked person is cut off within 5 seconds, a revoked node within 60. The access package imports on macOS and with OpenSSL. `swh recover` works.

**Rohan sees and does.** The single machine journey on a fresh Linux machine, with a stopwatch: installer, tunnel, wizard, import the package on his Mac, sign in, and see this machine reporting.

**Needs from Rohan.** About ten minutes at his Mac, and a fresh Linux machine.

### 1.5 Change

**Builds.** The C8 API and `sw` (login with the key, approve, node add, pin, replace and revoke, receipts check, logs, bundle submit), the proposal and server pages, the relay of owner bundles, and the two machine setup. The checksum check of the node release lives in `sw` from now, and the Sigstore check comes in 1.6.

**Proves.** The C8 list (10 names) and `approval_view` as the command. The roadmap's own line: a deploy signed on Rohan's key runs on a lab node, and each forged, replayed, expired, out of scope or unsigned intent is refused through the whole system, with a test. Both journeys.

**Rohan sees and does.** He signs a deploy with his security key from his Mac, watches it arrive, reads the receipt, tries the refusal scripts, and runs both journeys himself.

**Needs from Rohan.** A lab node (or two), his security key, and a free hour.

### 1.6 Release, harden, prove

**Builds.** The release workflow, in the shape of core's `release.yml` and `release-build.yml`: the tag must be on main and equal the version in `Cargo.toml`, compile jobs have read access only, the signing identity goes only to the jobs that attest and release, and everything is verified again before the release is created. Both Linux architectures for Horizon and node programs, and macOS and Linux builds of `sw`. Tarball, `SHA256SUMS`, Sigstore keyless signatures, a software bill of materials, provenance. The Sigstore checks in `get.sh`, `swh upgrade` and `sw`. `swh upgrade`, `--rollback`, `uninstall`, `backup`, `restore` and `doctor`. The budgets in CI. The hostile Horizon, complete, and a hostile node against Horizon. Long fuzz runs. The documents: README, install, verifying releases, the security model, `SECURITY.md` with security@starwalk.tech (private reports, as core does), and the narrow claims text.

**Proves.** From C9: `installer_verify`, `upgrade`, `backup`, `first_run_time` in CI. The hostile Horizon table (section 8). Every fuzz target at 4 hours. Budgets. `cargo deny` and `cargo audit` clean. A pre release tag signed by CI and verified by `get.sh`.

**Rohan sees.** The release dry run, the documents, and the list of what an outside reviewer should look at first.

**Needs from Rohan.** The repository on GitHub, which exists now, and to tag and sign the pre release.

## 6. What the contracts still lack

An independent reviewer read this plan against the nine contracts. I checked G4 to G8, G10 and G11 against the text and they hold. G3, G9 and G12 rest on the reviewer's reading and are checked again when batch D is written. Phase 0 said a contract could be wrong until code met it. This is that, found before the code. None is a reason to reopen the design. Each is settled in step 1.0 as **batch D**: dated revisions to C1 to C9 and one new contract, **C10, internal interfaces**, with the same checks as phase 0 and Rohan's approval before 1.1.

| # | What is missing or disagrees | Proposal | Touches |
|---|---|---|---|
| G1 | **How an app is reached, and what "switches" means.** C2 says the new version starts beside the old one and "switches". It has only the port inside the container. Nothing says which host port is published, where, or how a switch works with no proxy | The policy gets a port range for apps, such as 20000 to 20999. The helper gives each app one stable host port, keeps it in its state and reports it. Published on 127.0.0.1 only. A power to publish elsewhere is reserved, and absent in version 1. The new version is health checked on a temporary port from the range. The switch stops the old container and starts the new one on the app's port, a gap of seconds. A failure after the switch restarts the old version. A failed first check changes nothing. Zero downtime waits for the edge proxy in phase 3. The wizard and the app page show the SSH tunnel line that reaches the app | C2 3.1, C3, C6 |
| G2 | **The data directory.** C2 says `remove` leaves "the app's data directory". Nothing says an app has one, where, or who owns it | Version 1 apps have no data directory, volumes or mounts. The sentence goes. Volumes come with secrets and databases in phase 4 | C2 |
| G3 | **No contract for the internal interfaces:** the protocol on the helper's socket, the issuer's socket protocol, the files in `inbox/`, `outbox/` and `agent/`, the helper's state, journal and key files. `CLAUDE.md` wants every format versioned and frozen, and two root parsers have no fuzz target | A new contract, C10, with a version field, a limit set and a fuzz target for each | new |
| G4 | **The listener cannot answer `STORED` without reading the receipt.** C5 and C6 say the listener never parses receipts, and C5 7 has it answer each `RECEIPT` with `STORED`, which carries `epoch` and `rseq`, and the receipt is the only place they are. Nothing carries an enrolled node and its pinned key from the web process to the listener's `agent/` either | After the signature check, the listener reads `epoch` and `rseq` from the two fixed lines of the receipt's canonical form and refuses on any difference. The parse process does the full parse. C10 defines the node registry that the web process writes and the listener reads | C5 7 and 11, C6 2 and 9, C10 |
| G5 | **The node's TLS key is root only, and the agent must use it.** C9 9 keeps the TLS key and certificate in the helper's root only directory, but the unprivileged agent connects with them and writes the renewed pair | The agent has its own state directory, owned by `swn-agent`, for its TLS key, certificate and delivery queue. `enrol-begin` puts the new key there. The helper's directory stays root only | C9 9, C5 3 and 9 |
| G6 | **The helper's process model.** `Accept=yes` starts one root helper for each connection, yet state, journal numbers and replay checks need one writer. A deploy can take 600 seconds while a report is due in 5 | One helper service, activated once, with one writer for state and the journal, and a reader path that answers reports and logs while an action runs, under a lock rule written in C10. S1 tests it | C9 9, C2 6, C6 4, C10 |
| G7 | **Limits that cannot all hold.** C1 caps a document at 2048 lines. C6 allows 1000 apps in a report and C7 allows 4096 denylist entries, which need far more lines. C8 allows 32 parts and also returns 50 receipts, which is 100 parts | Set each cap to what fits: about 200 apps in a report, 300 denylist entries, 15 receipts a call. Or raise the line cap for those two formats. I will pick the first | C1 3.2, C6 6, C7 10, C8 3 and 5 |
| G8 | **`setup_back` cannot pass.** The web process imports `first-person` only when it has no people recorded, but going back makes a new serial for the person it already imported | While setup is unfinished, the web process imports `first-person` whenever the file exists, and replaces the first person's record | C9 8 |
| G9 | **`sw`.** C8 has no call for logs, although the roadmap has bounded logs. C9 builds `sw` only for Linux, and the admin's machine is a Mac. Where `sw` keeps the client certificate is deferred. The First run screen offers a Windows download. On a Mac, Apple's own `ssh-keygen` cannot use a security key, and C8 3 says only "OpenSSH 8.2 or later" (found at the S4 first run, 19 Dec 2026) | Add a logs call. Release macOS and Linux builds of `sw`, and take the Windows button off the screen until a build exists. `sw` reads the package and asks for the passphrase when it logs in, and keeps nothing on disk. `sw` finds an `ssh-keygen` that can sign (Homebrew's, by its path), checks before it asks for a touch, and says what to install when none can. C8 3 gets one sentence, and the founder decides whether it stays that way (C8 9) | C8 3 and 5, C9 3, the screens |
| G10 | **A node cannot be revoked by anyone but root.** C7 has `revoke` for nodes, but C8 has no call and C9 no command. The issuer has no export for `swh backup`. Listener certificate renewal has no owner | Add `sw node revoke` and its call, an issuer export operation, and the renewal timer to the issuer's list | C7 9 and 12, C8 5, C9 10 |
| G11 | **App user names.** `swa-<app>` is 44 characters for a 40 character app name, and Linux stops at 32 | The user is `swa-` and a short hash of the app name. The node's state maps app to user | C1 3.4, C9 9 |
| G12 | **Smaller holes.** What state the node trusts after a crash between the state write and the action. A clock behind the last epoch. Duplicate bundles. Fuzz targets for the `welcome`, `bye`, `workack` and `stored` documents. The helper unit's capabilities. **The clock check:** the contracts say to ask the kernel with `adjtimex`, and no safe Rust crate can (rustix lacks it, and there is an open pull request), so the helper asks `timedatectl show --property=NTPSynchronized`, which systemd derives from the same kernel state. **App users:** `useradd --system` allocates no subuid and subgid ranges, which rootless Podman needs, so the node installer and the helper add them. The node preflight also checks for `uidmap` and `dbus-user-session` | Each is a sentence in the contract it belongs to, and a name in its test list | C2 5, C6 4 and 5, C5 14, C9 9, C1 |

The node's policy file is not reported, only its version and digest (C6 6). So the Node policy page shows those and the text of the bundles Horizon relayed. The node's own file never leaves the node.

Version 1 intents also carry no environment variables, no arguments and no registry credentials. That is a stated limit and not a gap: sealed values are phase 4 (C2 3.2).

## 7. Where things are tested

| Where | What runs there |
|---|---|
| This Mac (macOS arm64, 8 CPUs, 8 GiB) | The libraries, `sw`, the Horizon programs up to TLS and the database, fuzzing, all unit tests and the vector tests |
| A Linux VM on this Mac (Lima, Debian 13) | The node programs, the installer, setup, the systemd units, Podman, the single machine journey. A second small VM for the two machine setup. 8 GiB allows two VMs of about 2 GiB |
| CI (GitHub Actions, Ubuntu 24.04 on x86_64 and arm64) | Lint, tests, supply chain checks, static builds, budgets, a 60 second run of every fuzz target, the release workflow. It needs the repository on GitHub |
| Lab servers (Rohan's: one or two small cloud servers, Debian 13 and Ubuntu 24.04) | Acceptance: both journeys, and the deploy signed on his key |
| Rohan's devices | The browser import and sign in (Safari, Chrome, Firefox on macOS) and the security key touches |

Not covered unless someone has the machines: Windows, and Linux desktops, for the access package and `sw`. C7 lists this as an open point.

Tools this Mac lacks, which the plan needs: `cargo-deny`, `cargo-audit`, `cargo-fuzz` with a nightly toolchain, `cosign`, and Lima. It has Rust 1.100.1, git, Docker and OpenSSH 10.5. Installing anything changes the machine, so Rohan decides (section 12).

## 8. How each step is checked

1. **Contract tests by name.** Each step's list passes, with the names the contract gives. `cargo xtask names` fails the build when a name has no test.
2. **Two readings.** Every parser is run on the vector files, and The product and the second reader (`sw-ref`) must agree on every input: accept or refuse, and the canonical bytes. `ssh-keygen -Y verify` must agree on every signature.
3. **Fuzz.** Every target runs 60 seconds in CI on each change. Each runs at least 4 hours before 1.5 is signed off. A crash fails the step. The corpus is kept: the `fuzz` job of `rust.yml` caches it between runs, and `cargo xtask fuzz` runs the same targets here, seeded from `tests/vectors/`.
4. **Lints and supply chain.** `cargo fmt --check`, `clippy -D warnings`, `cargo test --locked`, `cargo deny check`, `cargo audit --deny warnings`.
5. **Budgets,** by `cargo xtask budgets`, on the static binaries, as core does. Proposed, and final after step 1.2 measures them: `starwalk-node` and `starwalk-node-priv` 3 MiB each (core's numbers), `sw` and `swh` 8 MiB each, each Horizon program 12 MiB, and 10 ms for `version`. The number of crates in the node programs is measured at 1.2 and then may only go down. A rise needs a written reason.
6. **Real machines.** The Linux and journey tests run on VMs and lab servers, not only in CI.
7. **The hostile Horizon.** A test tool that speaks C5 with valid certificates and tries, one test each: every intent and bundle refusal code through the real helper; oversize, truncated, out of order and slow frames; a repeated `WORK`; a replaced session; withheld, reordered and replayed receipts and reports (which `sw-journal` must catch as `gap`, `restart`, `stale` or `forged`); an intent shown to `sw` that differs from the one relayed. Its twin, a hostile node, sends Horizon junk frames, oversize logs, control characters, forged signatures, a wrong node name and floods.
8. **The attacker pass on code.** At the end of each step I ask the attacker questions of the code that exists, and write the answers where the contracts' tables say they hold. If they do not, I revise the contract.
9. **What was not verified.** Every step report lists it, as phase 0 did.

## 9. The pages in phase 1

The design has 44 boards: 28 approved on 18 and 19 Dec 2026, and 16 drawn on 20 Dec 2026 for what those left out (forms, states that go wrong, errors, empty pages, phone and tablet), which he approved on 20 Dec 2026 ("Looks right"). The pages are server rendered with no script, and the stylesheet uses classes, not inline styles, so the content security policy can stay strict: `default-src 'none'`, `style-src 'self'`, `form-action 'self'`, `frame-ancestors 'none'`. The fonts are served by Horizon itself, never from a third party. The mockups use inline styles, so `sw-ui` rebuilds each part from the design's tokens and does not copy the markup.

| Boards | Phase 1 |
|---|---|
| Install | The installer's text output, not a page |
| Setup 1 to 6, First run home, Sign in (with activate) | Built. First run home offers `sw` for macOS and Linux only, until a Windows build exists |
| People, Add person, Manage person, Keys | Built |
| Proposals (list, detail with the command and the digest, a form to propose a deploy or a removal) | Built |
| Servers, Server, Add a server (shows the `sw node add` command) | Built |
| Audit log (receipts and sign ins), Node policy (read only: the version and digest each node reports, and the text of the bundles Horizon relayed) | Built, plain lists |
| Home | Thin: what waits for approval, servers, the status bar. No charts |
| App, Deployments, New resource | Thin: an app's state and the history of its intents and receipts, and a form for the one resource type, a container by digest |
| Propose a deploy, Propose a removal, Remove a server, Renew your certificate | Built, from the boards of 20 Dec 2026 |
| Sign in, Activation, Setup, Setup going live (the states that go wrong), Errors, Empty pages | Built as the states of the pages above |
| Phone and tablet | Built: the pages are laid out for 390, 820 and 1440 wide, by the rules on the Phone boards |
| Projects | Later. Apps are listed by node and environment. The project level comes with teams (phase 6) |
| Environment (secrets) | Later, phase 4 |
| Monitor | Later. Current values show on the Server page. Time series are not stored in phase 1 |
| StarWalk CA | Phase 2 |
| Screen map | Design only |

## 10. What is not in phase 1

Everything in phases 2 to 7 of the roadmap: the CA inside, domains and the edge proxy, secrets and databases, builds, teams and scopes, the service catalogue. Also: a Windows `sw`, custom roles, notifications, time series, streamed logs (logs are fetched on request, bounded), compose files, volumes, environment variables, private registries, zero downtime deploys, high availability, `.deb` and `.rpm` packages, and the demo container on a user's own computer (design 14.7). The sample app is a pinned third party image, so nothing is published to a registry from CI.

## 11. Risks, and what gives first

- **Rootless Podman from a root helper is the riskiest part.** S1 comes first. The two distributions ship Podman 4.9.3 and 5.4.2, with different network backends. If one cannot do it, the supported list gets shorter, and it never gets a weaker mode.
- **One root helper has to serve reports while a long deploy runs,** and keep one writer for its state (G6). S1 tests it before the helper is written.
- **Sealing the CA keys with an unprivileged issuer** is not as simple as it sounds (S5). The fallback is the root only key file C7 already allows.
- **The access package and certificates differ between systems.** macOS is tested. Windows, Linux, Firefox and Chrome are not, and a failure there is a second package profile.
- **Breadth.** Fifteen pages is a lot of interface. Section 9 is the line.
- **Code meets a contract flaw.** A dated revision, as above. Phase 0 was written so that this is cheap.
- **Memory.** 8 GiB limits the local VMs to two of about 2 GiB. The lab servers carry the rest.
- **CI needs the repository on GitHub.** It exists since 19 Dec 2026, and the first run passed. `cargo xtask ci` runs the same checks locally.
- **The spikes may change this plan.** I update it after 1.0 and show it before 1.1.

If something has to give, this is the order, and security is never on the list: the thin pages shrink to plain lists, then `backup` and `restore` move to a later release, then the doctor's checks beyond the basics, then the automated two machine journey (it stays manual). Never cut: the contract tests, the fuzz targets, the refusal tests, the hostile Horizon, the budgets, `cargo deny` and `cargo audit`.

## 12. What I need from Rohan

| # | Decision | My view |
|---|---|---|
| 1 | **Approve the plan and its seven steps,** each approved in his words | Yes. One approval at the end would let a flaw in step 1.1 cost everything built on it |
| 2 | **Batch D of the contracts** (section 6): revisions G1 to G12 and the new internal contract, written and checked in step 1.0, and approved by him before 1.1. Two of them change the product: G1, an app is published on loopback only and a deploy has a gap of seconds until the edge proxy of phase 3, and G2, version 1 apps have no data directory | Yes. He reviews the text before any code is written against it |
| 3 | **Tools and machines.** Install `cargo-deny`, `cargo-audit`, `cargo-fuzz` with nightly, `cosign` and Lima on this Mac (Homebrew has the first four, and Lima has a Debian 13 template), or he installs them. One or two small cloud servers for the acceptance runs, and his security key. Who tests the package on Windows and Linux | Lima for daily work, cloud servers for acceptance. I install only what he says yes to |
| 4 | **Git.** I run `git init` here (local only). I stage and he signs the commits. A GitHub repository when he settles question 7, for CI | Yes |
| 5 | **The sample app.** `traefik/whoami`, a small web server that echoes the request, pinned by digest, from Docker Hub. I checked on 18 Dec 2026 that it exists for amd64, arm64 and arm v7 and is about 5 MB compressed. The first policy allows `docker.io` | Yes. It needs no account, and CI publishes nothing. The release pins the digest that is current when it is cut |
| 6 | **Defaults taken with the plan unless he objects:** the pages of section 9, the strict policy with class based styles and self hosted fonts, the budgets of section 8, 4 hours of fuzzing per target, no code shared with core in this phase, and no second crypto library for the package (section 4) | Yes |
| 7 | **What is not Rust.** Everything is Rust, with these proposed exceptions: (a) the installer stubs `get.sh` and `node-install.sh`, a few lines of POSIX shell that only download, check and start the Rust installer, because a bare machine has nothing else to start with and one link is the adoption lever; (b) SQLite, a C library, for Horizon's two databases, linked into the web and parse programs only and kept behind one storage module; (c) the browser side is HTML and CSS only, with no JavaScript and no WebAssembly. Already agreed: AWS-LC as core has it, OpenSSH to sign on the admin's machine, and Podman and systemd on the node, which we drive and do not rebuild | Yes to all three. The pure Rust stores are years younger than SQLite, and a damaged record of what is deployed costs more than a rare C bug that needs SQL or a database file we never take from outside. Answered 19 Dec 2026: "Approve all three" |

## 13. Names

The crate names are working names, like the program names in the contracts, until question 6 is settled. A change is a mechanical edit.

## 14. Where each named test belongs

The 82 names of C1 to C9 as approved are in the first table. Batch D adds 51 more, in the second table: 27 of C10 and 24 added to C2 to C9. That makes 133 names, and 137 rows in `tests/rust/names.tsv`, because a few names are used by two contracts. A test that has a node half and a Horizon half (C5 `session_flow`, `delivery`, `renew`, `tls_profile`, `frame_parse`, the C6 parsers, and C7 `denylist_timing` for nodes) first runs against the fake side and runs again against the real one in 1.4. `policy_file`, `bundle_install`, `replay` and `approval_view` run their logic in 1.1 and their system part later, as the steps say.

| Step | Tests and fuzz targets |
|---|---|
| 1.1 | C1: `text_parse`, `text_roundtrip`, `text_limits`, `text_types`, `sshsig_armor`, `sshsig_blob`, `sshsig_vectors`. C2: `intent_parse`, `intent_fields`, `intent_order`, `image_registry`, `quorum`, `replay`, `approval_view` (the rendering). C3: `policy_parse`, `policy_rules`, `policy_file`, `policy_fallback`, `policy_example`. C4: `owner_parse`, `bundle_order`, `bundle_quorum`, `bundle_floor`, `bundle_powers`, `bundle_install`, `bundle_example` |
| 1.2 | C5: `frame_parse`, `frame_limits`, `hello_parse`, `work_parse`, `read_parse`, `csr_parse`, `session_flow`, `delivery`, `renew`, `tls_profile`, `wire_examples`. C6: `receipt_parse`, `report_parse`, `logs_parse`, `receipt_fields`, `report_fields`, `journal`, `chain_verify`, `report_freshness`, `logs_clean` (the library), `signing`, `wire_examples`. The system parts of `policy_file`, `bundle_install` and `replay` |
| 1.3 | C9: `node_install`. `logs_clean` on real container output |
| 1.4 | C7: `denylist_parse`, `person_parse`, `profiles`, `package`, `activation`, `login`, `serials`, `denylist_timing`, `renewal`, `recover`. C5: `replaced`, `rate_limits`. C9: `config_parse`, `person_parse`, `installer_preflight`, `installer_rerun`, `layout`, `setup_code`, `setup_golive`, `setup_back`, `setup_finish`, `enrol_local` |
| 1.5 | C8: `http_parse`, `parts_parse`, `api_docs`, `login`, `token`, `roles`, `signature_submit`, `enrol`, `enrol_verbs`, `api_examples`. The command behind `approval_view` |
| 1.6 | C9: `installer_verify`, `upgrade`, `backup`, `first_run_time` |

| Step | Added by batch D |
|---|---|
| 1.1 | C10: `hcall_parse`, `icall_parse`, `nodestate_parse`, `internal_docs`, `call_rules`, `nodestate_rules`, `lock_rule`, `loss_table`, `stored_answer`, `internal_examples` |
| 1.2 | C4: `bundle_duplicate`. C5: `welcome_parse`, `bye_parse`, `workack_parse`, `stored_parse`. C6: `receipt_lines`, `report_limits`. C10: `lframe_parse`, `receipt_position`, `journal_read`, `helper_doors`, `helper_limits`, `helper_reader_path`, `helper_crash`, `helper_files`, `enrol_files`, `agent_dir` |
| 1.3 | C2: `health_check`, `deploy_switch`. C9: `app_unit`, `slice_limits`, `app_user` |
| 1.4 | C5: `stored_lines`. C7: `cert_read`, `package_parse`, `package_refusals`, `export_keys`, `listener_renew`, `denylist_full`. C9: `issuer_keys`, `node_revoke_root`. C10: `inbox_read`, `issuer_doors`, `issuer_state`, `listener_stored`, `registry_flow`, `inbox_flow`, `outbox_flow` |
| 1.5 | C8: `logs_call`, `node_revoke`, `ssh_keygen_found` |

## What an attacker gets, if phase 1 is skipped or done badly

| If this happens | An attacker gets |
|---|---|
| A parser written before its tests and fuzz target | A hole in the program every node trusts |
| A node and Horizon that read one message two ways | A message one side accepts and the other means differently |
| Fuzzing left until the end | Crashes found after the formats are in use |
| A helper that does more than its fixed verbs | A root process that decides what the policy never allowed |
| A dependency added for convenience | A stranger's code inside a root process |
| An `unsafe` block, an `unwrap`, a secret in a log | The bug class the rules exist to close |
| A release built from a tree that was not locked | A binary that differs from the one that was tested |
| A wizard that was never run by a stranger | An install that works in a demo and fails for a first user, who then turns a safeguard off |
| Tests that only run on the developer's machine | A regression on the distributions we claim |
| The hostile Horizon left out | A taken Horizon whose tricks were never tried |
| Contracts that are incomplete when the code starts | Two programs that disagree about an interface nobody wrote down, found by an attacker |
| A root helper that handles two requests at once with no single writer | A state file written twice, or a replay accepted in the gap |
| A public claim before an outside review | A statement the tests do not support |
