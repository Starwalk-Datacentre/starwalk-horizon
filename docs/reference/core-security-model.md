# How starwalk-ca does security (reference)

Read by the dashboard agent on 18 Dec 2026 from `starwalk-datacentre/starwalk-ca` at tag v2.1.0, commit `4dcb113`, read only. Nothing was built or run. Sources: `docs/security.md`, `docs/architecture.md`, `docs/agent-protocol.md`, `docs/rust/contract.md`, `CONTRIBUTING.md`, `Cargo.toml`, `deny.toml`, `.github/workflows/rust.yml`. This is the bar the platform is held to.

## The model in one paragraph

The CA host starts every connection and never listens. It reaches each node over SSH with a per node key that is pinned to one forced command, `ca-agent`, with `restrict`. The agent takes no command from the request: it answers a short list of verbs, and the commands those verbs run come from root owned templates on the node. So the CA host chooses which service, never what runs. Powers that would widen this (`allow_config`, `allow_self_update`) are off unless the node's owner turns them on in a root owned file. Everything a node sends back is hostile input. Every document ends with a table of what an attacker gets.

## The rules, as core states them

**Control plane host**

- Runs as an unprivileged user. Root opens only what needs root and passes it down as a file descriptor, then drops privileges (`setpriv`, no capabilities).
- Hardened systemd units: `ProtectSystem=strict`, `NoNewPrivileges`, no capabilities, a system call filter, write access to two directories.
- Passphrase sealed with `systemd-creds`, bound to the host. Root key can go offline, and `ca doctor` warns while it is on the host.
- No code from data: config and templates are parsed with fixed keys, never sourced or evaluated. Names are validated before they reach a path or a remote command.
- Secrets never on argv. Webhook URLs through a descriptor, masked in logs. Audit log redacts secret flags.
- Every changing command goes to an append only audit log.
- Releases are verified before anything runs: signed `SHA256SUMS` (sigstore), per tarball signatures, SLSA provenance, SBOMs.

**Control plane to node**

- SSH only, host keys pinned at enrollment before any secret is sent. A changed key is refused until re-pinned by an operator.
- No shell: forced command, exec channels only, no pty, agent, X11 or port forwarding, set on every connection.
- The node decides what runs. One sudo rule, to a root helper with fixed verbs. Templates not owned by root, or writable by others, are ignored.
- Keys never travel: the node makes its private key and sends a CSR. Only the public key is taken from the CSR. Names, usage and lifetime come from the CA's registry.
- Opt in powers, off by default, chosen by the node's owner, and listed by `ca doctor`.
- Fail closed: a change that does not validate, or a service that is unhealthy after reload, is rolled back on the node.
- Groups stop at the first failure, so a bad rollout stops at one node.
- Epoch fencing: a node refuses a control plane with a lower epoch than it has seen.
- Capabilities: the agent lists what it can do, and a newer control plane uses a newer verb only when the node lists it.
- Enrollment window: a temporary second sshd for at most 15 minutes, never touching the node's own sshd.

**Treat every node as hostile**

- Replies bounded: 5 minutes, 1 MiB, lines of 4096 bytes, control characters removed.
- Nothing from a node is executed. Files only ever go to a node, never from it.
- Every parser of node input is fuzzed.

**Code**

- Rust 2024, `unsafe_code = "forbid"` except one reviewed privilege module.
- `unwrap`, `expect`, `panic`, `todo` denied by workspace lints. Release builds `panic = "abort"`.
- Secrets zeroized on drop, never in argv, environment or logs, never on disk unencrypted.
- One crypto library: AWS-LC (`aws-lc-rs`). OpenSSL bindings banned in `deny.toml`.
- `Cargo.lock` committed, `--locked` everywhere, `cargo deny` and `cargo audit` on every PR, actions pinned by hash.
- Contract documents freeze formats and protocols. A change to the contract comes first, in the same PR, and tests read the contract's tables.
- Size and start up budgets checked in CI.

## What core says an attacker gets

| If this happens | They get |
|---|---|
| A node is taken, root included | That node's keys and certificates until they expire. No way back to the control plane or other nodes |
| The control plane is taken, root included | Certificate issuance and service reloads. No shell, no commands of their own, no files outside the certificate folder |

## What this means for the platform

A certificate verb is narrow. A deploy verb is not: "run this image" is running code on the node. If the platform held the authority to deploy the way the CA host holds the authority to renew, a taken platform would be code execution on every node, which is exactly Coolify's weakness. So the platform cannot copy core's model as is. It has to keep the same promise ("a taken control plane cannot run commands of its own choosing on nodes") by moving the authority for anything that runs code off the platform host and onto hardware keys held by people and policy held by each node. `docs/design.md` is built on that.
