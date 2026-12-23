# Contracts

The written formats and protocols that phase 1 will build. Each one is a contract: if the code and the contract disagree, the code is wrong, and a change starts in the contract. The plan for this folder is `../phase0-plan.md`, approved by Rohan on 18 Dec 2026.

## Status

| Id | Contract | File | Batch | Status |
|---|---|---|---|---|
| C1 | Conventions | `conventions.md` | A | Frozen, approved 18 Dec 2026 |
| C2 | Intent | `intent.md` | A | Frozen, approved 18 Dec 2026 |
| C3 | Node policy | `node-policy.md` | A | Frozen, approved 18 Dec 2026 |
| C4 | Policy bundle | `policy-bundle.md` | A | Frozen, approved 18 Dec 2026 |
| C5 | Agent protocol | `agent-protocol.md` | B | Frozen, approved 18 Dec 2026 |
| C6 | Reports and receipts | `reports-and-receipts.md` | B | Frozen, approved 18 Dec 2026 |
| C7 | Access | `access.md` | C | Frozen, approved 18 Dec 2026 |
| C8 | Proposal API | `proposal-api.md` | C | Frozen, approved 18 Dec 2026 |
| C9 | Release and install | `release-and-install.md` | C | Frozen, approved 18 Dec 2026 |
| C10 | Internal interfaces | `internal-interfaces.md` | D | Frozen, approved 19 Dec 2026 |

A contract is frozen when Rohan approves its batch. The status line of each contract quotes his words and the date. Batch C also added revision 2 to C1 (the type `host`). All nine contracts of phase 0 are frozen, and phase 0 is done. Revision 3 (19 Dec 2026) renamed the product StarWalk Horizon: names only, and one key in `starwalk-nodeconf`. Revision 4 (batch D, 19 Dec 2026) closes twelve gaps in C1 to C9 and adds C10. Rohan approved it on 19 Dec 2026, and C10 is frozen with it. Both are listed in `conventions.md` section 11. Revision 5 (20 Dec 2026) writes down what building step 1.1 settled. Among other things, an app gets no swap (C9), an owner key is touched to sign (C4), and the node state, the serial record (C10) and the receipt (C6) each accept a little more. Rohan approved it on 20 Dec 2026, and it is listed there too. Revision 6 (20 Dec 2026) writes down what building step 1.2 settled. Among other things, an item refused for its signatures can be decided again (C5, C10), and the agent sends a receipt before the report that names it (C5). Rohan approved it on 20 Dec 2026, and it is listed there. Revision 7 (20 Dec 2026) writes down what building step 1.3 found. Among other things, an app's bound covers two containers while a new version is checked (C9), and recovery counts no refusal (C10). Rohan approved it on 20 Dec 2026, and it is listed there. Revision 8 (20 Dec 2026) writes down what testing step 1.4a on Linux found: when Horizon's address is an IP address, the certificate of the people listener carries a second name (C7). Rohan approved it on 20 Dec 2026, and it is listed there. Revision 9 (20 Dec 2026) writes down what running step 1.4b under systemd found. The registry and the outbox get groups that the programs that use them are in (C9, C10), and no TLS session is resumed (C5, C7). Rohan approved it on 20 Dec 2026, and it is listed there. Revision 10 (20 Dec 2026) adds what building step 1.4c found: the first person's certificate is handed to the web process with its SHA-256 (C9). Rohan approved it on 20 Dec 2026, and it is listed there. Revision 11 (21 Dec 2026) says that the setup program keeps the wizard's answers in memory (C9). Rohan approved it on 21 Dec 2026, and it is listed there. Revision 12 (22 Dec 2026) writes down what building step 1.5a found: where `sw` keeps your certificate, what its commands are, which refusal is which, and that a node's report does not say how many signers it asks for (C8, C2). Rohan approved it on 22 Dec 2026, and it is listed there. Revision 13 (22 Dec 2026) lets the setup unit call `seccomp`, which Ubuntu's Podman needs (C9), and matches a node's receipt by the intent's digest too (C10). Rohan approved it on 22 Dec 2026, and it is listed there. Revision 14 (22 Dec 2026) says how `sw` adds, pins and revokes a server, and where it keeps a node's pinned key (C8). Rohan approved it on 22 Dec 2026, and it is listed there. Revision 15 (22 Dec 2026) lets the agent delete a receipt that a replaced report key signed (C5, C10), and has `sw` keep the policy a server already has (C8). Rohan approved it on 22 Dec 2026, and it is listed there. Revision 16 (22 Dec 2026) adds `sw receipts`, `sw logs` and `sw bundle submit` to C8. Revision 18 (22 Dec 2026) has Horizon take a bundle out of its outbox once the server would only answer it as a duplicate (C10). Rohan approved it on 22 Dec 2026, and it is listed there. Revision 17 was withdrawn before it was applied. Revision 19 (23 Dec 2026) fixes the backup file and what restore and rollback do (C9). Rohan approved it on 23 Dec 2026, and it is listed there. Revision 20 (23 Dec 2026) has the installer put Horizon back on the data that `swh uninstall` keeps (C9). Rohan approved it on 23 Dec 2026, and it is listed there. Revision 21 (23 Dec 2026) makes the first hour shorter: `sw` in one line, a trial key in one command, a `reload` that says what is wrong, and a report that says how long an approval may live (C6, C8, C9 and C10). Rohan approved it on 23 Dec 2026, and it is listed there. Revision 22 (23 Dec 2026) has the installer's last line lead to the guide in this repository (C9). Rohan approved it on 23 Dec 2026, and it is listed there.

## How a contract is laid out

Purpose, who writes it and who reads it, the format with an example, limits, order of checks, what is refused, versions, worked examples, open points, the tests and fuzz targets phase 1 must write (names only), and last, **what an attacker gets** as a table.

## Working names

Used in the contracts until the founder confirms them. A change is a mechanical edit.

| Thing | Working name |
|---|---|
| Horizon's web process | `starwalk-horizon-web` |
| Its agent listener | `starwalk-horizon-agent` |
| Its parser process | `starwalk-horizon-parse` |
| Its certificate issuer | `starwalk-horizon-issuer` |
| Its setup program | `starwalk-horizon-setup` |
| System users for those five | `swh-web`, `swh-agent`, `swh-parse`, `swh-issuer`, `swh-setup` |
| The node agent, unprivileged | `starwalk-node` ("the agent") |
| The node's root helper | `starwalk-node-priv` ("the helper") |
| The admin CLI | `sw` |
| The root tool on the Horizon host | `swh` |
| System user of the node agent | `swn-agent` |
| System user of an app on a node | `swa-<hash>`, from the app's name (C9 9) |

## Terms, used the same way everywhere

| Term | Meaning | Defined in |
|---|---|---|
| node | A server that runs apps and has a node agent. Named by a `name` | C2 |
| app | A named thing a node runs. Its first intent creates it | C2 |
| environment | A named group of apps with a signer count, such as `production` | C3 |
| person | A name in a policy's `[signer]` section. Owns one to four keys | C3 |
| signer | A person whose signature counts for an intent | C2 4.1 |
| owner | The holder of an owner key, which signs policy bundles | C4 |
| intent | A signed request to change one app on one node | C2 |
| policy | The file only root edits that says what a node allows | C3 |
| bundle | A policy and the owner's signature | C4 |
| generation | The per app number that only goes up | C2 |
| request digest | SHA-256 of an intent's bytes, shown as the first 6 and last 4 hex characters | C2 7 |
| short reference | The first 8 characters of an intent's id | C2 3 |
| namespace | The SSHSIG label for one use of a signature | C1 6.1 |
| frame | One message on the agent connection: a type, parts and their lengths | C5 4 |
| work | An intent or a bundle that Horizon hands to a node | C5 7 |
| report | The node's signed state, sent every 30 seconds | C6 6 |
| receipt | The node's signed decision on one intent or bundle, chained to the one before | C6 5 |
| journal, epoch | The node's append only list of receipts, and its number, made from a time | C6 4 |
| pin | A key an admin's `sw` has saved for a node, so it need not trust Horizon for it | C6 9 |
| access CA, agent CA | Horizon's two certificate authorities. The first signs people's certificates, the second signs nodes' | C7 3 |
| issuer | The one process that holds the CA keys | C7 3.2 |
| access package | A `.p12` file with a person's certificate, its key and the access CA root, and its passphrase | C7 5 |
| activation code | 8 characters, one use, 24 hours, entered on a new person's first sign in | C7 6 |
| denylist | The serials of certificates that no longer work | C7 10 |
| session token | What `sw` receives after it answers a challenge with its key | C8 4 |
| setup code | The 8 characters in the link the installer prints | C9 8 |

## What was checked

**Batch A**

- **The attacker pass.** Every field and message of C1 to C4 was asked three ways: a taken Horizon, a taken node, a hostile network. The answers are the tables at the end of each document.
- **The two readings pass.** A throwaway reference parser was written for the format in C1, in Python. Its Rust successor is `sw-ref`, in `crates/sw-ref/`. The three example documents are canonical under it. 12,000 random mutations of them were tried: 11,764 were refused, 236 were accepted, and every accepted one was byte for byte what the writer produces.
- **The consistency pass.** Every field table in C2 and C3 and the owner table in C4 was compared with the reference parser's schema: names, types and which are required. The refusal codes used in the documents were compared with the ones defined. They match.
- **The examples pass.** The examples in `examples/` were made with a software stand-in for a security key, and OpenSSH's `ssh-keygen -Y verify` accepts every signature. The stand-in's Ed25519 was first checked against the RFC 8032 test vector.

**Batch B**

- **The attacker pass,** as above, for C5 and C6.
- **The two readings pass.** The reference parser was extended with every document of C5 and C6, and a frame reader and writer. 14,400 random mutations of the twelve example documents: 14,173 refused, 227 accepted, and every accepted one canonical. 9,000 mutations of three example frames: 7,432 refused, and every one that was accepted writes back to the same bytes. The accepted ones changed only bytes inside a part, which the layer above checks.
- **The consistency pass.** Every field table in C5 and C6 was compared with the reference schemas, including the lists of allowed values. They match.
- **The examples pass.** The documents in `examples/wire/` are signed by a real OpenSSH key and verified by OpenSSH. The receipt chain (receipt 2 follows receipt 1, the report names receipt 2) was checked by script. Two real frames are stored as files and parse.

**Batch C**

- **The attacker pass,** as above, for C7 to C9.
- **The certificate pass.** Real certificates were made with OpenSSL 4 for both CAs, a person, both listeners and a node. Each verifies only for its own use and under its own CA. The name constraints of the access CA were tested on OpenSSL 4.1.1, LibreSSL 3.3.6 and macOS 27.2.1 (Security.framework). A constraint on the address alone let a certificate for another kind of name through on OpenSSL 4 and macOS, so the profile also permits, for every other kind of name, one value that cannot exist. With it, every rogue certificate was refused on all three. LibreSSL refused a person certificate that has only a common name, so person certificates carry one alternative name.
- **The package pass.** Five PKCS#12 profiles were imported into a temporary keychain on macOS 27.2.1 (the search list was checked unchanged and the keychain deleted). Only 3DES with a SHA-1 MAC imported. Windows and Linux were not tested.
- **The two readings pass.** The reference parser was extended with the ten documents of C7 to C9. 12,000 random mutations of the ten example documents: 11,684 were refused, 316 were accepted, and every accepted one was byte for byte what the writer produces.
- **The consistency pass.** Every field table was compared with the reference schemas: names, types, which are required, allowed values. Every worked example in a document equals its file. The eight certificate commands in C7 behave as printed. Every cross reference points at a section that exists.
- **The examples pass.** The login answer is signed with a software stand-in for a security key. OpenSSH verifies it with the namespace `starwalk-request` and refuses it with `starwalk-intent`. The enrolment proof is signed by a real OpenSSH key and verifies with `starwalk-csr`. The challenge's `cert` equals the SHA-256 of the example certificate.

Not checked: Windows, Firefox, Chrome and Linux certificate handling, and the whole installer and setup flow, which is only written down.

None of this replaces an outside review. It is a design checked on paper and against OpenSSH, and nothing is built.

## Checking the worked examples

From the `examples/` folder, with OpenSSH 8.2 or later:

```
ssh-keygen -Y verify -f allowed_signers_intent -I admin-lead -n starwalk-intent -s intent.admin-lead.sig < intent
ssh-keygen -Y verify -f allowed_signers_intent -I admin-dev  -n starwalk-intent -s intent.admin-dev.sig  < intent
ssh-keygen -Y verify -f allowed_signers_owner  -I owner      -n starwalk-policy -s policy.sig            < policy
shasum -a 256 intent policy owner
```

From `examples/wire/`:

```
ssh-keygen -Y verify -f allowed_signers_node -I app-1 -n starwalk-report -s receipt1.sig < receipt1
ssh-keygen -Y verify -f allowed_signers_node -I app-1 -n starwalk-report -s receipt2.sig < receipt2
ssh-keygen -Y verify -f allowed_signers_node -I app-1 -n starwalk-report -s report.sig   < report
ssh-keygen -Y verify -f allowed_signers_node -I app-1 -n starwalk-report -s logs.sig     < logs
ssh-keygen -Y verify -f allowed_signers_csr  -I app-1 -n starwalk-csr    -s csr.sig      < csr
shasum -a 256 receipt1 receipt2 report
```

And from `examples/api/`:

```
ssh-keygen -Y verify -f allowed_signers_request -I admin-ops -n starwalk-request -s challenge.sig < challenge
ssh-keygen -Y verify -f allowed_signers_enrol   -I app-3     -n starwalk-csr     -s enrol.sig     < enrol
```

The certificate commands for `examples/access/` are in C7 4.1.

The files hold public keys, public certificates and signatures only. The keys they came from were made for this and thrown away. Keep the example files byte for byte: in git, mark them `-text` so line endings are never changed.

## What an attacker gets

| If this happens | They get |
|---|---|
| Someone reads this folder | A description of the platform's formats, which are meant to be public. No key, token or customer data is here |
| Someone takes a key from the examples | A public key and a signature that mean nothing: the keys are test values, and sign nothing in any real system |
| A contract and the code disagree | The code is wrong. The test lists in each document are how that is found |
