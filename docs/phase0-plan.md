# Phase 0 build plan: the contracts

Status: **approved, and done.** Rohan, 18 Dec 2026, asked "Do you approve the phase 0 plan?": "Approve it". He then approved the three review batches, A, B and C, each with "Approve it", all on 18 Dec 2026. Written by the platform agent, 18 Dec 2026. It expands the phase 0 row of `docs/roadmap.md`.

## 1. What this phase delivers

Written contracts for every format and protocol that phase 1 will build. No code.

A contract is the document the code is written against. If the code and the contract disagree, the code is wrong. Core works the same way: its protocols are frozen in a contract document and a change starts there (`docs/rust/contract.md` in starwalk-ca).

Why first. The platform's promise rests on a few formats being read the same way by programs that do not trust each other. The intent that an admin's laptop signs and a node verifies is the clearest case. A format that can be read two ways is a hole, and it is cheaper to close it on paper than to find the second reading in code.

Done when: Rohan has approved all three review batches in section 5, each in his own words, quoted with the date in the status line of the contract.

## 2. Three changes to the roadmap, for Rohan's yes

1. **Two contracts are added.** The proposal API between `sw` and Horizon (C8), and the release and installer layout (C9). Phase 1 needs both, and both are formats that people and programs depend on.
2. **The CA snapshot and the CA request move to phase 2.** Core owns one side of each, and its dev agent designs the generic version (core requests 1, 2 and 4 in `docs/core-contract.md`). Writing our half first would decide core's half for it.
3. **A conventions document comes first (C1).** Sizes, names, time, encoding and refusal rules are stated once instead of nine times.

The roadmap is edited only after approval.

## 3. The contracts

All files go in `docs/contracts/`, with an index that shows the status of each. The roadmap's list maps onto them like this: intent is C2, node policy is C3, owner signed policy bundle is C4, agent protocol is C5, agent report and signed server report are C6, access package is C7.

| Id | Contract | What it settles | Design section | Depends on |
|---|---|---|---|---|
| C1 | Conventions | The one text format, limits, names, time, order of checks, refusal codes, versions | 7, 12 | none |
| C2 | Intent | What a signed change contains, how it is signed and counted, replay and expiry, what `sw approve` shows | 3, 4 | C1 |
| C3 | Node policy | The file only root edits: signers, environments, images, limits, powers | 4, 14.6 | C1, C2 |
| C4 | Policy bundle | Policy signed by the offline owner key, relayed by Horizon, checked by the node | 12 | C1, C2, C3 |
| C5 | Agent protocol | How a node connects out, what is exchanged, enrolment and renewal | 2, 4, 14.4 | C1 to C4 |
| C6 | Reports and receipts | What a node reports, and the signed, numbered reports and receipts that make lying visible | 7, 12 | C1, C5 |
| C7 | Access | The access package, activation code, certificate profiles, denylist, sessions, passwords, recovery | 13 | C1 |
| C8 | Proposal API | How `sw` signs in, fetches an intent, submits a signature, enrols a node | 3, 13 | C2, C6, C7 |
| C9 | Release and install | Release files and checks, installer steps, system users and units, the setup program | 14 | C3, C7 |

Reserved, not written in phase 0: sealed secrets (phase 4, the intent has a typed `sealed` field waiting), build provenance (phase 5, policy has a `builders` field waiting), the CA snapshot and request (phase 2).

## 4. What each contract must settle

Each bullet is a question the document has to answer. Where I already have a view it is written after "Proposal".

### C1 Conventions

- **One text format for everything signed or read from outside.** UTF-8, line oriented, `key = value`, the first two lines `format` and `version`. One canonical form: fixed key order, one space around `=`, `\n` line ends, no trailing spaces, no repeated key, no unknown key. What a person sees is exactly the bytes that are signed. Proposal: this, in the same family as core's agent protocol (line oriented, arguments checked against fixed patterns). Weighed in the document: JSON with a canonical form, and CBOR. Both leave more room for two readings, and a person cannot read CBOR before signing it.
- **Limits** for every format: bytes, lines, line length, items per list. No nesting.
- **Names and ids:** fixed patterns as in core (`^[A-Za-z0-9][A-Za-z0-9._-]*$` for names), ids are 128 random bits in lowercase hex, digests are written `sha256:` and 64 hex characters.
- **Time:** UTC seconds as integers, expiry always absolute. How much clock skew a node tolerates, and what a node does when its own clock is not synchronised (proposal: refuse every intent and say why).
- **Order of checks for anything from outside:** signature, then size and time, then control characters, then parse, and in which process (design section 7).
- **Refusals:** a fixed list of short codes. Never free text from the sender. What is logged and what never is (secret fields).
- **Versions:** an unknown version is refused, never guessed. How a version 2 arrives: contract first, the old version accepted for a stated time, the node policy says which versions it accepts.
- **One signature scheme:** SSH signatures (SSHSIG) with a namespace per use, `starwalk-intent`, `starwalk-policy`, `starwalk-report`, `starwalk-request`. One verifier for everything, and anyone can check a sample with `ssh-keygen -Y verify`.
- **Names:** the table of programs, users, paths and ports (section 8, item 3).

### C2 Intent

- **Fields:** id, creation and expiry times, node, app, generation, the action, its typed parameters, a reason text of bounded length. The per node, per app generation is the ordering rule.
- **Verbs for phase 1:** deploy by digest, roll back, and the reads (status, inventory, bounded logs). Every other verb is reserved, with the rule for adding one: contract first, then its class, then its typed fields.
- **Rollouts across nodes:** one intent per node and app. How a later node learns that an earlier one succeeded without trusting Horizon (proposal: the later intent carries the earlier node's signed receipt, see C6).
- **Signatures:** key types accepted (`sk-ssh-ed25519@openssh.com`, and `ssh-ed25519` only where the node's policy allows software keys), the touch flag required, the PIN optional by policy. The exact verification steps are written out, because the node verifies with aws-lc-rs and not with an SSH library (one crypto library, `CLAUDE.md`).
- **Signers:** what counts as two different signers, where the count is made (on the node, from its policy), what is signed (the canonical intent) and what is not (the list of signatures).
- **Replay and order:** what a node remembers (ids until expiry, the highest generation per app, the highest policy version, the highest report number), where, how it survives restart and restore, and what happens if it is lost (proposal: refuse all intents until root resets it, and say so).
- **The approval view:** what `sw approve` prints, and the short request digest the admin compares. The CLI computes the digest itself from the bytes it fetched.

### C3 Node policy

- **Fields:** signers with their scope, environments with their signer counts, allowed registries and by digest only, limits, and the powers with their defaults: config, self update, software keys, all off.
- **The file:** root owned, not a link, mode no wider than 0644. A policy version number that only goes up.
- **An invalid file:** the node keeps the last good policy, refuses changes, and says so. It never guesses.
- **Who edits it:** root, by hand, or an owner signed bundle (C4). The document says plainly that root on a node can always change its own file.
- **Single machine mode:** the installer writes the first policy, root owned, from the signing key the user pasted (design 14.5).

### C4 Policy bundle

- **Contents:** the full policy text, the target nodes, a version and a valid from time. Signed by the owner key, which is a hardware key kept offline.
- **The trust anchor:** the owner public key sits in a root owned file on each node. Changing it is root only.
- **Downgrade and relay:** only a higher version is accepted. Horizon relays and cannot forge. A bundle that fails any check changes nothing.
- **Replacing the owner key:** root on each node. The document says what a lost owner key costs.

### C5 Agent protocol

- **Direction:** the node connects out. Horizon has an agent listener, apart from the people listener and from the web process.
- **Transport:** TLS 1.3 with mutual authentication, the node's name in its certificate (`node-<name>`), and Horizon's identity pinned at enrolment.
- **Messages:** hello (versions, clock), fetch, work (intents and bundles), report, receipt, enrol, renew. Each is a framed message with a fixed header and a payload in the conventions format. Proposal: a small framed protocol of our own over TLS, not HTTP. Nothing but our parser is exposed on that listener, and it is easy to fuzz. The alternative, HTTP with a framework, is a much larger parser to trust.
- **Bounds:** sizes, timeouts, rates, back off, and what Horizon does with a node that misbehaves.
- **Enrolment and renewal:** the node makes its own key and a signing request. The certificate reaches it through `sw node add`, over the admin's SSH, after an admin with the right role approves. Renewal happens over the session. What changes when starwalk-ca is connected later (design 14.4).

### C6 Reports and receipts

- **What a node reports:** inventory, app states, resource use, policy version, agent version, clock, certificate expiry. What it never reports: secrets and file contents.
- **Bounded logs on request:** size, lines, time window, control characters removed, shown as text.
- **Signed and numbered:** each node has a report key made on the node. Reports and receipts carry a sequence number and the hash of the one before, so a gap or a replay shows. The key is pinned on the admin's side at enrolment and listed in owner bundles.
- **Receipts for intents:** applied, refused with a reason code, or rolled back, each tied to the intent id and digest.
- **Who verifies:** Horizon checks signatures to show a state. `sw` checks them again on the admin's machine, and that check is the one that counts.

### C7 Access

- **The package:** a PKCS#12 file, the encryption it uses, the passphrase (words and length), and what it holds. The same file has to import on macOS, Windows, Linux and Firefox. I test macOS here before the freeze. Windows and Linux need someone with those machines (open point).
- **Activation code:** alphabet, length, one use, 24 hours, how many tries.
- **Profiles:** the access CA and the agent CA (client authentication only, name constraints, path length 0), the person certificate (`admin-<name>`, 90 days, P-256 for browser support), the node certificate (`node-<name>`, short life, renews over the session), Horizon's two server certificates.
- **Denylist:** format, where it is checked, how fast it takes effect.
- **Sessions and passwords:** a session belongs to the certificate that opened it and cannot be moved. argon2id parameters, limits on tries, a list of common passwords refused.
- **Recovery:** the command only root can run, and what it prints.

### C8 Proposal API

- **How `sw` signs in.** Proposal: the person's access certificate plus a request signed with their hardware key. No password is ever typed in a terminal. The alternative is a password and a token kept on disk.
- **Calls, versioned in the path:** list proposals, fetch an intent's bytes and digest, submit a signature, list receipts, enrol a node, add a person.
- **What Horizon checks on a submitted signature:** enough to refuse junk. The node decides.
- **Errors and limits.**

### C9 Release and install

- **Release files and names, checksums and Sigstore identities,** as core's `docs/verifying-releases.md`, with `.deb` and `.rpm` later.
- **The installer:** numbered steps, exit codes, the preflight list, and what it never does (start anything public, change a firewall).
- **The layout:** system users, directories, units and ports, for one machine and for two.
- **The setup program:** the loopback port, the setup code format, how it ends. The tunnel line the installer prints.
- **Lifecycle commands:** doctor, upgrade with a snapshot and rollback, uninstall with a dry run, backup and a restore check.

## 5. Order and review batches

| Batch | Contracts | The question it answers | Rohan sees |
|---|---|---|---|
| A | C1, C2, C3, C4 | What can change a node, who approves it, what a node accepts | Four documents, worked examples, one attacker table |
| B | C5, C6 | How a node talks to Horizon, and how it proves what happened | Two documents, the message list, one attacker table |
| C | C7, C8, C9 | How people get in, how `sw` talks to Horizon, how it installs | Three documents, the package and the installer output as drawn |

For each batch: I write, run the checks in section 6, show the batch, and put in the changes Rohan asks for before starting the next. His approval of a batch is quoted in the status line of each of its contracts. A frozen contract changes only the way core's do: the contract first.

No code starts until all three batches are approved. Phase 1 then gets its own build plan, as the rule says.

## 6. How each contract is written and checked

Every contract has the same headings: purpose, who writes it and who reads it, format with an example, limits, order of checks, what is refused and how, versions, worked examples, open points, and last, **what an attacker gets** as a table.

Checks before a batch is shown:

1. **The attacker pass.** Every field and message is asked three ways: if Horizon is taken, if a node is taken, if the network is hostile. The answers become the table.
2. **The two readings pass.** For every signed or verified format the canonical bytes are stated and there is exactly one way to make them. No field can be written twice.
3. **The consistency pass.** Every name, id and digest is spelled and used the same way across documents. A checklist in the index lists them.
4. **The examples pass.** Worked examples are made with standard tools (`ssh-keygen`, `sha256sum`, `openssl x509 -text` to look at a certificate) and can be recomputed by anyone. They hold public keys and signatures only. Throwaway private keys are discarded and none is stored in this repo.
5. **The test list.** Each contract ends with the tests and fuzz targets phase 1 must write. Names only, no code.

## 7. Decisions already made that the contracts carry

| Decision (the founder's decisions of 18 Dec) | Carried by |
|---|---|
| Approvals in the terminal only | C2, C8 |
| Two layer access, certificate then login | C7 |
| Access CA first, and Horizon's own agent CA until a CA is connected | C5, C7 |
| Setup through an SSH tunnel, the setup code in the link, finishing setup is the user's job | C9, C7 |
| Single machine mode | C3, C9 |
| Software signing keys, off by default | C2, C3 |
| An offline owner key signs policy bundles | C4 |
| Servers sign their reports and receipts | C6 |
| Releases signed in CI with Sigstore | C9 |
| Images by digest only, everything from a node is hostile and fuzzed | C1, C2, C3, and every contract's test list |

## 8. What I need from Rohan

1. **Approve this plan,** or tell me what to change. That includes the three roadmap changes in section 2 and the text format and framed protocol proposals in C1 and C5.
2. **Review in three batches,** A, B and C, each approved in his words. Or one approval at the end, which I do not recommend: a mistake in C1 would then cost nine documents.
3. **Working names**, used in the contracts until the founder confirms them. A change later is a mechanical edit.

| Thing | Working name |
|---|---|
| Horizon's web process | `starwalk-horizon-web` |
| Its agent listener | `starwalk-horizon-agent` |
| Its parser process | `starwalk-horizon-parse` |
| Its certificate issuer | `starwalk-horizon-issuer` |
| Its setup program | `starwalk-horizon-setup` |
| System users for those five | `swh-web`, `swh-agent`, `swh-parse`, `swh-issuer`, `swh-setup` |
| The node agent and its root helper | `starwalk-node`, `starwalk-node-priv` |
| The admin CLI | `sw` |

Later, in batch A, one favour: a single touch of Rohan's security key to make a real `sk-ssh-ed25519` signature for the intent examples. Only the public key and the signature are kept. Without a key I use a software authenticator and mark those examples as such.

## 9. What is not in phase 0

No code, crates, CI or repository, and nothing pushed. The CA snapshot and request, the sealed secrets format and build provenance come later (section 3). No change to the UI. No outside review yet: I will propose one before phase 1 ships, because claims wait for tests and a review.

## 10. Risks

- **We verify SSH signatures ourselves.** Core's rule of one crypto library means no SSH library. The contract writes the steps out, the examples come from OpenSSH, and phase 1 fuzzes it.
- **Certificates and PKCS#12 differ between systems.** The contract pins algorithms that import everywhere I can test, and names a fallback if one system refuses.
- **A contract can be wrong until code meets it.** Phase 1 starts with the parsers against the worked examples. A fix is a dated revision in the same file, never a silent edit.
- **HPKE for sealed secrets** (design section 5) may not be available in aws-lc-rs. I check before the phase 4 contract, not now.
- **Ambiguity cannot be proved absent.** The two readings pass lowers the chance. An outside review is the real answer, and it comes later.

## What an attacker gets, if phase 0 is skipped or done badly

| If this happens | An attacker gets |
|---|---|
| A signed format that can be written two ways | A signature that passes on the node and means something else on the screen where the admin approved it |
| A version field that is guessed when unknown | A downgrade to an older, weaker reading, chosen on purpose |
| A field with no size limit | A way to exhaust Horizon or a node with one message |
| Signature checks written after the code | A verifier shaped by what the code happened to do, not by what must be refused |
| A message from a node parsed in the web process | Code running next to the people listener, in the process that serves pages |
| Replay state with no stated home | A replayed deploy after a restart or a restore |
| A certificate profile that differs between programs | A certificate that one side accepts and the other refuses, or the reverse: a door left open on one side |
| No fixed order of checks | Hostile bytes parsed before any signature has been checked |
