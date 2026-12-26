# C1 Conventions

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch A approved by Rohan, 18 Dec 2026: asked "Do you approve batch A?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". See `conventions.md` section 11.

The rules that every other contract uses. A rule stated here is not repeated there.

## 1. Purpose

A format that can be read two ways is a hole. A signed document is the worst case: the person signs one meaning and a program acts on another. This contract fixes one text format, one signature scheme, one order of checks and one way to refuse. The other contracts then only say what is inside each document.

## 2. Who writes it and who reads it

Every program that writes or reads a StarWalk document: the `sw` CLI, Horizon's programs, the node agent, the node's root helper and the installer. "The helper" means `starwalk-node-priv`, the root half of the node agent. Working names are in `README.md` of this folder.

## 3. The text format, version 1

### 3.1 Bytes

A document is bytes. The allowed bytes are 0x20 to 0x7E and LF (0x0A). Nothing else: no CR, no tab, no NUL, no byte above 0x7E.

This is ASCII only on purpose. A person must be able to read exactly what they sign, and a character that looks like another one is a way to lie to them. A later version can allow more, with its own rules for showing it.

### 3.2 Lines

Every line ends with LF, the last one too. A line is one of three things:

- A key line: `key = value`. The key is `[a-z][a-z0-9_]{0,31}`. The separator is exactly one space, an equals sign and one space. The value is 1 to 1024 characters, with no space at either end. Spaces inside a value are allowed. There is no escaping, and quotes mean nothing.
- A section header: `[kind name]`. The kind has the same form as a key. The name is a `name` (section 3.4).
- An empty line. It appears only directly before a section header. A document never starts or ends with one.

### 3.3 Order

The first line is `format = <name>` and the second is `version = <number>`. Then come the format's own keys, in the order the format lists them. An optional key appears only when it is set. Then come the sections.

Each format lists its section kinds in an order. Sections of one kind are sorted by name, ascending by byte value. Keys inside a section follow the order the format lists.

No key appears twice in one place. No section appears twice. No key or section that the format does not list is allowed.

### 3.4 Types

| Type | Written as | Notes |
|---|---|---|
| `name` | `[a-z0-9][a-z0-9-]{0,39}` | Nodes, apps, environments, people. An app name is never used as a system user name (C9 9) |
| `id` | 26 characters from `0123456789abcdefghjkmnpqrstvwxyz`, the first from `0` to `7` | 128 random bits as lowercase Crockford base32 |
| `digest` | `sha256:` and 64 lowercase hex characters | |
| `uint` | `0`, or 1 to 10 digits with no leading zero | At most 4294967295 |
| `time` | 1 to 11 digits with no leading zero | UTC seconds since 1970-01-01. `0` is not a time |
| `bool` | `yes` or `no` | |
| `port` | a `uint` from 1 to 65535 | |
| `text` | 1 to 200 characters from 0x20 to 0x7E | No space at either end |
| `registry` | a lowercase host name with an optional `:port` | At most 255 characters. The name is a DNS name: labels of 1 to 63 characters, the last one not all digits, at most 253 characters. An address is not a name. The port is 1 to 65535 |
| `image` | `<registry>/<path>@sha256:<64 hex>` | At most 255 characters. The path is lowercase letters, digits and `.` `_` `-` in segments separated by `/`. There is no tag: a digest is required. A path segment is runs of letters and digits joined by single `.`, `_` or `-` |
| `keyfp` | `SHA256:` and 43 characters from `A-Za-z0-9+/` | An OpenSSH key fingerprint, as `ssh-keygen -l` prints it. Added in revision 1. It is the base64 of 32 bytes with no stray bits, so its last character is one of `AEIMQUYcgkosw048` |
| `code` | `[a-z][a-z_]{0,31}` | A fixed token from a list a contract names: a refusal code, a result, a state. Added in revision 1 |
| `version` | three numbers of 1 to 4 digits joined by `.` | A program version such as `0.1.0`. Added in revision 1. No number has a leading zero |
| `host` | a lowercase DNS name, or an IPv4 address with no leading zeros | At most 253 characters. The last label of a DNS name is not all digits. No IPv6 in version 1. Added in revision 2 |
| `pubkey` | `ssh-ed25519 <base64>` or `sk-ssh-ed25519@openssh.com <base64>` | Exactly as OpenSSH writes it, with no comment. The base64 must decode to a key blob of that type and encode back to the same text. A hardware key's application is 1 to 64 printable ASCII characters |
| `health` | `tcp`, or `http:` and a path | The path is `/` and up to 127 characters from `A-Za-z0-9._~/-`. No query |
| `list(T)` | items of type T joined by `,` | No spaces, sorted by byte value, no repeats, 1 to 64 items |
| `star(T)` | `*`, or a `list(T)` | Only where a format says so |

### 3.5 One form

A document is valid only if writing its parsed content back with the format's writer gives the same bytes. A reader may implement this as a strict parser that accepts nothing else, or as parse and compare. The result is the same: bytes that differ in any way from the canonical form are refused, never repaired. There is exactly one way to write each document.

### 3.6 Limits

| Limit | Value |
|---|---|
| Any document | 1 MiB, 2048 lines, 1100 bytes a line |
| A value | 1024 characters |
| A list | 64 items |
| A signature file | 4096 bytes |
| Signatures on one document | 8 |

Passing any of these is `too_large`. A line is measured with its LF. A list's items are counted before they are read.

Each contract sets lower limits for its own documents. A reader reads at most the limit plus one byte, and refuses at once if there is more.

### 3.7 A small example

The node's owner file (C4), 185 bytes. Every line is in canonical form, and the last line ends with LF.

```
format = starwalk-owner
version = 1
required = 1
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=
```

### 3.8 The order of reading

A reader refuses at the first of these that fails.

1. The size of the document, the number of lines and the length of each line: `too_large`.
2. The last line ends with LF: `bad_format`.
3. Line 1 is `format = <name>`. A value that is not a `name` is `bad_format`. A name the reader does not know is `bad_version`.
4. Line 2 is `version = <number>`. A value that is not a `uint` is `bad_format`. A version the reader does not support is `bad_version`.
5. Each further line in order: its bytes, its shape, its place, its value. A value or a list over its limit is `too_large`. A section past the number its contract allows is `too_large` at its header, and what is in it is not read.
6. The rules of the contract's fields, such as a fixed set of words or a range (section 5, step 4).

## 4. Time

All times are `time`: whole seconds, UTC. An expiry is always absolute, never "in an hour". A reader compares with its own clock. It allows 60 seconds of skew, and no more:

- `created` more than 60 seconds ahead of the reader's clock: refused as `not_yet`.
- `expires` at or before the reader's clock: refused as `expired`.

A node also needs to know that its clock is right. A node whose clock is not synchronised refuses every intent as `clock` until it is. How a node decides is in C2.

## 5. Order of checks

For anything that arrives from outside, in this order:

1. **Size.** Read at most the limit plus one byte. More is `too_large`.
2. **Signature, if the document is signed.** Read the signature files, parse them strictly, check the namespace, find the key among the keys the reader already trusts, and verify the signature over the exact bytes received (section 6). Nothing in the document has been read yet.
3. **Parse.** Only now read the document under section 3. Refuse anything that is not canonical.
4. **The document's own fields.** Times, counts, names, in the order its contract lists.
5. **Fit with local state and policy,** in the order its contract lists.
6. **Act, and record the result.**

A document that carries no signature goes through the same steps without step 2. Its contract names the transport that authenticates it.

Step 3 never runs in a process that serves people, or that has network access beyond the one connection it reads from. Where each contract parses is stated in that contract. Free text that comes from an app a node runs, such as a log line, is not a StarWalk document. It is opaque bounded bytes, cleaned for display, and C6 says how.

## 6. Signatures

All signatures in the platform are SSH signatures (the SSHSIG format, `PROTOCOL.sshsig` in OpenSSH), made with `ssh-keygen -Y sign`. One verifier checks them all. Anyone can check a sample with `ssh-keygen -Y verify`.

### 6.1 Namespaces

The namespace is part of what is signed. A signature made for one use does not verify for another.

| Namespace | Signed by | Covers |
|---|---|---|
| `starwalk-intent` | An admin's key | An intent (C2) |
| `starwalk-policy` | An owner key | A policy (C4) |
| `starwalk-report` | A node's report key | A report or a receipt (C6) |
| `starwalk-request` | An admin's key | A request that `sw` makes to Horizon (C8) |
| `starwalk-csr` | A node's new key | A request for a certificate, to prove the node holds the key (C5). Added in revision 1 |

### 6.2 The signature file

Exactly what `ssh-keygen -Y sign` writes: the line `-----BEGIN SSH SIGNATURE-----`, then base64 in lines of exactly 70 characters except the last one (1 to 70), then `-----END SSH SIGNATURE-----`, each line ending in LF. Nothing before, after or between. At most 4096 bytes.

### 6.3 The signature blob

After the base64 is decoded:

```
byte[6]  "SSHSIG"
uint32   1                      (the version)
string   public key blob
string   namespace
string   reserved               (must be empty)
string   hash algorithm         (must be "sha512")
string   signature blob
```

A `string` is a uint32 length and that many bytes, big endian. Nothing may follow the last string. A version other than 1 is `bad_signature`.

### 6.4 Verification, step by step

The reader has the document bytes `M`, a signature file, the namespace `N` it expects, and a list of keys it trusts from its own state (a policy, an owner file, a pinned report key). It never takes a key from the signature itself.

1. Check the signature file size, then parse the armor strictly (section 6.2) and decode it.
2. Parse the blob (section 6.3). Any length that runs past the end, or any byte left over, is `bad_signature`.
3. The namespace must equal `N`. The reserved string must be empty. The hash algorithm must be `sha512`.
4. The public key blob must equal, byte for byte, the blob of one trusted key. If none is equal the result is `unknown_signer`.
5. Compute `H = SHA-512(M)`. Build the signed data:

   ```
   D = "SSHSIG" || string(N) || string("") || string("sha512") || string(H)
   ```

6. By key type:
   - **`ssh-ed25519`.** The signature blob must be `string("ssh-ed25519") || string(sig)`, with `sig` 64 bytes and nothing after. Verify Ed25519 over `D` with the 32 byte public key.
   - **`sk-ssh-ed25519@openssh.com`.** The signature blob must be `string("sk-ssh-ed25519@openssh.com") || string(sig) || byte(flags) || uint32(counter)`, with `sig` 64 bytes and nothing after. Compute `X = SHA-256(application) || byte(flags) || uint32(counter) || SHA-256(D)`, where `application` is the string in the public key blob. Verify Ed25519 over `X` with the 32 byte public key.
   Both use Ed25519 verification as RFC 8032 section 5.1.7 describes it, including the check that the second half of the signature is below the group order.
7. If the math fails, the result is `bad_signature`. If it holds, the reader has a key, the flags and the counter. What it does with them is decided by the document's contract (C2 for intents).

The flags byte uses bit `0x01` for user presence (a touch) and bit `0x04` for user verification (a PIN or biometric). The counter is recorded and not enforced in version 1: an honest signature that arrives out of order would be refused by such a check.

### 6.5 Keys

`sk-ssh-ed25519@openssh.com` is a hardware key. `ssh-ed25519` is a software key. Admins use hardware keys. A node's report key is a software key made on the node. A policy may allow admins to use software keys for trying the platform out (C3, `power_software_keys`), and it is off by default.

The programs implement this with aws-lc-rs for Ed25519 and SHA-2, and nothing else: no SSH library, because the project uses one crypto library (`CLAUDE.md`).

## 7. Refusals

A refusal is a fixed code. It never contains text from the sender.

| Code | Meaning |
|---|---|
| `too_large` | A limit was passed |
| `bad_format` | Not valid StarWalk text, or not canonical |
| `bad_version` | An unknown format or version |
| `bad_signature` | The signature file or its math is wrong, or the namespace is |
| `unknown_signer` | The signing key is not among the trusted keys |
| `expired` | `expires` has passed |
| `not_yet` | `created` is ahead of the reader's clock by more than the skew |
| `clock` | The reader's clock is not synchronised |
| `busy` | The reader cannot take the work now |
| `internal` | A fault on the reader's side |

Each contract adds the codes of its own. A log line for a refusal holds the code, the kind of document, the document's `id` if it parsed, and the fingerprint of the signing key if there was one. It never holds any other text from the document.

## 8. Versions

Every document has `format` and `version`. A reader supports a fixed set of versions of each format and refuses any other with `bad_version`. It never guesses.

A version 2 arrives this way: the contract is changed first, the old version is still accepted for a stated time, and a node's policy says which versions it accepts.

## 9. Open points

1. **ASCII only.** Version 1 has no room for names or reasons in other scripts. That is a limit people will meet. It is the price of a form no one can disguise.
2. **Sections always have a name.** A format with a single group of settings puts them at the top level, with a prefix in the key (`power_software_keys`).
3. **The sk counter is not enforced.** A cloned security key could in principle be noticed by a counter that goes backwards. Out of order delivery would make that check refuse honest signatures. Version 1 records the counter in the receipt.

## 10. Tests and fuzz targets for phase 1

Names only. No code yet.

- `text_parse`: arbitrary bytes into the strict parser of every format. Fuzz.
- `text_roundtrip`: whatever the parser accepts, the writer reproduces byte for byte. Property test.
- `text_limits`: every limit at the limit and at the limit plus one.
- `text_types`: every type at its boundary values.
- `sshsig_armor`: arbitrary bytes into the signature file parser. Fuzz.
- `sshsig_blob`: arbitrary blobs into the blob parser. Fuzz.
- `sshsig_vectors`: the signatures in `examples/` and signatures made by OpenSSH, and these refusals: wrong namespace, one flipped bit in the message, one flipped bit in the signature, a signature whose second half is not below the group order, a truncated blob, trailing bytes, an unknown key, a software key where a hardware key is required.

## 11. Revisions

A change to a frozen contract is a dated revision here, and only additive changes are made without a new version.

- **Revision 1, 18 Dec 2026, with batch B.** Three types (`keyfp`, `code`, `version`) and one namespace (`starwalk-csr`). Batch B needs them. Nothing in batch A changes its meaning, and every document that was valid stays valid.
- **Revision 2, 18 Dec 2026, with batch C, approved with it.** One type, `host`. Batch C needs it for addresses. Nothing in batches A and B changes its meaning.
- **Revision 3, 19 Dec 2026, the product name.** Rohan named the product StarWalk Horizon ("we'll name it StarWalk Horizon so adjust the remotes and everything accordingly"). Every contract now says Horizon where it said the dashboard. The working names in `README.md` changed with it: the programs are `starwalk-horizon-*`, the short prefix is `swh`, and the config file is `/etc/starwalk/horizon.conf`. One format key changed: `dashboard` in `starwalk-nodeconf` is now `horizon` (C8 6 and `examples/api/nodeconf`). No other field, type, limit or byte changed. Nothing has been built, so no document with the old names exists outside the examples. The revision is not additive, and the choices of `swh` and of `horizon` as the key are mine, so both were shown to Rohan with batch D, and he approved them with it.
- **Revision 4, 19 Dec 2026, batch D. Approved by Rohan on 19 Dec 2026**: asked "Approve batch D?", he answered "Approve it". The review of the phase 1 plan found twelve gaps (G1 to G12), and spikes S1 to S5 tested the hard parts. This revision closes the gaps in C1 to C9 and adds C10, internal interfaces. Most changes add to version 1: an optional port range in the policy, an optional `port` in a report's app section, and new test names. Some change what was frozen, and Rohan should look at them: the caps (`apps_max` 200, 200 apps in a report, 300 denylist entries, 15 receipts a call); the helper with one service and two sockets; the node's TLS key in the agent's own folder; the app user name `swa-` and 16 hex characters; the CA keys sealed by root and read through credentials; the certificate digest checked beside the serial (spike S2); the package profile and the passphrase rules (spike S3); the listener reading lines 4 and 5 of a receipt; duplicates found by digest; denylist entries dropped by age; and a node revoked by name, from the issuer's own record of the serials it issued. Changed: C1 3.4; C2 3.1, 3.2, 5, 6; C3 3.1, 3.3, 6, 8; C4 5, 13; C5 3, 7, 9, 11, 14, 15; C6 4, 5, 6, 12; C7 3.1, 3.2, 4, 5, 8, 9, 10, 12, 14, 15; C8 5, 6, 7, 9, 10; C9 3, 5, 6, 8, 9, 10, 12, 13. New: C10. Nothing is built, so no document of the old forms exists outside the examples, and the examples still parse.
- **Revision 5, 20 Dec 2026. Approved by Rohan on 20 Dec 2026**: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Building step 1.1 and testing it on Linux found places where the contracts were silent, could be read two ways, or asked for something that went wrong. Most of this writes down what the code already did. Five things change what a node or a reader does. An app gets no swap (C9 9). A port outside the policy's range no longer damages a node's state (C10 6.1). An owner signature counts only with a touch (C4 5). A node's previous certificate date is no longer compared with the current one (C10 8). A signature section of a receipt may name no key, and may say `verified` (C6 5). Some of the rest narrows what a reader accepts. Nothing is released, so no document of the old forms exists outside the examples, and the examples still parse. Changed: C1 3.4, 3.6, 3.8 (new), 6.3; C2 3.1, 4.1, 5, 6, 7; C4 3, 5; C6 5; C9 9; C10 6.1, 8.
- **Revision 6, 20 Dec 2026. Approved by Rohan on 20 Dec 2026**: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". Building step 1.2 and running it on Debian 13 and Ubuntu 24.04 found places where the contracts were silent, could be read two ways, or did not say what the node has to do to work. Most of this writes down what the code already did. Three things change what a node or a reader does. A refusal that could end differently for the same bytes no longer makes a later delivery a duplicate (C5 7, C10 4.2). A refused `WORKACK` needs a code, and a `READ` of logs an app (C5 5). The helper's query of Podman's version runs as a throwaway user with a time limit (C9 9). Nothing is released, so no document of the old forms exists outside the examples, and the examples still parse. Changed: C3 3.3; C4 3, 5; C5 3, 5, 6, 7, 9, 10; C8 6, 7; C9 9, 12; C10 3.3, 4.2, 4.5, 6, 6.2, 7, 9.2, 9.3, 11.
- **Revision 7, 20 Dec 2026. Approved by Rohan on 20 Dec 2026**: asked "Apply revision 7, as proposed, to the contracts?", he answered "Approve it". Building step 1.3 and applying revision 6 found places where the contracts asked for something that went wrong, or did not say what the node has to do. Three things change what a node does. While a new version is checked beside the old one, the app's bound is for two containers (C9 9). The unit of that check is `starwalk-<app>.canary.service`, which no app's unit can be (C9 9). Recovery no longer takes a refusal for an action's receipt (C10 6.4). The rest writes down what the code of step 1.3 does. Nothing is released. Changed: C6 5; C9 9, 12; C10 6.4.
- **Revision 8, 20 Dec 2026. Approved by Rohan on 20 Dec 2026**: asked "Apply contract revision 8?", he answered "Apply it". Building step 1.4a and testing it on Linux found that OpenSSL 3 and GnuTLS refuse the certificate of the people listener when Horizon's address is an IP address, because they read its common name as a host name. One thing changes: that certificate also carries the dNSName `listener.horizon.invalid`. The listener of a DNS name, the agent listener and every other certificate are as before. Nothing is released, so no certificate of the old form is in use, and the worked examples of C7 4.1 are kept as they are, with a note. Changed: C7 3.1, 4, 4.1.
- **Revision 9, 20 Dec 2026. Approved by Rohan on 20 Dec 2026**: asked "Apply contract revision 9?", he answered "Apply it". Building step 1.4b and running it under systemd with each program as its own user found that two folders of C9 6 could not work: the parse process could not read the node registry, and the web process could not make a folder of the outbox that the listener could read. The registry now has the group `swh-inbox`, and the outbox a new group, `swh-outbox`. The issuer's unit has `PrivateNetwork=yes`. The rest writes down what the code does: no TLS session is resumed, a denylist that cannot be read lists every serial, and a renewal that fails a check ends the session with a code. Nothing is released. Changed: C5 3, 9; C7 7.1, 10; C9 6; C10 9.
- **Revision 10, 20 Dec 2026. Approved by Rohan on 20 Dec 2026**: asked "Apply contract revision 10?", he answered "Apply it (Recommended)". Building step 1.4c found that the first person could never sign in: `starwalk-person` carried their certificate's serial and not its SHA-256, which the web process compares (C7 7.1). It has a required `digest` now. Nothing is released. Changed: C9 8.
- **Revision 11, 21 Dec 2026. Approved by Rohan on 21 Dec 2026**: asked whether to keep four choices made in step 1.4c or to discuss them, he answered "Keep all four". One of them differed from the text: the setup program keeps the wizard's answers in memory only, so `setup/` holds the setup code and the finish mark, and no password hash is written to disk before Horizon goes live. A setup program that starts again starts over. Nothing is released. Changed: C9 6.
- **Revision 12, 22 Dec 2026. Approved by Rohan on 22 Dec 2026**: asked "Apply contract revision 12 to the frozen contracts?", he answered "Apply it (Recommended)". Building step 1.5a, the first part of the API and `sw`, found that C8 did not say where `sw` keeps what it needs between two commands, what its commands are, or a few answers that the tests name. `sw` keeps the unlocked certificate and key for the hour of a session, which he chose on 21 Dec ("Unlock for an hour (Recommended)"). `sw approve` cannot show how many signers a node asks for, because a report does not carry it. An attempt to sign in, for the limit of 10 a minute, is an answer to a challenge. Nothing is released. Changed: C2 7; C8 3, 3.1 (new), 4, 5, 5.3 (new), 7, 8, 9.
- **Revision 13, 22 Dec 2026. Approved by Rohan on 22 Dec 2026**: asked "Apply contract revision 13?", he answered "Apply it". Running step 1.5a from end to end under the units' sandbox, and on Ubuntu 24.04, found two things that did not work. The setup unit's system call filter killed Podman 4.9.3 when setup asked its version, so the wizard said Podman was missing: the setup unit, and no other, also allows `seccomp`. A node refuses a signature it does not know before it reads the intent, so that receipt names no `ref`: Horizon matches a receipt by the intent's `ref` or by its `digest`. Nothing is released. Changed: C9 6; C10 9.2.
- **Revision 14, 22 Dec 2026. Approved by Rohan on 22 Dec 2026**: asked "Apply contract revision 14 with those answers?", he answered "Apply it (Recommended)". His answers to the two questions before it were "Let sudo ask (Recommended)" and "A folder you give (Recommended)". For step 1.5b: `sw node add`, `pin` and `revoke`; how `sw` becomes root on a server, including a `sudo` that asks for a password; the node software from a folder given with `--release` until step 1.6; the file where `sw` pins a node's key (`starwalk-swnode`); and `sw` refuses Horizon's own machine. Nothing is released. Changed: C8 3.1, 5.3, 6, 11.
- **Revision 16, 22 Dec 2026. Approved by Rohan on 22 Dec 2026**: asked "Apply contract revision 16 to C8?", he answered "Apply it (Recommended)". C8 gains the last three commands of `sw` (`receipts`, `logs`, `bundle submit`), the version of each bundle `sw` sent (for `behind`), an empty answer for no receipts, who gets a bundle, and when a node counts as offline.
- **Revision 18, 22 Dec 2026. Approved by Rohan on 22 Dec 2026**: asked "Fix the leftover bundle file with the next contract revision?", he answered "Yes, fix it". C10 9.2: the web process also removes a bundle's file when the node would answer it as a duplicate, by a receipt received since the node was last enrolled. Revision 17 was drafted the same day and withdrawn before it was applied.
- **Revision 15, 22 Dec 2026. Approved by Rohan on 22 Dec 2026**: asked "How should I fix it (contract revision 15, part A)?", he answered "Agent drops it (Recommended)", and asked "Should sw keep the server's policy (contract revision 15, part B)?", he answered "Keep it (Recommended)". A test of step 1.5b with two machines found that a server added again could be locked out for good: a receipt signed with its old report key, not yet stored, was refused three times and banned it for 15 minutes, again and again. The agent now deletes such a receipt, and the journal on the server keeps it. It also found that adding a server again replaced the policy that root had set on it. `sw` now writes a first policy and an owner file only where the server has none. Nothing is released. Changed: C5 7, 15; C8 6, 11; C10 4.2, 7.
- **Revision 19, 23 Dec 2026. Approved by Rohan on 23 Dec 2026**: asked "Do you approve revision 19 with proposals A to E?", he answered "Approve it". C9 10 gets the backup file (`starwalk-backup`), what it holds, the snapshot that an upgrade takes (`starwalk-snapshot`), and what restore and rollback do: neither undoes a removal on the host it runs on. The whole file is encrypted, not only the CA keys. Changed: C9 10, 13, 14; C10 8.
- **Revision 20, 23 Dec 2026. Approved by Rohan on 23 Dec 2026**: asked "Do you approve revision 20 with points A to C?", he answered "Approve it". `swh uninstall` kept the data and nothing could use it again: on such a host the installer now puts Horizon back, and writes the issuer's drop-in, which uninstall removes. A release newer than the data is allowed. `doctor` checks that the issuer is given both CA keys. Changed: C9 5.5, 5.6, 10, 13.
- **Revision 21, 23 Dec 2026. Approved by Rohan on 23 Dec 2026**: asked "Do you approve contracts revision 21, points A to E?", he answered "Approve it". It makes the first hour shorter. `get.sh sw` puts `sw` on a person's computer, owned by root. `get.sh` installs the release it came with, and runs nothing until it is whole. `swh software-keys` switches a trial key on and off. `reload` says when a rules file cannot be used and why, and only a change of the rules in force gives a receipt. A report says how long an approval may live, in the optional key `max_validity`. A Horizon from before this revision refuses a report with that key, so Horizon is upgraded before `sw` and its servers. Changed: C6 5, 6; C8 4; C9 4, 5, 7, 10, 13, 14; C10 4.2, 4.3, 5, 12.
- **Revision 22, 23 Dec 2026. Approved by Rohan on 23 Dec 2026**: asked "Where should the installer's "Stuck?" link go for rc.3?", he answered "The guide on GitHub". The installer's last line leads to the quick start in this repository, because the website does not have that page yet. Changed: C9 5.3.
- **Revision 30, 27 Dec 2026, points A to D. Approved by Rohan on 27 Dec 2026**: asked "Should 0.1.2 wait for this fix, with contracts revision 30, points A to D?", he answered "Yes, fix it first". Somebody with a copied connection key of a node could renew until Horizon had forgotten the first certificate, and keep a session open after the node was enrolled again. They could sign nothing and run nothing. A: a renewal names the certificate that asks, and only one on record renews (C5 9, C10 8). B: what falls out of the record goes on the denylist (C7 10, C10 8). C: no renewal before 30 days, and one a day (C5 9). D: a certificate from before the enrolment opens nothing (C5 3, C10 10). No file and no message between a node and Horizon changes. In release 0.1.2. The revisions between 22 and 30 are in the contracts on the main branch.

## 12. What an attacker gets

| If this happens | They get |
|---|---|
| A document with an extra space, a tab, CRLF or keys in another order | A refusal. Nothing is repaired, so there is no second reading |
| A look-alike character in a name or a reason | A refusal: every byte above 0x7E is refused |
| A signature made for one use, offered for another | A refusal: the namespace is part of what is signed |
| A format or version the reader does not know | A refusal, never a guess |
| A huge document or a very long line | A refusal at the limit, before any parsing |
| A valid signature from a key the reader does not trust | A refusal as `unknown_signer`. A key is never taken from the signature itself |
| Text of their choosing inside a refusal or a log line | Nothing. Refusals are fixed codes |
| A mistake in our own verifier | A forged signature that passes. The steps are written out above and checked against OpenSSH, and phase 1 fuzzes them. What remains is our implementation, until an outside review |
