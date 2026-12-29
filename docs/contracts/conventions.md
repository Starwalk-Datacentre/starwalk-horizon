# C1 Conventions

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch A approved by Rohan, 18 Dec 2026: asked "Do you approve batch A?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". Revision 24 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve the design and contracts revision 24, so I start with part 1?", he answered "Start building". Revision 25 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 25, points A, B and C?", he answered "Approve all three". Revision 26 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 26, all six points?", he answered "Approve all six". Revision 27 of 26 Dec 2026, contract C11, was approved by Rohan on 26 Dec 2026: asked "Do you approve contract C11, the CA link, with the changes it names?", he answered "approve c11". Revision 31 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". Revision 32 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 32, points A to F?", he answered "Approve A to F". Revision 33 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 33, point A?", he answered "Approve A". Revision 34 of 28 Dec 2026 was approved by Rohan on 28 Dec 2026: asked "Do you approve contracts revision 34, points A and B?", he answered "Approve A and B". Revision 35 of 28 Dec 2026 was approved by Rohan on 28 Dec 2026: asked "Do you approve contracts revision 35, point A?", he answered "Approve A". Revision 36 of 28 Dec 2026 was approved by Rohan on 28 Dec 2026: asked "Do you approve A to E, with the two trial packages on the Arch machine?", he answered "Approve all of it". See `conventions.md` section 11.

**Revisions 23 and 24 are approved and not built yet.** This text is what gets built next. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/conventions.md).

The rules that every other contract uses. A rule stated here is not repeated there.

## 1. Purpose

A format that can be read two ways is a hole. A signed document is the worst case: the person signs one meaning and a program acts on another. This contract fixes one text format, one signature scheme, one order of checks and one way to refuse. The other contracts then only say what is inside each document.

## 2. Who writes it and who reads it

Every program that writes or reads a StarWalk document: the `sw` CLI, Horizon's programs, the node agent, the node's root helper and the installer. "The helper" means `starwalk-node-priv`, the root half of the node agent. Working names are in `README.md` of this folder.

## 3. The text format, version 1

### 3.1 Bytes

A document is bytes. The allowed bytes are 0x20 to 0x7E and LF (0x0A). Nothing else: no CR, no tab, no NUL, no byte above 0x7E.

This is ASCII only on purpose. A person must be able to read exactly what they sign, and a character that looks like another one is a way to lie to them. Settings, commands and folders of real people hold letters beyond English, line breaks and quotes. They have one written form in these bytes, the type `string` (3.4.1).

### 3.2 Lines

Every line ends with LF, the last one too. A line is one of three things:

- A key line: `key = value`. The key is `[a-z][a-z0-9_]{0,31}`. The separator is exactly one space, an equals sign and one space. The value is 1 to 1024 characters, or more where its contract says so (3.6), with no space at either end. Spaces inside a value are allowed. Quotes mean nothing. Only a `string` has escapes (3.4.1).
- A section header: `[kind name]`. The kind has the same form as a key. The name is a `name` (section 3.4).
- An empty line. It appears only directly before a section header. A document never starts or ends with one.

### 3.3 Order

The first line is `format = <name>` and the second is `version = <number>`. Then come the format's own keys, in the order the format lists them. An optional key appears only when it is set. Then come the sections.

Each format lists its section kinds in an order. Sections of one kind are sorted by name, ascending by byte value. A name that is a number is sorted the same way, so `10` stands before `2`. Keys inside a section follow the order the format lists.

No key appears twice in one place, except one that repeats. No section appears twice. No key or section that the format does not list is allowed.

**A key that repeats.** A contract may say that a key repeats. Its lines stand together, with nothing between them. The contract names their order. **Sorted** is by the bytes of the value, or of the part that the contract names, and no two are equal. When the lines have parts and the contract names none, it is the first part, so each first part stands once. **Given** means that the order has a meaning, as in the words of a command. A key without a number of its own may repeat as often as the lines of its document allow.

**A key that is only `yes`** is never written with `no`. It is absent instead.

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
| `image` | `<registry>/<path>@sha256:<64 hex>` | At most 255 characters. The path is lowercase letters, digits and `.` `_` `-` in segments separated by `/`. There is no tag: a digest is required. A path segment is runs of letters and digits joined by one `.`, one or two `_`, or any number of `-` |
| `keyfp` | `SHA256:` and 43 characters from `A-Za-z0-9+/` | An OpenSSH key fingerprint, as `ssh-keygen -l` prints it. Added in revision 1. It is the base64 of 32 bytes with no stray bits, so its last character is one of `AEIMQUYcgkosw048` |
| `code` | `[a-z][a-z_]{0,31}` | A fixed token from a list a contract names: a refusal code, a result, a state. Added in revision 1 |
| `version` | three numbers of 1 to 4 digits joined by `.` | A program version such as `0.1.0`. Added in revision 1. No number has a leading zero |
| `host` | a lowercase DNS name, or an IPv4 address with no leading zeros | At most 253 characters. The last label of a DNS name is not all digits. No IPv6 in version 1. Added in revision 2 |
| `pubkey` | `ssh-ed25519 <base64>`, `sk-ssh-ed25519@openssh.com <base64>` or `sk-ecdsa-sha2-nistp256@openssh.com <base64>` | Exactly as OpenSSH writes it, with no comment. The base64 must decode to a key blob of that type and encode back to the same text. A hardware key's application is 1 to 64 printable ASCII characters. The third kind was added in revision 23 |
| `certkey` | `ecdsa-sha2-nistp256 <base64>` | The key of a certificate that is asked for, only in `starwalk-ca-certreq` (C12 4). Written as a `pubkey` is, with the key blob of 6.4. Added in revision 31 |
| `health` | `tcp`, or `http:` and a path | The path is `/` and up to 127 characters from `A-Za-z0-9._~/-`. No query |
| `list(T)` | items of type T joined by `,` | No spaces, sorted by byte value, no repeats, 1 to 64 items. So a folder with a space in its name cannot stand in a list |
| `star(T)` | `*`, or a `list(T)` | Only where a format says so |

Added in revision 23:

| Type | Written as | Notes |
|---|---|---|
| `string` | any text, in the form of 3.4.1 | At most 16384 characters as it is written |
| `set(T)` | `none`, or a `list(T)` | A choice that can be empty. No item may be the word `none` |
| `source` | `<registry>/<path>` | An `image` without a digest and without a tag. At most 183 characters |
| `tag` | `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}` | The name of a version in a registry |
| `line` | a `tag` with stars | Which versions an app may take (3.4.2) |
| `dockerid` | 64 lowercase hex characters | A container in Docker |
| `alias` | `[A-Za-z0-9][A-Za-z0-9_.-]{0,62}` | A name in an app's own network |
| `setting` | `[A-Za-z_][A-Za-z0-9_.-]{0,127}` | The name of a setting |
| `inside` | a `string` | A path in a container, at most 1024 characters as it is written. It starts with `/`, does not end with one, and has no empty part, no `.` or `..`, no `:` and no `,`. It is not in `/proc`, `/sys` or `/dev` |
| `folder` | a `string` | A path on the server, with the same shape. It may hold `:` and `,` |
| `who` | `<user>`, or `<user>:<group>` | Each a `uint`, or a name of 1 to 32 characters from `A-Za-z0-9_.-` that starts with a letter, a digit or `_`. Digits alone are always a `uint` |
| `link` | `https://<host>/<path>` | At most 200 characters. The path is from `A-Za-z0-9._~/-`, and may be empty. No port, no query, no user |

Added in revision 24:

| Type | Written as | Notes |
|---|---|---|
| `moment` | a `time`, a dot and three digits | A time with thousandths, for a line of a log. For example `1798100060.123` |

#### 3.4.1 Any text: the type `string`

What a person signs stays plain ASCII, and each text has one written form.

| In the text | Written |
|---|---|
| A character from `!` to `~`, except the backslash, and a space that is not the first or the last character | itself |
| A backslash | `\\` |
| A line break, a tab | `\n`, `\t` |
| A space as the first or the last character | `\s` |
| Every other character | `\u{h}`, with its number in 1 to 6 lowercase hex digits and no zero in front |
| No text at all | `\e` where the text is a value by itself. Nothing where it follows a name and an equals sign |

A zero character and a half of a surrogate pair have no form. Anything else after a backslash is `bad_format`. A text is at most 16384 characters as it is written. In `<setting>=<string>` that counts the string alone. What stands before it has at most 1024, and so has a value without an equals sign. A path in a `string` may hold a line break. Where a unit is written from it (C9 9.1), the server refuses such a path as `bad_format`. A reader turns it back, writes it again and compares, as 3.5 says.

Tried with a throwaway model: 496 real compose files, and more than 2.7 million random changes to them. No two different lines had the same meaning.

#### 3.4.2 A version line: the type `line`

Each star stands for one run of 1 to 18 digits. It has no digit and no other star beside it, and there are at most 8. A tag is in the line when it is the same text with a number in the place of each star. Of two tags in a line, the higher is the one with the larger number at the first star where they differ. With equal numbers the shorter tag is higher, and then the one that sorts first. A line without a star is one tag. It has no higher version, only new content behind the same name.

| The person typed | It is today | The line | In words |
|---|---|---|---|
| `postgres:16-alpine` | `16.9-alpine` | `16.*-alpine` | version 16, the alpine kind |
| `nginx` | `1.29.4` | `1.*.*` | version 1 |
| `home-assistant:2026.11.1` | `2026.11.1` | `*.*.*` | every version, because the first number is a year |
| a name that no number belongs to | | `nightly` | whatever is behind that name |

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

Passing any of these is `too_large`. A value is measured whole, as it is written, also when it has several parts. A line is measured with its LF. A list's items are counted before they are read.

Each contract sets the limits of its own documents. A contract may set higher limits for a format, and names them there. No document is larger than 1 MiB. Every other limit in this table stays. A reader reads at most the limit plus one byte, and refuses at once if there is more.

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
5. Each further line in order: its bytes, its shape, its place, its value, and then its order among the lines of a repeated key. A value or a list over its limit is `too_large`, also when its form is wrong too: every limit is looked at before any form. One line more than a repeated key may have is `too_large` at that line, and its value is not looked at. A section past the number its contract allows is `too_large` at its header, and what is in it is not read.
6. The rules of the contract's fields, such as a fixed set of words or a range (section 5, step 4).

## 4. Time

All times are `time`: whole seconds, UTC. An expiry is always absolute, never "in an hour". A reader compares with its own clock. It allows 60 seconds of skew, and no more:

- `created` more than 60 seconds ahead of the reader's clock: refused as `not_yet`.
- `expires` at or before the reader's clock: refused as `expired`.

A node also needs to know that its clock is right. A node whose clock is not synchronised refuses every approval as `clock` until it is. How a node decides is in C2.

## 5. Order of checks

For anything that arrives from outside, in this order:

1. **Size.** Read at most the limit plus one byte. More is `too_large`.
2. **Signature, if the document is signed.** Read the signature files, parse them strictly, check the namespace, find the key among the keys the reader already trusts, and verify the signature over the exact bytes received (section 6). Nothing in the document has been read yet.
3. **Parse.** Only now read the document under section 3. Refuse anything that is not canonical.
4. **The document's own fields.** Times, counts, names, in the order its contract lists.
5. **Fit with local state and policy,** in the order its contract lists.
6. **Act, and record the result.**

A document that carries no signature goes through the same steps without step 2. Its contract names the transport that authenticates it.

One signed document is not StarWalk text: the snapshot of a CA is JSON, in the format of starwalk-ca. The steps are the same, and C11 8 takes the place of section 3 for it. Added in revision 27.

Step 3 never runs in a process that serves people, or that has network access beyond the one connection it reads from. Where each contract parses is stated in that contract. Free text that comes from an app a node runs, such as a log line, is not a StarWalk document. It is opaque bounded bytes, cleaned for display, and C6 says how.

## 6. Signatures

All signatures in the platform are SSH signatures (the SSHSIG format, `PROTOCOL.sshsig` in OpenSSH), made with `ssh-keygen -Y sign`. One verifier checks them all. Anyone can check a sample with `ssh-keygen -Y verify`.

### 6.1 Namespaces

The namespace is part of what is signed. A signature made for one use does not verify for another.

| Namespace | Signed by | Covers |
|---|---|---|
| `starwalk-intent` | An admin's key | An intent (C2) |
| `starwalk-list` | An admin's key | A list of digests that are allowed with one touch (C2 4.2). Added in revision 25 |
| `starwalk-policy` | An owner key | A policy (C4) |
| `starwalk-report` | A node's report key | A report, a receipt or facts (C6) |
| `starwalk-request` | An admin's key | A request that `sw` makes to Horizon (C8) |
| `starwalk-csr` | A node's new key | A request for a certificate, to prove the node holds the key (C5). Added in revision 1 |
| `starwalk-ca-pair` | A CA's export key | The message with which a CA pairs with Horizon (C11 5). Added in revision 27 |
| `starwalk-ca-snapshot` | A CA's export key | A snapshot (C11 7). Added in revision 27 |
| `starwalk-ca-request` | An admin's key | What an admin asks of a CA (C12 3.1). Added in revision 31 |
| `starwalk-ca-end` | A node's report key | A node gives a grant back (C12 3.2). Added in revision 31 |
| `starwalk-ca-certreq` | A node's report key, and the new key | A request for a certificate from a CA (C12 4). Added in revision 31 |
| `starwalk-ca-result` | A CA's export key | What a CA answers (C12 5). Added in revision 31 |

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
   - **`sk-ecdsa-sha2-nistp256@openssh.com`.** The key is `string("sk-ecdsa-sha2-nistp256@openssh.com") || string("nistp256") || string(Q) || string(application)`. `Q` is 65 bytes and starts with `0x04`. The signature blob is `string("sk-ecdsa-sha2-nistp256@openssh.com") || string(mpint(r) || mpint(s)) || byte(flags) || uint32(counter)`, with nothing after it. `r` and `s` are positive, in their shortest form, at most 33 bytes each, and from 1 to the order of the curve minus 1. `X = SHA-256(application) || byte(flags) || uint32(counter) || SHA-256(D)`, as for the other hardware key. Verify ECDSA on P-256 with SHA-256 over `X`.
   - **`ecdsa-sha2-nistp256`.** Only for the new key in `starwalk-ca-certreq`. The key is `string("ecdsa-sha2-nistp256") || string("nistp256") || string(Q)`. `Q` is 65 bytes and starts with `0x04`. The signature blob is `string("ecdsa-sha2-nistp256") || string(mpint(r) || mpint(s))`, with nothing after it. `r` and `s` as for the hardware key. Verify ECDSA on P-256 with SHA-256 over `D`. A key of the right form that is no point of the curve is `bad_signature`. Added in revision 31.
7. If the math fails, the result is `bad_signature`. If it holds, the reader has a key, the flags and the counter. What it does with them is decided by the document's contract (C2 for approvals).

For each ECDSA signature a second one exists that also verifies. So nothing may use the bytes of a signature to recognise something. Receipts and duplicates go by the digest of what was signed.

The flags byte uses bit `0x01` for user presence (a touch) and bit `0x04` for user verification (a PIN or biometric). The counter is recorded and not enforced in version 1: an honest signature that arrives out of order would be refused by such a check.

### 6.5 Keys

`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` are hardware keys. `ssh-ed25519` is a software key. A Mac's fingerprint reader makes the second kind, and so do many older security keys.

A hardware key is a security key, or a key in the computer's own chip that asks for a fingerprint each time. A server cannot tell a real one from a program that imitates one. That is so in 0.1.0 too. Only root or the owner key can add a key.

Admins use hardware keys. A node's report key is a software key made on the node. A policy may allow admins to use software keys for trying the platform out (C3, `power_software_keys`), and it is off by default.

The programs implement this with aws-lc-rs for Ed25519, ECDSA on P-256 and SHA-2, and nothing else: no SSH library, because the project uses one crypto library (`CLAUDE.md`).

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

Each contract adds the codes of its own. These came with revision 23, for the approval and the click (C2):

| About | New codes |
|---|---|
| The approval | `not_in_list`, `base_changed`, `unknown_app` |
| The click | `locked`, `click_denied` |
| Nothing to act on | `nothing_ready`, `nothing_to_undo`, `nothing_to_do`, `copy_gone`, `copies_full` |
| The server cannot | `no_space`, `no_port`, `no_value`, `device_missing`, `address_taken`, `cannot_lend`, `loan_failed`, `no_filter` |
| Somebody else does not have it | `source_gone`, `source_changed`, `registry_limit` |

These came with revision 27, for what a CA sends (C11 9). A stop ends the taking of snapshots, and a note does not:

| About | New codes |
|---|---|
| A stop | `not_ours`, `fork`, `went_back`, `ledger`, `ledger_forgot`, `ledger_back`. Also `bad_version`, `bad_format` and `too_large` from above |
| A note | `late`, `incomplete`, `gap`, `ledger_untrusted`, `ledger_starts_late`, `ledger_skips`, `ledger_restarted`, `ledger_lost`, `ledger_differs`. Also `clock`, which here means that a snapshot is from more than 5 minutes ahead |

These came with revision 31, for what a CA answers to a request (C12 8), and for an app that needs a certificate:

| About | New codes |
|---|---|
| The request | `wrong_ca`, `not_allowed`, `generation_gap`, `unknown_host`, `host_key_taken`, `unknown_grant`, `suspended`, `grant_changed`, `closed`, `key_used` |
| The app | `no_certificate` |

A page and `sw` turn each into a sentence that says what to do. None is shown bare.

A log line for a refusal holds the code, the kind of document, the document's `id` if it parsed, and the fingerprint of the signing key if there was one. It never holds any other text from the document.

## 8. Versions

Every document has `format` and `version`. A reader supports a fixed set of versions of each format and refuses any other with `bad_version`. It never guesses.

A new version arrives this way: the contract is changed first, and it says how long the old version is still read. For revision 23:

| Format | New | The old version |
|---|---|---|
| `starwalk-intent` | 2 | A node that takes version 2 takes none. Old receipts that name one stay valid |
| `starwalk-policy` | 2 | Read for good. What it does not say counts as `none` (C3 3.5) |
| `starwalk-receipt`, `starwalk-report`, `starwalk-logs` | 2 | Horizon and `sw` read both, so that a server with 0.1.0 is seen, and an old journal stays valid |
| `starwalk-work`, `starwalk-read`, `starwalk-workack` | 2 | Horizon speaks protocol 1 with a server that has 0.1.0, for reports, logs and certificates, and sends it no work |
| `starwalk-nodestate` | 2 | Read once, when the server is updated |
| `starwalk-session`, `starwalk-proposals`, `starwalk-hcall` | 2 | Not read. Horizon is updated before `sw`, and the agent and the helper come from one release |

New, each in version 1: `starwalk-list`, `starwalk-click`, `starwalk-facts`, `starwalk-appstate`, `starwalk-versions`, `starwalk-copy`, `starwalk-allowed`, `starwalk-open`, `starwalk-sending`, `starwalk-ask`, `starwalk-answer` and `starwalk-dockercount`. Revision 24 adds `starwalk-changes`, and changes version 2 of the formats above before any release has it. Revision 36 adds `starwalk-window`.

## 9. Open points

1. **ASCII only.** Settled by revision 23: any text has one written form in ASCII, the type `string` (3.4.1). Names of nodes, apps and people, and reasons, stay plain ASCII.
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

With revision 23. Each name is a test that must exist before the part it names is done: `string_has_one_form`, `string_refuses_what_has_no_form`, `line_compares_numbers_not_text`, `line_refuses_two_ways_to_read`, `set_none_is_not_a_name`, `ecdsa_key_known_answers`, `ecdsa_refuses_long_numbers_and_trailing_bytes`, `repeated_keys_keep_their_order`. Fuzz targets: `string`, `line`, `ecdsa_signature`. The second reader of the contracts, which is Rust like the first, gets all new formats too. With revision 24, `moment` joins the types in `text_types` and in the vectors.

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
- **Revision 23, 24 Dec 2026. Approved by Rohan on 24 Dec 2026**: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". An app is allowed once, with a touch, and daily work inside that is a click. An app is several containers with folders, settings and ports, named by name and version line, and the server finds the exact image itself. Docker's containers are shown and move over. It is the first change after a release: section 8 says how long each old version is read. A server with 0.1.0 is updated first (C9 10.5). Nothing of it is built yet. Writing it into the contracts settled what the approved text did not say:
  - C1 to C4: how names that are numbers sort. Who may act on a container in Docker. An app whose data was kept counts as there. At most 8 signatures for an approval and its list together. A policy of version 1 gets no clicks from a bundle.
  - C5: 400 frames a minute from one node, because the new rates need them.
  - C6: what `digest`, `time` and `can` say in the cases that had no words. What stands in the place of a digest that no registry has.
  - C8: the forms of `about`. The keys of `starwalk-sending`, `starwalk-ask` and `starwalk-answer`. How `sw` checks that a server's facts answer its own question. Limits of `starwalk-allowed`.
  - C9: the names of the new units and programs, where a lent folder is mounted, how long a first check may take, and `starwalk-dockercount`.
  - C10: the keys of the helper's calls and files. How the helper knows after a crash whether an update by itself had ended (`open_rseq`). A server whose state was lost counts as locked. The time that an app takes to get healthy comes on top of the 1800 seconds.

  Changed: C1 3, 4, 6, 7, 8, 9, 10, 12; C2 all, new 3.3 to 3.14, 4.2, 9 and 12; C3 all, new 3.4, 3.5 and 6.1; C4 1, 3 to 6, 11 to 14; C5 1 to 8, 10 to 15, new 7.1; C6 1 to 7, 9 to 13, new 5.1, 6.1, 7.1 and 7.2; C7 1, 8, 12, 14, 15; C8 all, new 4.1 and 5.4; C9 2 to 6, 8 to 10, 12 to 14, new 9.1 to 9.6 and 10.5; C10 1 to 6, 9 to 12, 14, new 4.6 and 5.1 to 5.3.

- **Revision 24, 25 Dec 2026. Approved by Rohan on 25 Dec 2026**: asked "Do you approve the design and contracts revision 24, so I start with part 1?", he answered "Start building". It is what the pages of `docs/ui-plan.md` need. Version 2 of the formats is in no release, so it changes in place, and no document that exists becomes invalid.
  - A and E: a report says at which step an action is, and how far. B: 40 reports a minute. C and K: a page that looks again by itself is no use of a session, and an Admin can make sessions shorter. D: load and memory of each container, and the number of cores. F: a log of 10 MB for each container that outlives a restart, with the time of each line, a search and counts. G: the size of each data folder. H: changes chosen on a page (`starwalk-changes`). I: how long Horizon keeps an approval. J is charts over time, and needs nothing in a contract.
  - Thirteen places where revision 23 left a choice, found by writing two readers from its text. Four of them are new rules: `who`, the path of `device`, a port of Docker with `/udp`, and `__` or `--` in the path of an image.

  Changed: C1 3.4, 3.4.1, 3.6, 3.8, 8, 10; C3 3.1, 3.2; C5 5, 15; C6 6, 7.1, 12, 13; C7 7.2, 14, 15; C8 4.1, 5, 7, 10, 11; C9 9.1, 9.2, 13, 14; C10 4.1, 4.3, 4.5, 4.6, 5.

- **Revision 25, 25 Dec 2026. Approved by Rohan on 25 Dec 2026**: asked "Do you approve contracts revision 25, points A, B and C?", he answered "Approve all three". Writing the formats of version 2 twice showed where the text was unclear. A log goes back to its first line, and not 7 days (C5 5, C10 4.3). The folders and devices that are never lent are a written list (C3 6.1). `sw logs` has no limit of 7 days either (C8 5.3). A signed list has the namespace `starwalk-list` (6.1, C2 4.2, C8 5). Twelve small answers say in one sentence each what both readers already did. All of it is about version 2, which is in no release.

- **Revision 26, 25 Dec 2026. Approved by Rohan on 25 Dec 2026**: asked "Do you approve contracts revision 26, all six points?", he answered "Approve all six". It says how a server takes over the state of 0.1.0: the name of the kept file and the order of the move (C9 10.5, C10 6), what becomes of an open action and of an app without a unit (C10 6.1), an old state that is put back too late (C9 10.5), and two apps with one port (C10 6.1). No format changes, and nothing that an owner sees or signs.

- **Revision 27, 26 Dec 2026. Approved by Rohan on 26 Dec 2026**: asked "Do you approve contract C11, the CA link, with the changes it names?", he answered "approve c11". It adds contract C11, `ca-link.md`: how a CA hands its signed snapshots to Horizon. The CA connects, Horizon answers with a status number and can ask the CA for nothing. Every format in it is new, so no document that exists becomes invalid. It is not built, and building starts after release 0.2.0.
  - The Horizon host gets a third key, the link key. It proves to a paired CA that it talks to this Horizon. While root pairs a CA, for at most 15 minutes, the link port takes one message from a program it does not know. Rohan approved the two sentences on this in `CLAUDE.md` on 26 Dec 2026: "Add both".
  - Pairing a CA does not change the certificates of node agents. Moving them is a later step, by choice.
  - C11 16 calls two keys of a snapshot undecided in core: the mark `heads.ledger.chain`, and the fingerprint of the CA certificate that signed. Rohan has decided on both since then. Asked "Do you say yes to the CA agent on the counter, the fingerprint and its step 3?", he answered "Yes to all three" (26 Dec 2026). When core has named the second key, a revision here says how it is read.

  Changed: C1 5, 6.1, 7; C5 9; C7 8; C9 6, 10, 10.1, 10.3, 14; C10 2, 9, new 9.5, 14.

- **Revision 28, 26 Dec 2026. Approved by Rohan on 26 Dec 2026**: asked "Do you approve the C11 revision, points A to E?", he answered "Approve A to E". It changes C11 only, after the CA agent proved the connection. A: raw public keys are settled, and the way back to certificates goes. B: `issuer_sha256` says which CA certificate signed, and may be null for a list. C: an unchanged `chain` is no proof that nothing happened. D: what an answer looks like, and how Horizon closes so that the CA does not lose it. E: while root pairs, one unknown key at a time gets an answer until root has decided, because sections 3, 5 and 7 contradicted each other. Nothing of C11 is built or released, so no document that exists becomes invalid. Changed: C11 3, 7, 8, 14, 15, 16.
- **Revision 29, 27 Dec 2026, points A, B, C, D, G and H. Approved by Rohan on 27 Dec 2026**: asked "Release 0.1.2 now, including the six small contract changes it needs?", he answered "Yes, release it". A test with several servers found what it changes. A: `sw node add --replace` also replaces software that is older than `sw`, and never newer software (C8 6). B: a settings file for the units of all apps, so that an app starts again after a crash on Podman before 4.4 (C9 9.1). C: the installer asks systemd which limits it hands on, and does not read one file. D: `starwalk-node-priv fresh` runs before each start of an app, for the case that all of its processes were killed (C9 9.1). G: `swh software-keys off` ends every session of `sw` (C9 10.4). H: a click for an app with an action running is `busy`, before the node asks whether there is something to do (C2 9.3, checks 10 to 12). A to G are in release 0.1.2. H is not, because 0.1.x takes no clicks. No format changes, and no version number.
- **Revision 30, 27 Dec 2026, points A to D. Approved by Rohan on 27 Dec 2026**: asked "Should 0.1.2 wait for this fix, with contracts revision 30, points A to D?", he answered "Yes, fix it first". Somebody with a copied connection key of a node could renew until Horizon had forgotten the first certificate, and keep a session open after the node was enrolled again. They could sign nothing and run nothing. A: a renewal names the certificate that asks, and only one on record renews (C5 9, C10 8). B: what falls out of the record goes on the denylist (C7 10, C10 8). C: no renewal before 30 days, and one a day (C5 9). D: a certificate from before the enrolment opens nothing (C5 3, C10 10). No file and no message between a node and Horizon changes. In release 0.1.2.
- **Revision 31, 27 Dec 2026. Approved by Rohan on 27 Dec 2026** in four answers. Asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". Asked "Do you approve revision 1 of C12, points A to G?", he answered "Approve A to G". Asked "Do you approve revision 2 of C12, points 1 to 7?", he answered "Approve 1 to 7". Asked "Do you approve revision 3 of C12, points 1 to 8?", he answered "Approve 1 to 8". It adds contract C12, `ca-requests.md`: how a server gets certificates from a CA that has no access to it, through a Horizon that is not trusted with them. The CA acts only on what an admin on its own list signed with a touch. It also changes C11 after the link was tried on the side of the CA. A: `late` ends only with a snapshot that is not out of date itself. B: without `next_due` the two hours count from the earlier of `made_at` and the arrival. C: the new keys of C12 5. None of C11 and C12 is built or released, and building starts after release 0.2.0, so no document that exists becomes invalid.
  - C5, C6, C8, C9 and C10 say what is decided. Their exact messages, keys, calls, paths and units come as a revision of their own before that part is built.

  Changed: C1 2, 6.1, 6.4, 7; C2 3.4, new 3.15; C5 9; C6 6; C7 8; C8 5.3; C9 9; C10 6; C11 1, 3, 8, 9.
- **Revision 32, 27 Dec 2026, points A to F. Approved by Rohan on 27 Dec 2026**: asked "Do you approve contracts revision 32, points A to F?", he answered "Approve A to F". It is what the second part of 0.2.0 needs, where a person types the name of an app. A: the drop-in of each app's user hands on `cpu`, `memory` and `pids` (C9 9.3). B: Ubuntu 22.04 has no `netavark`, so it runs no app of the new form, and lending checks the owner afterwards (C9 9.1, 9.6). C: on Podman 4 a setting can be seen in `podman inspect` by root and the app's own user (C9 9.2, C10 5.3). D: `sw node update` updates a server and keeps its keys (C8 5.3, 6, C9 10.5). E: a person can allow that an app opens in the home network: the key `open` in the approval, the word `open` in the server's rules, two keys in the report, and a rule in the packet filter (C2 3, 3.5, 5, 7, C3 3.2, 3.4, 8, C6 6, C9 9.1, 9.4). The trial for it is `../spikes/T5-open-at-home.md`. F: the question to the lookup and its answer (C10 5.1, new 5.1.1). No released program writes or reads what E and F change, so no document that exists becomes invalid.
- **Revision 33, 27 Dec 2026, point A. Approved by Rohan on 27 Dec 2026**: asked "Do you approve contracts revision 33, point A?", he answered "Approve A". The question for the list of versions can name the version that runs today, and the lookup may start the list there (C10 5.1.1, C2 3.8). It was found by asking real registries: one usual home app has more tags than the lookup may read. No released program writes or reads the question.
- **Revision 34, 28 Dec 2026, points A and B. Approved by Rohan on 28 Dec 2026**: asked "Do you approve contracts revision 34, points A and B?", he answered "Approve A and B". A: in the facts about an image the key `version` is called `tag` (C6 7.2), because the second line of every document is `version` already, and a key stands once. The rules for which keys stand when are written down with it. B: the lookup hands on five more things that an image says about itself: its date, size, user, whether it has a check, and the link to its source code (C10 5.1.1). No released program writes or reads either.
- **Revision 35, 28 Dec 2026, point A. Approved by Rohan on 28 Dec 2026**: asked "Do you approve contracts revision 35, point A?", he answered "Approve A". A server can ask registries several questions at the same time. Each question still has a process of its own, with the same user and the same limits, and at most 16 run at once (C10 5.1). The unit is `starwalk-node-lookup@.service` for that (C9 9.1). Before, one question waited for the other, and somebody who added an app with five images got an answer for two. No release has the lookup yet, so no server has to change over.
- **Revision 36, 28 Dec 2026, points A to E. Approved by Rohan on 28 Dec 2026**: asked "Do you approve A to E, with the two trial packages on the Arch machine?", he answered "Approve all of it". It follows from the trial of the window (`docs/spikes/T3-window.md`). A: the window is a program of its own that only draws, and `sw` does the work (C8 4.1, C10 3.4). B: on a Mac it is an app in `/Library/StarWalk` (C9 4.1). C: on Linux it is installed where the computer has a desktop (C9 4.1). D: a PIN or a passphrase can be typed in the window (C8 5.2). E: the session of a link about an app may read the draft of that app (C8 4.1). No release has a window, so nothing has to change over.
- **Revision 37, 29 Dec 2026, points A and B. Approved by Rohan on 29 Dec 2026**: asked "Do you approve contracts revision 37, points A and B?", he answered "Approve A and B". It is about adding an app again under a name that was used before. A: a server's report names the apps that were removed in the last day, each with its environment and its generation, so the name can be used again at once (C6 6, C2 6). An old approval is refused as before. B: the report also has an app whose first `deploy` failed, without an approval and without a container (C6 6). No release writes a report of version 2, so nothing has to change over.
- **Revision 38, 29 Dec 2026, point A. Approved by Rohan on 29 Dec 2026**: asked "Do you approve contracts revision 38, point A?", he answered "Approve A". The report names a removed app for as long as the server knows it, so also after a day while its data is kept (C6 6, C10 6.1). Without it an app that was removed with its data kept could not be added again under its name later. The format is the one of revision 37.

## 12. What an attacker gets

| If this happens | They get |
|---|---|
| A document with an extra space, a tab, CRLF or keys in another order | A refusal. Nothing is repaired, so there is no second reading |
| A look-alike character in a name or a reason | A refusal: every byte above 0x7E is refused |
| A look-alike character in a setting, a command or a path | It stands in the signed text as its number. `sw` shows the letter and marks it (C2 7) |
| A text written in a second way | A refusal: a `string` has one form |
| A second signature made from a valid ECDSA one | Nothing. It is over the same bytes, and nothing is recognised by the bytes of a signature |
| A program that imitates a hardware key | A server cannot tell. It still needs its key in the policy, which only root or the owner key can put there |
| A signature made for one use, offered for another | A refusal: the namespace is part of what is signed |
| A format or version the reader does not know | A refusal, never a guess |
| A huge document or a very long line | A refusal at the limit, before any parsing |
| A valid signature from a key the reader does not trust | A refusal as `unknown_signer`. A key is never taken from the signature itself |
| Text of their choosing inside a refusal or a log line | Nothing. Refusals are fixed codes |
| A mistake in our own verifier | A forged signature that passes. The steps are written out above and checked against OpenSSH, and phase 1 fuzzes them. What remains is our implementation, until an outside review |
