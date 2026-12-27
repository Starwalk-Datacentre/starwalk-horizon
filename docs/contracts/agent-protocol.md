# C5 Agent protocol

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch B approved by Rohan, 18 Dec 2026: asked "Approve batch B?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 6 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". Revision 9 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply contract revision 9?", he answered "Apply it". Revision 15 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "How should I fix it (contract revision 15, part A)?", he answered "Agent drops it (Recommended)", and asked "Should sw keep the server's policy (contract revision 15, part B)?", he answered "Keep it (Recommended)". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". Revision 24 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve the design and contracts revision 24, so I start with part 1?", he answered "Start building". Revision 25 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 25, points A, B and C?", he answered "Approve all three". Revision 27 of 26 Dec 2026, contract C11, was approved by Rohan on 26 Dec 2026: asked "Do you approve contract C11, the CA link, with the changes it names?", he answered "approve c11". Revision 30 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Should 0.1.2 wait for this fix, with contracts revision 30, points A to D?", he answered "Yes, fix it first". Revision 31 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". See `conventions.md` section 11.

**Revisions 23 and 24 are approved and not built yet.** This text is what gets built next. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/agent-protocol.md).

Uses the rules in `conventions.md` (C1), the approval and the click in `intent.md` (C2), the policy in `node-policy.md` (C3) and the bundle in `policy-bundle.md` (C4). Reports, receipts, facts and logs are in `reports-and-receipts.md` (C6).

## 1. Purpose

How a node talks to Horizon. The node connects out. Horizon never connects to a node and holds no key that could. Over one long connection the node reports, Horizon hands it work and says clicks, and the node sends back signed receipts.

Work is signed by people (C2, C4). A click is not signed, and it can only use what people have allowed (C2 9). Reports, receipts, facts and logs are signed by the node (C6). The connection only carries them.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| The node agent, `starwalk-node` | Opens the connection and speaks this protocol. Carries work, clicks and questions to the helper and signed items back. Decides nothing |
| The node helper, `starwalk-node-priv` | Makes and signs reports, receipts and facts (C6), and decides on work and clicks (C2, C4). It never touches the network |
| Horizon's agent listener, `starwalk-horizon-agent` | Ends TLS, reads frames, checks signatures, stores verified bytes for the parse process, and serves work |
| Horizon's parse process, `starwalk-horizon-parse` | Parses reports, receipts, facts and logs (C1 5, step 3). It is not part of this protocol |
| Horizon's issuer, `starwalk-horizon-issuer` | Makes node certificates (C7). Reached only through the listener |

## 3. The connection

- The node connects to the address and port it saved at enrolment. The default port is 9443 (C9). Where that address is a name with several IP addresses, the node tries each of them.
- TLS 1.3 only. No older version, no early data, no renegotiation. ALPN is `starwalk-agent/1`.
- No session is resumed, so every handshake checks the certificate again.
- Both sides present certificates that chain to the agent CA (C7). Keys are Ed25519.
- The node checks Horizon's chain against the root it saved at enrolment, that the address it dialled is in the certificate, `serverAuth`, and the dates.
- Horizon checks the node's chain, `clientAuth`, the dates, that the subject is `node-<name>` with a valid `name`, that the certificate is not on the denylist (C7), and that the node is enrolled.
- Horizon also refuses, with `BYE` and `denied`, a certificate that was made more than 5 minutes before the node was last enrolled (`changed`, C10 10). An enrolment makes the certificate first and the registry's record after it, well within that time. So nothing from before an enrolment opens a session, also when nobody remembers it.
- A client with no valid certificate is closed during the handshake. It sees nothing.
- There is one session per node. A second session replaces the first, and the first gets `BYE` with `replaced`.
- The node keeps its TLS key, its certificate and the root it saved in its own state directory, owned by `swn-agent` (C9 9). The helper's directory is root only and holds none of them.

**Who speaks what.** This contract is version 2 of the protocol. ALPN stays `starwalk-agent/1`, and `protocols` in `HELLO` says `2`. Horizon speaks 1 and 2, so it goes first in an update. With a server that speaks 1 it takes reports, receipts and logs and renews certificates, and sends no `WORK`. The page says "update this server". A new server at an old Horizon ends with `BYE` and `bad_version`, and tries again as after any lost connection.

## 4. Frames

Everything after the handshake is frames, one after another, nothing between them.

```
byte    type
byte    part count            (0 to 12)
uint32  part length, once for each part    (big endian, each at least 1)
bytes   the parts, one after another
```

The reader reads the 2 byte start, then the lengths, and checks all of this before it reads any body: the type is known, the sender is the one the table allows, the part count is in the range for the type, every length is at least 1, and the lengths add up to no more than the limit. A frame that fails is answered with `BYE` and the connection is closed. The body must arrive within 30 seconds of the header.

| Type | Name | From | Parts | Limit | Carries |
|---|---|---|---|---|---|
| 0x01 | `HELLO` | node | 1 | 4096 | `starwalk-hello` |
| 0x02 | `WELCOME` | Horizon | 1 | 4096 | `starwalk-welcome` |
| 0x03 | `BYE` | either | 1 | 1024 | `starwalk-bye` |
| 0x04 | `PING` | either | 0 | 0 | |
| 0x05 | `PONG` | either | 0 | 0 | |
| 0x10 | `WORK` | Horizon | 3 to 12 | 786432 | `starwalk-work`, the item, the files if any, the list if any, the signatures over the item, the signatures over the list |
| 0x11 | `READ` | Horizon | 1 | 4096 | `starwalk-read` |
| 0x12 | `WORKACK` | node | 1 | 1024 | `starwalk-workack` |
| 0x13 | `CLICK` | Horizon | 1 | 512 | `starwalk-click` (C2 9.1) |
| 0x20 | `REPORT` | node | 2 | 1114112 | `starwalk-report` and its signature |
| 0x21 | `RECEIPT` | node | 2 | 73728 | `starwalk-receipt` and its signature |
| 0x22 | `STORED` | Horizon | 1 | 1024 | `starwalk-stored` |
| 0x23 | `LOGS` | node | 3 | 278528 | `starwalk-logs`, its signature, then the log body |
| 0x24 | `FACTS` | node | 2 | 278528 | `starwalk-facts` (C6 7.2) and its signature |
| 0x30 | `RENEW` | node | 2 | 8192 | `starwalk-csr` and its signature |
| 0x31 | `CERT` | Horizon | 1 | 8192 | A certificate in PEM |

The limit is for all parts of a frame together. A signature always follows the document it signs, except in `WORK`, whose header says how many follow. A server that speaks protocol 1 stays under these limits, because those of 0.1.0 are lower.

## 5. The documents

Each is StarWalk text (C1) and ends at the part boundary. Every one is at most 4096 bytes. They are not signed, because the connection authenticates them, apart from `starwalk-csr`.

**`starwalk-hello`**, node to Horizon, first frame:

| Key | Type | Rule |
|---|---|---|
| `node` | `name` | Must equal the name in the certificate |
| `agent_version` | `version` | |
| `protocols` | `list(uint)` | Protocol versions the agent speaks: `2`. An agent of 0.1.0 has `1` |
| `time` | `time` | The node's clock. For finding skew, not trusted |
| `epoch` | `uint` | The node's journal epoch (C6) |
| `rseq` | `uint` | The newest receipt the node has made in this epoch, 0 if none |
| `stored` | `uint` | The newest receipt the node knows Horizon has stored, 0 if none |

**`starwalk-welcome`**, Horizon to node:

| Key | Type | Rule |
|---|---|---|
| `protocol` | `uint` | The version chosen from the node's list |
| `time` | `time` | Horizon's clock |
| `ping` | `uint` | Seconds of quiet before a side sends `PING`, 5 to 300. Default 30 |
| `idle` | `uint` | Seconds of quiet before a side closes, 15 to 900. Default 90 |

**`starwalk-bye`**, either way:

| Key | Type | Rule |
|---|---|---|
| `code` | `code` | One of `bad_format`, `bad_version`, `too_large`, `bad_signature`, `unknown_signer`, `busy`, `rate`, `denied`, `replaced`, `idle`, `timeout`, `shutdown`, `internal` |

**`starwalk-work`**, version 2, the first part of `WORK`:

| Key | Type | Rule |
|---|---|---|
| `kind` | `code` | `intent` or `bundle` |
| `id` | `id` | Horizon's name for this delivery. For an approval it is the approval's own id |
| `digest` | `digest` | SHA-256 of the second part |
| `files` | `uint` | The bytes of the files part. Absent when there is none |
| `list` | `digest` | SHA-256 of the list (C2 4.2). Absent when there is none |
| `signatures` | `uint` | 0 to 8, over the item |
| `list_signatures` | `uint` | 1 to 8, over the list. With a list only |

The signatures of both kinds together are 1 to 8. A bundle has neither files nor list. The parts must be exactly the ones that the header says.

**`starwalk-click`**, the part of `CLICK`, is in C2 9.1.

**`starwalk-workack`**, version 2, node to Horizon. It answers a `WORK` and a `CLICK`:

| Key | Type | Rule |
|---|---|---|
| `id` | `id` | The `id` of the work or of the click |
| `status` | `code` | `received`, `duplicate` or `refused` |
| `code` | `code` | With `refused`, and only then. For work: `too_large`, `bad_format`, `busy` or `internal`. For a click: any code of C2 9.3 |

**`starwalk-read`**, version 2, Horizon to node, with these keys in this order:

| Key | Type | Rule |
|---|---|---|
| `id` | `id` | A fresh id |
| `kind` | `code` | One of the table below, which says which of the other keys go with it |
| `app`, `container` | `name` | |
| `docker` | `dockerid`, repeated, sorted | |
| `source`, `tag` | `source`, `tag` | |
| `lines` | `uint` | 1 to 1000 |
| `since` | `time` | Absent: from the oldest line that the server still has |
| `before` | `<moment> <count>` | To go further back: only lines from before this moment, and of the lines of this very moment all but the newest `<count>`. It is what the answer before had as `next` (C6 7.1) |
| `find` | `text` | Only lines with this in them. Capital and small letters are the same |
| `mark` | `text`, repeated, sorted, at most 8 | Words to count, such as `error` |
| `marked` | `yes` | Only lines with one of these words. Needs a `mark` |
| `slots` | `uint`, 1 to 96 | Count the lines in so many equal parts of the time from `since`, or from the oldest line, to `before`, or to now |
| `failed` | `yes` | |

| `kind` | Keys | The answer |
|---|---|---|
| `report` | | `REPORT` |
| `logs` | `app`, with or without `container`, or one `docker`. Then `lines`, `since`, `before`, `find`, `mark`, `marked` and `slots`, or `failed = yes` for the lines of the try that failed. Without `container` it means all containers of the app. `docker` takes `before` and none of the four after it, because Docker would have to read its whole log for them, and it has no `failed` | `LOGS` |
| `image` | `source`, `tag` | `FACTS`: what this name is today (C6 7.2) |
| `docker` | `docker`, repeated, 1 to 24 | `FACTS`: what these containers are |
| `writes` | `app` | `FACTS`: files that the app wrote outside its folders, so an update loses them |
| `look` | | Looks for new versions now, then `REPORT`. Horizon asks for it when somebody opens an app's page |

To a server that speaks protocol 1 Horizon sends version 1 of this document: `id` and `kind` (`report` or `logs`), and with `logs` only, `app`, `lines` and `since`.

**`starwalk-stored`**, Horizon to node:

| Key | Type | Rule |
|---|---|---|
| `epoch` | `uint` | The journal epoch |
| `rseq` | `uint` | The newest receipt stored, with none missing before it |

**`starwalk-csr`**, the first part of `RENEW`, signed. Section 9.

| Key | Type | Rule |
|---|---|---|
| `node` | `name` | The node |
| `purpose` | `code` | `renew` here. `enrol` in C8 |
| `public_key` | `pubkey` | A software key, `ssh-ed25519`. The node's new TLS key |
| `time` | `time` | Within 300 seconds of Horizon's clock |

## 6. A session

1. TCP and TLS, within 10 seconds.
2. The node sends `HELLO` within 10 seconds after that. Horizon checks `node` against the certificate and that `protocols` has a version it speaks. If not, `BYE` with `denied` or `bad_version`.
3. Horizon answers `WELCOME`.
4. The node sends a `REPORT` within 10 seconds, then one 30 seconds after the last. A report that a `READ` asks for is sent at once, but not within 2 seconds of the one before.
5. A side that has heard nothing for `ping` seconds sends `PING`, and the other answers `PONG`. A side that has heard nothing for `idle` seconds sends `BYE` with `idle` and closes.
6. Horizon sends `WORK` when it has work for the node, `CLICK` when somebody clicked, and `READ` when someone asked for a report, for logs or for facts.
7. The node answers each `WORK` with `WORKACK` within 10 seconds, and each `CLICK` within 2. The decision on work comes later, as a `RECEIPT`, and so does the receipt of a click that acts. Horizon answers each `RECEIPT` with `STORED`.
8. When half of the certificate's life has passed, the node sends `RENEW`.
9. Either side ends with `BYE`.

After a lost connection the node reconnects. It waits 1 second, then doubles the wait up to 300 seconds, with 25 percent of random change either way. The wait goes back to 1 second after a session that lasted 60 seconds.

## 7. Work, and how receipts get back

Delivery is at least once in both directions. Everything that can arrive twice is safe to receive twice.

- **Horizon keeps work open** until it has stored a receipt for it. After a reconnect it sends open work again.
- **The node keeps each receipt** until a `STORED` covers it. After a reconnect it sends again every receipt after `stored` (from Horizon's `STORED`, repeated in `HELLO`), in `rseq` order. A `STORED` that is lower than the node's own record is believed, and the node sends again from there (C10 9.3). A receipt that an earlier report key signed than the newest one it holds is the exception. The node was added again (C8 6) and Horizon holds only the new key, so the agent deletes the receipt and logs that. The journal on the node keeps it.
- **A duplicate.** The agent computes the SHA-256 of the item itself, never the `digest` in Horizon's header, and asks the helper (`find`, C10 4.2) for a receipt with that digest, for an approval and for a bundle alike. If there is one, the agent replies `WORKACK` with `duplicate` and sends the stored receipt again if it is not yet confirmed. `find` gives no receipt for a local event, or for a refusal that could end differently for the same bytes (C10 4.2). Such an item goes to the helper, which decides it again. It does not pass a duplicate to the helper for a new decision. If the journal has no receipt for it, the helper decides as usual, and C2 refuses a replay.
- **A busy helper.** The helper decides at most 60 signed items a minute. Beyond that the agent replies `WORKACK` with `refused` and `busy`, and Horizon tries again later. The same holds when the helper answers `busy` or `internal` for any other reason (C10 5).
- **A receipt goes before the report that names it.** Before it sends a report, the agent asks the helper for every receipt it does not hold and sends the ones Horizon has not stored. The helper writes some receipts on its own, such as for an edit of the policy. Without this rule `sw` would show a `gap` that is not there (C6 9).
- **A refusal by the agent.** The agent refuses at its own level only on size and framing (`too_large`, `bad_format`). That is a transport refusal and is not in the journal. A decision on an approval or a bundle is always the helper's, and is always a signed receipt (C6).

The agent hands the helper the item, its files, the list and the signature files exactly as they arrived. It does not parse them. A click goes to the helper in the same way.

### 7.1 Clicks on the way

Horizon sends a `CLICK` once. It is not kept, and not sent again after a lost connection. The server answers within 2 seconds, and its receipt follows when the action is done. A server without a session is said to be offline, on the page and at once.

## 8. Reads

- `READ` with `report`: the node sends a `REPORT` within 5 seconds.
- `READ` with `logs`: the node sends `LOGS` (C6) within 10 seconds. One logs request at a time, at least 2 seconds apart.
- `READ` with `image`, `docker` or `writes`: the node sends `FACTS` (C6 7.2), within the times of C10 4.5.
- `READ` with `look`: the node looks for new versions, then sends a `REPORT`.

A read needs no signature. Horizon may see what a node reports and what a node's apps log. The value of a setting is never in a report or in facts (C6). An app that prints a secret into its own log shows it here.

An `image` or a `look` makes the server ask a registry. It asks only those that its policy names, and Horizon chooses neither the address nor any word of the question but the name and the tag.

## 9. Certificates

A node certificate has a fixed lifetime, 90 days (C7), and the node renews it over its own session at half of that.

1. The node makes a new Ed25519 key. The key never leaves the node.
2. It sends `RENEW`: a `starwalk-csr` with the new public key, and a signature file made with that new key, namespace `starwalk-csr`. The signature proves the node holds the key.
3. Horizon checks that `node` is the session's node and that `time` is recent. It verifies the proof against the key **in the document**. This is the one place a document is parsed before its signature is checked, because the key to check against is inside it. The document is at most 4096 bytes and arrives on an authenticated session, and nothing is done until the proof verifies.
4. The listener names the certificate of the session to the issuer. The issuer checks that it may renew (C10 8), makes the new certificate from the key and the node's name, with a fixed profile (C7), and the listener sends `CERT`.
5. The node writes the new key and certificate together, atomically, and uses them from its next connection. A `CERT` is ignored if it does not match the key, or if the root saved at enrolment did not sign it, as a client certificate that is in date.

A `RENEW` that fails a check ends the session: `bad_signature` for the proof, `denied` for another node's name or a `time` more than 300 seconds off, `bad_format` for the rest.

The issuer can refuse a renewal that passes these checks:

- `rate`: the certificate that asks is younger than 30 days, or the newest one of that node is younger than a day. A node asks after 45 days, so it does not meet this, unless a `CERT` was lost on the way.
- `denied`: the certificate that asks is on the denylist, or is not one of the two that the issuer has on record for the node. Such a node is enrolled again.

A refusal by the issuer does not end the session. It is logged. A node asks once in a session, so the listener ends the session a day later with `BYE` and `timeout`, and the node asks again in the next one.

The agent does all of this alone. The helper takes no part, because the TLS key is the agent's own. The new key waits in `pending.pem` until the pair is installed by one rename (C10 7).

No certificate request in ASN.1 is parsed anywhere. The node sends 32 bytes of key in a text document, and the issuer builds the certificate itself. The node's TLS library parses Horizon's `CERT` reply when it loads it, and that is the only X.509 parsing of input from Horizon.

A node whose certificate has expired cannot connect. An admin enrols it again with `sw node add` (C8). Enrolment is not part of this protocol, because the node has no certificate yet. It happens over the admin's own SSH.

Pairing a CA (C11) changes nothing here. Moving agents to certificates of the CA is a later step, by choice (design 14.4).

**Certificates of apps** are another matter (C12, added in revision 31). The agent carries four things: a certificate request and an `end` to Horizon, and a result and the hint to ask for a new certificate back. The helper writes and signs the first two, and a checking program on the node reads the third. The agent decides nothing about them. These messages are written into this contract before that part is built.

## 10. Limits, timeouts and rates

| What | Limit |
|---|---|
| TLS handshake | 10 seconds |
| `HELLO` after the handshake | 10 seconds |
| Body of a frame after its header | 30 seconds |
| Quiet before `PING` | 30 seconds. Closed after 90 |
| `REPORT` | One 30 seconds after the last. One that a `READ` asks for, at least 2 seconds after the last |
| `LOGS` | One at a time, 2 seconds apart, at most 1000 lines |
| Signed work decided by the helper | 60 items a minute |
| Clicks | C2 9.4 |
| `READ` with `image` | 30 a minute |
| `READ` with `docker` | 12 a minute |
| `READ` with `writes` | One at a time |
| `READ` with `look` | Once in 5 minutes |
| Frames from one node | 400 a minute, or `BYE` with `rate`. 60 items of work and 30 clicks alone are 180 answers |
| Sessions per node | 1 |
| Frames that end a session (`bad_format`, `too_large`, `bad_signature`) | 3 in 10 minutes, and the node gets no new session for 15 minutes |
| New sessions on Horizon | It may refuse with `BYE` and `busy` when it is over its capacity |

## 11. What Horizon does with the bytes

- The agent listener runs as `swh-agent`. It parses the 4096 byte header documents of this contract and nothing else. For `REPORT`, `RECEIPT`, `LOGS`, `FACTS` and `RENEW` it checks the signature against the key pinned for the node, and on success writes the verified bytes to a directory for the parse process. It never parses a report. For a `RECEIPT` it reads one thing more, by position: lines 1 to 3 must be the format, the version (1 or 2) and a `node` line, and lines 4 and 5 exactly `epoch = <uint>` and `rseq = <uint>`, whose place C6 5 fixes. For a `REPORT`, `LOGS` or `FACTS` it reads line 1 only, which must name that format. It answers `STORED` from the two numbers and the table of C10 9.3, and refuses the receipt as `bad_format` if the lines are in any other form. The parse process parses the whole receipt later. The listener finds each node's pinned key in the node registry and keeps each node's `stored` position in its own state (C10). It has no access to the database.
- The parse process runs as `swh-parse`. It has no network. It reads those files, parses them under C1, and writes what the web pages show.
- The web process only reads what the parse process wrote. Every string from a node is shown as text, never as HTML.
- The issuer runs as `swh-issuer`, apart from all of these. The listener reaches it over a local socket and gives it only a node name and a public key.

## 12. Worked example

Files are in `examples/wire/`. First the frames of protocol 1, with which 0.1.0 works. Those of protocol 2 follow after them. The first frame a node sends, `frame-hello.bin`, 148 bytes. Its start:

```
01 01 0000008e   then 142 bytes: the document below
```

Type 1 (`HELLO`), one part, 142 bytes long. The document:

```
format = starwalk-hello
version = 1
node = app-1
agent_version = 0.1.0
protocols = 1
time = 1797603700
epoch = 1797599000
rseq = 2
stored = 1
```

The frame that carries `examples/intent`, an intent of version 1, to the node, `frame-work.bin`, 1357 bytes. Its start:

```
10 04 000000b1 000001ac 0000016f 0000016f   then 177, 428, 367 and 367 bytes
```

Type `0x10` (`WORK`), four parts: the header document (177 bytes), the intent (428 bytes, the file `examples/intent`) and two signature files (367 bytes each, the files `intent.admin-lead.sig` and `intent.admin-dev.sig`). The header document:

```
format = starwalk-work
version = 1
kind = intent
id = 7k2f9qxm4a8b6c3d5e1g0h2j4n
digest = sha256:4ab5aa23a53abeef62e9ce7efdee6476f86e60db5ca7f2e86aee9c1c0bcafdfe
signatures = 2
```

Its `digest` is the SHA-256 of the intent. The helper does not use it. It checks everything again from the intent and the signatures.

**Protocol 2.** The first frame of a server of today, `frame-hello-2.bin`, 150 bytes, begins with `01 01 00000090`. Its document of 144 bytes, `hello-2`:

```
format = starwalk-hello
version = 1
node = app-1
agent_version = 0.2.0
protocols = 2
time = 1799006390
epoch = 1798100000
rseq = 17
stored = 17
```

Somebody clicks "Update" for the app `photos`. The frame `frame-click.bin`, 151 bytes, begins with `13 01 00000091`, and the 145 bytes after it are the click of C2 9.1. The server answers with `frame-workack.bin`, 94 bytes, which begins with `12 01 00000058`. Its document of 88 bytes, `workack-2`, has the `id` of the click:

```
format = starwalk-workack
version = 2
id = 7a4c2e9g1j5m8p3r6t0v4x7z2b
status = received
```

When the update has ended, the receipt of C6 10 follows in a `RECEIPT`.

A renewal request, `examples/wire/csr`, with its signature `csr.sig`:

```
format = starwalk-csr
version = 1
node = app-1
purpose = renew
public_key = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH
time = 1797603700
```

The proof is checked against the key in the document, from `examples/wire/`:

```
ssh-keygen -Y verify -f allowed_signers_csr -I app-1 -n starwalk-csr -s csr.sig < csr
```

It prints `Good "starwalk-csr" signature for app-1`.

## 13. Open points

1. **A framed protocol of our own, not HTTP.** The plan proposed it. Nothing but our own small parser is exposed on the agent port, and it is easy to fuzz. The alternative is a much larger parser to trust.
2. **No certificate requests in ASN.1.** A node sends a key and a proof, and the issuer builds the certificate. This is a departure from the usual way. It removes a parser of hostile input from Horizon.
3. **One session per node.** A stolen node certificate in use shows as a node that keeps being replaced. The alternative, two sessions, would hide it.
4. **Reports every 30 seconds, receipts at least once.** The numbers are starting values and can be tuned without changing the contract's shape, because `WELCOME` carries `ping` and `idle`.
5. **Node certificates last 90 days and renew at half life** (C7 sets it). A node that is off for more than 45 days can come back with an expired certificate, and then needs `sw node add` again. A shorter life adds little, because the denylist is what cuts off a stolen certificate, and it would trouble people whose servers are not always on.
6. **Large reports.** A report of a server with 500 apps can be close to 1 MiB, every 30 seconds (C6 6). That was calculated and not tried.

## 14. Tests and fuzz targets

- `frame_parse`: arbitrary bytes into the frame reader, for each sender. Fuzz.
- `frame_limits`: each type at its limit and one over, part counts at each end, a zero length part, a trailing byte, a short body.
- `hello_parse`, `welcome_parse`, `bye_parse`, `work_parse`, `workack_parse`, `read_parse`, `stored_parse`, `csr_parse`: arbitrary bytes into each header document parser. Fuzz.
- `session_flow`: the steps of section 6 in order, and each out of order or late.
- `delivery`: lost connection after `WORK`, after the decision, after `RECEIPT`, after `STORED`. A duplicate `WORK`. A bundle delivered twice. A busy helper.
- `replaced`: two sessions for one node.
- `stored_lines`: the listener answers `STORED` from lines 4 and 5 of a receipt, and refuses a receipt whose lines 4 and 5 are in any other form, after the signature and the node have been checked.
- `rate_limits`: every row of section 10.
- `renew`: a proof from another key, a stale `time`, a name that is not the session's, a `CERT` that does not match the key.
- `copied_certificate_ends_with_replace`: somebody with a node's key and certificate renews as often as they can. After the node is enrolled again, none of those certificates opens a session, and the new one does at once.
- `certificate_from_before_the_enrolment_is_refused`: one that is on no list and in no record.
- `refused_renewal_is_asked_again_in_a_new_session`: the session ends, and only after the time of section 9.
- `tls_profile`: TLS 1.2 refused, no client certificate refused, a certificate on the denylist refused, a wrong address refused.
- `wire_examples`: the five frames in `examples/wire/` parse, and every refusal in the list above holds for them when altered.

With revision 23. Each name is a test that must exist before the part it names is done: `old_server_gets_no_work`, `click_is_never_sent_twice`. Fuzz targets: `read_2`, `work_2`.

## 15. What an attacker gets

| If this happens | They get |
|---|---|
| A client with no certificate, or a revoked one | A closed connection during the handshake, and nothing else |
| A man in the middle | Nothing: TLS 1.3 with both sides checked, a pinned root and a checked address |
| The certificate of a node, without its report key | A session as that node. They can read the work sent to it, and they can send reports Horizon refuses as `bad_signature`. They cannot make a receipt that `sw` accepts. The real node is replaced, then replaces them, and the repeated `replaced` shows. If they renew, the real node can be cut off, and shows as gone. Enrolling the node again (`replace`) or revoking it ends every certificate they have |
| The certificate and the report key of a node | What a taken node can do (C6) |
| A hostile frame: bad lengths, a huge length, a trailing byte, a short body, a zero length part | `BYE` and a closed session. Nothing past the header is read, and nothing larger than the limit is allocated |
| A connection that sends a header and stalls | A closed connection after 30 seconds |
| A flood of connections | A cost for them: only a valid client certificate gets past the handshake. Horizon can answer `busy` |
| A taken Horizon sending work to a node | Nothing the node has not been signed for: the helper checks every approval and bundle itself (C2, C4) |
| A taken Horizon sending clicks | The daily actions, for what people have allowed, within the limits of C2 9.4. No new power and no lost data (C2 12) |
| A taken Horizon asking for facts | Names, states and folders of what runs there, which it can see in reports anyway. Never the value of a setting. It can make the server ask a registry that the policy names, and no other address |
| A taken Horizon that holds work back, or sends it twice | A node that does nothing, or a duplicate that is answered and not run again |
| A taken Horizon asking for logs in a loop | All that the apps have printed, back to the oldest line that is kept (C6 13). At most one request every 2 seconds, 1000 lines each, and one reader at a time for at most 4 seconds, at the lowest priority |
| A taken Horizon that asks for a report every 2 seconds, all day | Reports, which it may see anyway. No receipt is written, so the journal does not grow |
| A taken Horizon sending a hostile `CERT` | Nothing unless it matches the node's key. The node's TLS library parses it |
| A node that sends junk | `BYE`, and no new session for 15 minutes after three bad frames |
| A replayed old `RECEIPT` or `REPORT` | A receipt that is already stored, or a report with an old `seq` that is ignored |
| A signed receipt whose lines 4 and 5 are not `epoch` and `rseq` | A refusal as `bad_format`. Nothing is stored and nothing is confirmed |
| A report key that was replaced because it was taken | Nothing at Horizon, which holds only the new key. The agent deletes what the old key signed and did not reach Horizon |
| A taken Horizon that tries to make the agent delete receipts | Nothing new: it can already answer `STORED` for a receipt it never kept. The journal on the node keeps it |
