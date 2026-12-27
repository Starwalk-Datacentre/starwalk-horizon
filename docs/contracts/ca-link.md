# C11 The CA link

Status: **frozen.** Approved by Rohan, 26 Dec 2026: asked "Do you approve contract C11, the CA link, with the changes it names?", he answered "approve c11". A change starts here, as a dated revision. Written by the platform agent, 26 Dec 2026, from the receiving plan that Rohan approved the same day: asked "Do you approve the receiving plan with my five recommendations?", he answered "Approve the plan". The CA agent agreed to its side on 26 Dec 2026. Revision 28 of 26 Dec 2026 was approved by Rohan on 26 Dec 2026: asked "Do you approve the C11 revision, points A to E?", he answered "Approve A to E". Revision 31 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". Nothing of it is built.

Uses the rules in `conventions.md` (C1). Terms: **the CA** is a host with StarWalk CA, **root** is root on the Horizon host.

## 1. Purpose

How a CA hands its signed snapshots to Horizon. The CA connects, Horizon answers with a status number. Horizon never connects to a CA and can ask it for nothing. The pairing gives neither side any power over the other.

Requests to the CA are not part of this contract. They are in C12, and use the same connection with calls of their own under `/link/v2/`.

## 2. Who does what

| Who | Does |
|---|---|
| `swh ca`, root | Makes the pairing string, shows the fingerprint, writes and removes the pairing |
| The link program, `starwalk-horizon-link`, user `swh-link` | Ends TLS, checks sizes and signatures, stores bytes. Reads the pair document and no JSON |
| The parse program, `starwalk-horizon-parse`, user `swh-parse` | Has no network. Checks the signature again, reads the snapshot, writes `view.db` |
| The web program | Reads `view.db`. Has no part in the link |
| The CA | Connects, pairs, sends |

## 3. The connection

- The port is 9444, or the one root chose with `swh ca pair --port`. It is open only while a CA is paired or being paired.
- TLS 1.3 only. No early data. No session is resumed. ALPN is `http/1.1`.
- Each side has one Ed25519 link key. The keys are sent as raw public keys (RFC 7250), as the 44 bytes of their SubjectPublicKeyInfo. A certificate in their place is refused. A side compares the whole public key.
- The CA compares Horizon's key with the pairing string at pairing, and with its pin after that. It sends nothing before.
- Horizon ends the handshake for a key that is not the paired one. While root pairs a CA, it also accepts one unknown key at a time. That ends when root has answered, and at the latest with the 15 minutes. Such a key can make only the pair call. A snapshot call from it gets 409, decided from the headers. Its body is thrown away and never stored.
- The CA sends no server name. A connection that does not agree on `http/1.1` is ended. A CA whose key is refused sees a closed connection and no number. It treats that like 403 for a snapshot: it tries again slowly and warns.
- HTTP/1.1. `Content-Length` is required. No `Transfer-Encoding`, `Content-Encoding`, `Expect` or upgrade. The request line and the headers are at most 8192 bytes together.
- An answer has a status number and no body. It has `Content-Length: 0`, except 204, where HTTP does not allow that header. For `/link/v1/` the CA reads the number and nothing else. One call of C12 6 has an answer with a body.

## 4. The pairing string

```
swlink1:<host>:<port>:<key hash>:<secret>
```

`<host>` is a `host` (C1 3.4), so there is no IPv6 address in version 1. `<port>` is a `port`. `<key hash>` is 64 lowercase hex characters: the SHA-256 of Horizon's public link key as the 44 bytes of its SubjectPublicKeyInfo. `<secret>` is 32 lowercase hex characters from 16 random bytes. A string that begins otherwise is refused, not guessed.

It is valid for 15 minutes, measured by Horizon with a clock that cannot be set back. The first pair call with the right secret uses it up. A wrong secret does not.

Horizon's programs keep only the SHA-256 of the secret. The CA asks for the string at the terminal and never takes it as an argument.

## 5. The pair call

`PUT /link/v1/pair`. The body is a signature file (C1 6.2), and directly after it the pair document. The end of the signature is the end of the line `-----END SSH SIGNATURE-----`. The body is at most 6144 bytes.

`starwalk-ca-pair`, version 1, at most 2048 bytes. Signed by the CA's export key, namespace `starwalk-ca-pair`. All keys are required.

| Key | Type | Rule |
|---|---|---|
| `secret` | 32 lowercase hex | From the string |
| `ca` | 32 lowercase hex | The CA's id |
| `ca_name` | `text` | A label. Never compared. The CA writes `?` for a character that `text` does not allow, takes spaces off both ends and cuts at 200. If nothing is left it writes `?` |
| `export_key` | `pubkey` | `ssh-ed25519`. The key that signs this document and the snapshots |
| `link_key` | `pubkey` | `ssh-ed25519`. Equal to the key of this connection |
| `platform_key` | `pubkey` | `ssh-ed25519`. Horizon's link key, as the CA saw it |
| `reader` | 32 lowercase hex | The reader's id, new at each pairing |
| `shows` | `code` | `own` or `all` |

Checks, in this order:

1. The sizes, then the signature against the key **in the signature**. The key is not trusted yet, as with the proof in C5 9.
2. The document under C1.
3. `export_key` is the key that signed.
4. `link_key` is the key of the connection, and `platform_key` is Horizon's own.
5. The secret, compared in constant time, and the 15 minutes.

Then the link program stores signature and document for root, and answers 202. `swh ca pair` runs all checks again on what was stored, except the comparison with the connection.

## 6. Root's yes

`swh ca pair` shows the CA's name and id, the fingerprint of `export_key` as `ssh-keygen -l` prints it, and `shows`. It asks to compare the fingerprint with the CA's screen, and takes only the word `yes`. Then it writes the pairing (section 10). Anything else, or the end of the 15 minutes, writes nothing.

If a CA is paired already, that pairing counts until the new one is written, in one rename. Then its connection is closed. The command says which of these it is:

| The new one has | The command says |
|---|---|
| The same `ca`, the same export key | The same CA, paired again |
| The same `ca`, another export key | The CA you know, with a new key. That is right after a restore or when the standby took over. If neither happened, answer no |
| Another `ca` | Another CA. The one you have now is removed |

`swh ca remove` asks once, then deletes the pairing, the link key, waiting snapshots and the picture. It keeps the memory (section 9).

## 7. The snapshot call

`PUT /link/v1/snapshot`. The body is the signature file, and directly after it the snapshot, at most 1 MiB. The link program checks the sizes, the namespace `starwalk-ca-snapshot` and the signature against the paired export key. It stores the body, flushes file and folder, and answers 204.

**204 means stored.** Whether the snapshot fits is found a moment later by another program. If not, the next call gets 403.

The CA sends the files of a reader in the order of `seq`, one at a time, and goes on only after 204. It may send a file again when it got no answer.

**The answers to both calls**

| Status | Meaning | The CA |
|---|---|---|
| 202 | Pair: root has to say yes | Tells the person |
| 204 | Snapshot: stored | Goes on |
| 400 | Not understood | Stops and warns |
| 403 | Pair: the secret is wrong, used or too old. Snapshot: Horizon has stopped (section 9) | Pair: ends. Snapshot: tries again slowly and warns |
| 404 | Unknown path or version | Stops and warns |
| 405, 411 | Not `PUT`, or no `Content-Length` | Stops and warns |
| 409 | Snapshot: root has not said yes yet | Tries again |
| 413 | Too large | Stops and warns |
| 422 | The signature does not fit | Stops and warns |
| 429, 503 | Too often. No room, or not ready | Tries again later |

After an answer of 400 or higher Horizon sends nothing more, reads what is still on its way for at most 5 seconds, throws it away, and closes. Without that the CA can lose the answer.

## 8. Reading a snapshot

The format is core's, in its `docs/exports.md`. It is JSON and not a C1 document. This section says how Horizon reads it.

**The JSON.** UTF-8, one object, one LF after it. Depth at most 8. A key twice in one object is refused. Keys that this section does not name are ignored, whatever they hold, within the size and the depth. A number that Horizon uses is whole, from 0 to 9007199254740991.

**Checks, in this order.** The first that fails gives the reason.

| # | Check | If not |
|---|---|---|
| 1 | Size, then the signature against the paired key | `bad_signature` |
| 2 | The JSON is well formed. `type` is `starwalk-ca-snapshot` | `bad_format` |
| 3 | `format` is 1 | `bad_version` |
| 4 | `ca`, `key`, `reader.id` and `reader.shows` are the paired ones | `not_ours` |
| 5 | The same `seq` as the last one: the same bytes are skipped without a word | `fork` |
| 6 | `seq` is higher than the last | `went_back` |
| 7 | With `seq` one higher: `prev` is the hash of the last file. For `seq` 1 it is 64 zeros | `fork` |
| 8 | `epoch` is not lower than the last | `went_back` |
| 9 | `part` is 1, or continues the last file (below) | See below |
| 10 | Every value has its type and length | `bad_format`, `too_large` |
| 11 | The ledger (below) | `ledger` |

A `seq` that skips numbers is accepted and noted as a gap.

**Values.** A time is `YYYY-MM-DDTHH:MM:SSZ`. A text is at most 4096 bytes. Words such as `status`, `role` or a check's `id` have the shape of a C1 `code`, or the same with digits and `-`. One that Horizon does not know is shown as it is. `days_left` is ignored, also when it is negative: Horizon counts from `not_after`.

`issuer_sha256`, in each entry of `certs` and `lists`, is the SHA-256 fingerprint of the CA certificate that signed: 32 bytes in uppercase hex with colons, as in `trust`. Horizon compares it with `pki.root.fingerprint` and `pki.intermediate.fingerprint`, and shows which of the two signed. Another value is shown as it is, as a CA certificate that is not the present one. It is no note and no stop.

Horizon needs every key that core's page names, except these, which may be left out:

| Key | Left out when |
|---|---|
| `heads.ledger` | There is no ledger yet |
| `heads.ledger.chain` | The CA is older than this key |
| `heads.results`, `results`, `requests`, `hosts`, `grants`, and `platform_intermediate` in `pki` | The CA is older than these keys. Also where C12 5 says so |
| `certs`, `nodes`, `routes`, `ledger` | With `own`. In a later part that has none of them |
| `ledger` | `heads.ledger` is null |
| `certs_by_signer` in `pki`, `entries` in `lists` | With `own` |

These may be null, and the page then says "none" or "unknown":

| Key | Null when |
|---|---|
| `next_due` | No timer made the snapshot |
| `heads.ledger` | The ledger cannot be trusted |
| `pki.intermediate` | The root signs directly, so `pki.signing` is `root`, or the file cannot be read |
| `pki.root` | The file cannot be read |
| `number`, `next_update` and `issuer_sha256` in `lists` | The list has none, or the CA does not know who signed it |
| In `certs`, `nodes` and `routes`: all but `id` of a certificate and `name` of a node or route, and a name in a list | The CA does not know it, or its registry was damaged by hand |

**What the CA says about requests** is in the keys `heads.results`, `results`, `requests`, `hosts`, `grants` and `pki.platform_intermediate`. C12 5 says what they hold.

**Parts.** The parts of a snapshot have consecutive `seq` and the same `parts`, `made_at`, `epoch` and `heads`. `pki`, `trust`, `lists`, `doctor`, `results` and `requests` are in part 1. Horizon reads one part at a time and collects `certs`, `nodes`, `routes`, `hosts` and `grants` beside the picture. After the last part it exchanges the picture, in one transaction. A new part 1 before the last part, or a part that does not continue, throws the collection away and is noted as incomplete. A part that does not continue is skipped, and so are those after it up to the next part 1.

**The ledger with `all`.** Lines are checked across parts and snapshots. A line follows if its `seq` is one higher and its `prev` is the SHA-256 of the line before, without its LF. Three breaks are accepted, each only as written:

| Break | Needs | Noted as |
|---|---|---|
| The first line of a reader has a `seq` above 1 | `event` is `checkpoint`, `archived.seq` is `seq` minus 1, `archived.sha256` is `prev` | `ledger_starts_late` |
| A line skips numbers | The same, and a higher `epoch` than the line before | `ledger_skips` |
| `seq` is 1 again | `event` is `restored`, `prev` is 64 zeros. `previous_head` has a higher `seq` than Horizon's last line, or the same `seq` and hash | `ledger_restarted`, and `ledger_lost` if higher |

A `restored` line with a `previous_head` that is null, lower, or equal in `seq` with another hash is `ledger_forgot`. Every other break is `ledger`. After the last part, the last line is the one that `heads.ledger` names, or it is `ledger`.

After a gap in `seq` the next line is taken as it comes, and the chain goes on from there.

**The ledger with `own`.** There are no lines. A `heads.ledger` with a lower `seq`, or the same `seq` and another hash, is `ledger_back`. A higher one is taken. Horizon cannot see whether a higher one was rewritten, and no page says that it can.

**The mark `heads.ledger.chain`** is a whole number from 1, counted for each reader. It goes up by one when the last line that the reader was told of is no longer in the CA's ledger. It is the CA's own word and no proof. It also stays the same when the CA host cannot tell, because it does not hold the lines of that time. So an unchanged number is no proof that nothing happened.

| `chain` | With `own` | With `all` |
|---|---|---|
| As before, or left out | As above | The lines decide |
| Higher | `ledger_restarted`. The new head is taken, also when it is lower | The same, and the lines still decide. Without a `restored` line among them it is `ledger`, except after a gap in `seq` |
| Lower | `ledger_back` | `ledger_back` |

It is compared with the last one that was not left out. A `heads.ledger` that is null has none.

**`heads.ledger` null** is noted as `ledger_untrusted`, and the last known line stays.

**After a new pairing** with the same `ca`, Horizon looks for the line in its memory. With `all`, a line with that `seq` and another hash, or a ledger that ends before it, is noted as `ledger_differs`. With `own` the two heads are compared the same way, where that is possible. It never stops Horizon, because root has just confirmed the CA and a restore can cause it.

## 9. Notes, stops and memory

A **note** is shown in yellow. Snapshots go on.

| Note | Ends |
|---|---|
| `late`: nothing complete for 10 minutes after `next_due`. When that is null: for two hours after `made_at` or the arrival, whichever is earlier | With the next complete snapshot that is not out of date itself |
| `incomplete`, `ledger_untrusted`, `clock` (`made_at` more than 5 minutes ahead) | With the next complete snapshot without it |
| `gap`, `ledger_starts_late`, `ledger_skips`, `ledger_restarted`, `ledger_lost`, `ledger_differs` | With a new pairing |

A **stop** is shown in red. The last good picture stays and is marked as old, and the link program answers 403 to a snapshot. Requests go on (C12 6).

| Stop | Ends |
|---|---|
| `not_ours`, `fork`, `went_back`, `ledger`, `ledger_forgot`, `ledger_back` | With a new pairing. Waiting snapshots are deleted |
| `bad_version`, `bad_format`, `too_large` | With a new pairing, or by itself when a newer release can read the file. The file and those after it stay in the inbox |

A `bad_signature` in the parse program is neither. The link program had checked it, so the file was changed on the host. It goes to `bad/` and is logged as an error of Horizon.

Each note and each stop is one entry in Activity when it begins.

**The memory** is `ca`, and the `seq`, hash and `epoch` of the last ledger line. It outlives a pairing. It is replaced when a CA with another `ca` is paired.

## 10. What is kept, and where

| Path | Owner and mode | Holds |
|---|---|---|
| `/var/lib/starwalk/ca/pairing` | root, group `swh-ca`, 0640, in a folder of root, 0750 | The pairing |
| `/run/starwalk/ca/offer` | root, group `swh-link`, 0640 | While pairing: the SHA-256 of the secret, and the end of the 15 minutes |
| `/var/lib/starwalk/link/key` | `swh-link`, 0600 | Horizon's private link key. Made there, and nowhere else |
| `/var/lib/starwalk/link/asked` | `swh-link`, 0600 | While pairing: the pair call, for root |
| `/var/lib/starwalk/ca-inbox/` | `swh-link`, group `swh-ca-inbox`, 0770 with setgid | Snapshots that wait, one file for each body, named `<arrival>-<n>` as in C10 9.1, and `bad/` |
| `/var/lib/starwalk/ca-state/stopped` | `swh-parse`, group `swh-ca`, 0640 | The stop |
| `view.db` | As today | The picture, the position, the memory, notes and stops |

`swh-ca` holds `swh-link` and `swh-parse`. The position is the last `seq`, the hash of its file, and the last ledger line. It changes in the same transaction as the picture, and with a part that is not the last, as the collection does. So a crash repeats a file and never skips one.

**`starwalk-calink`**, version 1, is the pairing: `ca`, `ca_name`, `export_key`, `link_key`, `reader`, `shows`, `port`, `paired` (`time`). At most 1024 bytes.

**`starwalk-castop`**, version 1, is the stop: `reader`, `reason` (`code`), `since` (`time`). At most 256 bytes. One with another `reader` than the paired one does not count.

If the pairing is missing or damaged, the port is closed and `swh doctor` says so.

**Backup** holds the pairing and `view.db`, never the link key. `swh restore` writes the pairing back as a memory only: the link is off and root pairs again. The same happens when `swh upgrade --rollback` puts an older `view.db` back.

## 11. Limits

| What | Limit |
|---|---|
| A snapshot, a signature file | 1 MiB, 4096 bytes |
| `parts` | 1024 |
| In one picture | 100,000 certificates, 10,000 nodes, 10,000 routes |
| `trust`, `lists`, `doctor` | 1000 each |
| Names in one certificate or route | 1000 |
| One ledger line, one text | 64 KiB, 4096 bytes |
| Waiting files | 256, then 503 |
| Snapshot calls | 120 a minute, then 429 |
| Pair calls with a wrong secret | 10 a minute, then 429 |
| Handshake, headers, body, quiet connection | 10, 10, 60 and 90 seconds |
| Connections | 1 of the paired CA, a second one replaces it. 8 others in the handshake |

## 12. Worked example

A pair document, made with keys that were thrown away.

```
format = starwalk-ca-pair
version = 1
secret = 6ccfa4c45beea4f408ba0513ed36a30e
ca = 82f962017d210a2e3d63e1eb730446e5
ca_name = Example CA
export_key = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvA7DVh1B870UdopI0Atw9uIkUJqfm/2rvDbL8L1bs
link_key = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINBiqPdCfKrfHobhiSRU8uCyQpl+VWB+fGw3aq9GgcCm
platform_key = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBXBep0yfAxM8cyM9zEgfnSr9IIT0N3beXsyhfMdQG8s
reader = 675ca69cbda9648b2eead68b7540ba48
shows = own
```

Its signature file:

```
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAga+8DsNWHUHzvRR2ikjQC3D24iR
Qmp+b/au8NsvwvVuwAAAAQc3RhcndhbGstY2EtcGFpcgAAAAAAAAAGc2hhNTEyAAAAUwAA
AAtzc2gtZWQyNTUxOQAAAED2U4SFAf7z5BW2HwuCdeSxWuDZVI8kohnaHOVDd+55aj5YZQ
zlA1XM1B2kVW+sAxEvtj8mzj6cAJZl/mWUN1QC
-----END SSH SIGNATURE-----
```

The document is 475 bytes. Root compares `SHA256:hXUS+VpoeOgZI0KJoTTutQiXLjT/RvrlNtQBcCoLN00`. The string for it, with the made up host `10.0.0.5`:

```
swlink1:10.0.0.5:9444:edf107ee986718251069d41d4f60e30b92d5fe202c3adbd6c51ddd75d3ca0e67:6ccfa4c45beea4f408ba0513ed36a30e
```

OpenSSH accepts the signature with the namespace `starwalk-ca-pair` and refuses it with `starwalk-ca-snapshot`.

## 13. Changes in other documents

| Document | Change |
|---|---|
| C1 6.1 | Two namespaces: `starwalk-ca-pair` and `starwalk-ca-snapshot`, both signed by a CA's export key |
| C1 5 | A snapshot is the one signed document in JSON. Section 8 here replaces C1 3 for it |
| C1 7 | The codes of section 9 |
| C5 9 | "When starwalk-ca is connected, certificates come from it and `RENEW` is not used" becomes: "Pairing a CA (C11) changes nothing here. Moving agents to certificates of the CA is a later step, by choice" |
| C7 8 | A new row, "See StarWalk CA": Admin yes, Operator no, Viewer no, Auditor yes |
| C9 6, 10, 10.1, 10.3 | The user `swh-link`, two groups, the unit, the paths of section 10, `swh ca pair`, `status` and `remove`, the checks in `doctor`, backup and restore |
| C10 2, 9 | The two folders, and what the parse program does with them |
| `docs/design.md`, `docs/roadmap.md` | The link, and phase 2 split in two: seeing first, asking later |

**In `CLAUDE.md`,** two rules get new words:

- "The only keys it holds that anything trusts are the access CA key and the agent CA key" gets a sentence after it: "A third key, the link key, proves to a paired CA that it talks to this Horizon. It signs no certificate and no request, and gives no power."
- "A client without a valid certificate sees nothing" gets: "One exception: while root pairs a CA, for at most 15 minutes, the link port takes one message from a program it does not know, and answers with a number."

## 14. Tests

Each row of sections 5, 7, 8 and 9 is a test. Also: core's 8 sample folders as they are, a CA certificate that has ended, and each with one thing changed. A stop of the machine between every two steps of section 7 and 8. Core's stand-in CA with all its 18 faults, and the 9 folders of its samples `snapshot-samples-2`. Fuzzing of the pairing string, the pair document, the split of signature and body, the snapshot, and one ledger line.

## 15. What an attacker gets

| Who has | Gets | Does not get |
|---|---|---|
| The pairing string, in its 15 minutes | One pair call for a CA of their own. Root sees another fingerprint than on the CA's screen, and the real CA gets 403 | Horizon's private key, or a pairing without root's yes |
| A program that is not paired, in the 15 minutes | A number, also after the secret is used | A place to store anything. Only a pair call with the right secret is kept, for root |
| The network between the two | Can block the link, and see size and time. `late` shows it | The content, or a way to change it |
| The Horizon host | The picture, and with `all` the names and addresses of every machine of the CA. Can show a false one, and take snapshots with the link key | A way into the CA, a certificate, or a request |
| The web program | The picture. Can show a false one to people | The pairing. It cannot add, change or end one |
| The link program | Sees every snapshot that passes, can drop or hold it back, and can answer 204 and store nothing. `late` or `gap` shows it | A false picture: the parse program checks the signature |
| The parse program | Can show a false picture, and stop the link | The network, and the pairing |
| The CA's export key and link key | A false picture, until the real CA sends the same `seq`. Then `fork` | Any power over Horizon or a server |
| The export key alone | Nothing: the link needs the link key as well | |
| The whole CA host | A false picture for as long as it likes, also a false name for the certificate that signed, and all that the CA itself can do | More on Horizon than that picture |
| An old snapshot | Nothing: `went_back`, or it is skipped | |

## 16. Open points

1. The limits are proposals. None is measured on Horizon's side.
2. The JSON reader: `serde_json`, in the parse program only.
