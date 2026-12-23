# C6 Reports and receipts

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch B approved by Rohan, 18 Dec 2026: asked "Approve batch B?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Revision 7 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 7, as proposed, to the contracts?", he answered "Approve it". Revision 21 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve contracts revision 21, points A to E?", he answered "Approve it". See `conventions.md` section 11.

Uses `conventions.md` (C1), `intent.md` (C2), `node-policy.md` (C3), `policy-bundle.md` (C4) and `agent-protocol.md` (C5).

## 1. Purpose

A node tells the platform what is true about itself, and the platform can tell that it was the node speaking. Without that, a taken Horizon could show any state it liked, hide a refused deploy, or replay a healthy status from last week.

Three things are signed by the node: a **report** (the node's state, sent every 30 seconds), a **receipt** (what the node decided about one intent or bundle) and a **logs** answer. Receipts are chained, so a missing one shows. `sw` checks all of it again on the admin's machine, and that is the check that counts.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| The helper | Makes every report, receipt and logs answer, and signs it. The unprivileged agent cannot sign anything, so a taken agent can drop items and cannot forge one |
| The agent | Carries them to Horizon (C5) |
| Horizon's listener | Checks the signature against the key it has for the node, and stores the bytes. It does not parse them |
| Horizon's parse process | Parses them and writes what the web pages show |
| `sw` | Fetches them, checks them against its own pin of the node's key, and checks the chain |

## 3. The node's report key

The helper makes an Ed25519 key when the node is enrolled and keeps it in a root only file. It is a software key (`ssh-ed25519`). It signs reports, receipts and logs answers, with namespace `starwalk-report`, as in C1 6.1. It signs nothing else.

Its public key is **pinned** in two places: Horizon's record of the node, and each admin's `sw`. Horizon's copy is for its own checks. An admin never relies on it. Section 9 says how a key is pinned.

A key changes only when the node is enrolled again.

## 4. The journal

The helper keeps its receipts in a journal, a root only file that it only appends to. A journal has an **epoch**, a number made from the time it was created, and receipts numbered from 1 inside it.

- `rseq` is 1 for the first receipt of an epoch and goes up by 1.
- `prev` is the digest of the previous receipt's exact bytes. The first receipt of an epoch has 64 zeros.
- If the journal is lost or unreadable, the helper starts a new epoch (the current time, or one more than the last epoch it knew when the clock is behind it) and its first receipt says so: kind `local`, result `changed`, code `journal_reset`. People then see a restart and are asked to confirm it. A journal cannot be silently replaced.
- A new report key, made when the node is enrolled again, starts a new epoch too, because `sw` cannot chain receipts that two keys signed.
- The journal is kept at least 90 days. Older parts may be archived, and the chain stays verifiable from the archive.

## 5. The receipt

Format name `starwalk-receipt`, version 1. At most 16384 bytes. The helper writes one for every item it decides on: every intent and every bundle, accepted or refused, and a hand edit of the policy that changes the rules in force (kind `local`). A policy file that cannot be used changes nothing, so it gives no receipt: the report says `policy_invalid`.

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | The node |
| `epoch` | `uint` | yes | The journal epoch |
| `rseq` | `uint` | yes | At least 1, and one more than the receipt before it in this epoch |
| `prev` | `digest` | yes | `sha256:` of the previous receipt's bytes. 64 zeros for the first in an epoch |
| `time` | `time` | yes | When the helper decided |
| `kind` | `code` | yes | `intent`, `bundle` or `local` |
| `digest` | `digest` | yes | SHA-256 of the intent bytes, the policy bytes, or (for `local`) the policy file now in force |
| `ref` | `id` | no | The intent's id. Only for `intent` |
| `result` | `code` | yes | `applied`, `refused`, `rolled_back`, `failed`, `installed` or `changed` |
| `code` | `code` | yes | `ok`, a refusal code (C1, C2, C4), or one of `health_failed`, `pull_failed`, `digest_mismatch`, `start_failed`, `journal_reset`, `policy_changed`, `interrupted` |
| `policy_version` | `uint` | yes | The policy in force after the decision |
| `app` | `name` | no | Only for `intent` |
| `generation` | `uint` | no | Only for `intent` |

Then one section for each signature the helper looked at, `[signature 1]` up to `[signature 8]`, in the order the signatures arrived:

| Key | Type | Required | Rule |
|---|---|---|---|
| `key` | `keyfp` | no | The fingerprint of the signing key. For a signature that did not verify, of the key that the file claims. Absent when the file cannot be read |
| `person` | `name` | no | The person, when a key of the policy verified the signature |
| `flags` | `uint` | no | The flags byte, for a hardware key |
| `counter` | `uint` | no | The counter, for a hardware key. Recorded, not enforced (C1 6.4) |
| `result` | `code` | yes | `counted`, the code that says why it did not count (C2 4.1, C1), or `verified` when the item was refused before its signers were weighed |

A claimed key proves nothing, so it never names a person.

What the results mean: `applied`, the intent was carried out. `refused`, a check failed and `code` says which. `rolled_back`, it was carried out, it did not pass, and the old version was restored: with `health_failed`, `start_failed` when the new version did not start, or `internal`. `failed`, something went wrong that the helper could not undo, with `code`. `installed`, a bundle is in force. `changed`, a local event such as a hand edit or a journal reset.

An item the helper refuses on size alone is still a receipt, with `digest` of the bytes read up to the limit.

`epoch` and `rseq` are always lines 4 and 5 of a receipt, after `format`, `version` and `node`. The agent listener reads them by position to answer `STORED` without parsing the receipt (C5 11), so no key may ever be added before them. `interrupted` is the code for an intent that was open when the node stopped (C2 5). A receipt that the helper writes after a restart for an item whose signatures it did not keep (`interrupted`, or the `installed` of a bundle whose rename had finished) has no `[signature]` sections (C10 6.4).

## 6. The report

Format name `starwalk-report`, version 1. At most 524288 bytes. Signed. One every 30 seconds, or when asked (C5 8).

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | The node |
| `epoch` | `uint` | yes | The journal epoch |
| `seq` | `uint` | yes | At least 1, and higher than the report before it in this epoch. It need not rise by exactly 1: the helper saves it now and then and skips ahead after a crash |
| `time` | `time` | yes | When it was made |
| `rseq` | `uint` | yes | The newest receipt's `rseq`. 0 if there is none |
| `rdigest` | `digest` | yes | The digest of that receipt. 64 zeros if there is none |
| `agent_version` | `version` | yes | The helper's own version, which is the agent's too, because both come from one release |
| `policy_version` | `uint` | yes | The policy in force. 0 if none |
| `policy_digest` | `digest` | yes | SHA-256 of the policy file in force |
| `policy_source` | `code` | yes | `bundle` if the file is the last installed bundle, `local` if it differs, `none` if there is no policy |
| `max_validity` | `uint` | no | 60 to 86400. The longest life of an intent under the policy in force (C3 3.1). Absent when there is no policy, and in a report from before revision 21. Horizon offers a person no longer time than this. The node still decides |
| `state` | `code` | yes | `ok`, `quarantine` (lost state, C2 6), `policy_invalid` or `no_policy` |
| `clock_synced` | `bool` | yes | The kernel reports a synchronised clock |
| `cert_expires` | `time` | yes | When the node's TLS certificate ends, as the agent gives it (C10 7). The helper does not check it, so it is for display |
| `uptime` | `uint` | yes | Seconds |
| `os` | `text` | yes | For example `Debian GNU/Linux 13 (trixie)`. A byte outside printable ASCII is written as `?` |
| `kernel` | `text` | yes | |
| `arch` | `text` | yes | |
| `runtime` | `text` | yes | For example `Podman 5.4.0, rootless` |
| `cpu_percent` | `uint` | yes | 0 to 100 |
| `memory_percent` | `uint` | yes | 0 to 100 |
| `disk_percent` | `uint` | yes | 0 to 100 |

Then one `[app <name>]` section for each app, up to 200. An app takes 9 lines, so a full report stays inside the 2048 lines of C1:

| Key | Type | Required | Rule |
|---|---|---|---|
| `environment` | `name` | yes | |
| `generation` | `uint` | yes | The highest generation accepted for the app |
| `image` | `image` | yes | The image that is running |
| `state` | `code` | yes | `running`, `starting`, `failed` or `stopped` |
| `since` | `time` | yes | Since when it has been in this state |
| `restarts` | `uint` | yes | |
| `port` | `port` | no | The host port on `127.0.0.1` that the app is published on (C2 3.1). Absent while it has none. Added in revision 4. The worked example in section 10 predates it, and stays valid because the key is optional |

**Never in a report:** a secret, the value of an environment variable, a file's contents, a user name, a command line, an address. Horizon knows the address from the connection.

The helper reads the numbers itself, from the kernel's own counters, so that a taken agent cannot put false ones in a signed report.

## 7. Logs

Format name `starwalk-logs`, version 1, the header of a `LOGS` frame (C5). Signed. The body is a third part, not StarWalk text: log lines.

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | |
| `id` | `id` | yes | The id of the `READ` it answers |
| `app` | `name` | yes | |
| `time` | `time` | yes | |
| `lines` | `uint` | yes | Lines in the body |
| `bytes` | `uint` | yes | Bytes in the body, at most 131072 |
| `truncated` | `bool` | yes | `yes` if there was more than the limit |
| `body` | `digest` | yes | SHA-256 of the body. The signature covers the header, so it binds the body through this |

The body is bounded and cleaned by the helper before it is signed. Every byte outside 0x20 to 0x7E and LF becomes `?`. A line longer than 1000 bytes is cut at 1000. At most 1000 lines. A log with no lines is a body of one LF byte, with `lines = 0` and `bytes = 1`, because a frame part is never empty. The helper reads the log with `podman logs --tail 1000` as the app's user, from a log file of at most 64 KiB in the app's home folder, which is deleted with the app (C9 9). Horizon stores the body as it came and shows it as text, escaped, never as markup.

Logs are what the app printed. If an app prints a secret into its log, anyone who may read the app's logs can read it. This contract does not stop that.

## 8. Signing

The helper signs the exact bytes of the document, with `ssh-keygen`'s format and namespace `starwalk-report` (C1 6). The first line of every document names its format, so a report cannot pass for a receipt or the reverse. One signature per document, in the part that follows it.

## 9. Verification, and pinning

**Checking one item** (the listener, `sw`): C1 6.4 with the node's pinned key as the only trusted key. Then parse, then check that `node` is the node the key belongs to.

**Checking the chain** (`sw`): it keeps for each node the key, the last `epoch`, and the last `rseq` and digest it verified. For the receipts it fetches:

1. Each receipt verifies, and `node` matches.
2. Within an epoch, `rseq` goes up by 1 and each `prev` is the digest of the receipt before. A missing receipt breaks the chain: `gap`.
3. A higher `epoch` than it knew: `restart`. The older receipts cannot be linked to the new chain. `sw` shows it and asks the admin to confirm.
4. A lower `epoch`, or an `rseq` it already has with different bytes: `forged`.
5. The newest report's `rseq` and `rdigest` must be a receipt it has. If the report names one it has not seen, Horizon is holding a receipt back: `gap`.
6. A report's `seq` must be higher than the last it saw in the epoch, and its `time` within 10 minutes of now, or the node shows as `stale`.

What `sw` says about a node is one of these words, with the reason: `ok`, `gap`, `restart`, `stale`, `behind` (its `policy_version` is lower than the newest bundle the admin knows), `forged`.

**Pinning.** The key gets into `sw` in one of two ways, and never from Horizon alone:

- The admin who runs `sw node add` reads the key from the node over their own SSH, pins it, and registers it with Horizon.
- Another admin runs `sw node pin <name>`. `sw` fetches the key from Horizon, shows its fingerprint, and asks the admin to compare it with the one the node itself prints for root. Skipping the comparison trusts Horizon for that node (see the attacker table).

A signed list of the fleet's keys, made with the owner key, is reserved. It would remove the comparison. It needs the owner to sign each time a node is added, so it is left for the phase that adds teams.

The web page says "checked by Horizon" next to a state, with the key's fingerprint. It cannot say more, because a taken Horizon could say anything.

## 10. Worked example

Files are in `examples/wire/`, signed by a real OpenSSH key (not a security key, as a node's report key is a software key). The node's report key fingerprint is `SHA256:RqZo2X2CCBMvUGwvdWfxtiKcPBdaenw0XG6QuDDP5Wc`.

The node `app-1` installed the bundle of C4 (receipt 1, about an hour before), then applied the intent of C2. Receipt 2, `receipt2`, with `rseq = 2`:

```
format = starwalk-receipt
version = 1
node = app-1
epoch = 1797599000
rseq = 2
prev = sha256:ff07c27620fab3cbd9520852c39e188b1b16f659ff6892b4db4ae1fa7af5e249
time = 1797603527
kind = intent
digest = sha256:4ab5aa23a53abeef62e9ce7efdee6476f86e60db5ca7f2e86aee9c1c0bcafdfe
ref = 7k2f9qxm4a8b6c3d5e1g0h2j4n
result = applied
code = ok
policy_version = 7
app = shop
generation = 42

[signature 1]
key = SHA256:dsPLrVhK3zxfg9VzmwfAenAv8vV8B7YG+VmMUoyQ9bc
person = admin-dev
flags = 1
counter = 3
result = counted

[signature 2]
key = SHA256:YAdmHaCCmQlHO2zRx8DpIPnf1fahFM/uyujbeKqus5w
person = admin-lead
flags = 1
counter = 12
result = counted
```

Its `prev` is the digest of `receipt1`, `sha256:ff07c27620fab3cbd9520852c39e188b1b16f659ff6892b4db4ae1fa7af5e249`, which has `rseq = 1` and 64 zeros for `prev`. The digest of receipt 2 is `sha256:c19e878ee70c9099e43c0492513c4e75966d8848eeccad82cc229798e4dec59f`. The report made about a minute later, `report`, 780 bytes (1090 with its signature), points at it:

```
format = starwalk-report
version = 1
node = app-1
epoch = 1797599000
seq = 1520
time = 1797603600
rseq = 2
rdigest = sha256:c19e878ee70c9099e43c0492513c4e75966d8848eeccad82cc229798e4dec59f
agent_version = 0.1.0
policy_version = 7
policy_digest = sha256:4db191be57316c276f719367f74cf28c9583b94d8a511495f411277f2e5932ab
policy_source = bundle
state = ok
clock_synced = yes
cert_expires = 1800195000
uptime = 1209600
os = Debian GNU/Linux 13 (trixie)
kernel = 6.12.48-amd64
arch = x86_64
runtime = Podman 5.4.0, rootless
cpu_percent = 22
memory_percent = 63
disk_percent = 38

[app shop]
environment = production
generation = 42
image = registry.example.com/shop@sha256:3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3
state = running
since = 1797603527
restarts = 0
```

Its `rseq = 2` and `rdigest` are receipt 2's, and its `policy_digest` is the digest of the policy in C3.

A logs answer, `logs` with its body `logs.body` (3 lines, 127 bytes):

```
format = starwalk-logs
version = 1
node = app-1
id = 3q8d5n1w7r2t4y6b9c0e2f4g6h
app = shop
time = 1797603620
lines = 3
bytes = 127
truncated = no
body = sha256:b1fd50814be345fc49ab17880002a4d116ac07043ebe47ee90f140b06b670a0f
```

To check any of them with OpenSSH, from `examples/wire/`:

```
ssh-keygen -Y verify -f allowed_signers_node -I app-1 -n starwalk-report -s receipt2.sig < receipt2
ssh-keygen -Y verify -f allowed_signers_node -I app-1 -n starwalk-report -s report.sig   < report
ssh-keygen -Y verify -f allowed_signers_node -I app-1 -n starwalk-report -s logs.sig     < logs
```

Each prints `Good "starwalk-report" signature for app-1`. Changing one byte of a file, or using namespace `starwalk-intent`, fails.

If Horizon hid receipt 2, `sw` would still hold receipt 1, and the report names receipt 2 by digest. It would show `gap`.

## 11. Open points

1. **The helper makes everything, including the numbers.** That puts more code in a root program. The alternative, the agent gathering the numbers, would let a taken agent sign false ones.
2. **Pinning for other admins is a comparison done by a person.** A signed fleet list would replace it later.
3. **The epoch is a time.** A journal reset can be seen and cannot be prevented: root on the node can always do it.
4. **Reports are every 30 seconds and Horizon decides how many to keep.** Receipts are kept for the life of the node. This contract does not say how long Horizon keeps old reports.
5. **A flood of work makes a flood of receipts.** The helper decides at most 10 items a minute (C5 10), and the journal is kept 90 days, so a taken Horizon can grow it only slowly.

## 12. Tests and fuzz targets for phase 1

- `receipt_parse`, `report_parse`, `logs_parse`: arbitrary bytes into each parser, in the parse process. Fuzz.
- `receipt_fields`, `report_fields`: every field at its boundary, every combination that must be refused.
- `receipt_lines`: `epoch` and `rseq` are lines 4 and 5 of every receipt the helper writes.
- `report_limits`: a report with 200 apps parses inside the line limit, and one with 201 is refused.
- `journal`: numbering, `prev` linking, a crash between writing and sending, loss of the file and the new epoch, a clock behind the last epoch.
- `chain_verify`: the example chain, a missing receipt, a swapped receipt, a repeated `rseq` with different bytes, a higher epoch, a lower epoch.
- `report_freshness`: old `seq`, old `time`, `rseq` ahead of the receipts held.
- `logs_clean`: bytes outside printable ASCII, long lines, more than 1000 lines, more than the byte limit, a body that does not match `body`.
- `signing`: only the helper signs, and the agent has no access to the key.
- `wire_examples`: the files in `examples/wire/` verify with OpenSSH and with our verifier.

## 13. What an attacker gets

| If this happens | They get |
|---|---|
| A taken Horizon forges a report, a receipt or a logs answer | A refusal: it has no report key, and `sw` checks against its own pin |
| A taken Horizon hides a receipt, such as a refused deploy or a rollback | A `gap` in `sw`: the next receipt's `prev` or the report's `rdigest` names something it cannot show |
| A taken Horizon replays an old report to show an old healthy state | A report with an old `seq` and `time`, marked `stale`. `sw` compares `seq` with what it saw before |
| A taken Horizon swaps the node's key in its own records | Reports that verify under the swapped key on the web page, which says "checked by Horizon". `sw` has its own pin and refuses them |
| A taken Horizon withholds every report | A node that shows as silent |
| A second admin pins a node's key from Horizon and skips the comparison | Horizon's key for that node, if Horizon is already taken. The comparison with the node closes this |
| A taken agent on the node | It can drop or delay reports and receipts. It cannot sign them or alter the numbers: the helper holds the key and reads the counters itself |
| Root on the node | The report key. It can sign anything as this node, including a false history. This is a taken node, and it cannot speak for another node |
| A journal wiped on the node | A higher `epoch`. `sw` shows `restart` and asks for confirmation |
| A log line that tries to look like markup or a terminal command | Nothing: only printable ASCII is kept, lines are cut, and the page shows it as escaped text |
| A log request for secrets | What the app printed. Logs are the app's own output. An app that prints a secret shows it to everyone who may read its logs |
| A flood of work to make the journal grow | A slow growth: at most 10 items a minute are decided, and a refusal is small |
