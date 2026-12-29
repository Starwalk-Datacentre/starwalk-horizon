# C6 Reports and receipts

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch B approved by Rohan, 18 Dec 2026: asked "Approve batch B?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Revision 7 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 7, as proposed, to the contracts?", he answered "Approve it". Revision 21 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve contracts revision 21, points A to E?", he answered "Approve it". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". Revision 24 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve the design and contracts revision 24, so I start with part 1?", he answered "Start building". Revision 25 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 25, points A, B and C?", he answered "Approve all three". Revision 31 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". Revision 32 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 32, points A to F?", he answered "Approve A to F". Revision 34 of 28 Dec 2026 was approved by Rohan on 28 Dec 2026: asked "Do you approve contracts revision 34, points A and B?", he answered "Approve A and B". See `conventions.md` section 11.

**Revisions 23 and 24 are approved and not built yet.** This text is what gets built next. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/reports-and-receipts.md).

Uses `conventions.md` (C1), `intent.md` (C2), `node-policy.md` (C3), `policy-bundle.md` (C4) and `agent-protocol.md` (C5).

## 1. Purpose

A node tells the platform what is true about itself, and the platform can tell that it was the node speaking. Without that, a taken Horizon could show any state it liked, hide a refused deploy, or replay a healthy status from last week.

Four things are signed by the node: a **report** (the node's state, sent every 30 seconds), a **receipt** (what the node did about one approval, bundle or click, or did by itself), a **logs** answer, and **facts** (what the node found out when it was asked). Receipts are chained, so a missing one shows. `sw` checks all of it again on the admin's machine, and that is the check that counts.

**Never in a report, a receipt or facts:** a password, the value of a setting, what is in a file, a command line. No address either: Horizon knows it from the connection. The path of a folder is in the facts, because the person must see what is lent.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| The helper | Makes every report, receipt, logs answer and facts, and signs it. The unprivileged agent cannot sign anything, so a taken agent can drop items and cannot forge one |
| The agent | Carries them to Horizon (C5) |
| Horizon's listener | Checks the signature against the key it has for the node, and stores the bytes. It does not parse them |
| Horizon's parse process | Parses them and writes what the web pages show |
| `sw` | Fetches them, checks them against its own pin of the node's key, and checks the chain |

## 3. The node's report key

The helper makes an Ed25519 key when the node is enrolled and keeps it in a root only file. It is a software key (`ssh-ed25519`). It signs reports, receipts, logs answers and facts, with namespace `starwalk-report`, as in C1 6.1. It signs nothing else.

Its public key is **pinned** in two places: Horizon's record of the node, and each admin's `sw`. Horizon's copy is for its own checks. An admin never relies on it. Section 9 says how a key is pinned.

A key changes only when the node is enrolled again.

## 4. The journal

The helper keeps its receipts in a journal, a root only file that it only appends to. A journal has an **epoch**, a number made from the time it was created, and receipts numbered from 1 inside it.

- `rseq` is 1 for the first receipt of an epoch and goes up by 1.
- `prev` is the digest of the previous receipt's exact bytes. The first receipt of an epoch has 64 zeros.
- If the journal is lost or unreadable, the helper starts a new epoch (the current time, or one more than the last epoch it knew when the clock is behind it) and its first receipt says so: kind `local`, result `changed`, code `journal_reset`. People then see a restart and are asked to confirm it. A journal cannot be silently replaced.
- A new report key, made when the node is enrolled again, starts a new epoch too, because `sw` cannot chain receipts that two keys signed.
- The journal is kept at least 90 days. Older parts may be archived, and the chain stays verifiable from the archive.
- A journal can hold receipts of both versions. The first one of version 2 has the digest of the last one of version 1 in `prev`, like any other, so an update of the node breaks no chain.

## 5. The receipt

Format name `starwalk-receipt`, version 2. At most 65536 bytes and 512 lines. The helper writes one for:

- every approval and every bundle that it decides on, accepted or refused,
- every click that it acts on,
- everything that it does by itself at night (C2 9.5),
- everything that root does through it on the server (C10 4.6), and a hand edit of the policy that changes the rules in force.

A policy file that cannot be used changes nothing, so it gives no receipt: the report says `policy_invalid`. A refused click gives no receipt either: its answer carries the code (C2 9.3), and the report counts it.

The keys, in this order:

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | The node |
| `epoch` | `uint` | yes | The journal epoch |
| `rseq` | `uint` | yes | At least 1, and one more than the receipt before it in this epoch |
| `prev` | `digest` | yes | `sha256:` of the previous receipt's bytes. 64 zeros for the first in an epoch |
| `time` | `time` | yes | When the helper decided. After an action, when that was done |
| `kind` | `code` | yes | `intent`: people signed it. `click`: somebody clicked. `self`: the server did it at night. `bundle`: an owner signed it. `local`: root did it on the server, or the journal is new (section 4) |
| `digest` | `digest` | yes | SHA-256 of the approval, the click, or the policy. For `self`, and for what root does to an app, of the approval in force. For any other `local`, and for an app without one, of the policy file now in force |
| `ref` | `id` | no | The id of the approval or of the click. Only for `intent` and `click` |
| `action` | `name` | no | An action (C2 3.1), or for a click its verb (C2 9.2) |
| `by` | `name` | no | Only for a click: whom Horizon named. It is Horizon's word |
| `result` | `code` | yes | `applied`, `refused`, `rolled_back`, `failed`, `installed` or `changed` |
| `code` | `code` | yes | `ok`, a refusal code (C1, C2, C4), or one of `health_failed`, `pull_failed`, `digest_mismatch`, `start_failed`, `journal_reset`, `policy_changed`, `interrupted`, `source_gone`, `loan_failed`, `no_space`, `registry_limit` |
| `policy_version` | `uint` | yes | The policy in force after the decision |
| `app` or `docker` | `name` or `dockerid` | no | What it was about. Never both |
| `generation` | `uint` | no | Only for `intent` with an app |
| `approval` | `digest` | no | The approval in force after it |
| `container` | `name` | no | The one that did not start |
| `missing_mb` | `uint` | no | Only with `no_space` |
| `image` | `<container> <source> <tag or -> <digest> <time>`, repeated, sorted | no | What runs after it, and when the server first saw that content |
| `copy` | `time` | no | The copy that was made |
| `undo_until` | `time` | no | Until when `undo` can go back (C2 3.11) |

In `image`, and in the report, an image that no registry has (`image_id`, C2 3.3) has its id in the place of the digest.

Then one section for each signature the helper looked at, `[signature 1]` up to `[signature 8]`, in the order the signatures arrived. Only `intent` and `bundle` have them:

| Key | Type | Required | Rule |
|---|---|---|---|
| `key` | `keyfp` | no | The fingerprint of the signing key. For a signature that did not verify, of the key that the file claims. Absent when the file cannot be read |
| `person` | `name` | no | The person, when a key of the policy verified the signature |
| `flags` | `uint` | no | The flags byte, for a hardware key |
| `counter` | `uint` | no | The counter, for a hardware key. Recorded, not enforced (C1 6.4) |
| `list` | `digest` | no | The list, when the signature was over one (C2 4.2) |
| `result` | `code` | yes | `counted`, the code that says why it did not count (C2 4.1, C1), or `verified` when the item was refused before its signers were weighed |

A claimed key proves nothing, so it never names a person.

What the results mean: `applied`, it was carried out. `refused`, a check failed and `code` says which. `rolled_back`, it was carried out, it did not pass, and the old version was restored: with `health_failed`, `start_failed` when the new version did not start, `interrupted` when the server stopped in the middle, or `internal`. `failed`, something went wrong that the helper could not undo, or there was nothing before, with `code`. `installed`, a bundle is in force. `changed`, a local event such as a hand edit or a journal reset. `pull_failed`, `source_gone`, `loan_failed`, `no_space` and `registry_limit` go with `rolled_back` when the old version runs, and with `failed` when there is none.

An item the helper refuses on size alone is still a receipt, with `digest` of the bytes read up to the limit.

`epoch` and `rseq` are always lines 4 and 5 of a receipt, after `format`, `version` and `node`. The agent listener reads them by position to answer `STORED` without parsing the receipt (C5 11), so no key may ever be added before them. A receipt that the helper writes after a restart for an item whose signatures it did not keep (`interrupted`, or the `installed` of a bundle whose rename had finished) has no `[signature]` sections (C10 6.4).

### 5.1 Version 1

A server with 0.1.0 writes version 1, and a journal keeps what it wrote. Horizon and `sw` read both. A receipt of version 1 is at most 16384 bytes. It has these keys of the table, in this order: `node`, `epoch`, `rseq`, `prev`, `time`, `kind` (`intent`, `bundle` or `local`), `digest`, `ref`, `result`, `code`, `policy_version`, `app`, `generation`. Its `[signature n]` has no `list`. The last four codes of the table are not in it.

## 6. The report

Format name `starwalk-report`, version 2. At most 1048576 bytes and 32768 lines. Signed. One every 30 seconds, or when asked (C5 8). It holds up to 500 apps and 1,000 containers of apps, and up to 1,000 of Docker, counted by themselves. With all the apps and their containers, 200 removed apps, and every name as long as it may be, it is 915,128 bytes and 12,026 lines (measured). When something does not fit, the server leaves out the sizes of folders first, then copies, the oldest first, then Docker's containers, and says `cut = yes`. Of more than 200 removed apps it names the 200 that went last, and says so in the same way.

The keys at the top, in this order:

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
| `max_validity` | `uint` | no | 60 to 86400. The longest life of an approval under the policy in force (C3 3.1). Absent when there is no policy, and in a report from before revision 21. `sw` offers a person no longer time than this. The node still decides |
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
| `cores`, `memory_mb`, `disk_free_mb` | `uint` | yes | `cores` is how many processors the kernel can use, at least 1 |
| `can` | `set` of `home`, `lend`, `lock` | yes | What this system is able to do: an address at home and lending (C9 9.5, 9.6), and whether the lock around apps is in place (C9 9.4) |
| `locked` | `time` | no | Since when no click works (C2 9.6). Absent when it is not locked |
| `home_address` | `<address>/<bits>` | no | The private IPv4 address of the server on the card that `home_card` names (C3 3.1), and the size of its network. Absent when it has none there. Added in revision 32 |
| `clicks_refused` | `uint` | yes | Since the server started |
| `looked` | `time` | no | When it last looked for versions |
| `registry` | `<registry> <code>`, repeated, sorted | no | One that gives trouble: `registry_limit`, `source_gone`, `timeout` |
| `registries`, `devices`, `device` | as in the policy | no | What the policy in force says (C3 3.1) |
| `removed` | `<app> <environment> <generation> <time>`, repeated, sorted, up to 200 | no | An app that was removed and that the server still knows (C10 6.1), so for 86460 seconds, and for as long as its data is kept: its environment, the highest generation accepted for it, and when it was removed. A new app with that name goes on from there (C2 6). An app that has a section `[app <name>]` is not in it. Added in revision 37, and for kept data in revision 38 |
| `docker` | `none`, `found` or `shown` | yes | `found`: it is there, and the policy does not show it |
| `docker_environment` | `name` | no | The environment that the policy's `docker` names |
| `docker_left_out` | `uint` | no | How many of Docker's containers did not fit |
| `cut` | `yes` | no | Something did not fit |

Then one `[environment <name>]` for each environment of the policy, with the keys of C3 3.2, so that the window can say before the touch what this server will refuse.

Then one `[app <name>]` for each app:

| Key | Type | Required | Rule |
|---|---|---|---|
| `environment` | `name` | yes | |
| `generation` | `uint` | yes | The highest generation accepted for the app |
| `form` | 1 or 2 | yes | 1: 0.1.0 started it |
| `approval` | `digest` | no | The one in force. Absent with `form = 1`, and for an app whose first `deploy` failed. That one has no `container`, its `state` is `failed`, and its `generation` is what a new approval has to go beyond |
| `fits` | `bool` | yes | Whether it fits today's rules. `yes` with `form = 1` |
| `state` | `done`, `failed`, `running`, `starting`, `stopped` or `unhealthy` | yes | |
| `since` | `time` | yes | Since when it has been in this state |
| `action` | `name` | no | What is going on right now |
| `step` | `code` | no | The step it is at: `fetch`, `copy`, `start`, `check` or `back`, as in C10 6.1. Only beside `action`. Absent when the action has no such steps, as `stop` has none |
| `step_mb` | `<done> <all>`, each a `uint` | no | How much of the step is done, in MB. Only beside `step = fetch` and `step = copy`, and only when the server knows both. The first is not more than the second |
| `updates`, `wait_days` | as in the approval | no | |
| `undo_until`, `docker_until` | `time` | no | Until when one can go back: one step, or to Docker |
| `container` | `<name> <state> <since> <restarts> <cpu_millis> <memory_mb> <source> <tag or -> <digest>`, repeated, sorted | no | `<cpu_millis>` is its load in thousandths of one core: 2000 is two cores. With `form = 1` there is exactly one, with the name of the app and `-` for the tag |
| `port` | `<container> <port> <port on 127.0.0.1>`, repeated, sorted | no | The port inside may end with `/udp` (C2 3.3) |
| `open` | `<address>:<port>` | no | Where others in the same network open the page right now. Absent when the approval has no `open`, and when the server's address changed since the app started (C9 9.4). Added in revision 32 |
| `ready` | `<container> <tag> <digest> <first seen>`, repeated, sorted | no | A click takes it (C2 3.8) |
| `waiting` | the same | no | It is too young |
| `wants_more` | `<container> <tag>`, repeated, sorted | no | It wants a port or a folder that the approval does not have |
| `next` | `<container> <line> <tag>`, repeated, sorted | no | The next line |
| `not_again` | `<container> <tag> <digest>`, repeated, sorted | no | It failed here, or somebody went back from it |
| `gone` | `<container> <tag>`, repeated, sorted | no | The registry no longer has what runs |
| `data` | `<name> <MB> <time>`, repeated, sorted | no | A data folder of the app, its size, and when it was counted. One that has not been counted yet has no line. A lent folder has none either |
| `copy` | `<time> <why> <MB> <approval>`, repeated, sorted | no | `<why>` is `backup`, `deploy`, `move`, `restore`, `undo` or `update` |

Then one `[docker <n>]` for each container that Docker has, only with `docker = shown`. `<n>` counts from 1, without a gap:

| Key | Type | Required | Rule |
|---|---|---|---|
| `id` | `dockerid` | yes | |
| `name` | `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}` | yes | |
| `image` | `text` | yes | As Docker names it. A byte outside printable ASCII is written as `?` |
| `state` | as for an app | yes | Docker's own words, put into these six |
| `since` | `time` | yes | |
| `project` | `text` | no | The compose project it belongs to |
| `moved_to` | `name` | no | The app that took over from it (C2 3.12) |
| `cpu_millis`, `memory_mb` | `uint` | yes | |
| `port` | `<port> open` or `<port> local`, repeated, sorted | no | On the server. `<port>` may end with `/udp`, as for an app. `open`: others can reach it. `local`: only the server itself |

The report has no line `image` for an app, because `container` says it.

**What stands once.** One line for each app in `removed`. One line for each container in `container`, `ready`, `waiting` and `next`, and one for each folder in `data` and each moment in `copy`. A container may have several lines in `port`, `wants_more`, `not_again` and `gone`. These are sorted by the whole line. A port of a container stands once, and so does a port of the server within one app.

**The step.** While it fetches, the server adds up the files in the folder that Podman fetches into, and it takes the sizes from the image's own list. What it has from before is in neither number. While it copies, it counts what it has written. It never guesses: when it does not know, the step has no numbers.

**Load and memory** of a container come from its own group in the kernel's counters. The load is the average since the report before, and 0 when there is nothing to compare with yet. The memory leaves out what the kernel only keeps from files and can drop at any time, as Docker leaves it out too. Both are 0 for a container that stands still. What an app uses is the sum of its containers, so the app has no number of its own. The containers of a first check are not in it.

**The size of a folder.** The server counts the folders of one app after the other, at the lowest priority for processor and disk. It follows no link and stays on the folder's own disk. It counts them when the app has changed, and otherwise again after an hour, and after a hundred times as long as the last count for this app took, whichever is later. A count that takes more than 30 minutes ends, and a folder that it did not finish has no line.

The helper reads the numbers itself, from the kernel's own counters, so that a taken agent cannot put false ones in a signed report.

**The certificates of an app** (C12, added in revision 31) will stand in the report too: for each its name, when it ends, the SHA-256 of the one that the app uses, and the last refusal. `sw` compares the SHA-256 with the CA's signed snapshot (C12 9). The keys are written here before that part is built.

### 6.1 Version 1

A server with 0.1.0 sends version 1: at most 524288 bytes and 2048 lines. At the top it has the keys up to `disk_percent`. Then come up to 200 sections `[app <name>]`, and no others. An app takes 9 lines, so a full report stays inside the 2048 lines of C1:

| Key | Type | Required | Rule |
|---|---|---|---|
| `environment` | `name` | yes | |
| `generation` | `uint` | yes | The highest generation accepted for the app |
| `image` | `image` | yes | The image that is running |
| `state` | `code` | yes | `running`, `starting`, `failed` or `stopped` |
| `since` | `time` | yes | Since when it has been in this state |
| `restarts` | `uint` | yes | |
| `port` | `port` | no | The host port on `127.0.0.1` that the app is published on (C2 3.1). Absent while it has none. Added in revision 4. The worked example in section 10 predates it, and stays valid because the key is optional |

## 7. Logs and facts

### 7.1 Logs

Format name `starwalk-logs`, version 2, the header of a `LOGS` frame (C5). Signed. The body is a third part, not StarWalk text: log lines.

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | |
| `id` | `id` | yes | The id of the `READ` it answers |
| `app` | `name` | no | Absent for a container in Docker |
| `container` or `docker` | `name` or `dockerid` | no | Which one of the app's, or which one in Docker. With `app` and without `container` the answer is from all containers of the app |
| `failed` | `bool` | yes | `yes`: the lines of the try that failed (C2 3.9) |
| `time` | `time` | yes | |
| `lines` | `uint` | yes | Lines in the body |
| `bytes` | `uint` | yes | Bytes in the body, at most 131072 |
| `truncated` | `bool` | yes | `yes` when older lines were asked for that are not in the answer |
| `next` | `<moment> <count>` | no | Where the next older answer begins. With `truncated = yes`, and only then |
| `oldest` | `moment` | no | The oldest line that the server still has of these containers. Absent when it has none |
| `counted` | `moment` | no | How far back the counts go, when the time was too short for all of them. Only beside a `slot` |
| `slot` | `<lines> <marked>`, repeated, given | no | With `slots`, and then exactly so many, the oldest part first: how many lines, and how many of them have a `mark`, which is never more. Only for an app |
| `body` | `digest` | yes | SHA-256 of the body. The signature covers the header, so it binds the body through this |

The largest header has 3,232 bytes.

The body is bounded and cleaned by the helper before it is signed. Every byte outside 0x20 to 0x7E and LF becomes `?`. A line longer than 1000 bytes is cut at 1000. At most 1000 lines. A log with no lines is a body of one LF byte, with `lines = 0` and `bytes = 1`, because a frame part is never empty.

Each line of the body is `<moment> <container> <text>`, with one space between them. The server puts the moment and the name there, so text that looks like a line of another container is still only text. `<container>` is `-` for a container in Docker. `<text>` is at most 1000 bytes, and may be empty. The lines are in the order of their moments, the oldest first, and those of one moment by container and then as they were written. An answer has the newest lines that fit.

The files (C9 9.2) are read by a part of the helper's own program that runs as the app's user, at the lowest priority for processor and disk. It goes back from the newest line, for at most 4 seconds. The helper checks the form of every line, the names and the counts before it signs. For a container in Docker it asks Docker (C10 5.2).

Horizon stores the body as it came and shows it as text, escaped, never as markup. It deletes the lines one hour after they came.

Logs are what the app printed. If an app prints a secret into its log, anyone who may read the app's logs can read it. This contract does not stop that.

**Version 1,** from a server with 0.1.0, has no `container`, no `docker`, no `failed` and none of the four keys after `truncated`, and always `app`. Its lines have no time and no name. The page shows them without search and without a chart.

### 7.2 Facts

Format name `starwalk-facts`, version 1. What a server found out, on a question (C5 5). At most 262144 bytes and 8192 lines. Signed.

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | |
| `id` | `id` | yes | The id of the `READ` it answers |
| `time` | `time` | yes | |
| `kind` | `image`, `docker` or `writes` | yes | |
| `code` | `code` | yes | `ok`, or why there is no answer |

Then, for each kind:

| `kind` | It says |
|---|---|
| `image` | `source`, `asked` (the tag that was asked about), `line`, `tag` (the one that the content has), `digest`, `made` (the publisher's date), `first_seen`, `size_mb`, `port`*, `data`* (folders that the image declares), `user`, `health` (whether it has a check), `link` (the source code), and `before`: the version before this one, for when this one is younger than the waiting time |
| `docker` | One `[container <n>]` and one `[folder <n>]` for each, below |
| `writes` | `app`, `wrote`* (`<container> <path>`, at most 200) |

**An image** (revision 34):

- `source` and `asked` always stand, with every `code`. By them `sw` knows its own question again, because the id is Horizon's.
- With another `code` than `ok` nothing else about the image stands there.
- With `ok`, `tag`, `digest`, `first_seen` and `health` always stand. The other keys stand when they are known.
- `tag`, and the tag in `before`, belong to the `line`. `before` stands only with a `line`, and has another digest.
- At most 64 lines of `port` and 64 of `data`.

`before` is `<tag> <digest> <made>`. A key with a star repeats, sorted by the whole line, except `dns`, which is given. `left_out` stands last and says how many did not fit. The window asks again for those.

**`[container <n>]`**, 1 to 24, with these keys in this order: `id`, `name`, `state`, `restart`, `project`, `managed_by` (another tool, such as Coolify), `image`, `source`, `tag`, `digest`, `image_id`, `called`*, `hostname`, `start`, `user`, `workdir`, `rights`, `wants`*, `port`*, `health`, `memory_mb`, `cpu_millis`, `shm_mb`, `stop_signal`, `stop_wait`, `init`, `read_only`, `tty`, `stdin`, `ulimit`*, `sysctl`*, `dns`*, `kept`*, `kept_label`*, `network`*, `left_out`.

- What has the same name in C2 3.3 has the same form.
- `start` is `image`, or the name of the first program and the number of words after it. Never the words.
- `kept` and `kept_label` are names. `health` of a container is `image`, `kept` or `none`.
- `port` is `<port> <port on the server> open`, or the same with `local`.
- `wants` says what has no plain counterpart: `all-rights`, `docker-socket`, `host-network`, `host-processes`, `vpn`, `right <name>`, `device <path>`.
- `network` is `own <name>` or `shared <name>`. In a shared one other containers live too. Then the window says that a move has to wait for the work on opening apps to the outside.
- What Docker reports as the image's own is left out: only differences count.

**`[folder <n>]`**, counted from 1: `container` (its number), `kind` (`volume`, `folder` or `memory`), `from`, `inside`, `write`, `size_mb`, `user` (the numbers that own it), `lend` (whether the rules would allow it).

A text that comes from Docker or from an image is a `string`, or it has a narrow form such as `tag` or `link`. A label of an image is never passed on, except `link`. **All of it is what an image or Docker claims.** The window shows it as that.

## 8. Signing

The helper signs the exact bytes of the document, with `ssh-keygen`'s format and namespace `starwalk-report` (C1 6). The first line of every document names its format, so a report cannot pass for a receipt or the reverse. One signature per document, in the part that follows it.

## 9. Verification, and pinning

**Checking one item** (the listener, `sw`): C1 6.4 with the node's pinned key as the only trusted key. Then parse, then check that `node` is the node the key belongs to.

**Checking the chain** (`sw`), which can hold receipts of both versions: it keeps for each node the key, the last `epoch`, and the last `rseq` and digest it verified. For the receipts it fetches:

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

**The receipt of the click** in C2 9.1, in version 2. It was made and read back with a throwaway model, and the digests of images are made up. The digest in `digest` is that of the click. The file is `examples/wire/receipt-click`:

```text
format = starwalk-receipt
version = 2
node = app-1
epoch = 1798100000
rseq = 18
prev = sha256:2ff37b534631f53c5ed01216b1527f2af8bb817e1d70ea919a2862b3504d097d
time = 1799006442
kind = click
digest = sha256:28bc1df72845dcb28a9b110001424b2c983a30c15395e364cff6fa7be38a6ee4
ref = 7a4c2e9g1j5m8p3r6t0v4x7z2b
action = update
by = admin-lead
result = applied
code = ok
policy_version = 1
app = photos
approval = sha256:208f5f1a44efd85c97c93f0f152c7b4883766c9b73183adfa9edcb9087bd9d80
image = database docker.io/library/postgres 16.9-alpine sha256:26575987c12f53b1a42af45aaf6b0989d725ac88ee780cd15e509a33600a78a0 1798106471
image = server registry.example.com/photos/server 2.5.0 sha256:095f3557afc03987999c889c507e9385ef36dc4afd743fe0c4eec13455cdbbc5 1798706400
copy = 1799006412
undo_until = 1799611242
```

**The files in `examples/wire/`** are of version 1. They stay as they are, because that is what a server with 0.1.0 sends. A real OpenSSH key signed them (not a security key, as a node's report key is a software key). The signed files of version 2 come with the code. The node's report key fingerprint is `SHA256:RqZo2X2CCBMvUGwvdWfxtiKcPBdaenw0XG6QuDDP5Wc`.

The node `app-1` installed the bundle of C4 (receipt 1, about an hour before), then applied `examples/intent`. Receipt 2, `receipt2`, with `rseq = 2`:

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
5. **A flood of work makes a flood of receipts.** The helper decides at most 60 signed items a minute (C5 10), a click that is refused or changes nothing leaves none (C2 9.4), and the journal is kept 90 days, so a taken Horizon can grow it only slowly.

## 12. Tests and fuzz targets

- `receipt_parse`, `report_parse`, `logs_parse`: arbitrary bytes into each parser, in the parse process. Fuzz.
- `receipt_fields`, `report_fields`: every field at its boundary, every combination that must be refused.
- `receipt_lines`: `epoch` and `rseq` are lines 4 and 5 of every receipt the helper writes.
- `report_limits`: a report of version 1 with 200 apps parses inside the line limit, and one with 201 is refused.
- `journal`: numbering, `prev` linking, a crash between writing and sending, loss of the file and the new epoch, a clock behind the last epoch.
- `chain_verify`: the example chain, a missing receipt, a swapped receipt, a repeated `rseq` with different bytes, a higher epoch, a lower epoch.
- `report_freshness`: old `seq`, old `time`, `rseq` ahead of the receipts held.
- `logs_clean`: bytes outside printable ASCII, long lines, more than 1000 lines, more than the byte limit, a body that does not match `body`.
- `signing`: only the helper signs, and the agent has no access to the key.
- `wire_examples`: the files in `examples/wire/` verify with OpenSSH and with our verifier.

With revision 23. Each name is a test that must exist before the part it names is done: `largest_report_fits`, `cut_report_says_so`, `chain_across_two_versions`, `facts_never_hold_a_value`, `facts_hold_no_words_of_an_image`. Fuzz targets: `receipt_2`, `report_2`, `facts`.

With revision 24, in the same way:

- `step_only_beside_an_action`: the five words, a sixth, and numbers beside the wrong step.
- `load_matches_the_kernel`: a container that is held to half a core, and one that stands still.
- `folder_sizes_say_when`: a link that leads out, a second disk inside, and a folder that never ends.
- `log_line_cannot_pose_as_another`.
- `log_goes_back_to_its_first_line`: each line once, also when a thousand have the same moment.
- `log_counts_are_right`: against a count by hand.
- `log_search_ends_in_time`: files that are too large for 4 seconds.
- `log_file`: the reader of the files that apps write. Fuzz.

`largest_report_fits` and `cut_report_says_so` hold the new lines and the new order.

With revision 37, in the same way: `a_removed_app_is_reported_for_a_day`, `a_removed_app_can_be_added_again`. `largest_report_fits` holds 200 removed apps too. With revision 38: `a_removed_app_is_reported_while_its_data_stays`.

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
| A log request for secrets, from a taken Horizon too | All that the app printed, back to the oldest line that is kept, and any password in it. That can be days. An app that prints a secret shows it to everyone who may read its logs. Root makes the log shorter with `swn rules log 1`, or a signed bundle does |
| An app that prints a line which looks like one of another container | Text. The moment and the name before it come from the server |
| An app that broke out of its container | It is the app's user, so it can change its own log, and what is read from it. It reaches no other app's, and the helper reads none of these files itself |
| A taken Horizon that watches the load of an app | When somebody uses it, to within about two seconds |
| A taken server that sends a wrong step, load or size | A page that is not true, for its own apps only |
| A taken Horizon that reads which apps were removed | Names that it has from the receipts already. The number is still kept, so an old approval is refused as before |
| A taken server that names a wrong number for a removed app | A new approval for its own app with that number, or one that it refuses |
| An app with millions of files | A size that comes late, or none. Counting for one app never takes more than a hundredth of the time |
| A flood of work to make the journal grow | A slow growth: at most 60 signed items a minute are decided, and a refusal is small. A refused click leaves no receipt |
| A taken Horizon that names somebody else in a click | A receipt with that name in `by`, which says that it is Horizon's word. `kind = click` says that nobody signed it |
| An image, or a container in Docker, that says something false about itself | Facts that repeat it, shown as a claim. The content of an image is checked against its digest when it is fetched (C2 3.8) |
| A password in the settings or the command of a container in Docker | It is not in the facts: names only, and the number of words |
