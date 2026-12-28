# C10 Internal interfaces

Status: **frozen.** Written by the platform agent, 19 Dec 2026. Batch D approved by Rohan, 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". A change starts here, as a dated revision. Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Revision 6 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". Revision 7 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 7, as proposed, to the contracts?", he answered "Approve it". Revision 9 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply contract revision 9?", he answered "Apply it". Revision 13 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 13?", he answered "Apply it". Revision 15 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "How should I fix it (contract revision 15, part A)?", he answered "Agent drops it (Recommended)", and asked "Should sw keep the server's policy (contract revision 15, part B)?", he answered "Keep it (Recommended)". Revision 18 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Fix the leftover bundle file with the next contract revision?", he answered "Yes, fix it". Revision 19 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve revision 19 with proposals A to E?", he answered "Approve it". Revision 21 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve contracts revision 21, points A to E?", he answered "Approve it". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". Revision 24 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve the design and contracts revision 24, so I start with part 1?", he answered "Start building". Revision 25 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 25, points A, B and C?", he answered "Approve all three". Revision 26 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 26, all six points?", he answered "Approve all six". Revision 27 of 26 Dec 2026, contract C11, was approved by Rohan on 26 Dec 2026: asked "Do you approve contract C11, the CA link, with the changes it names?", he answered "approve c11". Revision 30 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Should 0.1.2 wait for this fix, with contracts revision 30, points A to D?", he answered "Yes, fix it first". Revision 31 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". Revision 32 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 32, points A to F?", he answered "Approve A to F". Revision 33 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 33, point A?", he answered "Approve A". Revision 34 of 28 Dec 2026 was approved by Rohan on 28 Dec 2026: asked "Do you approve contracts revision 34, points A and B?", he answered "Approve A and B". Revision 35 of 28 Dec 2026 was approved by Rohan on 28 Dec 2026: asked "Do you approve contracts revision 35, point A?", he answered "Approve A". Revision 36 of 28 Dec 2026 was approved by Rohan on 28 Dec 2026: asked "Do you approve A to E, with the two trial packages on the Arch machine?", he answered "Approve all of it". See `conventions.md` section 11.

**Revisions 23 and 24 are approved and not built yet.** This text is what gets built next. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/internal-interfaces.md).

Uses `conventions.md` (C1), and for what the helper decides `intent.md` (C2), `node-policy.md` (C3) and `policy-bundle.md` (C4), for what travels `agent-protocol.md` (C5) and `reports-and-receipts.md` (C6), for the issuer `access.md` (C7), and for enrolment and layout `proposal-api.md` (C8) and `release-and-install.md` (C9). The gaps it closes are G3, G4, G5, G6 and G12 of `docs/phase1-plan.md` section 6. The sealing of the CA keys is the result of spike S5 (`docs/spikes/S5-sealing-ca-keys.md`).

## 1. Purpose

C1 to C9 fix what crosses a network and what reaches a person. They do not fix the sockets, pipes and files between the programs of one machine. Two of those programs run as root and read bytes that a weaker program wrote. This contract fixes them: the helper's three doors and how it works, the three programs beside it that read what comes from outside, the files of the helper and of the agent, the issuer's three sockets, and the files Horizon's programs pass to each other. Each has a version, limits, an order of checks, a fixed refusal for each failure and a fuzz target, like every other format.

It adds no power. Every verb below is one that C2 to C6, C8 or C9 already names. Container details (how an app is run, inspected and stopped) are in C9 9, from spike S1.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| The helper, `starwalk-node-priv`, root | Serves the three doors. Owns the state, the journal and the report key (sections 4 to 6) |
| The agent, `starwalk-node`, user `swn-agent` | The only client of the agent door. Owns its own directory (section 7) |
| Root tools, `swn` (4.6) and `starwalk-node-priv <command>`, run by `sw` over SSH or by hand | Clients of the root door |
| The lookup, `starwalk-node-lookup`, user `swn-lookup` | Asks registries for the helper (5.1) |
| The view, `starwalk-node-view`, user `swn-view` | The only client of the view door. Answers the apps that may look (5.3) |
| The issuer, `swh-issuer` | Serves three sockets, writes `public/` and `issued/` (section 8) |
| The web process, the listener, the parse process, the setup program, `swh` | Clients of the issuer, and writers and readers of the files in section 9 |
| The link program, `starwalk-horizon-link`, user `swh-link` | Takes snapshots from a paired CA and writes them to a folder (9.5, C11). It is no client of the issuer |
| The window, `starwalk-window`, and `sw`, on a person's computer | The window shows what `sw` writes, and hands back what the person typed (3.4) |

## 3. Rules for every socket and file

### 3.1 Local frames

Every local socket speaks the frame of C5 4: a type byte, a count byte (1 to 32 here), a uint32 length for each part, then the parts. One reader serves all of them, each with its own table of types. A connection carries one request and its answer at a time. A client that sends a second request before it has the answer is closed. A request type is 0x01 to 0x7F (the verb). An answer is `OK` (0x80) or `ERROR` (0x81). `ERROR` has one part, a `starwalk-error` (C8 7) with `code` and no text from the caller (C1 7).

**The first part of every request and every `OK` answer is a call document**, `starwalk-hcall` on the helper's doors and `starwalk-icall` on the issuer's. It may hold no key, and then it is only the two lines `format` and `version`. So every message carries a version, and an unknown one is `bad_version`. Later parts are data: items, signature files, documents, PEM text.

### 3.2 Order of checks for a frame

1. **The peer.** The server reads the caller's user ID from the socket (`SO_PEERCRED`) and compares it with the users listed for that socket. Any other user is closed without an answer, and the log line says `denied`.
2. **The header,** before any body: the type is known on this socket (a real type of another helper door is `wrong_door`), the count is in the verb's range, every length is at least 1, and the total is at most the verb's limit. A failure is `ERROR` with `bad_format` or `too_large`, then close. Nothing past the header is read or allocated.
3. **The body,** within 10 seconds of the header.
4. **Part 1** under C1 3 and 3.5: `bad_format`, `bad_version`.
5. **The verb's keys:** exactly the required ones and the optional ones its row lists (4.2, 8). Another key, or a missing one, is `bad_format`.
6. **The verb's own checks, then act.** Part 1 is not signed, so there is no signature step before it. Items and signature files come later in the frame and go through the order of C1 5 inside the verb (C2 5, C4 5).

### 3.3 Files

A file below is opened without following links, from a directory with the owner and mode its table gives, and read at most its limit plus one byte. A file is opened without waiting, and anything but a regular file is refused, so that a FIFO put in its place stops nothing. A text file must be canonical under C1 3 and have a `version`. Every format here is version 1, except `starwalk-hcall` and `starwalk-nodestate`, which are version 2. A reader that meets another version refuses it. The one exception is in 6.1. A file is replaced by writing a temporary file in the same directory, flushing it, renaming it over the old one and flushing the directory, so a reader sees the old file or the new one. A reader never repairs a damaged file and never uses part of one. Each table says what happens instead.

### 3.4 Between the window and `sw`

The system starts the window with a link (C9 4.1). The window starts `/usr/local/bin/sw window` and talks with it over the standard input and output of `sw`, in the frames of 3.1. Nobody else can join: there is no socket and no file. The link and what is typed never stand in an argument of `sw`.

| Type | Name | From | Parts |
|---|---|---|---|
| 0x01 | `OPEN` | the window, once and first | 1: a `starwalk-window`. 2: the link, as the system gave it, 1 to 512 bytes |
| 0x02 | `FORM` | the window | 1: the number of the page. 2: what the form holds, as a browser sends it (`application/x-www-form-urlencoded`), 1 byte to 1 MiB |
| 0x80 | `OK` | `sw` | 1: the number of the page, from 1, one higher each time. 2: the page, HTML in UTF-8, 1 byte to 1 MiB |

**`starwalk-window`**, version 1, at most 256 bytes, has one key: `release`, a `text`, the version of the release that the window came with. An example is `examples/internal/window`.

- A number is written in ASCII digits without a leading zero, up to 4294967295. A form of another page than the one on screen is ignored: somebody pressed twice.
- `sw` may send a page at any time, for example when the key was touched. The window shows the newest one.
- When `release` is not that of `sw`, or the version is unknown, `sw` sends one page that says to run the install command again, and nothing else.
- Any other type, count, length or order ends both. So does a closed pipe. `sw` then forgets the session and everything that was typed.
- **The window** has the style, the font and the marks in itself. It loads nothing else and follows no address. Script is off, and each page has the policy `default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'`. It opens no connection, and reads and writes no file of StarWalk.
- **`sw`** treats what the window sends as input from outside. Everything on a page that comes from a server, a registry or Horizon is written as text, never as HTML.

## 4. The helper's doors

### 4.1 The sockets

Three socket units with `Accept=no` start one service, `starwalk-node-priv.service`, on the first connection. The service keeps running and takes all three sockets from systemd. There is no sudo rule and no setuid file. The command lines `swn` and `starwalk-node-priv <command>` are clients of the root socket: they open no state file themselves, so there is one writer (section 5). `/run/starwalk-node/` is root, 0755.

| Socket | Owner and mode | Who may connect | Verbs |
|---|---|---|---|
| `/run/starwalk-node/priv.sock` | root:`swn-agent`, 0660 | The agent. The peer user must be `swn-agent` | The agent verbs |
| `/run/starwalk-node/root.sock` | root:root, 0600 | Root. The peer user must be root | The root verbs |
| `/run/starwalk-node/view.sock` | root:`swn-view`, 0660 | The view. The peer user must be `swn-view` | The view verb |

### 4.2 The verbs

The count of parts includes the call document. A decision on an item is always an `OK` with a receipt (C2 5, C4 5). `ERROR` is for a frame that never reached a decision, and for a click or a command of root that is refused, which gets no receipt.

| Type | Verb | Request parts | `OK` answer parts |
|---|---|---|---|
| 0x01 | `decide` | call (`kind`, `signatures`, and `files`, `list`, `list_signatures` if set), then the parts of a C5 `WORK` frame after its header | The call alone: accepted, the action runs, the receipt comes later. Or call, receipt, signature: decided now |
| 0x02 | `find` | call (`digest`) | call, receipt, signature. `not_found` if the journal has none |
| 0x03 | `receipts` | call (`epoch`, `rseq`) | call (the helper's own `epoch` and `rseq`), then 0 to 15 pairs of receipt and signature after that position in the same epoch, or from `rseq` 1 of the current epoch if the epochs differ |
| 0x04 | `report` | call (`cert_expires`) | call, report, signature |
| 0x05 | `logs` | call (`id`, then `app`, with or without `container`, or `docker`, and the keys of 4.3 for `logs` that are set) | call, header, signature, body. `not_found` for an app, a container or a container in Docker that the helper does not know |
| 0x06 | `click` | call, the click | The call alone: accepted, the action runs, the receipt comes later. Or call, receipt, signature: done now. Or `ERROR` with a code of C2 9.3 |
| 0x07 | `facts` | call, the `starwalk-read` (C5 5) | call, facts, signature (C6 7.2) |
| 0x08 | `look` | call | The call alone. The next report says what was found |
| 0x11 | `enrol-begin` | call (`node`, and `replace` if set) | call, `starwalk-enrol`, its signature (C8 6) |
| 0x12 | `enrol-finish` | call (`owner`), `starwalk-nodeconf`, the certificate (PEM), the root (PEM), the owner file if `owner = yes`, the policy | The call alone |
| 0x13 | `install-bundle` | call, the policy, 1 to 3 signature files | call, receipt, signature |
| 0x14 | `reload` | call | The call alone if the rules in force are unchanged, with `invalid` when the policy file cannot be used. Or call, receipt, signature |
| 0x15 | `key` | call | call, the report public key as one line |
| 0x16 | `apps` | call | call, a list for people, which no program reads |
| 0x17 | `act` | call (`verb`, and `app` or `docker`, or neither with `lock` and `unlock`) | call, receipt, signature, when the action has ended. Or `ERROR` with a code of C2 9.3 |
| 0x18 | `export` | call (`app`) | call, a compose file |
| 0x19 | `rules` | call (`rule`) | call, receipt, signature |
| 0x21 | `see` | call with the question (5.3). Its keys come with the pages that need it, and until then no reader knows the verb | call, the answer |

0x01 to 0x08 are the agent door, 0x11 to 0x19 the root door and 0x21 the view door. A verb of one on another is `wrong_door`. `find` takes the SHA-256 of the item that the agent computes itself, never the `digest` in Horizon's header, and finds a receipt by its `digest`, for an approval and for a bundle alike (open point 13). Nobody asks about a click, because it is sent once and its id is refused the second time. The agent answers `WORKACK` with `duplicate` when it does, as C5 7 says. A bundle that is a duplicate (C4 5) is answered by `decide` and `install-bundle` with the receipt already written, and no new one is made. `receipts` also gives the agent the `epoch` and `rseq` that `HELLO` needs, and refills its queue (section 7). `key` is what the node "prints for root" in C6 9. `install-bundle` and `reload` are the hand installs of C4 7 and C3 7.

`find` never answers with a `local` receipt, whose digest is the policy file's, nor with one of a click or of the server itself (`self`). Nor does it answer with a refusal that could end differently for the same bytes: `bad_signature`, `unknown_signer`, `key_type_denied`, `touch_required`, `verify_required`, `scope_denied` or `not_enough_signers`, which are about the signatures, `clock`, `not_yet` or `internal`, which are about the node at that moment, or a code of C2 5 step 10, which is about what the server can do at that moment.

`enrol-begin` writes the new report key as `report-key.new` and the new TLS key, alone, as `pending.pem` in the agent's directory (section 7), and answers with the proof. If the node is enrolled, it refuses with `already_enrolled` unless `replace = yes`. `enrol-finish` checks every file under C3 and C4 first, and writes nothing if one fails. It then writes the policy, the owner file and `node.conf` (C9 9) (with `owner = no`, an owner file that is there stays), writes `pending.pem` again as its key followed by the certificate, and writes `root.pem` (it checks only that each is PEM armor for a certificate of at most 8192 bytes, and parses no X.509). It saves the state with its new epoch, writes the new key to `report-key`, writes the first receipt (kind `local`, result `changed`, code `policy_changed`), and only then removes `report-key.new`, so that running it again after a crash finds the key. Last, it starts `starwalk-node.service`, or restarts it if it runs, so that the agent takes its new identity. `node.conf` must name the node that `enrol-begin` named, while the helper still knows it, or it is `bad_format`. A policy that does not apply to that node is `wrong_node`. A re-enrolment keeps the app records and starts a new epoch (6.4). A crash in the middle is mended by running `enrol-finish` again.

### 4.3 The call document

The call document `starwalk-hcall`, version 2, has these keys. Every key is optional in the format, and a verb takes exactly the keys its row names. Keys appear in this order. At most 4096 bytes and 32 lines. The largest call, one for `logs`, has 2,127 bytes and 19 lines. The agent and the helper come from one release, so nobody reads version 1.

| Key | Type | Used by |
|---|---|---|
| `kind` | `code` | `decide`: `intent` or `bundle` |
| `files`, `list`, `signatures`, `list_signatures` | as in `starwalk-work` (C5 5) | `decide` |
| `id` | `id` | `logs`: the `READ` it answers (C5 5) |
| `verb` | `name` | `act`: `start`, `stop`, `restart`, `lock` or `unlock` |
| `app`, `container` | `name` | `logs`, `act`, `export` |
| `docker` | `dockerid` | `logs`, `act` |
| `lines`, `since` | `uint` 1 to 1000, `time` | `logs`. Absent means 1000 lines, and back to the oldest line. A `since` from before the oldest line means the same |
| `before`, `find`, `mark`, `marked`, `slots` | as in `starwalk-read` (C5 5) | `logs`. With `docker` only `before` |
| `failed` | `yes` | `logs`: the lines of the try that failed, in the place of all the others |
| `digest` | `digest` | `find` |
| `epoch`, `rseq` | `uint` | `receipts`: the last receipt the agent has, 0 and 0 if none. In the answer, the helper's own position |
| `cert_expires` | `time` | `report`: when the agent's TLS certificate ends (7) |
| `node`, `replace` | `name`, `bool` | `enrol-begin` |
| `owner` | `bool` | `enrol-finish` |
| `rule` | `string` | `rules`: the words after `swn rules` (4.6) |
| `invalid` | `text` | In the answer to `reload`: why the policy file cannot be used, with the line where there is one. At most 200 characters, in words of the helper's own and never text from the file |

### 4.4 Errors

The codes of C1 7 (`bad_format`, `bad_version`, `too_large`, `busy`, `internal`) and these:

| Code | Meaning |
|---|---|
| `wrong_door` | The verb belongs to another door |
| `not_found` | `find` has no receipt for that digest, or `logs` names something the helper does not know |
| `not_enrolled` | There is no report key yet, or `enrol-finish` came with no `enrol-begin` |
| `already_enrolled` | `enrol-begin` on an enrolled node without `replace = yes` |

`click` and `act` also answer with the codes of C2 9.3, and `export` with `unknown_app`. Why there is no fact stands in the facts themselves (C6 7.2). `rules` answers `bad_format` for words that 4.6 does not have, and `enrol-finish` and `rules` answer a file that breaks C3 or C4 with the code of that check. A caller of the wrong user gets no code (3.2).

### 4.5 Limits

| What | Limit |
|---|---|
| Request, total of the parts | `decide` 786432 (as C5 `WORK`), `enrol-finish` 163840, `install-bundle` 147456, `facts` 8192, the rest 4096 |
| Answer, total of the parts | `report` 1118208, `receipts` 1048576 with as many pairs as fit, `export`, `apps` and `see` 1048576, `logs` and `facts` 282624, every answer with one receipt 77824, the rest 8192 |
| Answer, `ERROR`, on every socket of this contract | 1024 |
| Time | A body within 10 seconds of its header. A quiet connection is closed after 30 seconds. The answer to `report` within 3 seconds, to `click` within 2, to `logs` within 6, to `facts` within 30 for an image, 20 for Docker and 60 for `writes`, to `act` when the action ends, to the rest within 10. After that, `busy` |
| Time of an action | 1800 seconds, plus 3600 for downloads and 12 hours for copies. The time that it waits for containers to get healthy comes on top (`health_wait`, C2 3.3) |
| Connections | 8 on the agent door, 2 on the root door, 8 on the view door. Another is closed |
| Rates | `decide` 60 a minute (C5 10), whether it ends in a receipt or not. Clicks as in C2 9.4. `report` 40 a minute. `logs`, `facts` and `look` as in C5 10. `find` and `receipts` 60 a minute. The root door 30 a minute. More is `busy`, and for a click `rate` |

### 4.6 `swn`, root's command on a server

| Command | Does |
|---|---|
| `swn apps` | What runs here, and in Docker |
| `swn start`, `stop`, `restart <app>` | Without Horizon, also on a locked server |
| `swn lock`, `swn unlock` | |
| `swn export <app>` | A plain compose file |
| `swn rules show` | The rules in words |
| `swn rules set <environment> normal`, `careful` or `strict` | One of the sets (C3 3.4) |
| `swn rules allow` or `deny <environment> <word>` | One click or one access |
| `swn rules lend <environment> <folder>` | |
| `swn rules registry <name>` | One more registry |
| `swn rules log <MB>` | How much of the log of one container stays (`log_mb`, C3 3.1) |
| `swn rules docker <environment>` or `none` | Show Docker, or not |
| `swn rules server-docker on`, `swn rules server-network on` | Root's switch, after a question that says what it gives away |

Each change of the rules is a receipt of the kind `local`, as an edit by hand is. The helper writes the policy file anew, with `policy_version` one higher. A switch goes `off` in the same way as it goes `on`. The program is `starwalk-node-priv` under a shorter name.

## 5. How the helper works

One service, activated once, written with threads and blocking calls. It needs no async runtime. It has four kinds of thread and no others.

| Part | How many | Does |
|---|---|---|
| The writer | 1 | The only thread that changes the files of section 6 and the policy, and the only one that holds the report key. It signs every receipt, report, logs header and facts. It takes one command at a time from a queue of 16. A command never waits for a container, a network or a person |
| The readers | One for each connection, at most 18 | Read a frame, run 3.2, answer the verbs that only read (`find`, `receipts`, `apps`, `export`, `see`, the slow part of `logs` and of `facts`), and pass every other verb to the writer, waiting at most 10 seconds for its answer, and with `act` until the action has ended |
| The workers | At most 4 | One for each running action. A thread that runs the fixed steps of C2 3.1 from the root owned templates, with the typed fields the writer gave it and a time limit on every command it starts. Every Podman call goes through the app user's manager, never as the helper's own child (C9 9). It holds no key and writes no state. At the end it sends the writer one `done` message with a result and a code |
| The monitor | 1 | Every 10 seconds it asks the runtime how each app is doing (`systemctl --user --machine=<user>@.host show` for the app's units, C9 9) and asks systemd whether the clock is synchronised (C2 5). It keeps the answers in a table that reports read. It runs the health checks of C2 3.10, and puts the rule of C9 9.4 back when it is gone. Once a second it gives each log file in use its second name (C9 9.2) |

1. **One writer.** A reader or a worker that wants a change sends the writer a command.
2. **The slow part is never in the writer.** For `logs`, the reader has the files read by a process that runs as the app's user, checks what it says (C6 7.1), and the writer signs the header. For `facts` it is the same. For `report`, the writer builds the document from the monitor's table, the kernel's counters and its own state. A report is ready in milliseconds while a deploy runs for 600 seconds (C5 8 asks for 5).
3. **One action for an app at a time, and 4 at once.** An approval for an app that has an open record, or one that would be a fifth action, a 1001st app file or a 251st remembered id of its app, is answered `busy`. This comes after the checks of C2 5 steps 1 to 10 and before step 11. Nothing is recorded, so its id is not used, and Horizon sends it again later. A refused item still gets its receipt. A click that is `busy` is over.
4. **An accepted approval or click.** The writer records it in the app's file (6.1), starts a worker and answers at once. The worker's `done` reaches the writer, which makes the receipt, appends it to the journal, flushes it, and only then clears the open record. An action that has not ended in its time (4.5) is stopped: its commands are killed, the old version comes back as in 6.4, and the code is `internal`. Before each step the worker has the writer save the step's name.
5. **A bundle and a hand edit of the policy** are decided inside the writer, in one command, and wait for no action (C4 5). Before every decision and every report, and on `reload`, the writer compares the policy file with the policy in force. If it changed, the writer loads it (C3 4 and 5). If the rules in force changed by that, it writes a receipt of kind `local`. A file that cannot be used leaves the rules as they were and gives no receipt: the report says `policy_invalid`, and `reload` says why. `starwalk-node-priv reload` prints the version in force and who may sign, or the reason and `The rules from before stay in force.`, and then exits 1.
6. **Start.** Take the lock `state.lock`. Load the policy. Read the state and the journal, and reconcile (6.4). Only then take the sockets from systemd and serve. Earlier connections wait in the socket's queue.
7. **Stop** (SIGTERM). Stop accepting, let the writer finish its command, leave open records open, and exit. The next start reconciles them. The containers are units of the app users' managers, so they keep running when the helper stops. The helper's capabilities and its write paths are settled when it is built (C9 12 point 11).
8. **By itself at night** (C2 9.5) the helper starts an update as a click does, one app after the other.

### 5.1 The lookup

`starwalk-node-lookup`, as `swn-lookup`. The helper starts it for one question, through a socket that only root may open. It has the network, no other files, and no other socket. Several can run at the same time, at most 16, each for one question (revision 35).

- It asks only a registry that the helper names from the policy. An address inside a private network is refused, except when the policy's registry itself has one. The same holds for the host that gives the token.
- It asks for one tag, for the list of tags, and for what an image says about itself. At most 4 MiB for one answer, 20 pages of tags, 30 seconds.
- It reads the JSON and answers in StarWalk text. The helper reads that with the strict reader, and believes it for one thing: which version to look at next. The content is checked again when Podman fetches it (C2 3.8).
- It runs every 6 hours, at a time that differs from server to server, and on `look`. When Docker Hub says that there were too many questions, it waits, and the report says `registry_limit`.

#### 5.1.1 The question and the answer

Added in revision 32. Both are StarWalk text and go only between two programs of one release on one server.

**`starwalk-lookup`**, version 1, the question, at most 1024 bytes:

| Key | Type | Rule |
|---|---|---|
| `ask` | `digest`, `tags` or `about` | Which content a tag has, which tags there are, or what an image says about itself |
| `source` | `source` | The registry and the path in it. With a `mirror` (C3 3.1) that of the mirror |
| `private` | `yes` | Only when the policy's own registry has a private address |
| `tag` | `tag` | With `digest`: the tag that is asked about. With `tags` it is optional: the version that runs today (revision 33) |
| `digest` | `digest` | With `about`, and only then |

**Where a list starts** (revision 33). Some registries list the tags in the order in which they were made, and one image can have tens of thousands of them. So the question for `tags` can name the version that runs today. When apps on this server run several versions of one source, it is the lowest.

- The lookup reads the first page as always. When there are more pages and the tags on the first one are not sorted by name, it asks again from the named tag on. That list takes the place of the first page.
- When that list is empty or the registry refuses it, the lookup goes on after the first page, as without a tag.
- A registry that sorts by name is read from its beginning, because there `10` stands before `9`.
- What it can miss: a version with a higher number that was published before the one that runs. It misses this only at a registry that does not sort by name.
- All limits of 5.1 hold for the whole question.

**`starwalk-found`**, version 1, the answer, at most 1048576 bytes and 20480 lines:

| Key | Type | Rule |
|---|---|---|
| `ask` | as asked | |
| `result` | `ok`, `not_found`, `registry_limit`, `unreachable`, `too_large` or `bad_answer` | |
| `retry` | `uint`, 1 to 86400 | Seconds. Only with `registry_limit`, when the registry says it |
| `digest` | `digest` | With `ok` for `digest`, and only then |
| `left_out` | `uint` from 1 | With `ok` for `tags`: how many names were no `tag` |
| `tag` | `tag`, repeated, sorted | With `ok` for `tags`, up to 20000 |
| `port` | `<port>` or `<port>/udp`, repeated, by number | With `ok` for `about`: what the image declares, up to 64 |
| `folder` | `inside`, repeated, sorted | The same |
| `made` | `time` | With `ok` for `about`: the publisher's date (revision 34, as the four below) |
| `size_mb` | `uint` | The same: what is fetched, all layers together |
| `user` | `who` | The same: who the image runs as |
| `health` | `yes` or `no` | The same: whether the image has a check of its own. Always there |
| `link` | `link` | The same: where its source code is. The only label that is handed on |

What an image does not say, or says in another form, is left out. None of it decides what runs: it is what the publisher claims, and it is shown as that.

With another `result` than `ok` only `ask`, `result` and `retry` stand there. Nothing else that a registry says is handed on. An answer to another question than the one that was asked is thrown away.

### 5.2 Talking to the server's Docker

Only root's part does it, and only when the policy's `docker` names an environment. It sends these and nothing else, with an id that it read from Docker itself:

- Read: the list of containers, one container, one image, logs, load, and Docker's version.
- `start`, `stop`, `restart` of one container. The restart setting of one container, in a move and on the way back.
- The hand over of one image, in a move.

**It has no words for making a container, running a command in one, or changing one.** It does not read the JSON. It gives the bytes to a process of its own without rights, network or files, which answers in StarWalk text.

### 5.3 The view

`swn-view` runs one small server for each app with the access `containers`. It speaks as much of Docker's language as is needed for looking: `GET` and `HEAD` for `_ping`, `version`, `info`, `events`, the lists of containers, images, networks and volumes, and for one container its details, logs, load and processes. Everything else is refused with 403.

- What it may see is fixed by the app's own socket, never by what the app asks. Root's part gives it no value of a setting to begin with, so it has none to lose. systemd makes that socket, `/run/starwalk-view/<app>.sock`, for `swn-view` and the app's user.
- Values of settings are `hidden`. Root's part takes them out before it hands anything on, because on Podman 4 they stand in what Podman says (C9 9.2). Of a command only the program's name is shown. The list of volumes is empty. Labels are left out, except those that dashboards need: `com.docker.compose.project`, `com.docker.compose.service`, and names that start with `homepage.`, `traefik.`, `dev.dozzle.` or `diun.`
- A log line can hold a password that an app wrote. No filter finds all of them, and the window says so.

## 6. The helper's files

`/var/lib/starwalk-node/` is root, 0700. The helper keeps no copy of the node's TLS key: `enrol-begin` hands it to the agent (section 7).

| File | Written by | Holds | Limit | If damaged |
|---|---|---|---|---|
| `state` | The writer | `starwalk-nodestate` (6.1): what belongs to the server and not to one app | 131072 bytes, 2048 lines | The state is lost (6.4) |
| `state.0.1.0` | The writer, once | The state of 0.1.0, byte for byte as it was before the move (C9 10.5). 0600. No program reads it. It is for going back | 65536 bytes | Going back to 0.1.0 loses the state |
| `apps/<app>` | The writer | `starwalk-appstate` (6.1) | 131072 bytes, 1024 lines | The state of this app alone is lost (6.4) |
| `copies/<app>/<time>` | The writer | `starwalk-copy` (6.1): the versions of the moment when a copy was made. `restore` needs them | 65536 bytes, 128 lines | This copy cannot be put back: `copy_gone` |
| `approvals/<digest>`, `files/<digest>` | The writer | Texts and files that an app or a copy still needs. The digest is checked each time one is read | As in C2 | As `apps/<app>`, or as the copy that needs it |
| `versions/<hash of the source>` | The writer | `starwalk-versions` (6.1): each tag and digest with the time when this server first saw it. `<hash>` is the SHA-256 of the source, in hex | 131072 bytes, 512 lines | Taken as absent: the server looks again, and the waiting time starts anew |
| `kept/<app>/<container>` | The writer | Values that only the server knows (C2 3.14). Only root reads them | 1048576 bytes | `no_value` |
| `journal` | The writer, appending | Records of 6.2 | None. Not rotated in version 1 (open point 9) | A torn last record is cut off. Any other damage: the journal is lost (6.4) |
| `journal.damaged` | The writer | A journal that could not be read, put aside and never read again. A later one replaces it | | |
| `report-key`, `report-key.new` | `enrol-finish`, `enrol-begin` | `starwalk-nodekey` (6.3), 0600 | 512 bytes | Nothing can be signed. The helper answers `internal` and the node shows as silent. Root enrols the node again |
| `state.lock` | The helper | Nothing. An exclusive lock, so a second helper cannot start | | |
| `policy.last-good`, `policy.prev` | The writer | A policy (C3 5, C4 5) | 131072 bytes | As C3 5 says |
| `tmp/` | The writer | The temporary files of 3.3 | | Emptied at start |

### 6.1 The state

One file for the server and one for each app, so that a server with 500 apps does not write all of it for every click. A file is written anew, flushed and renamed for every change. An app and its open record are one file, so they never disagree, and what C2 5 step 11 writes down is written together or not at all.

**`starwalk-nodestate`,** version 2:

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | This node |
| `epoch` | `uint` | yes | The journal's epoch (C6 4) |
| `seq` | `uint` | yes | A ceiling, higher than every report `seq` used so far. After a start the first report takes this value, and the writer first saves this value plus 100. A number never repeats after a crash, and may jump (C6 6) |
| `bundle_version`, `bundle_digest` | `uint`, `digest` | both or neither | The highest bundle accepted and its digest, saved before the files change (C4 5 steps 5 and 7) |
| `quarantine_until` | `time` | no | Set when the state was lost. Every approval is `state_lost` until then (C2 6) |
| `created` | `time` | yes | |
| `locked` | `time` | no | Since when this server takes no click (C2 9.6) |
| `clicks` | `<day> <number>` | no | How many clicks that count (C2 9.4) it took on that day. A day is its number since 1 January 1970, by the server's own clock |
| `used` | `<id> <until>`, repeated, sorted | no | At most 1000: the ids of clicks, and of approvals that are about no app of StarWalk (`unlock`, and those for a container in Docker). `until` is a click's `created` plus 120 seconds, or an approval's `expires`. Dropped when 60 seconds past it. When there is no room, the click or the approval is `busy`, except `lock` and `self-off`, which change nothing when they come twice |

**`starwalk-appstate`,** version 1, one for each app, at most 1000 files:

| Key | Type | Required | Rule |
|---|---|---|---|
| `app` | `name` | yes | Equal to the file name |
| `environment` | `name` | yes | The environment of the app's first accepted approval (C2 6) |
| `generation` | `uint` | yes | The highest accepted |
| `user` | `name` | yes | `swa-` and the first 16 hex characters of the SHA-256 of the app name (G11). Unique: a collision is refused as `internal` |
| `form` | `1` or `2` | yes | `1`: 0.1.0 started it |
| `approval` | `digest` | no | The one in force (C2 3.1) |
| `removed` | `time` | no | When it was removed. The file stays 86460 seconds longer (the longest an approval lives plus the skew), so that an old approval that has not expired cannot bring the app back, and in any case for as long as the app's data is kept |
| `data_kept` | `yes` | no | It was removed and its data stayed. Only beside `removed` |
| `stopped` | `bool` | yes | `yes` when somebody stopped it. Then it stays off after a start of the server |
| `self_off` | `yes` | no | After the click `self-off`, until the next `deploy` |
| `undo_until`, `docker_until` | `time` | no | Until when one can go back: one step, or to Docker |
| `open_id` | `id` | no | The write ahead record (C2 5): the approval or the click in flight. Absent for an update by itself and for root's own command |
| `open_digest`, `open_action`, `open_step` | `digest`, `name`, `code` | all or none | The SHA-256 of its bytes, or of the approval in force where there is no `open_id`. What it does, never `lock` or `unlock`, which are about the server. The step: `fetch`, `copy`, `start`, `check` or `back` |
| `open_rseq` | `uint` | with `open_action` | The number of the newest receipt when it began |
| `open_copy` | `time` | no | The copy that it made |
| `port` | `<container> <port> <host port>`, repeated, sorted by the whole line | no | As in the report (C6 6). A host port is the app's own from the first `deploy` that names it (C2 3.1), the lowest free one of the policy's range, and no other app has it |
| `runs`, `before` | `<container> <source> <tag or -> <digest> <time>`, repeated, sorted | no | As `image` in a receipt (C6 5): what runs, and what ran before the last update |
| `not_again` | `<container> <tag> <digest>`, repeated, sorted by the whole line | no | At most 64: versions that failed here or that somebody went back from (C2 3.8). Dropped when a higher one runs |
| `copy` | `<time> <why> <MB> <approval>`, repeated, sorted | no | At most 20 |
| `clicked` | `time`, repeated, sorted | no | The times of the last clicks, at most 60 |
| `used` | `<id> <until>`, repeated, sorted | no | At most 250: the ids of accepted approvals. Dropped when 60 seconds past `until`, which is the approval's `expires` (C2 6) |

The largest is 93,049 bytes without `open_rseq` (measured with a throwaway model). A file that breaks a rule is damaged, and so is one with a host port under 1024, or one of a removed app with a port or an open record. When two files name the same host port, nobody can say which is right, so both are damaged. A port outside the policy's range is not damage. The app keeps it until it is removed. A new app takes a port from the range.

An action on a container in Docker has no open record. After a crash in one there is no receipt for it, and the next report shows the container as it is.

**`starwalk-copy`,** version 1: `app`, `time`, `why` (`backup`, `deploy`, `move`, `restore`, `undo` or `update`), `approval`, and `runs`, repeated and sorted, as above.

**`starwalk-versions`,** version 1: `source`, `looked` (`time`), `code` (`ok`, or why the last look failed), and `seen`, repeated and sorted by the whole line, `<tag> <digest> <time>`, at most 256 lines. The oldest that no app needs go first.

**Version 1 of `starwalk-nodestate`** is read once, when a server of 0.1.0 is updated (C9 10.5), and never written again. At most 65536 bytes and 2048 lines. It has the first keys of version 2, up to `created`. Then it has up to 200 `[app <name>]` sections, then up to 250 `[seen <id>]` sections:

| Key | Type | Required | Rule |
|---|---|---|---|
| `environment` | `name` | yes | In `app`: the environment of the app's first accepted intent (C2 6) |
| `generation` | `uint` | yes | In `app`: the highest accepted |
| `port` | `port` | no | In `app`: the app's own host port (C2 3.1), the lowest free port of the policy's range at its first deploy. Unique in the file. Absent once removed |
| `user` | `name` | yes | In `app`: `swa-` and the first 16 hex characters of the SHA-256 of the app name (G11). Unique: a collision is refused as `internal` |
| `removed` | `time` | no | In `app`: when it was removed. The record stays 86460 seconds longer (the longest an intent lives plus the skew), so that an old intent that has not expired cannot bring the app back. It counts toward the 200 |
| `open_id`, `open_digest`, `open_action` | `id`, `digest`, `name` | all or none | In `app`: the write ahead record (C2 5). The intent in flight, the SHA-256 of its bytes, and `deploy` or `remove` |
| `expires` | `time` | yes | In `seen`: the intent's `expires`. Dropped when 60 seconds past it (C2 6) |

Each `[app]` becomes a file with `form = 1`. What this version does not say, the helper takes from the app's unit: the port inside, and what runs. The ids in `[seen]` are not needed any more, because no approval of version 1 is taken.

An app without a unit of its own, such as after a first deploy that failed, gets no port and runs nothing. It keeps its name, its environment and its generation. An open record whose receipt is in the journal, other than a refusal, is closed. If that action was a `remove` and the receipt says `applied`, the app counts as removed from the time of the receipt. An open record without a receipt stays open, with the newest receipt as its `open_rseq`, and the reconcile of 6.4 writes the one that is owed. C9 10.5 says in which order the files are written.

### 6.2 The journal

A file of C5 `RECEIPT` frames (type 0x21, two parts: the receipt and its signature file), appended and flushed one at a time. Reading it needs the two fixed lines of 9.3, each receipt's `kind`, `digest`, `result` and `code`, and the SHA-256 of each receipt. The helper does not check signatures when it reads its own journal. At start it reads it once and builds two indexes, `rseq` to offset, and `digest` to `rseq` for the receipts that `find` may answer with (4.2). C6 4 and 5 say what a receipt is and how they chain. The same frame is the record of the agent's queue and of Horizon's inbox, so one reader serves all three.

### 6.3 The keys

`report-key` is a `starwalk-nodekey`, version 1: `public` (`ssh-ed25519`) and `seed` (64 lowercase hex characters, the Ed25519 seed). It is zeroized on drop and never in argv, the environment or a log. At load the helper checks that `public` belongs to `seed`. A new report key starts a new epoch.

### 6.4 After a crash

The helper trusts nothing in a file that it cannot read, and it never guesses.

| Journal | State | The helper does |
|---|---|---|
| Good | Good | Reconciles (below) |
| Good | Lost | Makes a new state with the journal's `epoch`, and sets `quarantine_until` to now plus `max_validity` plus 60 (C2 6). The report says `quarantine`. It also sets `locked` to now, because nobody can know whether the server was locked |
| Lost | Good | Starts a new epoch, the larger of the clock and the old epoch plus 1. Its first receipt is kind `local`, result `changed`, code `journal_reset` (C6 4). The state keeps its records and takes the new epoch |
| Lost | Lost | Both of the above |

**One app's file.** If it is damaged, approvals for that app alone are `state_lost`, for as long as C2 6 says. The app runs on, and the others are not touched. A click on it is `policy_denied`, because no approval in force is known, except `stop`. After that time a `deploy` without `base` makes a new file. The app's ports, and what runs, are read from its units.

**Reconcile,** in this order.

1. For each app with an open record, the helper looks for a receipt after `open_rseq`, other than a refusal, with this `app` and this `action`. If there is one, the crash came after it. The helper takes over from it what the file does not have yet, and clears the record.
2. If there is none, the action was interrupted. An open record names its step. Before the app was stopped (`fetch`), the helper only cleans up. After it, the old version and its data come back, from the copy when the new version had started. The receipt says `rolled_back` and `interrupted`, with `digest`, `ref`, `app` and `generation`, and no signature sections, because the helper did not keep them. Then it clears the record. If the way back fails too, the result is `failed`, and the copy stays until a person decides.
3. Where there was nothing before, or the action was a `remove`, there is nothing to go back to. The result is `failed` with `interrupted`, and a new approval finishes it. What a first `deploy` had made is deleted, as after one that failed (C2 3.9).
4. If `bundle_digest` has no receipt other than a refusal: when the policy file has that digest, the crash came after the rename and the helper writes the `installed` receipt for it, and otherwise it writes `failed` with `interrupted`.
5. It drops what has expired.

### 6.5 Certificates of a CA

Added in revision 31, and built after release 0.2.0. The helper makes the key of an app's certificate, writes and signs the request, and exchanges the folder in one rename after the checking program has said yes (C12 9). On the Horizon host, requests wait as bytes in a spool until the CA takes them, and results wait there for the parse process (C12 2 and 6). The verbs, the files and the spool are written here before that part is built.

## 7. The agent's directory

`/var/lib/starwalk-agent/` is owned by `swn-agent`, 0700. The helper's directory stays root only, and the agent reaches the helper only through its door.

| File | Written by | Holds | If damaged |
|---|---|---|---|
| `identity.pem` | The agent | The TLS key in use (PKCS#8) and its certificate, in one file so they change together. 0600 | The agent does not connect. Root enrols the node again |
| `pending.pem` | `enrol-begin` (root, then given to `swn-agent`), the agent at renewal | A new TLS key, and its certificate once it has come | Deleted when the agent next starts. A renewal starts again. At enrolment root runs `enrol-begin` again |
| `root.pem` | `enrol-finish` | Horizon's agent CA root, saved at enrolment (C5 3) | As `identity.pem` |
| `agent.state` | The agent | A `starwalk-stored` document (C5 5): the last `STORED` it was given | Taken as absent, 0 and 0. Horizon's next `STORED` sets it |
| `queue/<epoch>-<rseq>` | The agent | One receipt frame (6.2) for each receipt that no `STORED` covers yet. One that an earlier report key signed than the newest one held is deleted (C5 7) | The file is deleted and the agent asks the helper for it (`receipts`) |

**Enrolment.** At start, and before it connects again, the agent loads `pending.pem` if it is there. If the key and the certificate in it make a pair, it renames the file over `identity.pem`. If not, it deletes it at start only, and logs it: while the agent runs, an enrolment may be between its two steps. With no `identity.pem` it does not connect. **Renewal** (C5 9). At half of the certificate's life the agent makes the new key itself, writes it alone to `pending.pem`, signs the `starwalk-csr` proof with it and sends `RENEW`. The helper takes no part, because the TLS key is the agent's own. When `CERT` comes, the agent appends it to `pending.pem` and installs it as above. A `CERT` that does not fit the key, that `root.pem` did not sign as a client certificate in date, or that comes when there is no pending key, is ignored. The new pair is used from the next connection.

**The certificate's dates.** The node programs have no X.509 reader (plan section 4). The agent takes the end of its certificate as the modification time of `identity.pem` plus 90 days (C7 4), and renews when 45 days have passed since that time (open point 6). It gives that end to the helper with every `report` call, and a report carries it as `cert_expires`. A taken agent can put a false date in a signed report. It is shown on screen and decides nothing.

## 8. The issuer's sockets

Three socket units give the issuer its sockets. They carry the frames of 3.1, with the call document `starwalk-icall`. Keys of that document, in this order, all optional: `org` (`text`), `address` (`host`), `name`, `node`, `public_key` (`ssh-ed25519`), `serial` (32 lowercase hex characters, as C7 4 writes it), `digest` (the SHA-256 of a certificate), `kind` (`person` or `node`), `who`, `reason` (`code`), `passphrase` (`text`). At most 2048 bytes and 16 lines. An operation takes exactly the keys its row names.

| Socket | Owner and mode | Exists | Callers by peer user, and what they may ask |
|---|---|---|---|
| `/run/starwalk/issuer.sock` | `swh-issuer`:`swh-issuer-clients`, 0660 | Always | `swh-web`: `issue-person`, `issue-node`, `revoke`. `swh-agent`: `issue-node` only |
| `/run/starwalk/issuer-setup.sock` | `swh-setup`, 0600 | While setup runs | `swh-setup`: `init`, `issue-person` |
| `/run/starwalk/issuer-root.sock` | root, 0600 | Always | root: `issue-person`, `issue-node`, `revoke`, `server-certs`, `export-keys` |

| Type | Operation | Request keys | `OK` answer | Rules |
|---|---|---|---|---|
| 0x01 | `init` | `org`, `address` | The call alone | Makes both CAs and the two listeners' certificates (C7 3 and 4), writes `public/`, `issued/` and its `state`, and keeps the two CA keys in memory. Repeatable until `setup.done` exists, replaces everything made before, then `denied`. 10 an hour |
| 0x02 | `issue-person` | `name` | call (`serial`, `digest`, `passphrase`), then the package | Made in memory and never written (C7 5). The web process records the serial and the digest of the certificate (C7 7.1). 10 an hour (C7 12) |
| 0x03 | `issue-node` | `node`, `public_key`, and `serial` from the listener | call (`serial`), then the certificate (PEM) | Built from `node` and `public_key` and nothing else (C5 9). 60 an hour. The listener renews, and `serial` names the certificate that asks. The others enrol and give none. Anything else is `bad_format` |
| 0x04 | `revoke` | `kind`, `who`, `reason`, and `serial` for a person | The call alone | Adds denylist entries (C7 10), with `time` from the issuer's clock. For `kind = person` the caller gives the `serial`, which the web process recorded. For `kind = node` it gives none: the issuer takes the serials of that node's current and previous certificates from its own record (below), and skips one that is more than 91 days old. `reason` is one of `revoked`, `replaced`, `lost`, `left`, `recovered`. 60 an hour. When the list holds 300 entries the issuer drops the entries that are old enough (below), and then refuses with `denylist_full` (C7 10) |
| 0x05 | `server-certs` | none | The call alone | Renews both listeners' certificates now. The issuer does it by itself too, checking every hour, at 30 days left (C7 9) |
| 0x06 | `export-keys` | `reason`: `seal` or `backup` | call, the access CA key, the agent CA key (PKCS#8 PEM) | Root only. `seal` once for each `init`, then `denied`, and `denied` when the keys came from the credentials. `backup` only after setup has finished, 6 an hour (C7 12). Each use is one log line with the reason and no key |

Errors are `bad_format`, `bad_version`, `too_large` and `busy` (C1 7), `internal`, `rate` with `retry` (C8 7), `denylist_full` (C7 10), `denied` (this user may not ask this here, or `init` after setup, a second `seal`, or a `backup` before setup has finished) and `not_ready` (the issuer has no keys yet, or its `state` is damaged). A request is at most 2048 bytes, an answer at most 16384, and a call is answered within 10 seconds. The denylist keeps no end dates, so the issuer drops an entry when its `time` is more than 366 days (person) or 91 days (node) old, which is always after the certificate ended (open point 8).

**Keys and sealing** (S5). At start the issuer reads `$CREDENTIALS_DIRECTORY/access-ca-key` and `agent-ca-key`, and with none it waits for `init`. `swh golive` seals them: root calls `export-keys` with `seal`, pipes each key into `systemd-creds encrypt --with-key=host --name=<name> -` which writes `/var/lib/starwalk/sealed/<name>.cred` (root, 0700), writes the issuer's drop-in with `LoadCredentialEncrypted=`, and restarts the issuer. Root never seals a file from a folder the issuer owns. Without `systemd-creds` it writes the keys as root only files in the same folder, and the drop-in has `LoadCredential=`. `swh backup` calls `export-keys` with `backup` and puts both keys in the backup file, which is encrypted as a whole with the passphrase of the admin (C9 10.2). `swh restore` seals them again. No operation takes a key in.

**The issuer's files.** `/var/lib/starwalk/issuer/state` is a `starwalk-issuerstate`, version 1: `org`, `address`, `created`. It is `swh-issuer`, 0600, at most 1024 bytes. It holds the address that the name constraints fix (C7 3.1), for `server-certs`. If it is missing or damaged, every operation but `export-keys` is `not_ready`. `/var/lib/starwalk/issuer/nodes/<node>` is a `starwalk-nodeserials`, version 1, written at every `issue-node`: `node` (equal to the file name), `serial` and `issued` for the newest certificate, and `previous` and `previous_issued` for the one before it, which is valid until it ends. After a renewal the one before it is the certificate that asked. `previous_issued` is not compared with `issued`: the issuer's clock may step back. It is `swh-issuer`, 0600, at most 512 bytes, replaced by rename. A damaged record makes a revoke of that node `not_ready` and nothing else. `revoke` for a node reads it, so revoking needs no serial from the caller (open point 14). `public/access-ca.pem`, `public/agent-ca.pem` and `public/denylist` are 0644. `issued/web/identity.pem` and `issued/agent/identity.pem` hold a listener's key and certificate in one file, 0640 with the group of that listener, replaced by rename. The listener looks at its modification time every 60 seconds and loads it when it changed, so key and certificate always match.

**Who may renew.** The issuer answers a renewal with `denied` when `serial` is on the denylist, or is neither `serial` nor `previous` in the node's record. It answers with `rate` when the certificate that asks is younger than 30 days, or the newest on record is younger than a day. Whatever falls out of the record at any `issue-node`, and has not ended after 90 days, goes on the denylist as `replaced` before the certificate leaves the issuer. A full denylist refuses the certificate. A record that is missing or damaged refuses nothing, because the node must be able to renew: it is written new, with the certificate that asked as `previous`. A record from a restored backup can be older than the node's certificate. That node is refused as `denied` and has to be enrolled again.

## 9. Horizon's internal files

No part of Horizon connects to a registry, to Docker or to a server. There is no code for it.

Names use `[a-z0-9-]` and a dot only where shown. A name that starts with a dot is temporary, and readers skip it. A file gets its final name by a hard link from its temporary name, which fails if the name is taken, so a name is never used twice. Files are 0640, set with an explicit `fchmod`, because the units' `UMask=0077` would clear the group bits.

| Path | Directory owner and mode | Written by | Read by | Holds |
|---|---|---|---|---|
| `inbox/<arrival>-<n>-<kind>-<node>` | `swh-agent`:`swh-inbox`, 0770 setgid | The listener makes it, the parse process removes it | The parse process | The C5 frame as verified (9.1) |
| `inbox/bad/` | the same | The parse process | The listener, which deletes after 7 days | Files that failed a check |
| `outbox/<node>/<queued>-<id>.work`, `.read` or `.click` | `swh-web`:`swh-outbox`, 0750 | The web process | The listener | The C5 frame to send (9.2) |
| `agent/<node>` | `swh-web`:`swh-inbox`, 0750 | The web process | The listener, the parse process | The node registry (9.4) |
| `listener/<node>` | `swh-agent`, 0700 | The listener | The listener | The position Horizon holds for the node (9.3) |
| `ca-inbox/<arrival>-<n>` | `swh-link`:`swh-ca-inbox`, 0770 setgid | The link program makes it, the parse process removes it | The parse process | A snapshot with its signature, as it came (9.5) |
| `ca-inbox/bad/` | the same | The parse process | Root | Files that were changed on the host |
| `ca-state/stopped` | `swh-parse`:`swh-ca`, 0750 | The parse process | The link program | Why no more snapshots are taken (C11 9) |

### 9.1 The inbox

`<arrival>` is the arrival time in 11 digits, `<n>` 6 digits, `<kind>` is `report`, `receipt`, `logs`, `facts` or `answer`, so names sort in arrival order. A file is at most the C5 4 limit of its type. The inbox holds at most 20000 files and 1 GiB. Past that the listener stores nothing, sends no `STORED`, and ends the session with `BYE` and `busy`. The nodes keep their receipts and send them again. The parse process reads a file as a C5 frame from a node, checks the signature again with the key in `agent/<node>`, because the file passed through a directory that two programs write, parses the documents (C1 5 step 3), writes `view.db` and removes the file. An `answer` is the `WORKACK` to a click. It has no signature, because the connection authenticates it, and the parse process writes down its id, status and code and nothing else. A file that fails a check is renamed into `bad/` and the code is logged. It accepts a receipt it already holds, byte for byte, because a crash can store one twice.

### 9.2 The outbox

`<queued>` is 11 digits, `<id>` is the id of the approval or the click (or Horizon's own for a bundle). The listener looks at the directory of each connected node 4 times a second and sends the files not yet sent in this session, in name order, and the work and the reads again after a reconnect (C5 7). A click goes out once (C5 7.1), and one that is older than 120 seconds is not sent. The web process deletes it when its answer is in, or when it is that old. It checks each as a C5 frame from Horizon (type, parts, limit) and skips one that fails, with a log line. The web process removes a `.work` file when `view.db` holds a receipt for it (its `ref`, or its `digest`: a bundle has no `ref`, and neither has the receipt of an approval that was refused before it was read, such as one signed by a key the node does not know, C2 5 step 2) that Horizon received after the file was queued, or when its approval expired more than 60 seconds ago, and a `.read` file when its answer is in or after 60 seconds. It also removes a bundle's file when the node would answer it as a duplicate: `view.db` holds a receipt for its bytes that `find` would give (4.2), received at or after the `changed` of the node's registry record (9.4). A duplicate writes no new receipt and a bundle does not expire, so nothing else would take the file away. A signature that arrives after a refusal queues a new file. At most 1000 files for a node: the web process queues no more and the proposal waits. A damaged file costs one item, which the web process queues again.

### 9.3 How the listener answers STORED

For a `RECEIPT` frame the listener checks the frame (C5 4) and the signature against the node's pinned key (C1 6.4, namespace `starwalk-report`). Then it reads the receipt by position, and nothing else of it. Line 1 is exactly `format = starwalk-receipt`, line 2 `version = 2`, or `version = 1` from a server with 0.1.0, line 3 begins `node = `, line 4 is `epoch = ` and a `uint`, line 5 is `rseq = ` and a `uint`, all in the first 512 bytes (C6 5 fixes these lines). The receipt is at most 65536 bytes, 16384 in version 1, and ends with LF (C6 5). Any difference is `bad_format`. For `REPORT`, `LOGS` and `FACTS` it reads line 1 only, which must name the format of that frame type (C6 8). Let (E, N) be the position in `listener/<node>`, or 0 and 0 if it is missing or damaged, and (e, r) the receipt's.

| Case | The listener | Answers |
|---|---|---|
| e = E and r = N + 1, or e is more than E and r = 1 | Stores the receipt, then saves (e, r). A new epoch shows in `sw` as `restart` (C6 9) | `STORED` (e, r) |
| e = E and r is N or less | Stores nothing, it has it | `STORED` (E, N) |
| e = E and r is more than N + 1, or e is more than E and r is not 1 | Stores nothing, a receipt is missing. The node sends them in order | `STORED` (E, N) |
| e is less than E | Stores nothing and logs it. For `sw` a lower epoch is `forged` (C6 9) | `STORED` (E, N) |

The order is: the inbox file complete and flushed, then the position saved, then `STORED` sent. A crash between the first two stores a copy again, which the parse process accepts. A `STORED` below the agent's own `stored` is believed. The agent sends again from there and asks the helper for what it has deleted from its queue. The position file is a `starwalk-stored` document (C5 5), at most 128 bytes.

### 9.4 The node registry

`agent/<node>` is a `starwalk-noderecord`, version 1, at most 1024 bytes:

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | Equal to the file name |
| `report_key` | `pubkey` | yes | `ssh-ed25519`. The pinned key (C6 3). A software key, so a hardware key is refused |
| `state` | `code` | yes | `active` or `revoked` |
| `enrolled`, `changed` | `time` | yes | First written, and last changed |
| `by` | `name` | yes | The Admin who enrolled it |

The web process writes it when a node is enrolled, enrolled again (`replace`) or revoked (C8). The listener reads it when a session starts and every 10 seconds after. A missing, `revoked` or damaged record is `BYE` with `denied`, and a damaged one is also logged. So is a certificate that was made more than 5 minutes before `changed` (C5 3). The listener checks every signature against this record's `report_key`. A taken web process can swap the key. `sw` has its own pin and shows the change (C6 9).

### 9.5 What a CA sent

The formats, the checks and their order are in C11. This section says only what the two programs do with the files.

- `<arrival>` and `<n>` are as in 9.1. A file is one body of the snapshot call: the signature file, and directly after it the snapshot. At most 256 files wait. Past that the link program answers 503 and the CA tries again.
- The order is: the file complete, the file and its folder flushed, then 204. A crash between the last two stores a snapshot again, which the parse process skips.
- The parse process checks the signature again with the key in `ca/pairing`, because the file passed through a folder that two programs write. Then it reads the snapshot, writes `view.db` and removes the file. The picture and the position change in one transaction, so a crash repeats a file and never skips one.
- A file whose signature no longer fits goes to `bad/`. A snapshot that does not fit writes `ca-state/stopped`, and C11 9 says which files then wait and which are deleted.

## 10. Worked example

The files are in `examples/internal/`, made from fixed test seeds. `cargo run -p sw-ref -- examples --check` makes them again byte for byte. Every key in them is a test value. The calls to the helper and its state are of version 1, as 0.1.0 writes them. Those of version 2 come with the code. The `report` call to the helper is `frame-report.bin`, 68 bytes:

```
04 01 0000003e   then 62 bytes: the call document
```

Type 4 (`report`), one part. The document:

```
format = starwalk-hcall
version = 1
cert_expires = 1800195000
```

The answer, `frame-ok.bin`, 1140 bytes, starts:

```
80 03 00000024 0000030c 00000136   then 36, 780 and 310 bytes
```

Type `OK`, three parts: the call alone (the two lines `format` and `version`), the report of C6 (`examples/wire/report`) and its signature (`report.sig`). The same call sent to the root door is refused as `wrong_door`. A refusal is `frame-busy.bin`, 54 bytes: `81 01 00000030` and a `starwalk-error` with `code = busy`. Accepting an intent is `frame-accepted.bin`, 42 bytes: `80 01 00000024` and the empty call.

The journal of the C6 example is `journal.bin`, 1709 bytes: the C5 `RECEIPT` frames of receipt 1 and receipt 2.

```
21 02 000001ae 00000136   then 430 bytes of receipt 1 and 310 of its signature
21 02 0000027f 00000136   then 639 bytes of receipt 2 and 310 of its signature
```

Lines 4 and 5 of receipt 2, read by position, are `epoch = 1797599000` and `rseq = 2`: what the listener answers `STORED` with. The state of node `app-1` while the second deploy of `shop` is in flight, `examples/internal/nodestate`, 659 bytes:

```
format = starwalk-nodestate
version = 1
node = app-1
epoch = 1797599000
seq = 1600
bundle_version = 7
bundle_digest = sha256:4db191be57316c276f719367f74cf28c9583b94d8a511495f411277f2e5932ab
created = 1797599000

[app blog]
environment = staging
generation = 9
user = swa-def53e95f1fc7a2a
removed = 1797600100

[app shop]
environment = production
generation = 43
port = 20000
user = swa-8d9001d32c6a703d
open_id = 4m3k5p7r9t2v4x6z1a3c5e7g9j
open_digest = sha256:643184c976c10b64bcfc7cf0314c113d6c20f2b89a83f9cd58f8ef0608bba0fa
open_action = deploy

[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]
expires = 1797607900

[seen 7k2f9qxm4a8b6c3d5e1g0h2j4n]
expires = 1797607010
```

`shop` has its port, its user and the open record. `blog` was removed and keeps its generation for a day. Two intent ids are remembered. The same folder holds the other documents: four calls to the helper (`hcall-*`), six calls and an answer of the issuer (`icall-*`, whose passphrase is made up), the report key (`nodekey`, a test seed), the issuer's state, a node record and a record of a node's serials. The tool parses each with the reference parser, writes it back to the same bytes, and checks that each call meets the rules of its verb.

## 11. Open points

1. **One frame layout for every socket and file.** The sockets, the journal, the queue and the inbox all use the frame of C5 4, and every call starts with a versioned document. My view: one reader to fuzz and to trust. The alternative is HTTP over a Unix socket, which puts a much larger parser in a root program.
2. **A socket for each caller, and a command line that is only a client.** My view: a root socket that the agent cannot even open is one more barrier, and the command line has to reach the one writer. One socket with the door chosen by the caller's user is the other way: one unit fewer, and the user check is the only barrier. A command line that opens the state itself would allow two writers.
3. **One state document, with caps.** Changed by revision 23: the server has one file and each app has its own (6.1). One document for all would be written again in full for every click. What has to change together is still one file. All the numbers here (4 actions, 8 connections, 60 a minute) are starting values, like those of C5.
4. **A removed app keeps its generation for 86460 seconds** and counts toward the 1000 files for that time. Without it, an old intent that Horizon held back could bring a removed app back before it expires. My view: keep it. The alternative forgets at once, and is simpler and weaker.
5. **The writer signs, and actions are threads.** Only the writer holds the report key, and every report goes through it. My view: one holder of the key, and the monitor keeps reports fast. The alternative is a process for each action, which survives a runtime that hangs and needs a job format and a result format. Spike S1 showed that this alternative works: a transient unit `starwalk-act-<app>` starts in 21 ms with a run time limit, and its name is itself a lock that survives a restart of the helper. The cost is a job format and a result format. With threads, a crash in the middle of a switch leaves the app down until the helper starts again and brings the old version back (6.4). My view: threads.
6. **The agent's certificate date is a file date plus 90 days.** The node programs have no X.509 reader (plan section 4). My view: this, because a false date in a report is display only. The alternative is a date reader in the agent, one more dependency in a node program.
7. **Root can pull both CA keys.** `export-keys` gives them to root over a root only socket, once for sealing and when asked for a backup. S5 shows the issuer cannot seal them itself. My view: needed. The alternative is no seal and no key backup, so a restore means new CAs and a new enrolment of every node.
8. **`revoke` trusts the caller's `kind` and `who`, and entries drop by age.** The issuer keeps no list of the person certificates it issued (it keeps only the node serials of open point 14), so an entry goes 366 days (person) or 91 days (node) after it was added, which is after the certificate ended. My view: keep it. The alternative is a ledger of person certificates in the issuer too.
9. **The journal is not rotated in version 1.** C6 4 allows archiving. Growth is bounded by 60 items a minute, about 36 MB a day for a sustained flood of small refusals. My view: leave it, and let `swh doctor` show the size. The alternative is rotation at 90 days now.
10. **The inbox is group writable** (0770 with the setgid bit) so that the parse process can remove what it has handled. My view: keep, with `bad/`. The alternative is that the listener removes files, which needs a way for parse to tell it that does not exist.
11. **`STORED` is strict.** The listener stores only the next receipt, and a lost position starts again from 0. My view: simple, and the helper's journal is the source for sending again. The alternative accepts gaps and breaks "none missing before it" (C5 5).
12. **The agent's queue holds copies,** as the batch D revision of C9 9 says, although the helper's journal holds the same receipts. My view: treat it as a cache that can be rebuilt (section 7).
13. **A duplicate is found by the item's digest, for intents too.** C5 7 matches an intent by its `id`. The agent computes the digest itself, so a false `id` in Horizon's header cannot make it skip an intent, and a refusal that would be the same again is found too. My view: the digest. The alternative is the `id`, as C5 7 says.
14. **Revoking a node uses the issuer's own record of the serials it issued** (C8 6, C9 10). The web process knows the serial it got at enrolment, and not the ones the listener got at each `RENEW`. So the issuer keeps, for each node name, the serial of the newest certificate and of the one before (section 8), and `revoke` for a node takes the name. My view, approved with batch D on 19 Dec 2026. The alternative was that the listener passes each new serial to the web process, which gives two programs one more file to keep in step. The registry record (9.4) cuts a node off from Horizon at once, and the denylist cuts it off at the handshake.
15. **Two things are not fixed here yet:** what the reader of Docker's JSON answers (5.2) and how `kept/` is written, and the question and the answer of `see` (5.3). Each is StarWalk text with a version and limits, goes only between programs of one release on one server, and is written down here before its code.

## 12. Tests and fuzz targets

Names only, in `tests/rust/names.tsv`. The parsers are built in step 1.1, the helper and the agent in 1.2, the issuer, listener, inbox and registry in 1.4 (`docs/phase1-plan.md` section 14).

- `hcall_parse`, `icall_parse`: arbitrary bytes into each call parser, then the verb rules. Fuzz.
- `nodestate_parse`: arbitrary bytes into the state parser and its rules (6.1). Fuzz.
- `internal_docs`: arbitrary bytes into the parsers of `starwalk-nodekey`, `starwalk-noderecord`, `starwalk-issuerstate` and `starwalk-nodeserials`. Fuzz.
- `lframe_parse`: arbitrary bytes into the frame reader, for each door and each issuer socket. Fuzz.
- `receipt_position`: arbitrary bytes into the reader of the fixed lines (9.3). Fuzz.
- `journal_read`: arbitrary bytes as a journal: torn tails, a broken `rseq` sequence, a record too large. Fuzz.
- `inbox_read`: arbitrary bytes as an inbox file and as an outbox file, in the parse process and in the listener. Fuzz.
- `call_rules`: every verb with each key missing, each extra key, and each `reason` that is not allowed.
- `nodestate_rules`: every rule and cap of 6.1 at the limit and one over.
- `lock_rule`: the `busy` decisions of section 5 rule 3: an open app, a fifth action, one app file too many, a 251st id. Nothing is recorded.
- `loss_table`: the four rows of 6.4 and each step of reconcile, as pure decisions.
- `stored_answer`: every row of the table in 9.3.
- `internal_examples`: the files in `examples/internal/` parse and write back to the same bytes, the frames pack again to the same bytes, and the bad variants are refused with the code the tool lists.
- `helper_doors`: every verb on each door, the wrong door, a caller of the wrong user, a second request before the answer.
- `helper_limits`: every limit of 4.5 at the limit and one over, the times, the ninth connection, each rate.
- `helper_reader_path`: a report answered within 5 seconds and a `logs` answer within 10, while a 600 second action runs.
- `helper_crash`: the helper killed after each step of section 5 rule 4 and of reconcile. No intent runs twice, and each interrupted one gets its receipt.
- `helper_files`: the four loss rows with real files, a torn journal tail, a damaged state, a link in place of a file, ports and users that stay the same across a restart and a removal.
- `reload_invalid`: `reload` with a changed file, the same file, and a file that cannot be used, also after a report has already seen it. Only the first gives a receipt.
- `enrol_files`: `enrol-begin` and `enrol-finish` write the files of 4.2 with the owners and modes of C9, a bad file writes nothing, a second `enrol-begin` is refused without `replace`, and with it a new epoch begins.
- `agent_dir`: key and certificate change together, a `CERT` that does not fit is ignored, a damaged `pending.pem` or `queue` file, a lower `STORED`.
- `issuer_doors`: every operation on each socket for each peer user, allowed and refused, and each rate. The rules of `export-keys` are tested by `export_keys` in C7 14.
- `issuer_state`: a restart with credentials, with none, and with a damaged `state`. The record of a node's serials: written at every `issue-node`, a renewal that moves the serial to `previous`, a revoke of a node by name that adds both serials, and a damaged record.
- `renewal_too_early_is_refused`, `lost_renewal_can_be_asked_again_after_a_day`, `renewal_with_a_forgotten_certificate_is_refused`, `renewal_after_a_restore_needs_a_new_enrolment`: the rules of section 8 for a renewal.
- `listener_stored`: the cases of 9.3 against the real listener, with a restart between the file and the position.
- `registry_flow`: a node enrolled, replaced and revoked by the web process, as the listener sees it within 10 seconds. A missing and a damaged record.
- `inbox_flow`: names never reused, the cap, a damaged file moved to `bad/`, a receipt stored twice.
- `outbox_flow`: the order, the removal rules, sending again after a reconnect, a damaged file skipped.

With revision 36. Each name is a test that must exist before the part it names is done: `window_takes_only_whole_messages`, `window_and_sw_of_two_versions`. Fuzz target: `window_frames`.

With revision 23. Each name is a test that must exist before the part it names is done: `lookup_refuses_private_addresses`, `docker_gets_only_fixed_questions`, `view_refuses_everything_but_looking`, `crash_in_each_step_brings_the_app_back`, `one_damaged_app_leaves_the_others`. Fuzz targets: `hcall_2`, `appstate`, `versions`, `registry_json`, `docker_json`, `view_request`.

## 13. Checks

Run on 19 Dec 2026 on this Mac, with Python 3.9.6 and the standard library only. Nothing was run on Linux. The tools named below are the ones that ran that day. They have since been replaced by Rust: `cargo run -p sw-ref -- checks` and `cargo xtask ci`.

- `python3 -I tests/reference/examples-tools/batchd.py`, exit 0. The 16 example documents are canonical under `tests/reference/swtext.py` and write back to the same bytes. The four calls to the helper, the six calls to the issuer and the two example answers meet the rules of their verbs. 27 bad variants are refused with the code this contract gives: an unknown version (`bad_version`), a missing, extra or malformed key, a value over a limit, an open record that is not whole, a removed app that has a port, sections out of order, a revoke of a node that carries a serial, a revoke of a person that carries none, and a `previous` serial that has no date or equals the current one (`bad_format`). 10 bad frames are refused as listed in 3.2: the wrong door, an unknown type, no part, 33 parts, a zero length part, a part over its limit, a trailing byte, a short body. The issuer's table of callers refuses `swh-agent` for `revoke`, `swh-web` for `export-keys` and everyone but `swh-setup` for `init`. 24000 random mutations of the documents: 23508 refused, 492 accepted, and every accepted one is canonical. 12000 of the frames: 9984 refused, 2016 accepted, and every accepted one packs again to the same bytes (the accepted ones changed bytes inside a part). The largest state that the caps allow is 1971 lines and 35817 bytes, inside the 2048 lines of C1. The tool builds the frames, and the hex in section 10 is what it prints. Lines 4 and 5 of receipt 2 of C6, read by position, give 1797599000 and 2.
- The check that every `C<n> <section>` in the contracts points at a heading that exists: 220 references, 0 broken.
- `bash tests/rust/names.sh --report`: 137 required, 0 present, 137 missing. That is the state before step 1.1. 27 of the 137 are the names of this contract, now in `tests/rust/names.tsv`.
- `python3 -I tests/rust/docs-style.py`: 0 problems in 24 files. `bash tests/rust/no-secrets.sh`: no private keys in the tree. The report key example holds a test seed made from a fixed label, in a file named `nodekey`, so no key file name matches.

Not checked: that any of it runs. No helper, issuer or listener exists. The process model is reasoned and not tried, and the container steps come from spike S1, which tried them on Debian 13 and Ubuntu 24.04 with a shell prototype and not with the helper. Nothing was tested on Linux, with systemd socket units, with real sockets or with `SO_PEERCRED`. The sealing flow is S5's, tested there on systemd 257 only. The file owners and modes follow C9 6 and are not tested.

## 14. What an attacker gets

| If this happens | They get |
|---|---|
| A taken agent on the node (user `swn-agent`) | The agent door and its eight verbs, at their rates: what a taken Horizon gets for this server (C2 12). It can drop or delay items. It cannot sign, reach the root door, or write the state or the journal, and the helper checks every item itself (C2, C4). It can put a false date in `cert_expires`, which is shown and decides nothing |
| Another user on the node | A closed connection: the socket modes and the peer check refuse it |
| A call with an unknown version, an extra or missing key, or a verb on the wrong door | `bad_version`, `bad_format` or `wrong_door`. Nothing is changed |
| A flood of calls | `busy` at the rates of 4.5. At most 60 decisions a minute, so the journal grows slowly |
| A kill or a power cut at any step of an action | An approval that is used and never runs twice. The old version comes back, and a receipt says `interrupted` (6.4) |
| A state or a journal that is lost or damaged | A quarantine until `max_validity` plus 60 seconds, shown in the report (C2 6), and a locked server. For a journal, a new epoch that `sw` shows as `restart`. For the file of one app, a quarantine for this app alone |
| A taken lookup on a server | It can say that there is a new version too early, which takes the waiting time away from somebody who also has the publisher. It can say nothing at all. No content that the registry does not give, and no file, key or container |
| A taken registry that is asked for its list | It learns which version runs here, when it does not sort by name. It can leave versions out, as it always could |
| A taken view | Names, states and logs of all containers that any app with this access may see. No value of a setting, and nothing it can start, stop or change |
| A registry or Docker that answers with hostile JSON | A process without rights and files, and an answer that the strict reader refuses |
| A link or another file planted where a file is expected | A refusal: files are opened without following links, with owner and mode checked |
| An old approval held back, then used after its app was removed | A refusal: a removed app keeps its generation for 86460 seconds |
| A taken web process | The outbox and the registry. It can queue work (every item is checked on the node), make clicks (C2 12), enrol or revoke nodes in Horizon's records, swap a node's pinned key (`sw` has its own pin), and ask the issuer for person certificates, node certificates and denylist entries at 10, 60 and 60 an hour. It can fill the denylist (300 entries), so that a later revocation is refused as `denylist_full`. It cannot read the inbox, the CA keys or the root socket |
| A taken listener | The inbox it writes, the outbox and the registry it reads, its positions, and `issue-node`. It can send clicks, as a taken web process can. It cannot issue a person certificate, revoke or export a key. It can confirm a receipt it never stored: the node keeps its own copy for 90 days, and a report's `rdigest` shows the gap |
| A taken parse process | The inbox: it can read and remove files and move them to `bad/`, and it writes `view.db`. It has no network, no key and no issuer socket |
| A taken link program | Every snapshot that passes, and the link key. It can drop or hold back a snapshot, or answer 204 and store nothing. `late` or `gap` shows it (C11 15). No issuer socket, no database |
| A taken setup program | `init` and `issue-person` on its own socket, until setup finishes |
| A taken issuer | Both CA keys (C7 15). It has no network |
| Root on the Horizon host | `export-keys`, so both CA keys. That is what root already is (C7 15) |
| A stolen backup of the CA keys | Ciphertext under the admin's passphrase |
| A damaged or missing record of a node's serials | A revoke of that node is `not_ready`. The registry record still cuts the node off from Horizon |
| Outside code in the window, or a fault in the system's web view | What a person types there, a PIN too. It can show one thing and send another form, so the person can sign what they did not read, one approval or one list for each touch. No certificate, no session, no key, and nothing that a server's own rules forbid |
| Root on a node | Everything in this contract for that node, as C3 and C6 say: the state, the journal and the report key |

## 15. Changes needed in other contracts

For the lead to apply. This contract does not edit them. What batch D already changed in C2 to C9 is not repeated.

| Contract | Section | Change | Reason |
|---|---|---|---|
| C2 | 5 and 6 | The state is the document of C10 6.1. An intent for an app with an open record, or one that would be a fifth action, a 201st app record or a 251st remembered id, is refused `busy` after step 9, with nothing recorded and no receipt | The lock rule and the caps (C10 5, 6.1) |
| C2 | 6 | After `remove`, the app's generation and environment are kept for 86460 seconds | An old intent that was held back cannot bring a removed app back |
| C5 | 7 | An intent is a duplicate by the SHA-256 of the item, which the agent computes, as a bundle is. A `busy` or `internal` from the helper becomes a `WORKACK` with `refused` and that code | One rule for duplicates (C10 4.2, open point 13) |
| C5 | 9 | Renewal is done by the agent alone. The new key waits in `pending.pem` and the pair is installed by one rename (C10 7) | G5. The helper does not hold the TLS key |
| C5 | 11 | A `STORED` below the agent's own is believed. The listener applies the table of C10 9.3, and also checks lines 1 to 3 of a receipt and line 1 of a report and of logs | G4 |
| C6 | 4 | A new report key (re-enrolment) also starts a new epoch | `sw`'s chain check cannot join receipts of two keys |
| C6 | 5 | A receipt that reconcile writes (`interrupted`, or the `installed` of a bundle) has no signature sections | The helper did not keep the signatures (C10 6.4) |
| C6 | 6 | `agent_version` is the helper's own version, from the same release. `cert_expires` is given by the agent and not checked | The helper has no other source |
| C7 | 12 | Add the callers by peer user for each socket (C10 8). `revoke` takes `kind`, `who` and the reason, and a serial only for a person. Add the error `denylist_full` | G10. The denylist entry needs them |
| C7 | 10 | Say how entries drop: the issuer keeps no end dates, so it drops an entry whose `time` is more than 366 days (person) or 91 days (node) old | It is always after the certificate ended |
| C8 | 6 | `enrol-begin` takes `node` and `replace`. `enrol-finish` takes `owner` and the parts of C10 4.2. A re-enrolment keeps the app records and starts a new epoch. Revoking a node needs open point 14 settled | The verbs of the root door |
| C9 | 6 | `agent/` is the node registry (`swh-web`:`swh-agent`, 0750). New `listener/` (`swh-agent`, 0700). `inbox/` is 0770 with the setgid bit and holds `bad/`. New `outbox/<node>/`. `issued/*/identity.pem` | C10 8 and 9 |
| C9 | 9 | Two socket units, `priv.sock` (0660, root:`swn-agent`) and `root.sock` (0600), both `Accept=no`, and one service. The command line is a client of `root.sock`. The helper's key file is `report-key` | C10 4.1 and G6 (open point 2) |
| `docs/phase1-plan.md` | 14 | Add the 27 names of C10 to their steps | `names.tsv` has them |
