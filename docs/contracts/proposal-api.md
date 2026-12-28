# C8 Proposal API

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch C approved by Rohan, 18 Dec 2026: asked "Approve batch C?", he answered "Approve it". A change starts as a dated revision in `conventions.md` section 11. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 6 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". Revision 12 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 12 to the frozen contracts?", he answered "Apply it (Recommended)". Revision 14 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 14 with those answers?", he answered "Apply it (Recommended)". Revision 15 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "How should I fix it (contract revision 15, part A)?", he answered "Agent drops it (Recommended)", and asked "Should sw keep the server's policy (contract revision 15, part B)?", he answered "Keep it (Recommended)". Revision 16 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 16 to C8?", he answered "Apply it (Recommended)". Revision 21 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve contracts revision 21, points A to E?", he answered "Approve it". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". Revision 24 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve the design and contracts revision 24, so I start with part 1?", he answered "Start building". Revision 25 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 25, points A, B and C?", he answered "Approve all three". Revision 29 of 27 Dec 2026, points A, B, C, D, G and H, was approved by Rohan on 27 Dec 2026: asked "Release 0.1.2 now, including the six small contract changes it needs?", he answered "Yes, release it". Revision 31 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve C12 with my view on the six choices, and C11 changes A to C?", he answered "Approve all". Revision 32 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 32, points A to F?", he answered "Approve A to F". Revision 36 of 28 Dec 2026 was approved by Rohan on 28 Dec 2026: asked "Do you approve A to E, with the two trial packages on the Arch machine?", he answered "Approve all of it". See `conventions.md` section 11.

**Revisions 23 and 24 are approved and not built yet.** This text is what gets built next. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/proposal-api.md).

Uses `conventions.md` (C1), `intent.md` (C2), `agent-protocol.md` (C5), `reports-and-receipts.md` (C6) and `access.md` (C7).

## 1. Purpose

How `sw`, on an admin's machine, talks to Horizon. `sw` writes an approval from what a person gives it, shows it, signs it with their key, and sends it. For a second person it fetches the approval, shows it and signs the same bytes. It also clicks, asks a node for facts, fetches a node's receipts to check them, and enrols a node.

Approving happens in StarWalk's own window or in the terminal, on the admin's computer, never in a browser page that Horizon serves (Rohan's decision). So this API is where an approval travels. Horizon stores and relays what people sign, and adds nothing to it. The one thing it says by itself is a click (C2 9).

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| `sw` | Calls the API. Writes approvals. Signs by running OpenSSH's `ssh-keygen -Y sign`, or an ssh-agent, so it never holds a private signing key |
| The web process | Serves the API on the people listener, beside the web pages. It checks the certificate, the token and the role, and it stores what it is given. It makes the clicks (section 5) |
| The issuer | Issues a node's certificate when an Admin enrols one (C7) |

## 3. Transport and encoding

- The same listener as the web pages, port 8443 by default, with the person's access certificate (C7). Paths start with `/api/v1/`. `sw` needs that certificate and its key, which it takes from the access package the person downloaded (C7 5). What `sw` keeps is in 3.1.
- HTTP/1.1 over TLS 1.3. `Content-Length` is required. No chunked bodies, no compression, no redirects, no cookies.
- A request is at most 1 MiB, and `POST /api/v1/proposals` at most 4 MiB. A response is at most 4 MiB. A header line is at most 8 KiB.
- A body is one of two things:
  - **A document.** StarWalk text (C1), `Content-Type: application/vnd.starwalk.text`.
  - **A list of parts.** `Content-Type: application/vnd.starwalk.parts`. It is laid out like a C5 frame without the type byte:

    ```
    byte    part count            (1 to 32)
    uint32  part length, once for each part    (big endian, each at least 1)
    bytes   the parts, one after another
    ```

    The reader checks the count, every length and their total before it reads any part.
- Every failure is an HTTP status and a `starwalk-error` document (section 7).
- `sw` reads a response as strictly as Horizon reads a request: it refuses a response with no `Content-Length`, with a chunked or a compressed body, with a status of 1xx or 3xx, with a head over 32 KiB or a body over 4 MiB, and bytes after the body.

### 3.1 What `sw` keeps

`sw` keeps its files in one folder: `$XDG_CONFIG_HOME/starwalk`, or `~/.config/starwalk` when that is not set, on Linux and on macOS. The folder is mode 0700. A file is written under a temporary name, with mode 0600, and renamed. `sw` refuses a folder or a file that is a link, that another user owns, or that has any group or other permission.

| File | Holds | Until |
|---|---|---|
| `sw.conf` | A `starwalk-swconf` (below) | The person removes it |
| `package.p12` | A copy of the access package, as it was downloaded (C7 5). It is encrypted with its passphrase | The person removes it |
| `identity.pem` | The person's certificate, the access CA root and the key, unlocked: three PEM blocks, `CERTIFICATE`, `CERTIFICATE`, `PRIVATE KEY`, in that order, at most 8 KiB | `sw logout` |
| `session` | The `starwalk-session` that Horizon gave (section 4) | `expires`, or `sw logout` |
| `allowed` | A `starwalk-allowed` (below) | The person removes it |
| `nodes/<node>` | A `starwalk-swnode` (below), one for each node that `sw` has pinned, in a folder of mode 0700 | The person removes it |

**`sw login`** reads the package with the passphrase that the person types (never in argv, in the environment or in a file), signs in as section 4 says, and keeps nothing until Horizon has answered. Then it writes `sw.conf`, `package.p12` the first time, `identity.pem` and `session`. At the start of every command that needs a session, `sw` removes `session` if `expires` has passed, and signs in again with a touch. `identity.pem` stays until `sw logout`, which removes both. So the passphrase is typed once, and again only after `sw logout` or with a new package. The identity opens a connection and nothing more: a call still needs the token, and a sign in or an approval still needs the touch of the hardware key.

**`starwalk-swconf`**, version 1, at most 1024 bytes:

| Key | Type | Required | Rule |
|---|---|---|---|
| `horizon` | `host` | yes | Horizon's address, as the person uses it. It is a name that the people listener's certificate has (C7 4) |
| `people_port` | `port` | yes | 8443 unless Horizon was set up with another |
| `person` | `name` | yes | The name on the person's certificate |
| `key` | `text` | no | The path of the signing key's file, as `ssh-keygen -f` takes it. ASCII, at most 200 characters. `--key` overrides it |

**`starwalk-swnode`**, version 1, at most 512 bytes:

| Key | Type | Required | Rule |
|---|---|---|---|
| `node` | `name` | yes | Equal to the file name |
| `report_key` | `pubkey` | yes | `ssh-ed25519`. The pinned key (C6 9) |
| `pinned` | `time` | yes | When it was pinned |
| `epoch`, `rseq` | `uint` | no | Where the node's chain stands (C6 9). Step 1.5c writes them |
| `rdigest` | `digest` | no | The digest of the receipt at that place |
| `seq` | `uint` | no | The number of the last report seen |
| `bundle` | `uint` | no | The highest policy version of a bundle that this `sw` sent for the node |

**`starwalk-allowed`**, version 1, at most 65536 bytes and 1024 lines. The file is there once the person has allowed something:

| Key | Type | Required | Rule |
|---|---|---|---|
| `publisher` | `<registry>/<first part>`, repeated, sorted | yes | The publishers that this person allowed before, for the warning in C2 7 |

## 4. Signing in

A browser logs in with a password. `sw` logs in with the admin's hardware key (C1 6.5), so that no password is typed in a terminal.

1. `sw` calls `POST /api/v1/login` on a connection with the person's certificate, with no body. Horizon answers a `starwalk-challenge`: the person's name from the certificate, a random `nonce`, the time, and `cert`, the SHA-256 of the certificate that this connection presented.
2. `sw` signs the challenge's exact bytes with the person's key, namespace `starwalk-request` (C1 6.1). The admin touches the key.
3. `sw` calls `POST /api/v1/login/answer` with two parts: the challenge and the signature.
4. Horizon accepts if the challenge is less than 60 seconds old and unused, `cert` is the digest of this connection's certificate, and the signature verifies (C1 6.4) against a key registered for that person. A hardware key must have the touch flag set. A software key is accepted only if Horizon's `software_keys` is `yes` (C9). It answers a `starwalk-session`: a `token` and `expires`, one hour on.
5. Every later call sends `Authorization: Bearer <token>` on a connection with the **same certificate**. A token used on any other certificate is refused.

**Which refusal is which.** A person who has no key that signing in takes (a hardware key, or a software key where Horizon's switch is on) is refused the challenge as `forbidden`. The answer is refused as `unauthorized` when the challenge is older than 60 seconds, was answered before, was given to another person or on another certificate, or is signed by a key that is not one of the person's, or by a hardware key without a touch. It is `bad_signature` when the signature file is not one, or is for another namespace or other bytes. A challenge is answered once, right or wrong.

A person registers signing keys with `PUT /api/v1/keys` (a `starwalk-keys` document), or on the Keys page of the web UI, where they are signed in with their password. The first key can only come from the web UI, from setup (the `key_1` of the first person, C9 8), or from root with `swh software-keys on` (C9 10.4). Registering a key here does not put it in any node's policy. That is C3 and C4.

The two documents:

**`starwalk-challenge`**

| Key | Type | Rule |
|---|---|---|
| `person` | `name` | The certificate's name |
| `nonce` | `id` | Random, used once |
| `time` | `time` | When it was made |
| `cert` | `digest` | SHA-256 of the DER of the connection's client certificate |

**`starwalk-session`**, version 2

| Key | Type | Rule |
|---|---|---|
| `person` | `name` | |
| `token` | `id` | 128 random bits |
| `expires` | `time` | An hour after it was made. For the session of a link, 15 minutes |
| `about` | 4.1 | Only in the session of a link: the request |

### 4.1 The window, and the link that opens it

A button on a page opens `starwalk:<Horizon's host>/<code>`. The system hands it to the window, a small program that only draws. The window starts `sw`, which does everything below, and shows the pages that `sw` writes (C10 3.4). Where both come from is in C9 4.1.

- `sw` compares the host with `horizon` in its own `sw.conf`. Another host: it says so and connects to nothing.
- The code is an `id`. Horizon makes it for one person and one request. It works once, for 5 minutes, on a connection with that person's certificate.
- `sw` sends it with `POST /api/v1/open` and gets a session of 15 minutes. With it `sw` can read this request, the list of changes that the link is about (section 5), reports and approvals, ask a server for facts, and send one approval or one list. For a link about `deploy <node> <app>` or `change <node> <app>` it can also read the draft of that app (section 5), and of no other. It cannot change a draft, click, read logs, add a server or remove one.

So the page and the window need one touch together, not two. A link from a stranger's page opens at most a window with a request that this person asked for in Horizon.

**In the window** a person drops a compose file, pastes a `docker run` line, types a name, or picks from the server's Docker. All four become the same request. Passwords are typed here and nowhere else. When there is no `identity.pem`, the window asks for the passphrase of the package first, as `sw login` does (3.1).

**`starwalk-open`**, version 1, has one key: `code`, an `id`.

**`about`** says what the window opens with, in one of these forms. The person chooses the rest in the window, from what the server's report says:

| `about` | The request |
|---|---|
| `<action> <node>` | An action of C2 3.1 on that server. `deploy` is a new app |
| `<action> <node> <app>` | The same for this app. `deploy` is a change to it |
| `<action> <node> <dockerid>` | The same for a container in Docker. `deploy` is a move |
| `approve <id>` | An approval that waits for this person's signature |
| `change <node> <app>` | What this person chose for this app on a page (section 5). Without an app of that name on the server it is a new one |

## 5. The calls

Roles are those of C7 section 8.

| Call | Who | In | Out |
|---|---|---|---|
| `POST /api/v1/login` | A person with a registered key | nothing | `starwalk-challenge` |
| `POST /api/v1/login/answer` | the same | parts: the challenge, the signature | `starwalk-session` |
| `PUT /api/v1/keys` | The person, for themselves | `starwalk-keys` | the same document |
| `GET /api/v1/proposals` | Viewer and above | | `starwalk-proposals` |
| `GET /api/v1/proposals/<id>` | Viewer and above | | parts: what `WORK` carries (C5 5), with 0 to 8 signatures: the header, the approval, its files, the list, the signatures so far. `<id>` is the approval's full id |
| `POST /api/v1/proposals` | Operator and Admin | parts: `starwalk-sending`, 1 to 24 approvals, their files in one part, the list, a signature, the draft | `starwalk-proposals` with those proposals |
| `POST /api/v1/proposals/<id>/signature` | Operator and Admin | one signature file | `starwalk-proposals` with that proposal |
| `GET /api/v1/approvals/<digest>` | Viewer and above | | The text, to compare with |
| `POST /api/v1/open` | The person of the code | `starwalk-open` | `starwalk-session` with `about` |
| `GET /api/v1/nodes/<name>/report` | Viewer and above | | parts: the newest report, its signature |
| `GET /api/v1/nodes/<name>/receipts?epoch=E&after=N` | Viewer and above | | parts: receipt, signature, receipt, signature, up to 15 receipts, which is 30 parts |
| `POST /api/v1/nodes/<name>/facts` | Operator and Admin | `starwalk-read` (C5 5) | parts: `starwalk-facts`, its signature |
| `POST /api/v1/nodes/<name>/clicks` | Operator and Admin | `starwalk-ask` | `starwalk-answer` |
| `POST /api/v1/nodes/<name>/logs` | Operator and Admin | `starwalk-read` of the kind `logs` (C5 5) | parts: `starwalk-logs`, its signature, the body |
| `GET /api/v1/nodes/<name>/apps/<app>/changes` | Operator and Admin | | `starwalk-changes`, the caller's own list |
| `GET` and `PUT /api/v1/nodes/<name>/apps/<app>/draft` | Operator and Admin | for `PUT`, a list of one part: the draft | for `GET`, the same |
| `POST /api/v1/nodes/<name>/revoke` | Admin | nothing | nothing, status 200 |
| `POST /api/v1/nodes` | Admin | parts: `starwalk-enrol`, its signature | parts: `starwalk-nodeconf`, the node certificate (PEM), the agent CA root (PEM) |
| `POST /api/v1/bundles` | Admin | parts: a policy, 1 to 3 signatures | nothing, status 200 |

`sw` writes every approval. The web pages write none, because the person's own computer has to know what it signs. A bundle is stored and handed to the node its policy names, like an approval (C5 7). Horizon checks only that the bytes parse as a policy (C3) and that the signatures are well formed.

**The calls, further.**

- `GET /api/v1/proposals` lists the proposals that have not ended and that the node has not decided for good: a receipt other than a refusal for the signatures, the clock or an internal fault, or one that could end differently later (C10 9.2), is for good.
- **Roles.** A Viewer, an Operator and an Admin list and read proposals. An Auditor reads the report and the receipts, and nothing else here (C7 8). An Operator and an Admin send approvals, submit a signature, click, ask for facts, keep drafts and read logs. Only an Admin revokes, enrols and submits a bundle. Any person registers their own keys.
- `POST /api/v1/proposals` stores approvals. Horizon checks that each parses (C2 3), that each file has its digest, that the list names exactly these approvals, that it knows the nodes, and the signature (5.1). The node checks everything again (C2 5).
- `GET /api/v1/proposals/<id>` gives the files and the list too, for a second person who has to agree. They sign the same bytes.
- `GET /api/v1/nodes/<name>/receipts?epoch=E&after=N` answers the receipts of that epoch after `after`, in `rseq` order. When there is none, it is 200 with no body.
- `POST /api/v1/bundles` stores the bundle and queues it for every enrolled, active node that the policy's `applies_to` names. A node enrolled later does not get it until it is sent again. A policy that names no such node is `not_found`. The same bytes sent twice are fine.
- `PUT /api/v1/keys` makes the person's keys exactly the ones in the document: the others are removed and the new ones are added, all or nothing. A key that another person holds is `conflict`. A software key is `forbidden` where Horizon's switch is off.
- `POST /api/v1/proposals/<id>/signature` takes a list of one part, the signature file. The answer is a `starwalk-proposals` with that one proposal and its count. A proposal that is not there or has ended is `not_found`. A good signature of a key that is not the caller's is `forbidden`. A file that is not a signature, or is for another namespace or other bytes, is `bad_signature`. A second signature of one key, or a ninth signature, is `conflict`.
- A call that changes something has a `Content-Length`, which is `0` when there is no body. A call with no body that has one of more than `0`, or has a `Content-Type`, is `bad_format`.

**Clicks.** Horizon makes `id`, `created` and `by` of a click, sends it (C5 7.1), and answers what the node said. A node with no session is `node_offline` at once, and one that does not answer within 2 seconds is `timeout`. A click on a page needs the page's own token against forged requests, as every form there. **Update all** is one fresh click for each app, sent when that server has room. A server that is offline is named, and nothing waits for it.

**Facts.** Horizon puts a fresh `id` in the place of the one that came, and passes the rest of the question on as it came. `sw` checks the signature against the node's pinned key (C6 9), that the answer is for its own question, and that `time` is within 120 seconds of now. Only the kinds `image`, `docker` and `writes` are taken here.

**The draft** is the person's compose file without the values that look like passwords, at most 262144 bytes. Horizon keeps it as text and never reads it. A person can change it in the browser. The window reads it again and shows what is new.

**Logs.** The call is for Operators and Admins, because an app may print a secret into its log (C6 7). What it asks for stands in the document and never in the address, so a word that somebody looks for is in no address either. Horizon puts a fresh `id` in it, sends one `READ` with `logs` to the node and waits up to 15 seconds for the `LOGS` frame (C5 8). It answers the frame's three parts as they came. `sw` checks the signature against the node's pinned key and the digest of the body (C6 7 and 9) before it prints anything. A second call for the same node within 2 seconds is `rate`. A node with no session is `node_offline`, and a node that does not answer in time is `timeout`. A node that has not reported for 100 seconds counts as having no session. A node that Horizon does not know or has revoked, and an app that the node's newest report does not name, are `not_found`.

**Changes from a page.** A person chooses them in the browser, on any device, and allows them later in the window. Horizon keeps one list for each person and app, and shows it to nobody else. A list does nothing by itself, and no server ever gets one.

**How long Horizon keeps an approval.** As long as a server's report names it, as the one in force or beside a copy, and 30 days longer, with its files and its signatures. So `GET /api/v1/approvals/<digest>` and the app's page can always say what an app may do, and who allowed it. Any other request goes 30 days after it has ended.

**Revoking a node.** The call is for Admins. Horizon asks the issuer to revoke the node by name. The issuer puts the serials of the node's current and previous certificates on the denylist with the reason `revoked` (C7 10, C10 8), and Horizon ends the node's session with `BYE` and `denied` (C5 6), and marks the node `revoked`. The name stays taken: enrolling it again needs `--replace` (section 6). Revoking cuts the node off from Horizon only. The node keeps running its apps, and it still refuses anything that was not signed (C2). Root on the Horizon host can do the same with `swh node revoke <name>` (C9 10).

**`starwalk-keys`**

| Key | Type | Rule |
|---|---|---|
| `person` | `name` | The person, who must be the caller |
| `key_1` | `pubkey` | A signing key |
| `key_2`, `key_3`, `key_4` | `pubkey` | More keys, used in order |

**`starwalk-sending`**, version 1, says what follows:

| Key | Type | Rule |
|---|---|---|
| `approvals` | 1 to 24 | How many |
| `files` | `yes` | One part with the files of all approvals, in the order of the approvals. Absent when no approval has a file |
| `list` | `yes` | The list (C2 4.2). There with two approvals or more, and absent with one |
| `signature` | `yes` | Over the list when there is one, else over the one approval |
| `draft` | `yes` | The draft of the app. Only with one approval |
| `changes` | `digest` | The digest of the list of changes that the approval carries out. Only with one approval |

**`starwalk-changes`**, version 1, at most 65536 bytes and 512 lines:

| Key | Type | Required | Rule |
|---|---|---|---|
| `node`, `app` | `name` | yes | |
| `approval` | `digest` | no | The approval that was in force when the person began. Absent for a new app |
| `by` | `name` | yes | The person. `sw` refuses a list of somebody else |
| `time` | `time` | yes | The last change |
| `change` | `<set or drop> <container or -> <key> <value>`, repeated, given, 1 to 256 | yes | `-` is the app as a whole. `<value>` is absent with `drop`, except where the table below says so. Each thing stands there once, because a later choice takes the place of an earlier one |

These keys and no others. Another one is `bad_format`:

| Key | Of | Value |
|---|---|---|
| `updates`, `wait_days` | the app | As in C2 3 |
| `memory_mb`, `cpu_millis` | the app | As in C2 3. `drop` means no limit of its own |
| `setting` | a container | `<setting>=<string>`. `drop` names the setting |
| `access` | a container | One word: `all-rights`, `containers`, `docker`, `graphics`, `home`, `serial`, `server-docker`, `server-network`, `tuner` or `vpn`. `drop` names it too. The window asks for the rest, such as which card |
| `image` | a container of a new app | `text`: what the person typed, such as `nginx` |
| `port` | a container of a new app | `<port>` or `<port>/udp` |
| `data` | a container of a new app | `inside`: the path that keeps its data. The window gives the folder a name |

Everything else is chosen in the window: secrets, commands, users, rights, lent folders, files and versions. A page takes no `setting` that looks like a password (5.4). It says that passwords are typed in the window.

**What the window does with a list.** It takes the approval that the server's signed report names, and puts each change into it. It shows each one beside the value that holds now, an `access` first, as with every change (C2 7). When another approval is in force than the one that the list names, it says so, and who made it. A change whose container is gone is named and left out. What gets signed is the approval that the window shows, and never the list.

A list goes when its approval is sent: `changes` in `starwalk-sending` names the list, and Horizon deletes it if it is still the same. Otherwise it goes 30 days after its last change. A person has at most 100.

The draft stays what it is, the person's compose file. A change from a page does not touch it. When the window reads the file again, it shows the difference, as with any other.

**`starwalk-ask`**, version 1: `verb` (C2 9.2), then `app` or `docker`, or neither with `lock`.

**`starwalk-answer`**, version 1: `id`, the click's own, `status` (`received` or `refused`), and with `refused` its `code` (C2 9.3).

**`starwalk-proposals`**, version 2

| Key | Type | Rule |
|---|---|---|
| `time` | `time` | When the list was made |

Then one `[proposal <short reference>]` for each proposal, in order of `created`:

| Key | Type | Rule |
|---|---|---|
| `id` | `id` | The approval's id. The section name is its first 8 characters |
| `node` | `name` | As in the approval |
| `app` or `docker` | `name` or `dockerid` | As in the approval. Neither with `unlock` |
| `environment` | `name` | As in the approval. Absent with `unlock` |
| `action` | `name` | Any action of C2 3.1 |
| `proposer` | `name` | |
| `created` | `time` | |
| `expires` | `time` | |
| `digest` | `digest` | SHA-256 of the approval's bytes |
| `list` | `digest` | For one that came with others: SHA-256 of their list |
| `signatures` | `uint` | How many signatures Horizon holds for it |

### 5.1 What Horizon checks on a signature

Enough to refuse junk, and no more. The node decides.

- The file is a valid signature file (C1 6.2 and 6.3), with namespace `starwalk-intent` over this proposal's exact bytes, or with namespace `starwalk-list` over those of the list that it came with. One over the list counts for every proposal of the list.
- Its key is a registered key of the caller.
- It is not a second signature from the same key.

A taken Horizon can skip all of this. The node checks everything again (C2 5).

### 5.2 Signing an approval

**In the window, or with `sw app`,** `sw` writes the approval from what the person gave it (5.4) and from the server's facts. It shows it (C2 7), has it signed, and sends it with `POST /api/v1/proposals`. Several can go in one list with one touch.

**`sw approve <short reference>`** is for a second person, or without a window:

1. Log in (section 4), if there is no live session.
2. `GET /api/v1/proposals/<id>`. Check the approval, its files and the list with the strict parser of C1. Refuse to go on if one of them is not canonical. If it came with others in a list, fetch those too, because the list is what gets signed.
3. Compute the request digest from the bytes that get signed, and print what C2 7 says, in full.
4. Sign those bytes with OpenSSH: `ssh-keygen -Y sign -f <key> -n starwalk-intent <file>`, and for a list `-n starwalk-list`. The admin touches the key.
5. `POST /api/v1/proposals/<id>/signature` with the signature file.

**A PIN or a passphrase, in the window.** `ssh-keygen` has no terminal there. When it needs a PIN of the key, or the passphrase of a key file, it asks a helper program, which is a normal part of OpenSSH.

- `sw` starts `ssh-keygen` with `SSH_ASKPASS` as its own path and `SSH_ASKPASS_REQUIRE` as `force`. `ssh-keygen` then starts `sw` with its question as the only argument. `sw` knows by `SW_ASK`, the path of a socket, that it was started for this.
- That `sw` hands the question over the socket to the first one, which shows it in the window as text. The answer comes back the same way, and goes to `ssh-keygen` on its standard output.
- The socket is in a new folder of mode 0700, takes a caller of the same user only, and is gone when the signing has ended. A question has at most 1024 bytes, an answer at most 512. After 120 seconds without an answer the signing ends.
- An answer stands in no argument, no environment, no file and no log, and is wiped after use. The window never answers for the person.

### 5.3 The commands of `sw`

| Command | Does |
|---|---|
| `sw login [--horizon <host>[:<port>]] [--package <file>] [--key <file>]` | Signs in (3.1 and 4). The first time it needs `--horizon` and `--package`, and keeps them in `sw.conf` and `package.p12`. After that it needs nothing. It asks for the passphrase only when there is no `identity.pem` |
| `sw logout` | Removes `identity.pem` and `session` |
| `sw proposals` | Lists the proposals: the short reference, the action, the app, the node and environment, the signatures held and the time left |
| `sw open <link>` | Opens the window with a link that was copied by hand. Where there is no window, it says so and names the command for the terminal |
| `sw window` | What the window starts (C10 3.4). It is not for people |
| `sw approve <short reference> [--key <file>]` | The steps of 5.2, for a second person or without a window. The sentences of C2 7 come first, then the full text. It signs in first if there is no live session |
| `sw app add <node> <a name, a file or a docker run line>` | The window's work in the terminal, with the same sentences |
| `sw app edit`, `sw app remove`, `sw app restore <node>/<app>` | |
| `sw app move <node> <container>...` | From Docker. `sw app move-back <node>/<app>` goes back |
| `sw app export <node>/<app>` | A plain compose file of what runs. Kept values are named and empty |
| `sw start`, `stop`, `restart`, `update`, `undo`, `backup <node>/<app>` | A click. With `--sign` the signed action instead |
| `sw lock <node>`, `sw unlock <node>` | |
| the same with `--ssh <user@host>` | Without Horizon, over the person's own SSH, for `start`, `stop`, `restart`, `lock`, `unlock` and `export`. On the server it is root's command (C10 4.6) |
| `sw node add <user@host> --name <node> [--release <folder>] [--host-key-fp <fingerprint>] [--replace] [--key <file>] [--owner-key <file>]` | Adds a server (section 6). `--release` is needed when the server has no StarWalk software yet |
| `sw node update <user@host> --name <node> [--release <folder>] [--host-key-fp <fingerprint>]` | Puts newer software on a server and keeps its keys (section 6). Added in revision 32 |
| `sw node pin <node>` | Pins a node that another Admin added. It shows the fingerprint of the report key that Horizon holds, and the command that prints it on the node, and pins only when you say that they match (C6 9) |
| `sw node revoke <node>` | Cuts a node off (section 5), after you type its name |
| `sw receipts <node> [--all]` | Checks the server's report and receipts against the key you pinned (C6 9), and prints the receipts it has not shown before. With `--all`, every receipt of the journal. It ends with `ok`, or with one or more of `gap`, `restart`, `stale`, `behind` and `forged`. Only `ok` exits 0. On `restart` it asks you to type the server's name to accept the new journal |
| `sw logs <node> <app> [--container <name>] [--lines <N>] [--since <age>] [--before <age>] [--find <text>] [--failed]` | Fetches the newest lines of an app's log, of all its containers without `--container`, or with `--failed` those of the try that failed, and prints them only after they check out against the pinned key. A byte that is neither printable ASCII nor a line end is written as `?`. `N` is 1 to 1000, 200 by default. `<age>` is such as `15m`, `2h` or `30d`. Without `--since` it goes back to the oldest line. A server with 0.1.0 goes back 7 days at most. Each line has its time in UTC and the name of its container. If the server signed them more than 10 minutes ago or ahead, it says `stale` and exits 1 |
| `sw bundle submit <policy> <signature>...` | Checks that the policy reads (C3) and that each of 1 to 3 signatures is over it, then sends them. Admins only. The owner signs beforehand with `ssh-keygen -Y sign -n starwalk-policy` |
| `sw node ca <node>` | Pins a CA on a server, over the person's own SSH, after comparing what the CA prints. Replaces every pinned root (C12 9). Added in revision 31, built after release 0.2.0 |
| `sw version` | Prints the version |

`sw` also signs what an admin asks of a CA, and sends it through Horizon (C12 3.1). An app and its certificate need one touch. The calls for it are written into section 5 before that part is built.

The exit status is 0 when it did what was asked, 1 when Horizon or something else refused or failed, 2 when `sw` stopped before it asked for anything (no `ssh-keygen` that can use a security key, a file that is wrong), 3 when the person ended it (Ctrl-C, or no touch), and 64 for a command it does not know.

`receipts` and `logs` need the server pinned. Without a pin they say to run `sw node pin`, and exit 2.

A report that the pinned key did not sign is `forged`. If an Admin added the server again, `sw node pin` shows the new key to compare on the server itself.

### 5.4 The part that reads a file

`sw` starts itself once more as a child that has no keys, no network and no files. `sw` hands it the text, and the files beside it that the person picked. The child reads the YAML or the command line, runs nothing, follows no path, and answers with the lines of an approval, and one of four words for each line of the person's file:

| Word | Meaning |
|---|---|
| used | It is in the approval |
| not needed | StarWalk does this another way, such as `restart` |
| needs your yes | It gives power: a folder, a device, an access |
| not possible | And why. It goes to `left_out` |

`sw` reads the answer with the strict reader, like anything from outside. A broken child can propose a wrong approval. It cannot sign one, and the person sees what it says.

A value that looks like a password by its name or its form is held back until `sealed` comes (C2 3.2).

## 6. Enrolling a node

`sw node add <user@host> --name <node>` is an Admin's act, done from their own machine over their own SSH. Horizon never connects to the node.

1. **SSH.** `sw` connects with the system's `ssh`, shows the host key fingerprint, and goes on only when the admin confirms it, or when `--host-key-fp` matches (as core's `ca node add`).
2. **Install.** If the node has no StarWalk software, or software that is older than `sw` or does not say its version, `sw` sends it the release files it has already verified on the admin's machine (C9), and runs the node installer as root. Until step 1.6 publishes releases, the files come from the folder given with `--release`, which holds the release file, `node-install.sh` and `SHA256SUMS`. `sw` checks each against `SHA256SUMS` (C9 4) and says that the signature is not checked. Step 1.6 adds the download and the Sigstore check. Software on the node that is newer than `sw` is not replaced: `sw` stops and changes nothing.
3. **Begin.** `sw` runs `starwalk-node-priv enrol-begin <node>` as root, with `--replace` when the node is already enrolled. The helper makes the node's report key, which stays in its own root only folder, and the node's new TLS key, which it writes into the agent's own folder (C9 9). It prints two parts on standard output, one after the other: a `starwalk-enrol` document and then its signature file, made with the new TLS key, namespace `starwalk-csr` (the proof of holding it).
4. **Ask.** `sw` sends them with `POST /api/v1/nodes`. Horizon checks the proof against the key in the document (the same exception as C5 9), asks the issuer for a node certificate, records the node, its report key and the Admin who enrolled it, and answers three parts: a `starwalk-nodeconf`, the certificate and the agent CA root.
5. **Finish.** `sw` makes the first policy (C3 8) and the owner file (C4 3), only where the server has none, from the admin's hardware key, the one named with `--key` or else the one registered for them. When Docker runs on the server, `sw` asks first: "Docker runs here with 14 containers. Show them in StarWalk?" The node installer has counted them. By default that key is the owner key as well. An admin who keeps a separate owner key names it with `--owner-key`. A server that has a policy keeps it: `sw` reads it, checks that it is well formed and for this node, and sends it back as it is. When that policy is of version 1, `sw` asks once whether to allow the daily clicks there (C3 3.5), and sends the new form after a yes. A server that has an owner file keeps it: `sw` sends none, unless `--owner-key` is given. A policy that fails the check stops `sw` before it installs or changes anything on the server. It writes to the standard input of `starwalk-node-priv enrol-finish`, as root, one `enrol-finish` request frame (C10 4.2): the call, the `starwalk-nodeconf`, the certificate, the root, the owner file if it sends one, and the policy. With no hardware key it sends no owner file, and a first policy has no signer (C3 8). The helper checks them under C3 and C4, installs them, and starts or restarts the agent. It accepts these verbs from root only.
6. **Wait and pin.** `sw` waits until the node's first report arrives, and pins the report key from the `starwalk-enrol` document (C6 9).

**How `sw` does it.**

- **SSH.** `sw` uses the `ssh` on the person's path, with their own SSH settings. It reads the server's host key before it logs in, shows its fingerprint, and goes on only when the person confirms it, or when `--host-key-fp` matches. For the rest of the command it accepts that key and no other.
- **Root.** Logged in as root, `sw` runs what it needs directly. With a `sudo` that asks no password, it uses `sudo -n`. With a `sudo` that asks, it opens a terminal on the server, where `sudo` asks the person, twice. `sw` never sees the password.
- **Files.** Before root uses a file that `sw` sent, it copies the file into a new folder that only root can write, and checks its SHA-256 against the digest that `sw` computed on the person's machine.
- **Horizon's own machine.** `sw` refuses a server that holds `/etc/starwalk/horizon.conf`. One machine for both is chosen at setup (C9), and not here.

**Enrolling a node again.** A name that is already enrolled is refused as `conflict`. An Admin who must enrol the same node again, because its certificate ended or its keys were lost, adds `--replace` to `sw node add`, which sends the call as `POST /api/v1/nodes?replace=1`. Horizon keeps the node's records and replaces its certificate and report key. If the report key is new, every `sw` that had pinned the old one says so (C6 9). The node keeps its app records, and its journal starts a new epoch (C10 4.2).

**Updating a server.** `sw node update` takes the steps 1 and 2 above and then waits for a report. It makes no key, enrols nothing and changes nothing in Horizon. Added in revision 32.

- The server has to be enrolled, and this `sw` has to have pinned its report key. Else it says what to do first, and changes nothing.
- The report that it waits for is signed by the pinned key and names the new version. A report by another key is `forged`, and `sw` says so in red.
- Newer software on the server is refused. The same version is `nothing_to_do`.
- Where the server still has the rules of version 1, it asks once about the daily clicks, as `--replace` does.
- `--replace` stays for a server whose keys were lost, or may be known to somebody else. It always makes new ones.

**`starwalk-enrol`**, signed by the new TLS key:

| Key | Type | Rule |
|---|---|---|
| `node` | `name` | |
| `public_key` | `pubkey` | The new TLS key, `ssh-ed25519` |
| `report_key` | `pubkey` | The report key, `ssh-ed25519` |
| `time` | `time` | Within 300 seconds of Horizon's clock |

**`starwalk-nodeconf`**, kept on the node at `/etc/starwalk-node/node.conf`:

| Key | Type | Rule |
|---|---|---|
| `node` | `name` | |
| `horizon` | `host` | Where the agent connects |
| `agent_port` | `port` | |

## 7. Errors

| Status | `code` | When |
|---|---|---|
| 400 | `bad_format`, `bad_version`, `bad_signature` | The body is not valid |
| 401 | `unauthorized` | No token, a token that has expired, or one on another certificate |
| 403 | `forbidden` | The role does not allow it, or the key is not the caller's |
| 404 | `not_found` | Also for the code of a link that is unknown, used, too old or another person's |
| 409 | `conflict` | A signature already given, or a node name already taken without `replace` |
| 413 | `too_large` | |
| 429 | `rate` | With `retry` seconds |
| 503 | `busy`, `node_offline` | `node_offline`: the node has no session |
| 504 | `timeout` | A node did not answer a read in time |
| 500 | `internal` | |

The body is a `starwalk-error`: `code` and, for `rate`, `retry`. Never any text from the caller. What a node says to a click is not an error of this kind: it is in `starwalk-answer`.

A reader takes any `code` in a `starwalk-error`. Each contract lists the codes that its answers carry. A code that the reader does not know is shown as it is and changes nothing.

**`starwalk-error`**

| Key | Type | Rule |
|---|---|---|
| `code` | `code` | From the table |
| `retry` | `uint` | Only with `rate`. Seconds |

Limits: 120 calls a minute for one person, and 10 login attempts a minute for one certificate. An attempt is an answer to a challenge.

## 8. Worked example

Files are in `examples/api/`. What `sw` sends for the two approvals of `examples/list`, one of them with a file, begins with `sending`. What Horizon then gives for one of them begins with `held`. The login challenge for `admin-ops`, whose certificate is `examples/access/person.pem`:

```
format = starwalk-challenge
version = 1
person = admin-ops
nonce = 5h1c8e3z7p0w2d4r6t9y1a3b5c
time = 1797603800
cert = sha256:b6ace09573ede39a1d4d63c6a0967539b79a36258fc97682a921d4f455af9d89
```

`cert` is the SHA-256 of that certificate's DER. The admin's answer, made with a software stand-in for a security key (touch flag set, counter 21), is in `challenge.sig`. OpenSSH checks it, from `examples/api/`:

```
ssh-keygen -Y verify -f allowed_signers_request -I admin-ops -n starwalk-request -s challenge.sig < challenge
```

It prints `Good "starwalk-request" signature for admin-ops`. With `-n starwalk-intent` it fails, so a login answer cannot be used as an approval.

The session, the start of what `sw` sends, the list of proposals, and an error:

```
format = starwalk-session
version = 2
person = admin-ops
token = 2m9x4k7c1v8b3n6q0r5s9t2w4y
expires = 1797607400
```

```
format = starwalk-sending
version = 1
approvals = 2
files = yes
list = yes
signature = yes
```

```
format = starwalk-proposals
version = 2
time = 1798106520

[proposal 3m8v1x7c]
id = 3m8v1x7c5n2b9k4j6h0g8f3d2s
node = app-1
app = web
environment = production
action = deploy
proposer = admin-lead
created = 1798106400
expires = 1798110000
digest = sha256:f85c8ca1264623a1014e62a9a53d0fc16d2d93bb13bbf9cd797875cfabc005aa
list = sha256:1dab6b015999a55428d40eaf6a56260202ef49e78f8ad483bdc450462f909e96
signatures = 1

[proposal 5q2w8r4t]
id = 5q2w8r4t6y1p9a3s7d0f5g2h4j
node = app-1
app = photos
environment = production
action = deploy
proposer = admin-lead
created = 1798106460
expires = 1798110060
digest = sha256:208f5f1a44efd85c97c93f0f152c7b4883766c9b73183adfa9edcb9087bd9d80
list = sha256:1dab6b015999a55428d40eaf6a56260202ef49e78f8ad483bdc450462f909e96
signatures = 1

[proposal 7d4g7j0m]
id = 7d4g7j0m3q6t9w2z5b8e1h4n8k
node = app-2
action = unlock
proposer = admin-dev
created = 1798106490
expires = 1798110090
digest = sha256:2ff37b534631f53c5ed01216b1527f2af8bb817e1d70ea919a2862b3504d097d
signatures = 0
```

```
format = starwalk-work
version = 2
kind = intent
id = 5q2w8r4t6y1p9a3s7d0f5g2h4j
digest = sha256:208f5f1a44efd85c97c93f0f152c7b4883766c9b73183adfa9edcb9087bd9d80
files = 10
list = sha256:1dab6b015999a55428d40eaf6a56260202ef49e78f8ad483bdc450462f909e96
signatures = 0
list_signatures = 1
```

```
format = starwalk-error
version = 1
code = rate
retry = 60
```

The enrolment request for a node `app-3`, with its proof in `enrol.sig` made by the new TLS key, and the node's configuration Horizon returns:

```
format = starwalk-enrol
version = 1
node = app-3
public_key = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINgl9EwGmrjQGnyKnFuh06N3zHT+Qvh2gKqsQ3NgDBop
report_key = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDOFT9Ks4K7usotkNBPjK4AKwUM6wqGaqhNSnCM/rwZ2
time = 1797604000
```

```
format = starwalk-nodeconf
version = 1
node = app-3
horizon = 10.0.0.5
agent_port = 9443
```

The proof is checked against the key in the document, from `examples/api/`:

```
ssh-keygen -Y verify -f allowed_signers_enrol -I app-3 -n starwalk-csr -s enrol.sig < enrol
```

The code of a link (4.1), in `open`, and the session that it gives, in `session-link`:

```
format = starwalk-open
version = 1
code = 4c7n0w3z6r9t2y5b8d1f4h7k0m
```

```
format = starwalk-session
version = 2
person = admin-ops
token = 6t9y2b5d8f1h4k7n0q3s6v9x2z
expires = 1797604700
about = deploy app-1 photos
```

What a person chose for `photos` on a page, in `changes`:

```
format = starwalk-changes
version = 1
node = app-1
app = photos
approval = sha256:208f5f1a44efd85c97c93f0f152c7b4883766c9b73183adfa9edcb9087bd9d80
by = admin-lead
time = 1798107000
change = set - updates self
change = set - memory_mb 2048
change = set server setting LOG_LEVEL=only errors
change = drop server setting TZ
change = set server access home
```

And the registration of a signing key:

```
format = starwalk-keys
version = 1
person = admin-ops
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=
```

And what `sw` keeps about Horizon and the person (3.1), in `examples/api/sw.conf`:

```
format = starwalk-swconf
version = 1
horizon = 10.0.0.5
people_port = 8443
person = admin-ops
key = /Users/admin-ops/.ssh/id_ed25519_sk
```

## 9. Open points

1. **`sw` logs in with a hardware key and no password.** The alternative is the web password and a token kept on disk, which puts a typed password and a stored secret in the terminal. My view: the key.
2. **The first key is registered in the web UI or in setup.** A key cannot register itself, because it is the thing Horizon would be trusting.
3. **`sw` signs with OpenSSH.** It needs OpenSSH 8.2 or later on the admin's machine for security keys. Windows has OpenSSH from its own optional feature. **On a Mac the key should be the fingerprint reader,** so that nobody has to buy one. That is not tried yet, and it comes first when building starts. **Apple's own `ssh-keygen` has no security key support** (found at the first run of spike S4: "No FIDO SecurityKeyProvider specified"), so the admin needs OpenSSH from Homebrew. `sw` looks for it by its path (`/opt/homebrew/opt/openssh/bin/ssh-keygen`, then `/usr/local/opt/openssh/bin/ssh-keygen`), and then for `ssh-keygen` on the path. It refuses Apple's `/usr/bin/ssh-keygen` on a Mac before it asks for a touch, and prints the command that installs the right one (`brew install openssh`). The other way is for `sw` to speak the FIDO protocol itself, which would add a USB layer to the one program that must hold nothing. The founder has not decided yet. My view: OpenSSH.
4. **Approvals are written on the person's computer only.** Settled by revision 23. From a phone a person can click, and cannot add an app.
5. **Roles gate storing a signature, and not signing.** A Viewer can hold a key in a node's policy. Horizon will not take their signature, and the node would accept it if someone else delivered it. That is the node's rule, and an admin who wants a Viewer who cannot sign leaves their key out of every policy.
6. **How `sw` keeps the person's certificate and key.** Decided in 3.1 (revision 12): unlocked for the hour of the session, asked 21 Dec 2026. Revision 23 keeps them until `sw logout`, because the passphrase for almost each approval would be too much.

## 10. Tests and fuzz targets

- `http_parse`: arbitrary bytes into the API's request reader. Fuzz.
- `parts_parse`: arbitrary bytes into the part list reader. Fuzz.
- `api_docs`: arbitrary bytes into the parser of each document of this contract. Fuzz.
- `login`: a challenge older than 60 seconds, used twice, answered with another person's key, answered on another certificate, answered with the wrong namespace, a hardware key without the touch flag, a software key when `software_keys` is `no`.
- `token`: used on another certificate, after it expires, after the person is revoked.
- `roles`: every call for every role, allowed and refused.
- `signature_submit`: a key that is not the caller's, a wrong namespace, a signature over other bytes, a second signature from the same key.
- `enrol`: a proof by another key, a stale time, a name already taken, a caller that is not an Admin, a name enrolled again with and without `replace`.
- `enrol_verbs`: the helper's `enrol-begin` and `enrol-finish` refuse a caller that is not root, and refuse files that break C3 or C4.
- `logs_call`: the roles that may and may not, a node with no session, a node that does not answer, a second call within 2 seconds, a body that does not match its digest, a signature from another key.
- `node_revoke`: the denylist gets the serial, the session ends, the name stays taken, and the node can be enrolled again with `--replace` only.
- `ssh_keygen_found`: the order of the places `sw` looks, Apple's tool refused on a Mac, and the install message.
- `api_examples`: the files in `examples/api/` parse, and the two signatures verify with OpenSSH and with our verifier.

With revision 23. Each name is a test that must exist before the part it names is done: `link_to_another_horizon`, `code_works_once_for_one_person`, `session_of_a_link_cannot_click`, `window_says_what_the_bytes_say`, `reader_has_no_network_and_no_keys`, `real_files_read_or_say_why` over 496 published files. Fuzz targets: `compose_file`, `run_line`, `link`.

With revision 24, in the same way: `changes_take_the_closed_list_only`, `changes_stand_beside_what_holds_now`, also after somebody else has changed the app, `changes_belong_to_one_person`, `page_takes_no_password`, `approval_in_force_is_kept`. Fuzz target: `changes`.

With revision 36, in the same way: `pin_is_in_no_list_of_processes`, `link_reads_only_its_own_draft`.

## 11. What an attacker gets

| If this happens | They get |
|---|---|
| A call with no certificate | A failed handshake |
| A stolen token | Nothing without the person's certificate: it is refused on any other |
| A stolen certificate without the person's key | Nothing on the API: login needs a signature from a registered key |
| A copy of `identity.pem` | A connection to Horizon, until the certificate ends or is revoked. No login: that needs the password or a touch |
| A link on a stranger's page | At most a window that says that the code is not valid. No signature and no session |
| The session of a link | 15 minutes to read, to ask for facts and to send one approval or one list. No click, no log and no server added |
| Another program of the same person that asks for the PIN | What it can do today: show a window that looks like ours. The socket of `sw` answers `ssh-keygen` and never shows a PIN again |
| A taken Horizon that changes a list of changes, or makes one up | A window that shows these changes, each beside the value that holds now, and an access first. Who reads it sees it, and who does not read it signs it. That is so with any request |
| Somebody types a password into a variable on a page | Horizon refuses it when its name or its form gives it away. When neither does, Horizon has it in plain text, as every variable |
| A taken Horizon that changes the approval that it keeps | A page that is wrong. What an app may do is decided on the server, which has its own copy |
| A bad compose file, or a `docker run` line from somewhere | A child without keys and network that reads it, and a window that says what it would allow. If the person allows it, it runs with that (C2 12) |
| A replayed login answer | A refusal: a challenge is used once, lasts 60 seconds, and names the certificate of its connection |
| A login answer used as an approval, or the reverse | A refusal: the namespaces differ |
| A taken Horizon that shows `sw` a different approval from the one it will relay | Nothing: `sw` checks the bytes it signs, shows all of them and computes the digest itself |
| A taken Horizon that drops or delays signatures | An approval that never reaches the node, and a missing receipt |
| A Viewer who submits a signature | A refusal as `forbidden` |
| A caller who enrols a node without being an Admin | A refusal as `forbidden` |
| An Admin account that enrols an existing node again with new keys | A node Horizon now holds under new keys. Every `sw` that pinned the old report key reports the change, so the swap is seen (C6 9) |
| Another machine that answers at a server's address | Nothing: the person sees its host key fingerprint before `sw` logs in |
| A process that runs as the person's user on the server, without their `sudo` password | It cannot change what root installs: root checks every file against digests from the person's machine. A taken account that `sudo` is used from can already take the password, which this does not change |
| A damaged or changed release folder | A refusal when a file does not match `SHA256SUMS`. A changed `SHA256SUMS` is not caught before step 1.6 checks its signature |
| A taken Horizon at enrolment | No way to add a signer to the node: `sw` writes the first policy and the owner file, or sends the server's own policy back, over the admin's SSH |
| Someone adds a hardened server again with `sw` | Its policy stays as root left it. Only root on the server changes it |
| A hostile `starwalk-enrol` | A refusal unless the proof verifies. No certificate is built from anything but the key and the name |
| A flood of calls | `rate`, after a handshake only a valid certificate can finish |
| A taken Horizon answering `sw logs` with an old answer | `sw` prints the time the server signed it, and says `stale` past 10 minutes. Inside that the lines are the server's own, but maybe not the newest |
| A taken Horizon that holds a bundle back from a server | `sw receipts` says `behind` on the computer that sent it. Another Admin's `sw` does not know the bundle and cannot tell |
| A taken server that signs log lines holding terminal control codes | Nothing on the admin's terminal: `sw` writes them as `?` |
| A bundle that no owner key signed | Refused by the server, with a receipt (C4 5). Horizon and `sw` check only its form |
| A taken web process | The stored signatures, approvals and drafts, with the settings and files in them, the power to enrol nodes and add people, and the clicks (C2 12). It cannot sign anything a node accepts |
