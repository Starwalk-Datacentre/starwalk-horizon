# C8 Proposal API

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch C approved by Rohan, 18 Dec 2026: asked "Approve batch C?", he answered "Approve it". A change starts as a dated revision in `conventions.md` section 11. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 6 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". Revision 12 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 12 to the frozen contracts?", he answered "Apply it (Recommended)". Revision 14 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 14 with those answers?", he answered "Apply it (Recommended)". Revision 15 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "How should I fix it (contract revision 15, part A)?", he answered "Agent drops it (Recommended)", and asked "Should sw keep the server's policy (contract revision 15, part B)?", he answered "Keep it (Recommended)". Revision 21 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve contracts revision 21, points A to E?", he answered "Approve it". See `conventions.md` section 11. Revision 16 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 16 to C8?", he answered "Apply it (Recommended)".

Uses `conventions.md` (C1), `intent.md` (C2), `agent-protocol.md` (C5), `reports-and-receipts.md` (C6) and `access.md` (C7).

## 1. Purpose

How `sw`, on an admin's machine, talks to Horizon. `sw` fetches a proposed intent and shows it, signs it with the admin's key, and sends the signature back. It also fetches a node's receipts to check them, and enrols a node.

Approving happens in the terminal, never in a browser (Rohan's decision). So this API is where an approval travels. It adds no authority: Horizon only stores and relays what people sign.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| `sw` | Calls the API. Signs by running OpenSSH's `ssh-keygen -Y sign`, or an ssh-agent, so it never holds a private signing key |
| The web process | Serves the API on the people listener, beside the web pages. It checks the certificate, the token and the role, and it stores what it is given |
| The issuer | Issues a node's certificate when an Admin enrols one (C7) |

## 3. Transport and encoding

- The same listener as the web pages, port 8443 by default, with the person's access certificate (C7). Paths start with `/api/v1/`. `sw` needs that certificate and its key, which it takes from the access package the person downloaded (C7 5). Where `sw` keeps them is decided with `sw` itself, in phase 2.
- HTTP/1.1 over TLS 1.3. `Content-Length` is required. No chunked bodies, no compression, no redirects, no cookies.
- A request is at most 1 MiB and a response at most 4 MiB. A header line is at most 8 KiB.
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
| `identity.pem` | The person's certificate, the access CA root and the key, unlocked: three PEM blocks, `CERTIFICATE`, `CERTIFICATE`, `PRIVATE KEY`, in that order, at most 8 KiB | The session ends |
| `session` | The `starwalk-session` that Horizon gave (section 4) | `expires`, or `sw logout` |
| `nodes/<node>` | A `starwalk-swnode` (below), one for each node that `sw` has pinned, in a folder of mode 0700 | The person removes it |

**`sw login`** reads the package with the passphrase that the person types (never in argv, in the environment or in a file), signs in as section 4 says, and keeps nothing until Horizon has answered. Then it writes `sw.conf`, `package.p12` the first time, `identity.pem` and `session`. At the start of every command that needs a session, `sw` removes `identity.pem` and `session` if `expires` has passed. `sw logout` removes both. The identity opens a connection and nothing more: a call still needs the token, and a sign in or an approval still needs the touch of the security key.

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

## 4. Signing in

A browser logs in with a password. `sw` logs in with the admin's security key, so that no password is typed in a terminal.

1. `sw` calls `POST /api/v1/login` on a connection with the person's certificate, with no body. Horizon answers a `starwalk-challenge`: the person's name from the certificate, a random `nonce`, the time, and `cert`, the SHA-256 of the certificate that this connection presented.
2. `sw` signs the challenge's exact bytes with the person's key, namespace `starwalk-request` (C1 6.1). The admin touches the key.
3. `sw` calls `POST /api/v1/login/answer` with two parts: the challenge and the signature.
4. Horizon accepts if the challenge is less than 60 seconds old and unused, `cert` is the digest of this connection's certificate, and the signature verifies (C1 6.4) against a key registered for that person. A hardware key must have the touch flag set. A software key is accepted only if Horizon's `software_keys` is `yes` (C9). It answers a `starwalk-session`: a `token` and `expires`, one hour on.
5. Every later call sends `Authorization: Bearer <token>` on a connection with the **same certificate**. A token used on any other certificate is refused.

**Which refusal is which.** A person who has no key that signing in takes (a security key, or a software key where Horizon's switch is on) is refused the challenge as `forbidden`. The answer is refused as `unauthorized` when the challenge is older than 60 seconds, was answered before, was given to another person or on another certificate, or is signed by a key that is not one of the person's, or by a security key without a touch. It is `bad_signature` when the signature file is not one, or is for another namespace or other bytes. A challenge is answered once, right or wrong.

A person registers signing keys with `PUT /api/v1/keys` (a `starwalk-keys` document), or on the Keys page of the web UI, where they are signed in with their password. The first key can only come from the web UI, from setup (the `key_1` of the first person, C9 8), or from root with `swh software-keys on` (C9 10.4). Registering a key here does not put it in any node's policy. That is C3 and C4.

The two documents:

**`starwalk-challenge`**

| Key | Type | Rule |
|---|---|---|
| `person` | `name` | The certificate's name |
| `nonce` | `id` | Random, used once |
| `time` | `time` | When it was made |
| `cert` | `digest` | SHA-256 of the DER of the connection's client certificate |

**`starwalk-session`**

| Key | Type | Rule |
|---|---|---|
| `person` | `name` | |
| `token` | `id` | 128 random bits |
| `expires` | `time` | An hour after it was made |

## 5. The calls

Roles are those of C7 section 8.

| Call | Who | In | Out |
|---|---|---|---|
| `POST /api/v1/login` | A person with a registered key | nothing | `starwalk-challenge` |
| `POST /api/v1/login/answer` | the same | parts: the challenge, the signature | `starwalk-session` |
| `PUT /api/v1/keys` | The person, for themselves | `starwalk-keys` | the same document |
| `GET /api/v1/proposals` | Viewer and above | | `starwalk-proposals` |
| `GET /api/v1/proposals/<id>` | Viewer and above | | parts: the intent, then the signatures so far. `<id>` is the intent's full id |
| `POST /api/v1/proposals/<id>/signature` | Operator and Admin | one signature file | `starwalk-proposals` with that proposal |
| `GET /api/v1/nodes/<name>/report` | Viewer and above | | parts: the newest report, its signature |
| `GET /api/v1/nodes/<name>/receipts?epoch=E&after=N` | Viewer and above | | parts: receipt, signature, receipt, signature, up to 15 receipts, which is 30 parts |
| `GET /api/v1/nodes/<name>/apps/<app>/logs?lines=N&since=T` | Operator and Admin | | parts: `starwalk-logs`, its signature, the body |
| `POST /api/v1/nodes/<name>/revoke` | Admin | nothing | nothing, status 200 |
| `POST /api/v1/nodes` | Admin | parts: `starwalk-enrol`, its signature | parts: `starwalk-nodeconf`, the node certificate (PEM), the agent CA root (PEM) |
| `POST /api/v1/bundles` | Admin | parts: a policy, 1 to 3 signatures | nothing, status 200 |

Proposals are made in the web UI, by Operators and Admins. `sw` does not create them in version 1. A bundle is stored and handed to the node its policy names, like an intent (C5 7). Horizon checks only that the bytes parse as a policy (C3) and that the signatures are well formed.

**The calls, further.**

- `GET /api/v1/proposals` lists the proposals that have not ended and that the node has not decided for good: a receipt other than a refusal for the signatures, the clock or an internal fault (C10 9.2) is for good.
- **Roles.** A Viewer, an Operator and an Admin list and read proposals. An Auditor reads the report and the receipts, and nothing else here (C7 8). An Operator and an Admin submit a signature and read logs. Only an Admin revokes, enrols and submits a bundle. Any person registers their own keys.
- `GET /api/v1/nodes/<name>/receipts?epoch=E&after=N` answers the receipts of that epoch after `after`, in `rseq` order. When there is none, it is 200 with no body.
- `POST /api/v1/bundles` stores the bundle and queues it for every enrolled, active node that the policy's `applies_to` names. A node enrolled later does not get it until it is sent again. A policy that names no such node is `not_found`. The same bytes sent twice are fine.
- `PUT /api/v1/keys` makes the person's keys exactly the ones in the document: the others are removed and the new ones are added, all or nothing. A key that another person holds is `conflict`. A software key is `forbidden` where Horizon's switch is off.
- `POST /api/v1/proposals/<id>/signature` takes a list of one part, the signature file. The answer is a `starwalk-proposals` with that one proposal and its count. A proposal that is not there or has ended is `not_found`. A good signature of a key that is not the caller's is `forbidden`. A file that is not a signature, or is for another namespace or other bytes, is `bad_signature`. A second signature of one key, or a ninth signature, is `conflict`.
- A call that changes something has a `Content-Length`, which is `0` when there is no body. A call with no body that has one of more than `0`, or has a `Content-Type`, is `bad_format`.

**Logs.** The call is for Operators and Admins, because an app may print a secret into its log (C6 7). `lines` is 1 to 1000 and defaults to 200. `since` is as in C5 8. Horizon sends one `READ` with `logs` to the node and waits up to 15 seconds for the `LOGS` frame (C5 8). It answers the frame's three parts as they came. `sw` checks the signature against the node's pinned key and the digest of the body (C6 7 and 9) before it prints anything. A second call for the same node within 2 seconds is `rate`. A node with no session is `node_offline`, and a node that does not answer in time is `timeout`. A node that has not reported for 100 seconds counts as having no session. A node that Horizon does not know or has revoked, and an app that the node's newest report does not name, are `not_found`.

**Revoking a node.** The call is for Admins. Horizon asks the issuer to revoke the node by name. The issuer puts the serials of the node's current and previous certificates on the denylist with the reason `revoked` (C7 10, C10 8), and Horizon ends the node's session with `BYE` and `denied` (C5 6), and marks the node `revoked`. The name stays taken: enrolling it again needs `--replace` (section 6). Revoking cuts the node off from Horizon only. The node keeps running its apps, and it still refuses anything that was not signed (C2). Root on the Horizon host can do the same with `swh node revoke <name>` (C9 10).

**`starwalk-keys`**

| Key | Type | Rule |
|---|---|---|
| `person` | `name` | The person, who must be the caller |
| `key_1` | `pubkey` | A signing key |
| `key_2`, `key_3`, `key_4` | `pubkey` | More keys, used in order |

**`starwalk-proposals`**

| Key | Type | Rule |
|---|---|---|
| `time` | `time` | When the list was made |

Then one `[proposal <short reference>]` for each proposal, in order of `created`:

| Key | Type | Rule |
|---|---|---|
| `id` | `id` | The intent's id. The section name is its first 8 characters |
| `node` | `name` | As in the intent |
| `app` | `name` | As in the intent |
| `environment` | `name` | As in the intent |
| `action` | `name` | `deploy` or `remove` |
| `proposer` | `name` | |
| `created` | `time` | |
| `expires` | `time` | |
| `digest` | `digest` | SHA-256 of the intent bytes, the request digest `sw` shows |
| `signatures` | `uint` | How many signatures Horizon holds |

### 5.1 What Horizon checks on a signature

Enough to refuse junk, and no more. The node decides.

- The file is a valid signature file (C1 6.2 and 6.3), with namespace `starwalk-intent`, over this proposal's exact bytes.
- Its key is a registered key of the caller.
- It is not a second signature from the same key.

A taken Horizon can skip all of this. The node checks everything again (C2 5).

### 5.2 Signing an intent

`sw approve <short reference>`:

1. Log in (section 4), if there is no live token.
2. `GET /api/v1/proposals/<id>`. Check the intent with the strict parser of C1. Refuse to go on if it is not canonical.
3. Compute the request digest from the bytes, and print the intent in full (C2 7).
4. Sign the intent's bytes, namespace `starwalk-intent`, with OpenSSH: `ssh-keygen -Y sign -f <key> -n starwalk-intent <file>`. The admin touches the key.
5. `POST /api/v1/proposals/<id>/signature` with the signature file.

### 5.3 The commands of `sw`

| Command | Does |
|---|---|
| `sw login [--horizon <host>[:<port>]] [--package <file>] [--key <file>]` | Signs in (3.1 and 4). The first time it needs `--horizon` and `--package`, and keeps them in `sw.conf` and `package.p12`. After that it needs nothing |
| `sw logout` | Removes `identity.pem` and `session` |
| `sw proposals` | Lists the proposals: the short reference, the action, the app, the node and environment, the signatures held and the time left |
| `sw approve <short reference> [--key <file>]` | The steps of 5.2. It signs in first if there is no live session |
| `sw node add <user@host> --name <node> [--release <folder>] [--host-key-fp <fingerprint>] [--replace] [--key <file>] [--owner-key <file>]` | Adds a server (section 6). `--release` is needed when the server has no StarWalk software yet |
| `sw node pin <node>` | Pins a node that another Admin added. It shows the fingerprint of the report key that Horizon holds, and the command that prints it on the node, and pins only when you say that they match (C6 9) |
| `sw node revoke <node>` | Cuts a node off (section 5), after you type its name |
| `sw receipts <node> [--all]` | Checks the server's report and receipts against the key you pinned (C6 9), and prints the receipts it has not shown before. With `--all`, every receipt of the journal. It ends with `ok`, or with one or more of `gap`, `restart`, `stale`, `behind` and `forged`. Only `ok` exits 0. On `restart` it asks you to type the server's name to accept the new journal |
| `sw logs <node> <app> [--lines <N>] [--since <age>]` | Fetches the newest lines of an app's log and prints them only after they check out against the pinned key. A byte that is neither printable ASCII nor a line end is written as `?`. `N` is 1 to 1000, 200 by default. `<age>` is such as `15m`, `2h` or `3d`, at most 7 days. If the server signed them more than 10 minutes ago or ahead, it says `stale` and exits 1 |
| `sw bundle submit <policy> <signature>...` | Checks that the policy reads (C3) and that each of 1 to 3 signatures is over it, then sends them. Admins only. The owner signs beforehand with `ssh-keygen -Y sign -n starwalk-policy` |
| `sw version` | Prints the version |

The exit status is 0 when it did what was asked, 1 when Horizon or something else refused or failed, 2 when `sw` stopped before it asked for anything (no `ssh-keygen` that can use a security key, a file that is wrong), 3 when the person ended it (Ctrl-C, or no touch), and 64 for a command it does not know.

`receipts` and `logs` need the server pinned. Without a pin they say to run `sw node pin`, and exit 2.

A report that the pinned key did not sign is `forged`. If an Admin added the server again, `sw node pin` shows the new key to compare on the server itself.

## 6. Enrolling a node

`sw node add <user@host> --name <node>` is an Admin's act, done from their own machine over their own SSH. Horizon never connects to the node.

1. **SSH.** `sw` connects with the system's `ssh`, shows the host key fingerprint, and goes on only when the admin confirms it, or when `--host-key-fp` matches (as core's `ca node add`).
2. **Install.** If the node has no StarWalk software, `sw` sends it the release files it has already verified on the admin's machine (C9), and runs the node installer as root. Until step 1.6 publishes releases, the files come from the folder given with `--release`, which holds the release file, `node-install.sh` and `SHA256SUMS`. `sw` checks each against `SHA256SUMS` (C9 4) and says that the signature is not checked. Step 1.6 adds the download and the Sigstore check.
3. **Begin.** `sw` runs `starwalk-node-priv enrol-begin <node>` as root, with `--replace` when the node is already enrolled. The helper makes the node's report key, which stays in its own root only folder, and the node's new TLS key, which it writes into the agent's own folder (C9 9). It prints two parts on standard output, one after the other: a `starwalk-enrol` document and then its signature file, made with the new TLS key, namespace `starwalk-csr` (the proof of holding it).
4. **Ask.** `sw` sends them with `POST /api/v1/nodes`. Horizon checks the proof against the key in the document (the same exception as C5 9), asks the issuer for a node certificate, records the node, its report key and the Admin who enrolled it, and answers three parts: a `starwalk-nodeconf`, the certificate and the agent CA root.
5. **Finish.** `sw` makes the first policy (C3 8) and the owner file (C4 3), only where the server has none, from the admin's security key, the one named with `--key` or else the one registered for them. By default that key is the owner key as well. An admin who keeps a separate owner key names it with `--owner-key`. A server that has a policy keeps it: `sw` reads it, checks that it is well formed and for this node, and sends it back as it is. A server that has an owner file keeps it: `sw` sends none, unless `--owner-key` is given. A policy that fails the check stops `sw` before it installs or changes anything on the server. It writes to the standard input of `starwalk-node-priv enrol-finish`, as root, one `enrol-finish` request frame (C10 4.2): the call, the `starwalk-nodeconf`, the certificate, the root, the owner file if it sends one, and the policy. With no security key it sends no owner file, and a first policy has no signer (C3 8). The helper checks them under C3 and C4, installs them, and starts or restarts the agent. It accepts these verbs from root only.
6. **Wait and pin.** `sw` waits until the node's first report arrives, and pins the report key from the `starwalk-enrol` document (C6 9).

**How `sw` does it.**

- **SSH.** `sw` uses the `ssh` on the person's path, with their own SSH settings. It reads the server's host key before it logs in, shows its fingerprint, and goes on only when the person confirms it, or when `--host-key-fp` matches. For the rest of the command it accepts that key and no other.
- **Root.** Logged in as root, `sw` runs what it needs directly. With a `sudo` that asks no password, it uses `sudo -n`. With a `sudo` that asks, it opens a terminal on the server, where `sudo` asks the person, twice. `sw` never sees the password.
- **Files.** Before root uses a file that `sw` sent, it copies the file into a new folder that only root can write, and checks its SHA-256 against the digest that `sw` computed on the person's machine.
- **Horizon's own machine.** `sw` refuses a server that holds `/etc/starwalk/horizon.conf`. One machine for both is chosen at setup (C9), and not here.

**Enrolling a node again.** A name that is already enrolled is refused as `conflict`. An Admin who must enrol the same node again, because its certificate ended or its keys were lost, adds `--replace` to `sw node add`, which sends the call as `POST /api/v1/nodes?replace=1`. Horizon keeps the node's records and replaces its certificate and report key. If the report key is new, every `sw` that had pinned the old one says so (C6 9). The node keeps its app records, and its journal starts a new epoch (C10 4.2).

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
| 404 | `not_found` | |
| 409 | `conflict` | A signature already given, or a node name already taken without `replace` |
| 413 | `too_large` | |
| 429 | `rate` | With `retry` seconds |
| 503 | `busy`, `node_offline` | `node_offline`: the node has no session |
| 504 | `timeout` | A node did not answer a read in time |
| 500 | `internal` | |

The body is a `starwalk-error`: `code` and, for `rate`, `retry`. Never any text from the caller.

A reader takes any `code` in a `starwalk-error`. Each contract lists the codes that its answers carry. A code that the reader does not know is shown as it is and changes nothing.

**`starwalk-error`**

| Key | Type | Rule |
|---|---|---|
| `code` | `code` | From the table |
| `retry` | `uint` | Only with `rate`. Seconds |

Limits: 120 calls a minute for one person, and 10 login attempts a minute for one certificate. An attempt is an answer to a challenge.

## 8. Worked example

Files are in `examples/api/`. The login challenge for `admin-ops`, whose certificate is `examples/access/person.pem`:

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

The session, the list of proposals with the intent of C2 and one signature so far, and an error:

```
format = starwalk-session
version = 1
person = admin-ops
token = 2m9x4k7c1v8b3n6q0r5s9t2w4y
expires = 1797607400
```

```
format = starwalk-proposals
version = 1
time = 1797603450

[proposal 7k2f9qxm]
id = 7k2f9qxm4a8b6c3d5e1g0h2j4n
node = app-1
app = shop
environment = production
action = deploy
proposer = admin-dev
created = 1797603410
expires = 1797607010
digest = sha256:4ab5aa23a53abeef62e9ce7efdee6476f86e60db5ca7f2e86aee9c1c0bcafdfe
signatures = 1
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
3. **`sw` signs with OpenSSH.** It needs OpenSSH 8.2 or later on the admin's machine for security keys. Windows has OpenSSH from its own optional feature. **On a Mac, Apple's own `ssh-keygen` has no security key support** (found at the first run of spike S4: "No FIDO SecurityKeyProvider specified"), so the admin needs OpenSSH from Homebrew. `sw` looks for it by its path (`/opt/homebrew/opt/openssh/bin/ssh-keygen`, then `/usr/local/opt/openssh/bin/ssh-keygen`), and then for `ssh-keygen` on the path. It refuses Apple's `/usr/bin/ssh-keygen` on a Mac before it asks for a touch, and prints the command that installs the right one (`brew install openssh`). The other way is for `sw` to speak the FIDO protocol itself, which would add a USB layer to the one program that must hold nothing. The founder has not decided yet. My view: OpenSSH.
4. **Proposals are made in the web UI only.** A command line way to propose can come later, with its own signed request.
5. **Roles gate storing a signature, and not signing.** A Viewer can hold a key in a node's policy. Horizon will not take their signature, and the node would accept it if someone else delivered it. That is the node's rule, and an admin who wants a Viewer who cannot sign leaves their key out of every policy.
6. **How `sw` keeps the person's certificate and key.** Decided in 3.1 (revision 12): unlocked for the hour of the session, asked 21 Dec 2026.

## 10. Tests and fuzz targets for phase 1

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

## 11. What an attacker gets

| If this happens | They get |
|---|---|
| A call with no certificate | A failed handshake |
| A stolen token | Nothing without the person's certificate: it is refused on any other |
| A stolen certificate without the person's key | Nothing on the API: login needs a signature from a registered key |
| A replayed login answer | A refusal: a challenge is used once, lasts 60 seconds, and names the certificate of its connection |
| A login answer used as an approval, or the reverse | A refusal: the namespaces differ |
| A taken Horizon that shows `sw` a different intent from the one it will relay | Nothing: `sw` checks the bytes it signs, shows all of them and computes the digest itself |
| A taken Horizon that drops or delays signatures | An intent that never reaches the node, and a missing receipt |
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
| A taken web process | The stored signatures and proposals, and the power to enrol nodes and add people. It cannot sign anything a node accepts |
