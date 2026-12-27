# C12 Asking the CA

Status: **frozen.** Approved by Rohan, 27 Dec 2026, with revisions 1 to 3 of the same day, which are worked into this text. A change starts here, as a dated revision. Written by the platform agent, together with the CA agent, who agreed to its side. Nothing of it is built, and building starts after release 0.2.0. Core tried the rules for a new root (section 9) with OpenSSL 3.5.10. Nothing else was tried.

| Asked | Answered |
|---|---|
| "Do you approve C12 with my view on the six choices, and C11 changes A to C?" | "Approve all" |
| "Do you approve revision 1 of C12, points A to G?" | "Approve A to G" |
| "Do you approve revision 2 of C12, points 1 to 7?" | "Approve 1 to 7" |
| "Do you approve revision 3 of C12, points 1 to 8?" | "Approve 1 to 8" |

Uses C1 for text and signatures, and the connection of C11. Terms: **the CA** is a host with StarWalk CA. **The server** is a node with an app. **A grant** is the standing permission of one server to get and renew a certificate for fixed names.

## 1. Purpose

How a server gets certificates from a CA that has no access to it, through a Horizon that is not trusted with them. Three things hold:

1. The CA acts only on what an admin on its own list signed with a touch.
2. A certificate is made only for a key that the server itself made and signed for.
3. Horizon carries messages. It can hold one back, and it cannot make or change one.

A request can never touch: the root key, the intermediate, trust, failover, the list of admins, profiles, backup, updates or the pairing.

## 2. Who does what

| Who | Does |
|---|---|
| `sw`, on the admin's computer | Writes the request, shows it in full, has it signed |
| The web program of Horizon | Keeps items until the CA takes them, as bytes. What a person sees comes from the parse program |
| The link program | Hands them out. Checks the signature of a result and stores it |
| The parse program | Reads results. Horizon shows them, and gives a certificate on to its server |
| The CA | Fetches, checks, signs, answers. Its part with the network opens no item, its reader has no passphrase, and its signer checks again |
| The server's helper | Makes the key, signs the certificate request, installs the certificate |
| A checking program on the server, new: own user, no network, no files | The only one there that reads a certificate |

## 3. What is signed to allow or to end something

### 3.1 By an admin: `starwalk-ca-request`, version 1

At most 4096 bytes. Namespace `starwalk-ca-request`, or a list (C2 4.2) that names its digest. Only hardware keys, always with a touch.

| Key | Type | Rule |
|---|---|---|
| `ca` | 32 lowercase hex | The CA's id, from the admin's own pin |
| `id` | `id` | The request. For `grant` also the name of the grant |
| `generation` | `uint` | From 1. Higher than the last for the same `host` or grant, and at most 1000 higher. `sw` takes the last one from the signed snapshot. Absent with `end` |
| `created`, `expires` | `time` | At most 24 hours apart |
| `action` | `host`, `grant`, `end`, `revoke` | |
| `host` | `name` | With `host` and `grant`: the server |
| `host_key` | `pubkey` | With `host` and `grant`: the server's report key, from the admin's own pin and never from Horizon |
| `app` | `name` | With `grant`. A label for people, never compared |
| `name` | `host` | With `grant`, repeats, sorted, 1 to 16. No IP address in version 1. A wildcard is not a `host`, so there is none |
| `profile` | `name` | With `grant` |
| `target` | `id` | With `end` and `revoke`: the grant |
| `reason` | `code` | With `revoke`: `key_compromise`, `superseded`, `ceased` |

| Action | Effect |
|---|---|
| `host` | Ties the server's name to its key. A key belongs to one host only. Again with a higher generation and another key: replaces the key, and suspends its grants. With the key that it has already: `done`, and nothing is suspended |
| `grant` | The server may get and renew certificates for these names. It opens only when the host has the key in `host_key` now, else it is `suspended`. So Horizon cannot hold it back until the key has changed. Signed again with the same `id` and a higher `generation`: a suspended grant goes on. It names the new key. `host`, the names and `profile` must be the same, else it is `grant_changed` |
| `end` | Ends the grant for good and revokes what has not run out. The `id` is never opened again |
| `revoke` | Revokes, and keeps the grant. The server asks again with a new key |

The suspension is there because one touch on a false key would otherwise hand over every name of that server. A grant is also suspended when an admin who signed it is removed on the CA as compromised, and too few others signed. The suspension revokes nothing. So `sw` asks whether the server was set up again or taken over, and in the second case puts a `revoke` for each grant on the same list.

**What `end` and `revoke` do at once, and what they do not.** The CA makes no more certificates for it, and puts the old one on its revocation list. The apps on servers of Horizon do not get that list. There, the old certificate is accepted until it runs out, at most 10 days. `sw` says this before the touch. After a `revoke`, Horizon tells the server to ask for a new certificate now. The server follows one such hint in 24 hours for each grant. So a taken Horizon can cause one renewal and one restart a day with it, also on a locked server.

**Other names are a new grant.** The server ends the old one itself when the new version of the app runs. An `end` by the admin on the same list would take the certificate from the old version while the new one still starts.

**`end` and `revoke` need one admin,** also where the CA asks for two, because they only take away. What this admin may ask is looked up for the grant in `target`. `end` and `revoke` also work on a suspended grant. A `revoke` leaves it suspended.

**An `end` by an admin for a grant that the CA does not know is `done`.** Horizon chooses the order, and could hand out the `end` before its grant. The CA notes the `id` for good and refuses a later grant with it as `closed`. Any admin on the CA's list may cause this. The result has no `grant`. An `end` of a server, and a `revoke`, for an unknown grant is `unknown_grant`.

**`done` says that something was carried out once, and not that it holds now.** So `sw` keeps each `host`, `grant`, `end` and `revoke` that this admin signed, and compares it with the signed snapshot itself. An `end` holds when one of these is true in the signed snapshot:

- The grant is `ended`.
- `body.results` has `done` for this `end`.
- The grant is not there, and `made_at` is more than 60 seconds after the `expires` of the newest request for this grant. When `sw` does not know that request, because another admin signed it: 24 hours and 60 seconds after the `end` was signed.

Until then `sw` says "not confirmed yet".

**After somebody was root on a server,** a `revoke` is not enough. That person can have signed requests with later dates, and a taken Horizon can wait for each date. The keys of the server can have been copied too. Only a new report key and a new TLS key for the server stop that. `sw node add --replace` makes both. An `end` is enough only when no grant is made for the old key afterwards. A `revoke` with `key_compromise` asks about it, and `sw` leads to new keys.

The CA drops a host by itself 90 days after its last grant has ended, or after it was made when it never had one. A key is taken while its host has a grant that is open or suspended. If it has none, the CA drops that host and gives the key to the new name.

```text
format = starwalk-ca-request
version = 1
ca = 82f962017d210a2e3d63e1eb730446e5
id = 3m8v1x7c5n2b9k4j6h0g8f3d2s
generation = 1
created = 1798200000
expires = 1798203600
action = grant
host = app-2
host_key = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH
app = shop
name = shop.apps.example.org
profile = relayed
```

### 3.2 By a server: `starwalk-ca-end`, version 1

At most 512 bytes. Signed by the server's report key, namespace `starwalk-ca-end`, without a touch, because it only takes away. Keys: `ca`, `grant`, `host`, `created`. It counts only for a grant of that host.

## 4. What a server signs: `starwalk-ca-certreq`, version 1

At most 2048 bytes. **Two signatures over the same bytes,** namespace `starwalk-ca-certreq`: the server's report key, and the new key.

| Key | Type | Rule |
|---|---|---|
| `ca` | 32 lowercase hex | |
| `grant` | `id` | |
| `host` | `name` | |
| `public_key` | `certkey` | `ecdsa-sha2-nistp256 <base64>`. New in C1, only for this. Browsers do not take Ed25519 here |
| `created` | `time` | At most 24 hours old. More than 60 seconds ahead is `not_yet` (C1 4), here and in every document of this contract |

The names are not in it: they come from the grant. The helper writes this text from what it knows, and never signs one that was handed to it.

The CA writes the first `name` of the grant as the common name, or `host` when that name is longer than 64 characters. A certificate of the profile `relayed` is for servers. One of the profile `relayed-both` is for servers and for clients. An admin can ask for it only where root on the CA allows that profile.

## 5. What the CA answers: `starwalk-ca-result`, version 1

Signed by the export key, namespace `starwalk-ca-result`. At most 2048 bytes. It travels as a frame: the result, its signature, and the chain as PEM if there is one, at most 16 KiB. While a root is being replaced, two more certificates follow (section 9).

| Key | Type | Rule |
|---|---|---|
| `ca` | 32 lowercase hex | |
| `reader` | 32 lowercase hex | Of the pairing (C11 5) |
| `epoch`, `rseq` | `uint` | `rseq` goes up by one with each result, for each export key and reader, as `seq` does |
| `item` | `digest` | Of the document that this answers. Absent when the CA could not take the item apart |
| `frame` | `digest` | Of the item as it was handed out |
| `result` | `code` | `done`, or a code of section 8 |
| `time` | `time` | |
| `grant` | `id` | When there is one |
| `chain` | `digest` | With a certificate, and only then |

**In the snapshot,** with `own` and with `all`, new keys (C11 8).

| Key | Holds |
|---|---|
| `body.results`, in part 1 | The newest 256, oldest first: `rseq`, `item`, `result`, `time`, `grant`, `chain`, `link`. One whose signature did not hold is not in it |
| `heads.results` | The last `rseq`, as an object: `{"rseq": 41}` |
| `body.requests`, in part 1 | `open`, or `stopped` when root on the CA has stopped all calls of version 2. Left out while the CA has no admin and no open grant. Horizon then says "this CA takes no requests" |
| `body.pki.platform_intermediate` | `subject`, `not_after`, `fingerprint`, `days_left`. Left out while there is none |
| `body.hosts` | `name`, `key`, `key_since`, `generation`, `since`, `link` |
| `body.grants` | `id`, `generation`, `host`, `app`, `names`, `profile`, `state` (`open`, `suspended`, `ended`), `why` (suspended: `host_key`, `signer_removed`. Ended: `admin`, `server`, `root`, `unused`), `signers`, `since`, `signed_at`, `state_since`, `last_request`, `ends_unused`, `cert`, `link` |

- `cert` is the newest certificate, also when it is revoked, or null: `serial`, `sha256`, `issuer_sha256`, `not_before`, `not_after`, `revoked_at`. `revoked_at` is a time, or null for not revoked, or left out when the CA cannot say. `sw` then says "not known" and never "not revoked".
- `since` means first accepted. `link` is the name that root on the CA gave the platform. `ends_unused` is a time or null.
- A reader shows a word that it does not know as it is, cleaned and cut to the length of a `code`.

**While requests are `stopped`,** the page and `sw` say that root on the CA stopped them, and three things more: an `end` and a `revoke` do not get through either, and root has to do them on the CA. Which certificate runs out first, and when. A request that waits is lost after 24 hours.

With `own` these are the ones that came through this platform, by the name that root on the CA gave it. An ended grant stays for at least 7 days and until its last certificate has run out.

This shows Horizon what was lost on the way to it. It does not show a person that Horizon itself holds something back. For that `sw` gets the signed snapshot from Horizon and checks it, with the export key that the admin compared. After a takeover or a restore the key is another one, and `sw` asks to compare it again. It shows `made_at`, because Horizon could give it an old one.

## 6. The calls

On the connection of C11 3, all from the CA. Horizon refuses them for a CA that is not paired.

| Call | Answer |
|---|---|
| `GET /link/v2/wait` | Held for up to 50 seconds. 200 with no body: `next` would give an item now. 204: it would not |
| `GET /link/v2/next` | One item, at most 64 KiB, or 204 |
| `PUT /link/v2/result` | 204 means stored, as in C11 7 |

**An item** is a frame (C10 3). Its kind is `request`, `request_list`, `certreq` or `end`. It holds the document, the list if the kind has one, and 1 to 8 signatures. A `certreq` has exactly two, the report key's first. An `end` has one. The namespace tells whether a signature is over the document or over the list.

- `next` gives an item that it has not given on this connection. Requests of admins come first, in the order in which they were sent, and `sw` sends a `host` before its grants. After them the servers take turns, one item each. After 16 requests of admins, one item of a server is given. An item is given again on a new connection, or after 10 minutes without a result.
- One certificate request waits for each grant. A newer one takes the place of the older. It waits only for a grant in the approval in force, or in one that is being carried out. An `end` waits for any grant that ever stood in an approval for that server, one for each grant.
- Only a signed in Operator or Admin, and a connected server for itself, can put an item there.
- An item of an unknown kind is refused before anything of it is read.
- The CA remembers what it has `done`, and answers the same item with `done` (section 7, row 4). Everything else it judges anew, because a second signature or a new admin can change the answer.
- A refusal removes the item whose digest is in `frame`, and no other. `busy` removes nothing: the CA could not decide.
- Horizon keeps a request, and an `end` of a server, until its 24 hours are over, also when it was `done`, and hands it out again after a new pairing. So a CA that took over does not miss the last one.

**A result** that comes again with the same `rseq` and the same bytes gets 204, as a snapshot does. A gap in `rseq` is a note and never a stop.

**One connection.** The CA makes all calls on one, one after the other, as C11 11 has it. So a snapshot may wait up to 50 seconds.

| Answer of Horizon | The CA |
|---|---|
| 404 to a call of version 2 | Horizon is older. Snapshots go on. It asks again once an hour |
| 403, 429, 500 and higher, or none | Tries again every 5 minutes |
| 413 or 422 to a result | Warns, and goes on with the next result |

**A stop of the picture (C11 9) does not stop version 2.** Else a fault in a snapshot would end the renewals of every server. For the same reason the 403 of a stop is for `/link/v1/` only.

`next` is the first answer of Horizon with a body. It keeps the rules of C11 3: `Content-Length` always, no `Transfer-Encoding`, no `Content-Encoding`, the first line and the headers at most 8192 bytes together. The CA refuses anything else. For `/link/v1/` it stays true that the CA reads the number and nothing else. A CA that has no admin and no open grant makes no call of version 2.

**The stop.** One command on the CA ends all calls of version 2 at once, and leaves the pairing and the snapshots as they are. Only root on the CA sets it and lifts it. The program that signs checks it too. It goes to a standby and into a backup.

**The CA's own limits:** 32 items and 1 MiB in one run, one run every 10 seconds, 60 in an hour. Past that it looks every 15 minutes.

## 7. What the CA checks, in this order

| # | Request | Certificate request, or `end` of a server |
|---|---|---|
| 1 | Sizes | Sizes |
| 2 | The signatures, against the admins on this CA. A touch in each | The signature of a known host's report key. The host is found by the key and not by the text |
| 3 | Form, then the list names this digest | Form. `host` is the one whose key signed. Then the signature of the new key |
| 4 | Was it done already? Then `done` again | The same, with the same certificate. Only if that is the newest of this grant, is not revoked and has not run out, and the grant is open. Else the checks go on |
| 5 | `ca`, dates | `ca`, `created` |
| 6 | Id and generation. For a `grant`, the host has the key in `host_key` | The grant is open and belongs to this host |
| 7 | Each signer counts only if the host, the names and the profile are within what that admin may ask. Then: enough signers | No certificate that has not run out holds this key, also not a revoked one |
| 8 | | At most four certificates made in 24 hours for a grant, counted in the ledger. One that is given again does not count |

The signer checks rows 6 to 8 again, and the admins' signatures on the grant, against root's own list, before it makes a certificate.

## 8. Refusal codes

`too_large`, `bad_format`, `bad_version`, `bad_signature`, `unknown_signer`, `touch_required`, `not_enough_signers`, `not_in_list`, `expired`, `not_yet`, `old_generation`, `generation_gap`, `rate` and `busy` as in C1 and C2. New:

| Code | Means |
|---|---|
| `wrong_ca` | The document names another CA |
| `not_allowed` | Outside what this admin may ask |
| `unknown_host` | A `grant` for a server that this CA does not know |
| `host_key_taken` | The key belongs to another host with an open or suspended grant |
| `unknown_grant` | |
| `suspended` | The server has another key than the grant names, or a signer was removed. The grant has to be signed again |
| `grant_changed` | A grant was signed again with another host, other names or another profile |
| `closed` | The grant has ended |
| `key_used` | The key has a certificate already, or the request is from before a takeover or a restore. The server makes a new key and asks again at once |

## 9. On the server

**The root.** Root pins the CA on each server: `sw node ca <server>` over the admin's own SSH, and the admin compares what `ca trust show --pin` prints on the CA: the SHA-256 of the root's public key. The server gets the certificate of the root as well, for `ca.pem`. A server without a pinned CA refuses every certificate. Horizon can never bring the first root.

**A new root.** While a root is being replaced, the result also carries the new root itself, and the same key as the old root signed it. The server takes it as a second pinned root when all of these hold:

1. The second one is signed directly by the pinned root's own key. The server checks that signature itself and does not ask whether a chain leads there. `pathlen:0` does not stop a false one.
2. Both have the same key and the same name.
3. The second one is in date, and both are CA certificates.

Then the first one goes into `ca.pem` beside the old root. The one that the old root signed never does: programs with OpenSSL can refuse to work with it there. Core announces a new root for at least 10 days before it signs with it, and the certificate from the old root is valid only for the time of the change. It has no command for this yet.

The old root stops being pinned, and leaves `ca.pem`, when the certificate that it signed for the new one runs out. The server does this by itself. Never more than two are pinned. Core sets that date after the last certificate of this path under the old root.

This way is for a planned change. If the old root's key was stolen, the thief can use it too. Then root pins the new one with `sw node ca`, which replaces every pinned root and adds none.

**In the approval (C2).** An app that uses certificates has one section for each:

```text
[certificate shop]
ca = 82f962017d210a2e3d63e1eb730446e5
grant = 3m8v1x7c5n2b9k4j6h0g8f3d2s
name = shop.apps.example.org
use = server
renewed = restart
```

`use` is `server` or `both`, and without it `server`. `sw` shows `both` as a power of its own and takes the profile of the grant from it.

In a container: `mount = certificate shop read /certs`. The folder holds `key.pem`, `chain.pem` and `ca.pem`, readable by the app and nobody else. `chain.pem` is the certificate and after it the intermediate, and never the root. `ca.pem` holds two roots while one replaces the other. `renewed` says what happens after a renewal: `restart`, or `keep` for an app that reads the files again by itself.

**One touch.** `sw` writes the approval, the grant and, the first time, the `host` request, and signs them as one list. Each is carried out by itself.

**Getting one.** The helper makes the key, writes the certificate request, and the agent carries it. The result comes back the same way. The checking program then answers yes only if all of this holds:

1. The chain leads to the pinned root.
2. The key is the one that was made for this.
3. The names are those of the approval: none more and none less. The common name is one of them, or the server's.
4. It is for what `use` says and for nothing else, is no CA itself, and is in date.

The server does not check the signature of the result. The key behind that belongs to one CA host, so after a takeover every server would refuse everything until somebody had been on it. The four checks need no word of Horizon or of the result. A refusal that Horizon passes on is shown as what Horizon says.

Then the helper exchanges the folder in one rename. Until then the old one stays in use.

**The first start.** An app with a certificate starts when it has one. After 10 minutes without one the deploy fails as `no_certificate`, and the old version goes on.

**Renewing.** With `relayed`, 10 days and renewed with 5 left. It sends the same request again every hour while that is less than 23 hours old, and gets the same certificate if one was made. Only after that, or after `key_used`, does it make a new key. A certificate that fits and was not used, because a deploy failed, is kept for the next try. With 2 days left the server's page is yellow, and red when it has run out. An app is never stopped because its certificate ran out.

**What the server has.** Its signed report names the SHA-256 of the certificate that each app uses. `sw` compares it with `cert` in the signed snapshot. If they differ for more than a day, it shows red: "The CA made a certificate that this server does not have."

**Removing.** The helper stops asking and signs an `end`. If that is lost, the grant ends by itself after 90 days without a request.

## 10. Takeover and restore of the CA

**Takeover.** Hosts and grants go to a standby with each sync (right by reading; core proves it with an older release before it builds this). The list of admins goes along too, and counts there only after root on that host has seen it and said yes. So root pairs again (C11 6), and nobody signs again what had reached that host.

The export key, the link key, the results and the finished certificates stay behind. A server whose result was lost gets `key_used`, and asks with a new key.

**Restore.** A backup can be weeks old. In it, a grant that was ended is open again, and the key of a server that was taken over counts again. So after a restore no host and no grant counts until root on the CA has seen the list, with the date of the backup, and has said yes. That is a part of the new pairing. Horizon keeps every `end`, `host` and `revoke` that was done. After each new pairing it compares them with the snapshot, shows in red what is missing, and `sw` offers to sign it again. A lying Horizon can leave that out, so root's look at the list is what counts.

**After both,** a `host` or `grant` with `created` before root's yes on that CA is refused as `expired`. An `end` and a `revoke` still count. Else a taken Horizon could hand out a grant again and leave out its `end`. The price: what was signed shortly before, and had not reached that CA, needs a new touch. `sw` knows which and offers it. A certificate request with `created` before root's yes on that CA is answered with `key_used`, because that CA may not know the last `revoke`. The server makes a new key and asks again at once.

**Not in version 1:** servers that connect to Horizon with certificates of the CA (part 4 of `docs/plan-0.3.0.md`). They need another key type, a grant without a name and the CA's client CA. That becomes a revision, together with the client CA in core.

## 11. Changes in other documents

| Document | Change |
|---|---|
| C1 | Four namespaces, the type `certkey`, the paragraph for 6.4 below, the new codes |
| C2 | The section `certificate`, its mount, `no_certificate`. An older server refuses such an approval as `bad_format` |
| C5 | Messages that carry a certificate request, an `end`, a result, and the hint to renew |
| C6 | The state of each certificate in the report: name, end, SHA-256, last refusal |
| C7 | Who may ask for a certificate: Admin and Operator, as with approvals |
| C8 | `sw` sends requests to the CA through Horizon. `sw node ca` |
| C9, C10 | The checking program, its user, the pinned CA, the folder of certificates, the spool of items |
| C11 | Points A to C (below), and a word on version 2 of the path |

**In C11,** after the link was tried on the side of the CA:

- **A.** `late` ends only with a complete snapshot that is not out of date itself.
- **B.** When `next_due` is null, the two hours count from the earlier of `made_at` and the arrival.
- **C.** The new keys of section 5. `hosts` and `grants` go on from part to part, as `certs` do.

**In C1 6.4,** the key type `ecdsa-sha2-nistp256`, only for the new key in `starwalk-ca-certreq`. A key of the right form that is no point of the curve is `bad_signature`.

C5, C6, C8, C9 and C10 say what is decided. The exact messages, keys, calls, paths and units are written there as a dated revision before that part is built, and Rohan approves it.

## 12. Tests

- Every row of sections 3 to 8, each with one thing wrong, against core's reader and ours.
- `horizon_asks_with_its_own_key`, `false_host_key_gets_no_old_grant`, `one_touch_for_app_and_certificate`, `lost_result_is_seen_by_horizon`, `result_held_back_by_horizon_is_seen_by_sw`, `takeover_needs_no_visit_to_a_server`, `refusal_of_an_older_frame_removes_nothing_newer`, `stopped_picture_does_not_stop_renewals`, `failed_deploy_uses_the_kept_certificate`, `end_of_another_host_is_refused`, `revoked_certificate_is_never_given_again`, `same_host_key_again_suspends_nothing`, `grant_signed_again_with_other_names_is_refused`, `lost_result_costs_no_second_certificate`, `restore_opens_no_ended_grant_without_root`, `second_hint_in_a_day_does_nothing`, `wait_is_quiet_while_an_item_is_being_worked_on`, `item_handed_out_twice_is_signed_once`, `certificate_with_one_name_more_is_refused`, `first_root_never_comes_from_horizon`, `old_certificate_stays_until_the_new_one_fits`, `removed_app_stops_asking`, `takeover_between_request_and_result`.
- `end_before_its_grant_keeps_it_closed`, `new_root_signed_by_an_intermediate_is_refused`, `sw_sees_an_end_that_horizon_hid`, `one_server_cannot_delay_the_renewals_of_others`, `request_from_next_month_is_refused`, `item_of_unknown_kind_is_refused_unread`, `server_certificate_is_refused_where_use_is_both`, `certificate_for_clients_is_refused_where_use_is_server`, `sw_takes_no_pin_from_horizon`, `grant_for_the_old_key_does_not_open_for_the_new_one`, `grant_from_before_a_takeover_does_not_come_back`, `end_of_unknown_grant_holds_after_a_year`, `false_root_under_pathlen_zero_is_refused`, `ca_pem_gets_the_new_root_itself`, `sw_sees_that_a_revoke_did_not_arrive`, `request_dated_ahead_dies_with_the_servers_key`, `certificate_that_the_server_lacks_is_shown`, `stop_holds_against_a_taken_link`, `stop_survives_a_takeover`.
- `copied_report_key_is_useless_after_enrolling_again`, `end_of_a_removed_app_reaches_the_ca`, `old_root_stops_counting_by_itself`, `sw_node_ca_replaces_every_pinned_root`, `held_grant_and_end_are_not_confirmed_early`, `revoke_after_a_new_host_key_still_revokes`, `old_certreq_after_a_restore_needs_a_new_key`, `flood_of_requests_leaves_turns_for_servers`.
- Each key of another role (export, link, report, Horizon's own), tried as an admin's key and refused.
- Core's 78 signature cases and 13 chains join the test vectors.
- Fuzz targets: `ca_request`, `ca_certreq`, `ca_result`, the item, and the chain in the checking program.
- The cases of section 4 of `docs/plan-0.3.0.md`, against the real CA.

## 13. What an attacker gets

| Who has | Gets | Does not get |
|---|---|---|
| The Horizon host | Sees names and certificates. Can hold back any message until certificates run out. Can wake the CA up to its limits, and cause one renewal and one restart of an app a day | A certificate for a key of its own, a private key, a new grant |
| Horizon, and an admin who pins a server's key without comparing it | Certificates for what that admin then grants to that server | Older grants: they are suspended |
| One server | Certificates for the names granted to it, also after it was cleaned, until it has new keys | Other names, other servers |
| Horizon and a server together | Certificates for the names of that server, also after the server was cleaned, until it has new keys. And for as long as Horizon holds back each `end`, `revoke` and `host`. `sw` shows that the CA has not confirmed. Root on the CA can end the grant there | Names of other servers |
| A stolen security key, with its owner's touch | Grants within what the CA's list allows that admin. It can also suspend and end grants within that list | More than that list. The list itself |
| The export key alone | A false snapshot and false results | A certificate on a server: that needs a chain to the pinned root |
| The issuing key for this path | Certificates for the domains in its constraint | Other domains, IP addresses, a new root on a server |
| A certificate and key of an app with `use = server` | To pass for that app until it runs out | A login as a client where the service checks the use |
| An admin's computer | One request signed in place of the one on its screen. A security key has no screen | More than the CA's list allows that admin. With two signers, anything without the second computer |
| The CA host | Every certificate it can sign, as today | A way to run anything on a server, or a name that the approval does not have |
| A certificate and its key, stolen from an app and then revoked | Its use against apps on servers of Horizon until it runs out, at most 10 days | A new one |
| An app on the server | Its own key and certificate | Those of other apps |
| An old message | Nothing: ids, generations, dates, and a key gets no second certificate while the first is valid | |

## 14. Decided by Rohan, 27 Dec 2026

The six choices of the first text. Each was put to him with the view that stands here, and he approved all six.

1. **`renewed = restart` as the usual setting?** **Yes**. It is a short interruption every 5 days, and it always works. `keep` only for apps that were tried.
2. **May an Operator ask for certificates?** **Yes**, because the CA's own list decides anyway.
3. **Is a new touch for each grant right when a server's key changes?** **Yes**. One list covers up to 24 in one touch.
4. **After a `revoke`, may the old certificate still be accepted between apps for at most 10 days?** **Yes** for version 1, and `sw` says it. Bringing the revocation list into every app is much more to build, and each app would have to be set up to read it.
5. **May a standby hold the CA's list of admins, which counts only after root's yes there?** **Yes**. Core proposed it, and it is a rule of the CA.
6. **After a restore of the CA, does nothing count until root has looked through the list and said yes?** **Yes**. Else an old backup opens again what you had ended. It is one more step on a day that is rare.
