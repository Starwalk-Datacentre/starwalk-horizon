# C2 Intent

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch A approved by Rohan, 18 Dec 2026: asked "Do you approve batch A?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Revision 12 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 12 to the frozen contracts?", he answered "Apply it (Recommended)". See `conventions.md` section 11.

Uses the rules in `conventions.md` (C1). Section numbers like "C1 6.4" point there.

## 1. Purpose

An intent is a signed request to change something on one node. It is the only way anything that can run code or touch data on a node gets there. Horizon can write an intent and carry it. Only people with their keys can approve it, and only the node decides whether to act.

This contract fixes what an intent contains, how it is signed and counted, how a node refuses a replay, and what the signer sees before signing.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| Horizon | Writes the intent from a person's request, in canonical form, and keeps it and its signatures |
| `sw` on the admin's machine | Fetches the intent, checks it with the same strict parser, shows it in full, and signs it with the admin's key |
| The node agent (`starwalk-node`) | Carries the intent and signatures from Horizon to the helper. It may refuse early on size. It decides nothing |
| The node's helper (`starwalk-node-priv`) | Verifies, parses, checks against policy and state, and acts. It is the only program on the node that decides |

The helper verifies on its own and does not trust the agent. The agent is the program that faces the network. If it is taken over, it still cannot make the helper accept an intent that the policy does not allow. This is a change to the design (`docs/design.md` section 4 has the agent verifying): both verify, and only the helper's answer counts.

An intent covers changes. Reads and routine requests are not intents. They travel in the agent protocol (C5) and need no signature.

## 3. Format

Format name `starwalk-intent`, version 1. At most 4096 bytes. One intent is for one node and one app.

| Key | Type | Required | Rule |
|---|---|---|---|
| `id` | `id` | yes | Random, fresh for each intent. Its first 8 characters are the short reference people type |
| `node` | `name` | yes | The only node that may act on it |
| `app` | `name` | yes | The app. A first intent for a new name creates the app |
| `environment` | `name` | yes | The environment the app belongs to. The policy decides how many signers it needs |
| `generation` | `uint` | yes | At least 1. Must be higher than the highest the node has accepted for this app, and at most 1000 higher |
| `created` | `time` | yes | When Horizon made it |
| `expires` | `time` | yes | After `created`, at most 86400 seconds after it, and within the policy's `max_validity` |
| `proposer` | `name` | yes | The person who asked. For display. It carries no authority |
| `action` | `name` | yes | `deploy` or `remove` in version 1 |
| `reason` | `text` | yes | Why, in a line, for the people who sign |

Then the keys of the action, in this order.

**`deploy`**

| Key | Type | Required | Rule |
|---|---|---|---|
| `image` | `image` | yes | By digest only. Its registry must be in the policy |
| `port` | `port` | yes | The port the app listens on inside its container |
| `health` | `health` | yes | How the node checks that it started. There is always a check |
| `health_wait` | `uint` | no | Seconds to wait for the check to pass, 1 to 600. Default 30 |
| `memory_mb` | `uint` | no | 16 to 65536, and not above the policy's `memory_mb_per_app`. Default: that limit |
| `cpu_millis` | `uint` | no | 50 to 64000, and not above the policy's `cpu_millis_per_app` if it has one |

**`remove`** has no further keys.

### 3.1 What the actions do

- **`deploy`.** The helper pulls the image by its digest from the allowed registry and checks that what it got has that digest. It then takes these steps, the same for a first deploy and for a new version:
  1. **The port.** The app listens on `port` inside its container. The helper publishes it on `127.0.0.1` only, on one host port that stays the app's own for its whole life. The helper chooses that port from the policy's range (C3 `app_ports_first` to `app_ports_last`) at the app's first deploy, keeps it in its state (C10) and reports it (C6). Nothing is published on any other address in version 1. A container cannot reach the node's own loopback services: the helper starts it with the network option that keeps the host's loopback closed (C9 9). A service that listens on all of the node's addresses, as Horizon's two ports do, can still be reached from a container, as from any machine on the network.
  2. **The first check.** The helper starts the new version on a temporary host port from the same range and runs the health check against it for up to `health_wait` seconds. The helper makes the check itself, from the host: never the app and never Podman. It needs a listener on 127.0.0.1 at that port that belongs to the app's user (read from the kernel's table), and then a connection. For `tcp` the connection must stay open for half a second. For `http:` the helper sends a `GET` and the first line of the answer must be `HTTP/1.0` or `HTTP/1.1` with a status from 200 to 399. A connection alone proves nothing, because a port forwarder accepts before the app listens (spike S1). The helper tries again every 200 milliseconds. If the check does not pass, it removes the new version, leaves the old one running and reports `rolled_back`. Nothing has changed.
  3. **The switch.** If the check passes, the helper stops the old version and starts the new one on the app's own port. Two versions cannot hold one port, so the app is down while the new version starts. The first check has just shown how long that takes, so the gap is the app's own start time: a fraction of a second for a small app, and never more than the second check allows. The gap goes when the edge proxy arrives (phase 3).
  4. **The second check.** The helper runs the health check on the app's own port. It passes only if it succeeds twice, 2 seconds apart, and the app's unit has not restarted in between. It waits at most as long as the first check took plus 10 seconds, and never longer than `health_wait`, so that a failure is found quickly and a slow starter is not cut off. If it fails, the helper starts the old version again on that port and reports `rolled_back`. The old image is kept until this check has passed.

  This rollback restores what people already approved, so it needs no signature. A rollback that people ask for is a new `deploy` of an older digest with a higher generation. A person reaches the app from their own computer with an SSH tunnel to its port. The app page and `sw` show the command.
- **`remove`.** Stops the app and removes its containers, its units, its images, its user and the user's home folder. The app's host port is free again. Version 1 apps have no data directory, volume or mount, so nothing of the app stays on the node except its record in the state and its receipts (C6). Volumes come with secrets and databases in phase 4. A `remove` of an app the node does not know is accepted. The node records the app and its generation and does nothing else.

### 3.2 Reserved

These are not in version 1, and a reader refuses them: `not_before` (a time before which an intent is not valid), `after` (a receipt of an earlier node that must exist first, for rollouts), further actions, volumes and data directories (phase 4), and a `sealed` type for secrets (a later contract, phase 4). Design section 3 showed `not_before`. It is left out because nothing in phase 1 needs it and each field is one more thing to get wrong. A rollout over many nodes is, in version 1, a list of intents Horizon releases in order. A taken Horizon can ignore the order. Every intent it releases was still signed.

## 4. Signing

An intent is signed as a file, exactly as `ssh-keygen -Y sign -n starwalk-intent` signs it. The signatures are separate files, one per signer. They are not part of the intent. What is signed is the canonical intent bytes, and only those.

Keys:

- `sk-ssh-ed25519@openssh.com`. A hardware key. The touch flag (`0x01`) must be set.
- `ssh-ed25519`. A software key. Accepted only if the node's policy has `power_software_keys = yes` (C3).

The verification steps are C1 6.4. The counter is recorded in the receipt and not enforced.

### 4.1 Who counts

A signature counts if all of this holds:

1. It verifies (C1 6.4) against a key in the node's policy.
2. The key type is allowed (above).
3. For a hardware key, the touch flag is set. If the environment has `verify_required = yes`, the user verification flag (`0x04`) is set too. A software key has no flags, so it never counts where `verify_required = yes`.
4. The person who owns the key (the policy's `signer` section) may act on this app and this action.

The intent is accepted only if the number of **different people** with a counting signature is at least the environment's `signers`. Two keys that belong to one person count once.

## 5. What a node does

The helper runs these steps in this order and stops at the first refusal. The refusal code goes in the receipt (C6).

| Step | Check | Refusal |
|---|---|---|
| 1 | Sizes: the intent, each signature file, at most 8 signatures | `too_large` |
| 2 | Each signature is checked (C1 6.4) against all signer keys in the current policy. A failing signature is set aside with its code. If none passes, refuse | `bad_signature`, `unknown_signer`, `key_type_denied` |
| 3 | Parse the intent under C1 3, only now | `bad_format`, `bad_version` |
| 4 | The field rules in section 3 (ranges, `expires` after `created` and within limits) | `bad_format` |
| 5 | The node's clock is synchronised, `created` is not more than 60 seconds ahead, `expires` has not passed | `clock`, `not_yet`, `expired` |
| 6 | `node` is this node. The environment exists in the policy. If the policy pins the app to an environment, or the node already knows the app, the environment is that one | `wrong_node`, `unknown_environment`, `wrong_environment` |
| 7 | The signers (section 4.1). Each signature that does not count is listed in the receipt with a code | `key_type_denied`, `touch_required`, `verify_required`, `scope_denied`, `not_enough_signers` |
| 8 | Replay and order (section 6) | `replayed`, `old_generation`, `generation_gap`, `state_lost` |
| 9 | The policy's limits: the image's registry is allowed, `memory_mb` and `cpu_millis` are within their ceilings, a new app does not pass `apps_max` | `policy_denied` |
| 10 | Record the accepted intent in the node's state, then act | |

**Signatures (step 2).** With no signature, the refusal is `bad_signature`. When none passes, it is the reason of the first. A signature that claims a software key while `power_software_keys = no` is set aside as `key_type_denied`, not `unknown_signer`. The claimed key is read for that code and for the fingerprint in the receipt (C6 5), and for nothing else.

**Counting (step 7).** When nobody counts, the refusal is the reason of the first signature that verified and did not count. When some count but too few, it is `not_enough_signers`.

**Apps (step 9).** An app counts toward `apps_max` until it is removed, even if its deploy failed. A removed app that is deployed again counts as new.

The state is written before the helper acts, together with a record that the intent is open (C10). If the node stops halfway, the intent is already used and is never run again. After a restart the helper finds each open record that has no receipt, looks at what is really running for the app, and writes a receipt with the result `failed` and the code `interrupted`. The next report shows the app as it is. The people sign a new intent if they still want the change.

**Busy.** An intent for an app that already has an open record, or one that would be a fifth action at once, a 201st app record or a 251st remembered id, is refused as `busy` after step 9 and before step 10. Nothing is recorded, so its id is not used, and Horizon sends it again later. It is not a decision, so it gets no receipt (C10 5).

**The clock.** A node's clock is synchronised when systemd says so: `timedatectl show --property=NTPSynchronized` gives `yes`, which systemd takes from the kernel's own state (`adjtimex` with no `STA_UNSYNC`). The helper asks systemd because no safe Rust library calls `adjtimex`. A node with no time daemon never reports it, and so cannot accept intents. The installer checks this before it finishes (C9).

## 6. Replay and order

The helper keeps this state in the document of C10 6.1, a root owned file that only it writes:

- Each accepted intent's `id`, until its `expires` has passed by 60 seconds.
- For each app, the highest `generation` accepted, and the environment of its first accepted intent. After `remove`, both are kept for 86460 seconds more, the longest an intent lives plus the skew, so that an intent that was held back cannot bring a removed app back.

An intent is refused as `replayed` if its `id` is in the state, and as `old_generation` if its generation is not higher than the app's. A generation more than 1000 above the app's is `generation_gap`: it would use up the numbers.

**Lost state.** A node that was enrolled and finds its state missing or unreadable makes a new one and refuses every intent as `state_lost` until `max_validity` plus 60 seconds have passed. Any intent that was signed before the loss has expired by then. When there is no policy to give `max_validity`, the node waits 86460 seconds.

A limit to say plainly: a node that is restored from an old copy of its state can accept an unexpired intent a second time. The window is at most the policy's `max_validity`, one hour by default. Restoring a node's state is a root action. The advice is to wait out the window.

Another: someone who controls the node's clock can make an expired intent that was never applied valid again. The generation rule still refuses it if a newer intent was applied.

## 7. What the signer sees

`sw approve <short reference>` fetches the intent and its signatures so far, runs the strict parser on it, and refuses to go on if the bytes are not canonical. Then it prints:

1. The request digest, `SHA-256` of the intent bytes, in full and in the short form the web page shows: the first 6 and last 4 hex characters.
2. The intent **in full, exactly as it will be signed.** No field is left out, none is reworded, and a long line is wrapped at the terminal's edge with a mark, never cut. A wrapped line continues indented by two spaces, so that no piece of it can be read as a line of its own.
3. A few lines of help, marked as help: how many signers the node's last reported policy asks for, when the report says (version 1's reports do not, C6 6), who has signed, as the keys of the signatures that Horizon holds, and how long is left.

Then it waits for the key. The digest is computed by `sw` from the bytes it fetched, never copied from what Horizon says. The web page shows the same digest, so a person can compare the two. If they differ, Horizon is lying to one of them.

```
$ sw approve 7k2f9qxm
Proposal 7k2f9qxm: deploy shop to app-1 (production)
Request digest 4ab5aa…fdfe

format = starwalk-intent
version = 1
id = 7k2f9qxm4a8b6c3d5e1g0h2j4n
...the whole intent...

Help: app-1 has not reported how many signers it asks for.
Signed so far: SHA256:Uk4q… . Expires in 59 minutes.
Touch your key to sign as admin-lead, or press Ctrl-C.
```

## 8. Worked example

Files are in `examples/`. They were made with a software stand-in for a security key, so no hardware was used. The stand-in follows C1 6.4, and OpenSSH accepts its signatures. A real key produces the same shape.

The intent, 428 bytes, request digest `sha256:4ab5aa23a53abeef62e9ce7efdee6476f86e60db5ca7f2e86aee9c1c0bcafdfe`:

```
format = starwalk-intent
version = 1
id = 7k2f9qxm4a8b6c3d5e1g0h2j4n
node = app-1
app = shop
environment = production
generation = 42
created = 1797603410
expires = 1797607010
proposer = admin-dev
action = deploy
reason = Release 2026.12.3: checkout fix
image = registry.example.com/shop@sha256:3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3
port = 8080
health = http:/healthz
health_wait = 30
memory_mb = 256
```

Signed by `admin-lead` (counter 12) and `admin-dev` (counter 3), both with the touch flag set. The signature of `admin-dev`:

```
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgWq92ZW
+dDa58CZvCsI/PvnGvkQTFBAuyUeuA82dJn0MAAAAEc3NoOgAAAA9zdGFyd2Fsay1pbnRl
bnQAAAAAAAAABnNoYTUxMgAAAGcAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAA
BAmfJQYolZjyFKhBRIBGF9kf8Rckbtit5eALlcogSSj2VIU2AAqJ+W5obdwcp5eD8Bg+tl
5CuvQLgahDSRPnhDBwEAAAAD
-----END SSH SIGNATURE-----
```

The two signers' keys are listed in the policy in C3. To check the signatures with OpenSSH, from the `examples/` folder:

```
ssh-keygen -Y verify -f allowed_signers_intent -I admin-lead -n starwalk-intent -s intent.admin-lead.sig < intent
ssh-keygen -Y verify -f allowed_signers_intent -I admin-dev  -n starwalk-intent -s intent.admin-dev.sig  < intent
```

Both print `Good "starwalk-intent" signature`. These must fail, and do: the same command with `-n starwalk-policy` (wrong namespace), and the same command after one byte of `intent` is changed.

Under the policy in C3, the intent needs 2 signers in production (`shop` is pinned to it). `admin-dev` may sign for `shop`, and `admin-lead` for every app. Both signatures have the touch flag. The node counts two people and accepts.

## 9. Open points

1. **The helper verifies again.** This changes `docs/design.md` section 4, where the agent verifies. The cost is one more copy of the verifier, in a root program. The gain is that a taken agent cannot feed the helper an intent. Rohan's call.
2. **Only `deploy` and `remove` in version 1.** A restart, a scale and the rest come with their own typed fields when a phase needs them.
3. **`not_before` and `after` are left out of version 1.** Section 3.2 says why.
4. **A node with no time daemon cannot accept intents.** It cannot know when an intent expires. The installer says so.
5. **The counter is not enforced** (C1 section 9).

## 10. Tests and fuzz targets for phase 1

- `intent_parse`: arbitrary bytes into the intent parser. Fuzz.
- `intent_fields`: every field at its boundary values, and every combination that must be refused.
- `intent_order`: one case for each refusal code in section 5, and a check that the checks run in the listed order.
- `image_registry`: look-alike host names, a port, user information in the reference, a tag instead of a digest, a registry that is not listed.
- `quorum`: two keys of one person count once. A software key under `power_software_keys = no`. A missing touch flag. A signer out of scope. An environment that wants user verification.
- `replay`: the same intent twice. A lower generation. A gap. A restart between the state write and the action. Lost state and the wait. A clock that is not synchronised.
- `health_check`: a bare connection to a port forwarder that has no app behind it (it must fail), a listener that belongs to another user (it must fail), a `tcp` hold that closes at once, an `http:` answer that is not a status line or has a bad status, and a slow starter that passes at the end.
- `deploy_switch`: the four steps of 3.1 on a real node: the app's own port and a temporary one, a failed first check (nothing changes), the switch, a failed second check (the old version comes back), and the old image kept until the second check has passed. A removed app frees its port.
- `approval_view`: what `sw approve` prints for the example, byte for byte, and a refusal on a non-canonical intent.
- `sshsig_vectors`: see C1 section 10. The files in `examples/` are the first vectors.

## 11. What an attacker gets

| If this happens | They get |
|---|---|
| Horizon changes an intent after it was approved | A refusal as `bad_signature`: the signature covers the exact bytes |
| Horizon shows one intent and has a person sign another | Nothing, if the person compares the digest. `sw` builds the digest and the text it shows from the bytes it signs, not from what Horizon says |
| Horizon replays an old signed intent | A refusal: the id is remembered, the intent has expired, and the generation is not higher |
| Horizon replays an old intent after the node's state was restored from a backup | An accepted intent, if it has not expired. At most `max_validity`, one hour by default. The advice is to wait it out |
| One signer in production | A refusal as `not_enough_signers`, if the policy asks for two |
| Two keys of one person | One signer, not two |
| A software key where the node wants hardware | A refusal as `key_type_denied` |
| A signature made without a touch | A refusal as `touch_required` |
| A signer acting outside their scope | A refusal as `scope_denied` |
| A taken agent process on the node | Nothing it can use: the helper verifies again and does not trust the agent. It can refuse to carry intents, and then the node does nothing |
| A taken Horizon that withholds intents | A node that does nothing, and a missing receipt that people can see |
| An intent for another node | A refusal as `wrong_node` |
| An intent that calls a production app `staging` to ask for fewer signers | A refusal as `wrong_environment` once the node knows the app or the policy pins it. For a new app the signers see the environment before they sign |
| A false name in `proposer` | Nothing: it carries no authority and each signer decides on what they read |
| A node whose clock someone controls | An old, never applied intent made valid again, if no newer one was applied. The node refuses all intents if its clock is not synchronised |
| An intent that uses up the generation numbers | A refusal as `generation_gap` beyond 1000, and the signers see the number before they sign |
| A reason text that tries to look like part of the intent | Nothing: the whole intent is shown as it is, one key per line, and the text cannot contain a line break |
