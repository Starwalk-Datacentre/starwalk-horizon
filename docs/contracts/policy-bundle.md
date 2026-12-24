# C4 Policy bundle

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch A approved by Rohan, 18 Dec 2026: asked "Do you approve batch A?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Revision 6 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". See `conventions.md` section 11.

**Revision 23 is approved and not built yet.** This text is what gets built next. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/policy-bundle.md).

Uses `conventions.md` (C1), `intent.md` (C2) and `node-policy.md` (C3).

## 1. Purpose

Without bundles, every change to who may sign on a node needs root on that node, by hand, on every server. With bundles, the owner signs a new policy once, offline, with a hardware key kept apart from the daily keys. Horizon carries it. Each node checks the owner's signature and installs it.

The owner key is therefore the most valuable key in the system. It never touches Horizon and never signs approvals. This contract says what a node checks, and what a bundle can never do.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| The owner, on their own machine | Writes a policy (C3) and signs it with the owner key. They are the only one who ever holds that key |
| Horizon | Stores the bundle and hands it to nodes. It can delay or withhold a bundle. It cannot make or change one |
| The node agent | Carries the bundle to the helper |
| The node's helper | Verifies the bundle, checks it, installs it, and says so in a receipt |
| Root on the node | Installs the owner file at enrolment, and can install a bundle from files by hand |

## 3. The owner file

`/etc/starwalk-node/owner` holds the keys the node trusts for bundles. Root writes it at enrolment, from the key the admin supplies. No bundle and no network message can change it.

Format name `starwalk-owner`, version 1. At most 2048 bytes.

| Key | Type | Required | Rule |
|---|---|---|---|
| `required` | `uint` | yes | 1 to 3. How many different owner keys must sign a bundle |
| `key_1` | `pubkey` | yes | An owner key |
| `key_2`, `key_3` | `pubkey` | no | More owner keys, used in order. Each only if the one before it is there. `required` is not more than the number of keys |

Owner keys are hardware keys (C1 6.5). A software owner key is refused, with no power to allow it. The file is checked on disk like the policy (C3 section 4). The example is in C1 section 3.7. A key appears once in the file.

A fleet that wants more than one person to hold the owner role uses `required = 2` and two or three keys. A single stolen owner key is then not enough.

## 4. The bundle

A bundle is a policy file (C3), of version 1 or 2, and one to three signature files. The signatures are made with namespace `starwalk-policy`, over the exact bytes of the policy file. The policy carries its own `policy_version` and `applies_to`, so there is no separate wrapper document: what is signed is what the node installs.

## 5. What a node does

The helper checks in this order and stops at the first refusal. The result goes in a receipt (C6).

| Step | Check | Refusal |
|---|---|---|
| 1 | The policy is at most 131072 bytes. At most 3 signature files, each at most 4096 bytes | `too_large` |
| 2 | Each signature is checked (C1 6.4, namespace `starwalk-policy`) against the owner keys. At least `required` different owner keys must pass | `bad_signature`, `unknown_signer`, `not_enough_signers` |
| 3 | Parse the policy under C1 3 and check every rule in C3 3.3 | `bad_format`, `bad_version` |
| 4 | `applies_to` is `*` or includes this node | `wrong_node` |
| 5 | `policy_version` is higher than the highest bundle version this node has accepted, and higher than the policy in force | `old_version` |
| 6 | Nothing is widened against the policy in force (section 6) | `power_widened` |
| 7 | Install. Record the version and the digest in the node's state (C10 6.1). Write a temporary file next to `policy` with the checks of C3 section 4. Flush it. Keep the old file as `policy.prev`. Rename the new one into place. Update `policy.last-good` | |
| 8 | Reload, and write a receipt with the result `installed` and the code `ok` (C6 5): the policy's version and digest, and a section for each signature | |

**Signatures (step 2).** An owner signature counts only if the touch flag is set. When no signature counts and one failed to verify, the refusal is the reason of the first that failed. In every other case of too few keys, no signature included, it is `not_enough_signers`.

A bundle has no expiry and no clock check. Its protection against replay is its version.

**A duplicate.** Delivery is at least once (C5 7), so the same bundle can arrive twice. A bundle whose bytes have the digest of the bundle last accepted is a duplicate and not a refusal: the helper answers with the receipt it already wrote, writes no new one, and does not run step 5 for it. A bundle with the same version and other bytes is `old_version`. If the journal no longer holds that receipt, because it was lost, the helper writes an `installed` one again.

Step 5 uses two floors on purpose. If the node's state is lost, the recorded version is lost, but the policy in force is on disk and still sets a floor. An old bundle cannot bring back a signer that a later one removed.

## 6. What a bundle cannot do

- Change the owner file. It is not part of a policy.
- Widen what the node allows. Only root does that, by hand. A bundle can take something away. Against the policy in force:
  - No `power_*` goes from `no` to `yes`. No new kind in `devices`, no new `device`, no other `home_card`, no new or other `mirror`. `docker` stays, or becomes `none`.
  - For each environment by its name: no new word in `clicks` or `accesses`, no folder in `lend` that is not one of today's or inside one, and `rights` not from `none` to `usual`.
  - An environment that is new gets at most what one environment of today has.
- Set `max_validity` above 86400, or break any other rule of C3.
- Reach another node. `applies_to` is checked on the node.
- Change the node's report key, its templates or the helper itself. They are not in a policy.

Signers, environments, apps, registries, limits and the waiting time can all change by bundle. That is the point.

What a policy of version 1 does not say counts as `none` (C3 3.5). So a bundle cannot bring the daily clicks to a server that still has the old form. Root does that once.

## 7. Relay

Horizon keeps each bundle's bytes and signatures and offers them to nodes in the agent protocol (C5). Nodes fetch them. Horizon can lie only by silence: it can hold a bundle back. Then a node keeps the policy it has.

That matters most when a bundle removes a signer. A node that has not received it still trusts the old key. Three things limit it. Reports carry each node's `policy_version`, so `sw` and the web page show which nodes are behind. Root can install a bundle from files with the same checks, for the urgent case. And an owner who removes a key can check the fleet's reported versions before treating the key as gone.

## 8. Rollback

A lower version is refused. To go back to an earlier policy, the owner signs that policy's text again as a new, higher version.

## 9. A lost or taken owner key

The owner file is replaced by root on each node, by hand, over the admin's own SSH. There is no remote way, because a remote way would be a way for a thief to do the same. Fleets that fear this use `required = 2`.

## 10. Root can always change the policy

Root on a node can edit its policy file with no bundle at all. This contract does not hide that. A node reports its policy's digest and whether it matches the last installed bundle. A policy that came from a hand edit shows as `local`, and one from a bundle as `bundle`. People can see which they have.

## 11. Worked example

The policy in C3 section 9 is the bundle's content. It is signed by the owner key with namespace `starwalk-policy`, counter 5, touch flag set. The owner file is in C1 section 3.7.

```
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgZhpiV/
kWfk+Yj5OBFrIVd0XNQc/msYParQoQpw75ySsAAAAEc3NoOgAAAA9zdGFyd2Fsay1wb2xp
Y3kAAAAAAAAABnNoYTUxMgAAAGcAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAA
BAxb/RCHK0BShuWNeIs9qsDt0rJ0r8PrJoh4RNCuHCNK3Da/IF0gSFwQ7+r/6hQW2NnI8n
a3c27F3hcaKbhE2+DAEAAAAF
-----END SSH SIGNATURE-----
```

To check it with OpenSSH, from the `examples/` folder:

```
ssh-keygen -Y verify -f allowed_signers_owner -I owner -n starwalk-policy -s policy.sig < policy
```

It prints `Good "starwalk-policy" signature for owner`. The same command with `-n starwalk-intent` fails.

On a node `app-1` whose policy in force is version 6, the helper accepts it: one owner key passes (`required = 1`), the file parses, `applies_to = app-1`, 7 is higher than 6, and all three powers of this version 1 policy are `no`, so nothing is widened.

## 12. Open points

1. **A bundle cannot widen anything.** The daily clicks and the small accesses reach an older server only through root, once for each server. A fleet feels that. One command for all servers is left for the work on several servers.
2. **No expiry or valid from time.** The plan listed a valid from time. Nothing needs it, and a bundle that expires could lock a fleet out of its own changes.
3. **Owner keys are hardware keys only,** with no switch to allow software.

## 13. Tests and fuzz targets

- `owner_parse`: arbitrary bytes into the owner file parser. Fuzz.
- `bundle_order`: one case for each refusal in section 5, in order.
- `bundle_quorum`: `required = 2` with one signature, two signatures from one key, two keys. A key that belongs to an admin and not to the owner.
- `bundle_floor`: lost state with an old bundle, a bundle equal to the policy in force, a lower one.
- `bundle_powers`: a power from `no` to `yes` is refused, from `yes` to `no` is accepted.
- `bundle_install`: a crash after each step of section 5 step 7 leaves either the old policy or the new one, never a mix.
- `bundle_duplicate`: the same bundle twice gives one receipt and no refusal, and the same version with other bytes is `old_version`.
- `bundle_example`: the files in `examples/` pass, with OpenSSH and with our verifier.

With revision 23. Each name is a test that must exist before the part it names is done: `bundle_cannot_widen_anything`, `new_environment_gets_no_more_than_one_of_today`.

## 14. What an attacker gets

| If this happens | They get |
|---|---|
| Horizon forges or alters a bundle | A refusal as `bad_signature`: only the owner key can sign |
| Horizon replays an old bundle | A refusal as `old_version`, even after the node's state was lost |
| Horizon holds a bundle back | A node that keeps its old policy. If the bundle removed a signer, that signer still works on that node until it is updated. Reports show which nodes are behind |
| A bundle for another node | A refusal as `wrong_node` |
| A bundle that turns on a power, or adds a click, an access, a folder, a device or a mirror | A refusal as `power_widened` |
| An admin's key signing a bundle | A refusal as `unknown_signer`: the owner file lists owner keys only, and the namespace is different |
| One stolen owner key where `required = 1` | The power to add any signer on every node it reaches. This is the worst single loss in the system. Keep the key offline, and use `required = 2` for a fleet |
| One stolen owner key where `required = 2` | Nothing alone |
| A change to the owner file by the network | Not possible: only root writes it |
| Root on the node | Anything on that node, including its policy and its owner file |
