# C3 Node policy

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch A approved by Rohan, 18 Dec 2026: asked "Do you approve batch A?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 6 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". See `conventions.md` section 11.

Uses the rules in `conventions.md` (C1) and the intent in `intent.md` (C2).

## 1. Purpose

What a node allows is decided on the node. The policy is the file where that is written down: who may sign, how many signatures an environment needs, where images may come from, how big an app may be, and which extra powers are on. The platform can show it. Changing it is not an intent. Only root on the node can change the file, or the owner's key, through a signed bundle (C4).

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| Root, by hand | Writes the file. The installer writes the first one |
| The owner key, through a bundle | Replaces the file as a whole (C4) |
| The helper | Reads it for every intent. It is the only program that decides from it |
| The agent | Reads it only to report its version and digest, and what it asks of `sw` |

## 3. Format

Format name `starwalk-policy`, version 1. At most 65536 bytes.

### 3.1 Top level keys

| Key | Type | Required | Rule |
|---|---|---|---|
| `policy_version` | `uint` | yes | At least 1. Names this policy in reports and receipts. A bundle's version must go up (C4) |
| `applies_to` | `star(list(name))` | yes | `*`, or the nodes this policy is for. The node's own name must be in it |
| `max_validity` | `uint` | yes | 60 to 86400. The longest an intent may live, `expires` minus `created` |
| `registries` | `list(registry)` | yes | Where images may come from |
| `memory_mb_per_app` | `uint` | yes | A ceiling for each app, 16 to 65536 |
| `cpu_millis_per_app` | `uint` | no | A ceiling for each app, 50 to 64000. No ceiling if absent |
| `apps_max` | `uint` | yes | Most apps on this node, 1 to 200 (a report lists at most 200, C6) |
| `app_ports_first` | `port` | no | The first host port an app may be published on, 1024 or more. Default 20000. Added in revision 4 |
| `app_ports_last` | `port` | no | The last, not below `app_ports_first`. Default 20999. Added in revision 4 |
| `power_config` | `bool` | yes | Must be `no` in version 1 |
| `power_self_update` | `bool` | yes | Must be `no` in version 1 |
| `power_software_keys` | `bool` | yes | `yes` lets signers use software keys (C2 section 4) |

Every power is written out. A file with a missing power is refused: there are no defaults to guess.

### 3.2 Sections, in this order

**`[environment <name>]`**, up to 16

| Key | Type | Required | Rule |
|---|---|---|---|
| `signers` | `uint` | yes | 1 to 8. How many different people must sign |
| `verify_required` | `bool` | no | `yes` asks for the user verification flag too (a PIN). Default `no` |

**`[app <name>]`**, up to 256, optional. Pins an app to an environment.

| Key | Type | Required | Rule |
|---|---|---|---|
| `environment` | `name` | yes | Must be an environment in this file |

**`[signer <name>]`**, up to 64. The name is the person.

| Key | Type | Required | Rule |
|---|---|---|---|
| `key_1` | `pubkey` | yes | A key this person signs with |
| `key_2`, `key_3`, `key_4` | `pubkey` | no | More keys, used in order: each only if the one before it is there |
| `apps` | `star(list(name))` | yes | The apps this person may sign for |
| `actions` | `star(list(name))` | yes | The actions this person may sign for. `deploy` and `remove` in version 1 |

### 3.3 Rules the whole file must satisfy

- Every `[app]` names an environment that exists.
- A key appears once in the whole file. The same key under two people is refused.
- Every action named is one that version 1 knows.
- With `power_software_keys = no`, no signer has a software key. The file is refused, not quietly ignored in part.
- `applies_to` includes this node's name, or is `*`.
- The port range, with its defaults filled in, holds at least `apps_max` plus 8 ports: one stable port for each app, and some for the temporary ports of health checks (C2 3.1). A range that does not is refused.

A file that breaks any rule is refused as `bad_format`. A rule is a reason to refuse, never to repair.

## 4. The file on disk

The policy lives at `/etc/starwalk-node/policy`. The helper opens it only if all of this holds:

- It is a regular file, opened without following links.
- Owner root, group root, and no write bit for group or others.
- Every directory above it is owned by root and not writable by group or others.
- It is no larger than 65536 bytes. The helper reads it once into memory and parses that copy.

## 5. When it cannot be used

After every successful load the helper writes a copy to `/var/lib/starwalk-node/policy.last-good`, root only.

- If the file is invalid at the next load, the helper uses `policy.last-good` and reports `policy_invalid`. People see that in reports.
- If there is no last good copy, the helper refuses every intent as `policy_denied`. Reads still work.

It never guesses what a broken file meant. Fixing it is a root action.

## 6. The powers

- **`power_software_keys`.** Off unless root turns it on. It exists for people who are trying the platform out and have no security key. Every approval made with a software key is labelled as one in the receipt, in `sw` and on the web page. It cannot protect against a stolen or infected laptop. It does not let Horizon deploy.
- **`power_config`, `power_self_update`.** They have no actions yet. They are in the file so that its shape does not change when the actions arrive. They must be `no`.
- **Reserved: publishing on another address.** Version 1 publishes an app on `127.0.0.1` only (C2 3.1), and the file has no key for anything else. A key that names one is refused like any key the format does not list. The power arrives with the edge proxy in phase 3, off by default, and changed only by root.

A power is switched on only by root on the node. A bundle cannot widen a power (C4).

## 7. How it changes

- Root edits the file by hand. The helper reloads it and writes a receipt that says the policy changed.
- Or the owner signs a new one and Horizon relays it (C4).

Root on a node can always change that node's file. This contract does not pretend otherwise. What it adds is that reports and receipts carry the policy's version and digest, so a change by hand shows up. People can tell a policy that came from a signed bundle from one that did not.

## 8. The first policy

The installer writes it (design section 14). For one machine, from the signing key the user pasted in the wizard. For another server, `sw node add` writes it from the admin's registered key.

- `policy_version = 1`, `applies_to` the node's own name, `max_validity = 3600`.
- `registries` is the registry the sample app comes from. `memory_mb_per_app = 512`, `apps_max = 20`, and every power `no`. The port range is left out, so the default of 20000 to 20999 applies.
- Two environments, `production` and `staging`, each with `signers = 1`.
- One `[signer <the user's name>]`: the pasted key as `key_1`, `apps = *`, `actions = deploy,remove`.

With no key pasted yet, the file has no `signer` section and nobody can sign. The user adds one as root when they have a key.

## 9. Worked example

The policy of node `app-1`, 940 bytes, digest `sha256:4db191be57316c276f719367f74cf28c9583b94d8a511495f411277f2e5932ab`. It is in `examples/policy`. It has three signers, two environments, and one app pinned to production.

```
format = starwalk-policy
version = 1
policy_version = 7
applies_to = app-1
max_validity = 3600
registries = registry.example.com
memory_mb_per_app = 512
cpu_millis_per_app = 2000
apps_max = 20
power_config = no
power_self_update = no
power_software_keys = no

[environment production]
signers = 2

[environment staging]
signers = 1

[app shop]
environment = production

[signer admin-dev]
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFqvdmVvnQ2ufAmbwrCPz75xr5EExQQLslHrgPNnSZ9DAAAABHNzaDo=
apps = shop
actions = deploy,remove

[signer admin-lead]
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJ6B12kiBwAVITkJ3mfNuvQsZUrt//qKtehhz8AmABQkAAAABHNzaDo=
apps = *
actions = deploy,remove

[signer admin-ops]
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=
apps = *
actions = deploy,remove
```

Reading it with the intent in C2:

- `shop` is pinned to `production`, which needs 2 signers.
- `admin-dev` may sign only for `shop`. `admin-lead` and `admin-ops` may sign for any app.
- `power_software_keys = no`, so every key listed is a hardware key.

## 10. Open points

1. **A policy with a software key and `power_software_keys = no` is refused.** The alternative is to ignore those keys. Refusing tells root at once. Ignoring hides the mistake.
2. **Version 1 has no per app limits other than the node wide ceilings.** Per app overrides can be added as a key in `[app]`.
3. **A node with no signer cannot do anything but report.** This is on purpose: a fresh node is safe until someone adds a key.

## 11. Tests and fuzz targets for phase 1

- `policy_parse`: arbitrary bytes into the policy parser. Fuzz.
- `policy_rules`: one case for each rule in section 3.3 (the port range included: the defaults, fewer than `apps_max` plus 8 ports, a port under 1024, a last port below the first), and each field at its boundary, `apps_max` at 200 and at 201.
- `policy_file`: a link, a file owned by someone else, a group writable file, a writable parent directory, a file one byte over the limit.
- `policy_fallback`: an invalid file with a last good copy, and without.
- `policy_example`: the example parses, and writing it back gives the same bytes.

## 12. What an attacker gets

| If this happens | They get |
|---|---|
| Someone who is not root edits the file | Nothing: the helper refuses a file that is not root owned or is group or world writable |
| The file is a link to another file | A refusal: it is opened without following links |
| A broken policy is installed | The last good policy stays in force, and the break shows in reports. With none, every intent is refused |
| A policy that names a software key while software keys are off | A refusal, so a wrong file is noticed at once |
| A policy that widens a power, sent over the network | Nothing: only root changes a power, by hand |
| A taken Horizon that reports a different policy than the node has | A wrong screen. The node's own receipts carry the policy version and digest, and `sw` shows the node's, not Horizon's |
| Root on the node | Anything on that node, including its policy. The contract says so: root owns the node |
| A policy with an environment that asks for no signature | Not possible: `signers` is at least 1 |
