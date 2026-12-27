# C3 Node policy

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch A approved by Rohan, 18 Dec 2026: asked "Do you approve batch A?", he answered "Approve it". A change starts here, as a dated revision. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 6 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". Revision 23 of 24 Dec 2026 was approved by Rohan on 24 Dec 2026: asked "Do you approve contracts revision 23, points A to J?", he answered "Approve it". Revision 24 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve the design and contracts revision 24, so I start with part 1?", he answered "Start building". Revision 25 of 25 Dec 2026 was approved by Rohan on 25 Dec 2026: asked "Do you approve contracts revision 25, points A, B and C?", he answered "Approve all three". Revision 32 of 27 Dec 2026 was approved by Rohan on 27 Dec 2026: asked "Do you approve contracts revision 32, points A to F?", he answered "Approve A to F". See `conventions.md` section 11.

**Revisions 23 and 24 are approved and not built yet.** This text is what gets built next. What release 0.1.0 does is in [this file at the tag `v0.1.0`](https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/v0.1.0/docs/contracts/node-policy.md).

Uses the rules in `conventions.md` (C1), and the approval and the click in `intent.md` (C2).

## 1. Purpose

What a node allows is decided on the node. The policy is the file where that is written down: who may sign, how many signatures an environment needs, what a click may do, where images may come from, what an app may be given, and which extra powers are on. The platform can show it. Changing it is not an approval. Only root on the node can change the file, or the owner's key, through a signed bundle (C4).

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| Root, by hand | Writes the file. The installer writes the first one |
| The owner key, through a bundle | Replaces the file as a whole (C4) |
| The helper | Reads it for every approval and every click. It is the only program that decides from it |
| The agent | Reads it only to report its version and digest, and what it asks of `sw` |

## 3. Format

Format name `starwalk-policy`, version 2. At most 131072 bytes and 4096 lines. A file of version 1 stays valid for good (3.5). Sections 4 and 5, about the file on disk, hold for both.

### 3.1 Top level keys

In this order:

| Key | Type | Required | Rule |
|---|---|---|---|
| `policy_version` | `uint` | yes | At least 1. Names this policy in reports and receipts. A bundle's version must go up (C4) |
| `applies_to` | `star(list(name))` | yes | `*`, or the nodes this policy is for. The node's own name must be in it |
| `max_validity` | `uint` | yes | 60 to 86400. The longest an approval may live, `expires` minus `created` |
| `registries` | `list(registry)` | yes | Where images may come from |
| `mirror` | `<registry> <registry>[/<path>]`, repeated, sorted | no | Once for each registry. Images of the first come from the second. Root trusts it for which content a name has |
| `memory_mb_per_app` | `uint`, 16 to 65536 | no | The most that one app may have. An approval without a number gets this one. No limit if absent |
| `cpu_millis_per_app` | `uint`, 50 to 64000 | no | The same |
| `apps_max` | `uint`, 1 to 500 | no | 500 if absent |
| `log_mb` | `uint`, 1 to 1024 | no | How much of the log of one container the server keeps, in MB. 10 if absent. It holds from the container's next start |
| `app_ports_first` | `port` | no | The first host port an app may be published on, 1024 or more. Default 20000 |
| `app_ports_last` | `port` | no | The last. Default 20999. The range has at least 64 ports. No free one is `no_port` |
| `docker` | `none`, or an environment | yes | Whether this server shows what runs in Docker, and whose rules hold for it |
| `devices` | `set` of `graphics`, `serial`, `tuner` | yes | The kinds that may be lent (6.1) |
| `device` | `<name> <path in /dev>`, repeated, sorted | no | One more device, by root. The path has the form of `folder` (C1 3.4) and starts with `/dev/` |
| `home_card` | a name of a network card, 1 to 15 characters, with the form of a `tag` (C1 3.4) | no | For `home`. Absent: the one that leads to the internet |
| `power_config`, `power_self_update` | `no` | yes | They have no actions yet (section 6) |
| `power_server_docker`, `power_server_network` | `bool` | yes | Root's switch for the two accesses that give away the server |
| `power_software_keys` | `bool` | yes | `yes` lets signers use software keys (C2 section 4) |

Every power is written out. A file with a missing power is refused: there are no defaults to guess.

### 3.2 Sections, in this order

**`[environment <name>]`**, up to 16, every key required

| Key | Type | Meaning |
|---|---|---|
| `signers` | `uint`, 1 to 8 | How many different people must sign |
| `verify_required` | `bool` | `yes` asks for the user verification flag too (a PIN or a fingerprint) |
| `clicks` | `set` of `backup, restart, start, stop, undo, update` | What a click may do. `self-off` and `lock` are always allowed |
| `accesses` | `set` of `all-rights, containers, device, docker, home, open, server-docker, server-network, vpn` | What a person may allow here. `open` is for the key `open` of an approval (C2 3), and was added in revision 32. The two of the server need the power too, else the file is refused |
| `rights` | `usual` or `none` | With `none`, each container says `rights = none` |
| `lend` | `set` of folders | What may be lent: these folders and all inside. No `,` and no space in a path. A folder with a space in its name can be lent by naming the one above it |
| `wait_days_min` | 0 to 30 | The least that `wait_days` may be. A person can still take a version with `take` |
| `memory_named` | `bool` | With `yes`, the app says `memory_mb` |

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
| `actions` | `star(list(name))` | yes | `deploy` and `remove`. C2 3.1 says which action of an approval needs which |

### 3.3 Rules the whole file must satisfy

- Every `[app]` names an environment that exists. So does `docker`, unless it is `none`. So no environment of version 2 is called `none`.
- A key appears once in the whole file. The same key under two people is refused.
- Every action named is `deploy` or `remove`.
- With `power_software_keys = no`, no signer has a software key. The file is refused, not quietly ignored in part.
- An environment has `server-docker` in `accesses` only with `power_server_docker = yes`, and `server-network` only with `power_server_network = yes`.
- No folder in `lend` and no `device` is one that is never lent (6.1).
- `applies_to` includes this node's name, or is `*`.
- The port range, with its defaults filled in, holds at least 64 ports. In version 1 it holds at least `apps_max` plus 8.

A file that breaks any rule is refused as `bad_format`. A rule is a reason to refuse, never to repair.

### 3.4 The three sets

| Key | Normal | Careful | Strict |
|---|---|---|---|
| `signers` | 1 | 1 | 2 |
| `clicks` | all six | all but `update` | `none` |
| `accesses` | all but the two of the server | the same | `none` |
| `rights` | `usual` | `usual` | `none` |
| `lend` | `/media,/mnt,/srv` | the same | `none` |
| `wait_days_min`, `memory_named` | 0, `no` | 0, `no` | 3, `yes` |

They are a help for writing the file, not a word in it. Root sets one with `swn rules set production strict` (C10 4.6), and can change each line. For `strict` the command wants two people with keys in the file. Else nobody could deploy.

In words:

| Set | Start, stop, restart, undo, backup | Update | Anything new | Rights, folders, special access |
|---|---|---|---|---|
| Normal | click | click | one person | the usual rights, folders from `/mnt`, `/media` and `/srv`, the six small accesses, opening an app in the home network |
| Careful | click | touch | one person | the same |
| Strict | touch | touch | two people | none, no folders, no access. Three days of waiting at least, and every app names its memory |

On a strict server one person with a key is enough for the first two columns. They add nothing that was not allowed.

### 3.5 A policy of version 1

It stays valid. What it does not say is closed: `clicks`, `accesses`, `rights`, `lend`, `devices` and `docker` are `none`, `wait_days_min` is 0, `memory_named` is `no`. Its limits hold. So an updated server does what it did before, until root changes it.

`sw node add ... --replace` asks once: "Allow the daily clicks here, as on a new server?" A yes writes the new form with the Normal set, and keeps the server's own registries, people and limits. On Horizon's own machine `sudo swn rules set production normal` does the same.

The keys of version 1, at most 65536 bytes. At the top, in this order:

| Key | Type | Required | Rule |
|---|---|---|---|
| `policy_version`, `applies_to`, `max_validity`, `registries` | as in 3.1 | yes | |
| `memory_mb_per_app` | `uint` | yes | A ceiling for each app, 16 to 65536 |
| `cpu_millis_per_app` | `uint` | no | A ceiling for each app, 50 to 64000. No ceiling if absent |
| `apps_max` | `uint` | yes | Most apps on this node, 1 to 200 |
| `app_ports_first`, `app_ports_last` | `port` | no | As in 3.1. The last is not below the first |
| `power_config`, `power_self_update` | `bool` | yes | Must be `no` |
| `power_software_keys` | `bool` | yes | As in 3.1 |

`[environment <name>]`, up to 16, has `signers` (required) and `verify_required` (default `no`). `[app <name>]` and `[signer <name>]` are as in 3.2.

## 4. The file on disk

The policy lives at `/etc/starwalk-node/policy`. The helper opens it only if all of this holds:

- It is a regular file, opened without following links.
- Owner root, group root, and no write bit for group or others.
- Every directory above it is owned by root and not writable by group or others.
- It is no larger than 131072 bytes. The helper reads it once into memory and parses that copy.

## 5. When it cannot be used

After every successful load the helper writes a copy to `/var/lib/starwalk-node/policy.last-good`, root only.

- If the file is invalid at the next load, the helper uses `policy.last-good` and reports `policy_invalid`. People see that in reports.
- If there is no last good copy, the helper refuses every approval and every click as `policy_denied`. Reads still work.

It never guesses what a broken file meant. Fixing it is a root action.

## 6. The powers

- **`power_software_keys`.** Off unless root turns it on. It exists for people who are trying the platform out and have no security key. Every approval made with a software key is labelled as one in the receipt, in `sw` and on the web page. It cannot protect against a stolen or infected laptop. It does not let Horizon deploy.
- **`power_server_docker`, `power_server_network`.** Root's switch for the two accesses that give away the server (C2 3.7). An app with the server's own Docker owns the server. An app with the server's network reaches all that the server reaches. With the switch on, each such app still takes a touch, and so does each of its updates.
- **`power_config`, `power_self_update`.** They have no actions yet. They are in the file so that its shape does not change when the actions arrive. They must be `no`.
- **Reserved: publishing on another address.** An app is published on `127.0.0.1` only (C2 3.1), and the file has no key for anything else. A key that names one is refused like any key the format does not list. The power arrives with the work on opening apps to the outside, off by default, and changed only by root.

A power is switched on only by root on the node. A bundle cannot widen a power (C4).

The installer, which root runs, writes the first rules of a new node: the daily clicks, the six small accesses, and lending from `/mnt`, `/media` and `/srv`. Root can switch each of them off.

### 6.1 What is never lent

Not even when the policy says so. A policy that names one is refused.

- **Folders.** `/` itself. Everything in or above these: `/bin`, `/boot`, `/dev`, `/etc`, every folder whose name starts with `/lib`, `/proc`, `/run`, `/sbin`, `/sys`, `/usr`, `/var/run`, `/var/lib/containerd`, `/var/lib/containers`, `/var/lib/docker`, every folder whose name starts with `/var/lib/starwalk`, and `/var/snap/docker`. So `/var` and `/var/lib` are refused too, and `/var/www` is not. `/home` and `/root` as a whole: a folder in them can be lent. The real path counts, with every link followed.
- **Devices,** by the first name below `/dev/`, with all inside it:

| What | Names |
|---|---|
| Disks and their parts | `block`, `disk`, `mapper`, and all that start with `bcache`, `dm-`, `drbd`, `hd`, `loop`, `mmcblk`, `nbd`, `nvme`, `rbd`, `sd`, `vd`, `xvd`, `zram`. `md`, `mtd`, `pmem`, `ram`, `sr` and `zd`, alone or with a number |
| Memory | `core`, `cpu`, `kmem`, `kmsg`, `mem`, `nvram`, `port` |
| Consoles | `console`, `ptmx`, `pts`, all that start with `vcs`. `fd` and `tty`, alone or with a number |
| Keyboards and mice | `input`, `psaux`, all that start with `hidraw`, `mouse`, `uhid`, `uinput` |
| Raw USB | `bus`, `usb` alone or with a number, all that start with `usbmon` |
| Raw disk access | `bsg`, `char`, `sg` alone or with a number |
| The security chip | All that start with `tpm` |

`ttyUSB0`, `ttyACM0` and `ttyS0` are serial ports and no consoles, so they are not on the list.

The kinds that `devices` names, and what belongs to them:

| Kind | Devices |
|---|---|
| `graphics` | `/dev/dri/*`, `/dev/kfd` |
| `serial` | `/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/serial/by-id/*` |
| `tuner` | `/dev/dvb/*` |

## 7. How it changes

- Root changes a line with `swn rules` (C10 4.6), or edits the file by hand. The helper loads it and writes a receipt that says the policy changed.
- Or the owner signs a new one and Horizon relays it (C4).

Root on a node can always change that node's file. This contract does not pretend otherwise. What it adds is that reports and receipts carry the policy's version and digest, so a change by hand shows up. People can tell a policy that came from a signed bundle from one that did not.

## 8. The first policy

The installer writes it (design section 14). For one machine, from the signing key the user pasted in the wizard. For another server, `sw node add` writes it from the admin's registered key.

- `policy_version = 1`, `applies_to` the node's own name, `max_validity = 3600`, no limits, every power `no`, `devices = graphics,serial,tuner`. The port range is left out, so the default of 20000 to 20999 applies.
- Two environments, `production` and `staging`. Both are Normal (3.4).
- `docker = production` after a yes to the question whether to show what runs in Docker (C9 8), else `none`.
- `registries` are these twelve: `codeberg.org`, `data.forgejo.org`, `docker.elastic.co`, `docker.io`, `gcr.io`, `ghcr.io`, `lscr.io`, `mcr.microsoft.com`, `public.ecr.aws`, `quay.io`, `registry.gitlab.com`, `registry.k8s.io`. 473 of 496 real compose files need no other. 15 name one more, which root adds with one command. The rest must be built first, and Horizon does not build yet.
- One `[signer <the user's name>]`: the pasted key as `key_1`, `apps = *`, `actions = deploy,remove`.

With no key pasted yet, the file has no `signer` section and nobody can sign. The user adds one as root when they have a key.

## 9. Worked example

**The policy of a new server,** without its last lines for `staging` and the signer. All of it is in `examples/policy-2`:

```text
format = starwalk-policy
version = 2
policy_version = 1
applies_to = app-1
max_validity = 3600
registries = codeberg.org,data.forgejo.org,docker.elastic.co,docker.io,gcr.io,ghcr.io,lscr.io,mcr.microsoft.com,public.ecr.aws,quay.io,registry.gitlab.com,registry.k8s.io
docker = production
devices = graphics,serial,tuner
power_config = no
power_self_update = no
power_server_docker = no
power_server_network = no
power_software_keys = no

[environment production]
signers = 1
verify_required = no
clicks = backup,restart,start,stop,undo,update
accesses = all-rights,containers,device,docker,home,open,vpn
rights = usual
lend = /media,/mnt,/srv
wait_days_min = 0
memory_named = no
```

**A policy of version 1.** The policy of node `app-1`, 940 bytes, digest `sha256:4db191be57316c276f719367f74cf28c9583b94d8a511495f411277f2e5932ab`. It is in `examples/policy`. It has three signers, two environments, and one app pinned to production.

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

Reading it with `examples/intent`, an intent of version 1 for the app `shop`:

- `shop` is pinned to `production`, which needs 2 signers.
- `admin-dev` may sign only for `shop`. `admin-lead` and `admin-ops` may sign for any app.
- `power_software_keys = no`, so every key listed is a hardware key.

## 10. Open points

1. **A policy with a software key and `power_software_keys = no` is refused.** The alternative is to ignore those keys. Refusing tells root at once. Ignoring hides the mistake.
2. **The policy has no limits for a single app,** only the most that each app may have. An approval can say less.
3. **A node with no signer cannot do anything but report.** This is on purpose: a fresh node is safe until someone adds a key.

## 11. Tests and fuzz targets

From phase 1, for a policy of version 1:

- `policy_parse`: arbitrary bytes into the policy parser. Fuzz.
- `policy_rules`: one case for each rule in section 3.3 (the port range included: the defaults, fewer than `apps_max` plus 8 ports, a port under 1024, a last port below the first), and each field at its boundary, `apps_max` at 200 and at 201.
- `policy_file`: a link, a file owned by someone else, a group writable file, a writable parent directory, a file one byte over the limit.
- `policy_fallback`: an invalid file with a last good copy, and without.
- `policy_example`: the example parses, and writing it back gives the same bytes.

With revision 23. Each name is a test that must exist before the part it names is done: `old_policy_allows_nothing_new`, `the_three_sets_as_written`, `system_folders_are_never_lent`, `links_to_system_folders_are_never_lent`, `disks_and_keyboards_are_never_lent`. Fuzz target: `policy_2`.

## 12. What an attacker gets

| If this happens | They get |
|---|---|
| Someone who is not root edits the file | Nothing: the helper refuses a file that is not root owned or is group or world writable |
| The file is a link to another file | A refusal: it is opened without following links |
| A broken policy is installed | The last good policy stays in force, and the break shows in reports. With none, every approval and every click is refused |
| A policy that names a software key while software keys are off | A refusal, so a wrong file is noticed at once |
| A policy that widens a power, sent over the network | Nothing: only root changes a power, by hand |
| A policy that would lend a system folder, a link to one, or a disk | A refusal of the whole file |
| A dangerous device that is not on the list in 6.1 | Nothing by itself. Root has to name it on the server first, and then a person has to allow it to an app |
| A taken Horizon, on a server with the Normal set | The daily clicks, for apps that people allowed (C2 12). On a server set to Strict: none |
| A taken Horizon that reports a different policy than the node has | A wrong screen. The node's own receipts carry the policy version and digest, and `sw` shows the node's, not Horizon's |
| Someone in the group `docker` on the node | The node, as without Horizon. Docker gives that group root |
| Root on the node | Anything on that node, including its policy. The contract says so: root owns the node. It shows in the receipts, unless root hides it |
| A policy with an environment that asks for no signature | Not possible: `signers` is at least 1 |
