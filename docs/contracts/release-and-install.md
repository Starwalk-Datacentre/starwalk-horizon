# C9 Release and install

Status: **frozen.** Written by the platform agent, 18 Dec 2026. Batch C approved by Rohan, 18 Dec 2026: asked "Approve batch C?", he answered "Approve it". A change starts as a dated revision in `conventions.md` section 11. Revision 4 of 19 Dec 2026 (batch D) was approved by Rohan on 19 Dec 2026: asked "Approve batch D?", he answered "Approve it". Revision 5 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 5, as proposed, to the contracts?", he answered "Approve it". Revision 6 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 6, as proposed, to the contracts?", he answered "Approve it". Revision 7 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply revision 7, as proposed, to the contracts?", he answered "Approve it". Revision 9 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply contract revision 9?", he answered "Apply it". Revision 10 of 20 Dec 2026 was approved by Rohan on 20 Dec 2026: asked "Apply contract revision 10?", he answered "Apply it (Recommended)". Revision 11 of 21 Dec 2026 was approved by Rohan on 21 Dec 2026: asked "Do you want to keep all four, or discuss them?", he answered "Keep all four". Revision 13 of 22 Dec 2026 was approved by Rohan on 22 Dec 2026: asked "Apply contract revision 13?", he answered "Apply it". Revision 19 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve revision 19 with proposals A to E?", he answered "Approve it". Revision 20 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve revision 20 with points A to C?", he answered "Approve it". Revision 21 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Do you approve contracts revision 21, points A to E?", he answered "Approve it". Revision 22 of 23 Dec 2026 was approved by Rohan on 23 Dec 2026: asked "Where should the installer's "Stuck?" link go for rc.3?", he answered "The guide on GitHub". See `conventions.md` section 11.

Uses `conventions.md` (C1), `node-policy.md` (C3), `policy-bundle.md` (C4), `access.md` (C7) and `proposal-api.md` (C8). The screens for this contract are in the design canvas: Install, Setup 1 to 6 and First run home. Core's install pages are the model: `docs/install.md` and `docs/verifying-releases.md` in starwalk-ca.

## 1. Purpose

A first install should be one installer and one link, from files that anyone can check, and it should be removable and upgradable with a way back. This contract fixes the release files and how they are checked, what the installer does and prints, what is put where and under which user, the setup program, the node install, and the commands that look after an install.

Finishing setup right after installing is the user's job (Rohan). If they have to leave, they stop the machine.

## 2. Who writes it and who reads it

| Who | Does |
|---|---|
| The release workflow, in CI | Builds, signs with Sigstore and attaches the files (Rohan, 18 Dec 2026). It deploys nothing and holds no long lived secret |
| `get.sh`, the installer | Run by the user as root. Checks, downloads, verifies, installs and starts setup |
| `swh` | The root tool on the Horizon host: doctor, upgrade, uninstall, backup, recover, and the steps of setup that need root |
| The setup program (`swh-setup`) | The first run wizard, on the loopback only |
| `sw` | On the admin's machine. Verifies the release and puts the node software on a node (C8 6) |

## 3. The release

For a version `<v>` and `<arch>` of `x86_64` or `aarch64`:

| File | What it is |
|---|---|
| `get.sh` and `get.sh.sigstore.json` | The installer. A person reads it before running it |
| `starwalk-<v>-<arch>.tar.gz` and its `.sigstore.json` | The release: every program, the unit files, the templates, the word list and the common passwords list, the docs |
| `sw-<v>-<os>-<arch>.tar.gz` and its `.sigstore.json` | The admin's tool `sw` alone, for `<os>` of `linux` or `macos`, so that an admin on a Mac needs no Linux release. There is no Windows build in version 1 |
| `node-install.sh` and its `.sigstore.json` | The node installer |
| `starwalk-<v>-<arch>.spdx.json`, `.cdx.json` | The list of what is in each binary |
| `starwalk-<v>.intoto.jsonl` | Build provenance |
| `SHA256SUMS` and `SHA256SUMS.sigstore.json` | SHA-256 of every file above except the `.sigstore.json` bundles, signed |

`.deb` and `.rpm` packages come later, built from the tarball.

Everything is signed in CI with Sigstore, keyless, as core does. The identity to check is `https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/v<v>`, issued by `https://token.actions.githubusercontent.com`. The owner is `Starwalk-Datacentre` and the repository is `starwalk-horizon`, in place of `<owner>` and `<repo>`.

The tarball holds these programs: `starwalk-horizon-web`, `starwalk-horizon-agent`, `starwalk-horizon-parse`, `starwalk-horizon-issuer`, `starwalk-horizon-setup`, `swh`, `starwalk-node`, `starwalk-node-priv` and `sw`.

## 4. How a release is checked

`get.sh`, `swh upgrade` and `sw` do the same:

1. Download `SHA256SUMS` and the file wanted. Check the file against `SHA256SUMS`.
2. If `cosign` is installed, verify `SHA256SUMS.sigstore.json` against the identity in section 3. A mismatch stops everything.
3. If `cosign` is not installed, say so in the output. With `SW_REQUIRE_SIGNATURE=1`, refuse.

The checksum alone catches a damaged download. The signature is what proves the files came from this project's release workflow.

### 4.1 `sw` on a person's computer

```
curl -fsSL https://gethorizon.starwalk.tech | sh -s -- sw
```

`get.sh sw [version]` runs on Linux and macOS, on `x86_64` and `aarch64`, and does not need root. It checks `SHA256SUMS` and the `sw` archive of that system as above. It then puts one file in place, `/usr/local/bin/sw`, owner root, mode 0755. If it does not run as root it uses `sudo` for this step alone, and says so first. Root owns the file because `sw` shows a person what they approve, so no program they run may replace it. The script prints the version it installed and the next command. On a Mac without Homebrew's OpenSSH it also prints `brew install openssh`, because `sw` cannot sign without it. It changes no shell settings, starts nothing, and never takes `sw` from a Horizon.

## 5. The installer

The user downloads it, reads it, and runs it:

```
curl -fsSL https://gethorizon.starwalk.tech -o get.sh
less get.sh
sudo bash get.sh
```

`https://gethorizon.starwalk.tech` redirects to the `get.sh` of the newest release, and the redirect moves with each release. `get.sh` holds the version of the release it belongs to, and installs that one when no other is named. CI checks that it is the version in `Cargo.toml`. People pipe the script into a shell, so nothing in it runs until the whole of it has arrived.

It installs software only. It never creates an instance, it is safe to run again, and it prints numbered steps in core's style (`docs/output.md` in starwalk-ca): a mark for each step, a spinner on a terminal, plain lines when piped, and the output of system tools shown only when one fails.

### 5.1 The steps

| Step | Does | Refusal |
|---|---|---|
| 1 Checking this host | The checks in section 5.2 | Exit 2 |
| 2 Checking the clock | systemd reports a synchronised clock (`timedatectl show --property=NTPSynchronized` gives `yes`) | Exit 2, with "this host has no time daemon" |
| 3 Downloading | The release, checked as in section 4 | Exit 1 |
| 4 Installing the software | Users, directories and units (section 6). Nothing is started | Exit 1 |
| 5 Checking ports | 8443 and 9443 are free, and 7443 is free on the loopback | Exit 2, naming the program that holds it if known |
| 6 Starting setup | The issuer, and the setup program on `127.0.0.1:7443` | Exit 1 |

### 5.2 The host checks

| Check | Needs | If not |
|---|---|---|
| Root | The installer runs as root | Exit 2, "run it with sudo" |
| Distribution | Debian 12 or later, Ubuntu 22.04 or later, RHEL, Rocky or Alma 9 or later, a current Fedora, Arch | Exit 2, naming it |
| Architecture | `x86_64` or `aarch64` | Exit 2 |
| systemd | It is PID 1 | Exit 2 |
| Key sealing | `systemd-creds`, in systemd 250 or later | Falls back to plain key files that only root can read, passed to the issuer with `LoadCredential=` (systemd 247 and later), and the output says which |
| Disk | 1 GiB free in `/opt` and in `/var` | Exit 2 |
| Memory | 1 GiB | A warning |
| Firewall | `ufw` or `firewalld` active | Prints the rules to add. Changes nothing |
| Containers | Rootless Podman, `uidmap`, `dbus-user-session`, user namespaces, cgroup v2 with `cpu`, `memory` and `pids` delegated (section 9) | Information only. The wizard does not offer "This machine" and shows the install command instead, because the installer adds no system packages |

### 5.3 What it prints at the end

```
Setup is ready. Finish it now. If you have to leave, stop this machine.

  1  On your own computer, run:
       ssh -L 7443:127.0.0.1:7443 you@10.0.0.5
  2  Then open this link:
       http://localhost:7443/setup?code=7K2F9QXM

  On this machine's own screen? Open the link there. No tunnel needed.

  Stuck? https://github.com/Starwalk-Datacentre/starwalk-horizon/blob/main/docs/guide/quick-start.md
```

The address in the tunnel line is the one the installer can see (from the SSH session, or the host's first address). On a cloud server it may be a private address, so the wizard asks the user to check it (Setup 3).

### 5.4 What it never does

It starts nothing that listens on the network. It does not change a firewall. It does not install packages that are not its own. It does not ask a question.

### 5.5 Running it again

While setup is unfinished, it starts setup again with a new code. When setup has finished and Horizon is installed it exits 3 and says so: a new package for a person is `swh recover` (C7 11).

A host has **kept data** when setup has finished and `/opt/starwalk/current` is not there, which is what `swh uninstall` leaves. There the installer puts Horizon back, without asking:

1. It checks the host, the clock and the release, as steps 1 to 3 do.
2. It stops, and changes nothing, when a kept database is newer than this release reads, or when a CA key file is missing. It says which.
3. It puts back the users, the folders with their owners and modes, the programs, `/usr/bin/swh` and the units.
4. It writes the issuer's drop-in again, for the key files that were kept. Without it the issuer holds no keys: pages load, and nothing can be issued, renewed or backed up.
5. It checks the ports, starts Horizon and runs `doctor`.

There is no wizard, code or new access package. People sign in as before. A node on the same machine is not touched. A release newer than the data moves the data forward, as an upgrade does, and keeps no snapshot. If step 3 or a later one fails, it says which. `swh` is then installed, so `swh doctor` and `swh uninstall` work.

### 5.6 Exit codes

`0` done. `1` failed, with the step. `2` the host cannot be used, with the check. `3` already set up and installed. `64` wrong use.

## 6. What goes where

One machine and two use the same layout. A node (section 9) adds its own.

**Users** (system accounts, no home, shell `nologin`): `swh-web`, `swh-agent`, `swh-parse`, `swh-issuer`, `swh-setup`. Groups: `swh-issuer-clients` (web and agent, to reach the issuer), `swh-inbox` (agent writes, parse reads, and both read the node registry), `swh-view` (parse writes, web reads), `swh-outbox` (web writes, agent reads). A directory that names a group has the setgid bit, so the files made in it take that group, and its files are 0640 unless the table says otherwise.

| Path | Owner and mode | Holds |
|---|---|---|
| `/opt/starwalk/releases/<v>/`, `/opt/starwalk/current` | root, 0755 | The release, and a link to the one in use |
| `/usr/bin/swh` | root | A link to `current` |
| `/etc/starwalk/horizon.conf` | root, 0644 | The config (section 7) |
| `/var/lib/starwalk/issuer/` | `swh-issuer`, 0700 | The issuer's own state: the address, and a record of the serials it issued for each node (C10 8). No key is kept here |
| `/var/lib/starwalk/sealed/` | root, 0700 | The sealed CA keys, `access-ca-key.cred` and `agent-ca-key.cred`. On a host without `systemd-creds`, the same two keys as plain files that only root can read |
| `/var/lib/starwalk/public/` | `swh-issuer`, 0755, files 0644 | The two CA roots and the denylist |
| `/var/lib/starwalk/issued/web/` | `swh-issuer`, group `swh-web`, 0750 | `identity.pem`: the people listener's key and certificate in one file, so that they always match (C10 8) |
| `/var/lib/starwalk/issued/agent/` | `swh-issuer`, group `swh-agent`, 0750 | `identity.pem`: the agent listener's key and certificate in one file |
| `/var/lib/starwalk/web/` | `swh-web`, 0700 | `app.db`: people, serials and certificate digests, sessions, proposals, signatures |
| `/var/lib/starwalk/agent/` | `swh-web`, group `swh-inbox`, 0750 | The node registry: one `starwalk-noderecord` for each node, with its pinned report key (C10 9.4) |
| `/var/lib/starwalk/listener/` | `swh-agent`, 0700 | The position that Horizon holds for each node, for `STORED` (C10 9.3) |
| `/var/lib/starwalk/inbox/` | `swh-agent`, group `swh-inbox`, 0770 with the setgid bit | Verified frames from nodes, waiting for the parse process, and `bad/` for the ones that failed a check (C10 9.1) |
| `/var/lib/starwalk/outbox/` | `swh-web`, group `swh-outbox`, 0750 | Work and reads for nodes, in one folder for each node (C10 9.2) |
| `/var/lib/starwalk/view/` | `swh-parse`, group `swh-view`, 0750 | `view.db`, what the pages show about nodes |
| `/var/lib/starwalk/bootstrap/` | `swh-setup`, group `swh-web`, 0770, files 0660 | Setup's hand over files (section 8), until finish |
| `/var/lib/starwalk/setup/` | `swh-setup`, 0700 | The setup code and the finish mark, until finish. The wizard keeps its answers in memory only, so a setup program that starts again starts over |
| `/var/lib/starwalk/setup.done` | root, 0644 | An empty file. It exists once setup has finished |
| `/run/starwalk/` | root, 0755 | The sockets (C7 12) |

**Units:**

| Unit | User | Starts | Listens | Reads | Writes |
|---|---|---|---|---|---|
| `starwalk-horizon-issuer` | `swh-issuer` | At install | Its sockets (`issuer-setup.sock` only while setup runs) | The CA keys, from `$CREDENTIALS_DIRECTORY` | `public/`, `issued/` |
| `starwalk-horizon-setup` | `swh-setup` | By the installer, and never once `setup.done` exists | `127.0.0.1:7443` | `public/` | `setup/`, `bootstrap/` |
| `starwalk-horizon-live`, a path unit and a service | root | When `bootstrap/golive` appears | Nothing | `bootstrap/config` | `/etc/starwalk/horizon.conf` |
| `starwalk-horizon-web` | `swh-web` | By `swh golive`, then on boot | The people port | `issued/web/`, `public/`, `view/`, `bootstrap/` | `app.db`, `outbox/`, `agent/`, `bootstrap/` |
| `starwalk-horizon-agent` | `swh-agent` | By `swh golive`, then on boot | The agent port | `issued/agent/`, `public/`, `outbox/`, `agent/` | `inbox/`, `listener/` |
| `starwalk-horizon-parse` | `swh-parse` | By a path unit when `inbox/` changes | Nothing | `inbox/`, `agent/` | `view/`, and it removes what it has handled from `inbox/` |

Every unit has: `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictNamespaces=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, an empty `CapabilityBoundingSet`, `UMask=0077`, and write access only to its own directories. The parse unit also has `PrivateNetwork=yes`. The issuer's unit also has `PrivateNetwork=yes`. The setup unit has `IPAddressDeny=any` and `IPAddressAllow=localhost`, and it also allows `seccomp` (`SystemCallFilter=seccomp`): the setup program asks whether this machine can run apps, and Podman calls `seccomp` when it starts. The `live` service runs as root with the same hardening except that it may write `/etc/starwalk` and start units.

**The issuer's keys.** The issuer starts at install, before any key exists, so its unit has no credential lines at first. At `swh golive`, root pulls the two keys from the issuer (C7 12, `export-keys`), seals them into `sealed/`, writes a drop-in for the issuer's unit with one `LoadCredentialEncrypted=` line for each key (or `LoadCredential=` for the plain files on a host without `systemd-creds`), reloads systemd and restarts the issuer. From then on the issuer reads `$CREDENTIALS_DIRECTORY/access-ca-key` and `agent-ca-key`, and nothing else opens them. Until golive, the keys of a setup in progress exist only in the issuer's memory, and an issuer that restarts then needs `init` again, which setup allows (section 8). The issuer renews the two listeners' certificates by itself (C7 9).

## 7. The config

`/etc/starwalk/horizon.conf`. Format name `starwalk-config`, version 1. Root writes it, when Horizon goes live (section 8). At most 2048 bytes.

| Key | Type | Required | Rule |
|---|---|---|---|
| `org` | `text` | yes | The organisation's name |
| `address` | `host` | yes | The address people and nodes use. It is in the certificates and in the access CA's name constraints (C7 3.1), so it cannot change |
| `people_port` | `port` | yes | Default 8443 |
| `agent_port` | `port` | yes | Default 9443 |
| `mode` | `code` | yes | `single` or `separate` (design 14.5) |
| `node` | `name` | no | The local node's name. Only with `single` |
| `software_keys` | `bool` | yes | `yes` lets people sign in with a software key and register one (C8 4). `no` by default. Only root changes it, with `swh software-keys` (10.4) |
| `created` | `time` | yes | When the file was first written |

```
format = starwalk-config
version = 1
org = example-org
address = 10.0.0.5
people_port = 8443
agent_port = 9443
mode = single
node = this-machine
software_keys = no
created = 1797603000
```

## 8. The setup program

It is its own program. The always on web process has no setup route in it.

- **It listens on `127.0.0.1:7443` only,** in plain HTTP. The user reaches it through the SSH tunnel, or on the machine's own screen.
- **The code.** 8 characters of Crockford base32 in capitals, as in `7K2F9QXM`, made when the program starts. The installer prints it once and it is never logged.
- **The first request** is `GET /setup?code=7K2F9QXM`. A right code answers a redirect to `/setup/<token>/1`, where the token is 128 random bits. Every later page is under that path, so no cookie is needed. A wrong code is refused, and after 5 wrong codes the program exits and the installer is run again. There is one wizard session at a time.
- **There is no timer.** Setup runs until it is finished or the machine is stopped.
- **The steps,** as drawn:

| Step | What it does |
|---|---|
| 1 Organisation | Keeps the name |
| 2 Login | Keeps the first person's name and an argon2id hash of the password (C7 7.2). It checks the password rules of C7 |
| 3 Address | Keeps the address and the ports. Checks that the ports are free, runs the clock, disk and container checks of 5.2 again and shows them, shows the firewall rules, and says the address cannot change after setup |
| 4 Apps | Keeps the mode. For `single`, the local node's name and, if one was pasted, the signing key. Only a security key (`sk-ssh-ed25519@openssh.com`) is accepted here. A software key is refused with a note on why |
| 5 Access | Asks the issuer for both CAs, the listeners' certificates and the first person's package (C7 12). Writes the hand over files and goes live (below). The package is offered once. Its passphrase is shown once |
| 6 Test and finish | Shows when the first person has signed in on the real address. Finish ends setup |

- **Going live, at step 5.** The setup program writes two files into `/var/lib/starwalk/bootstrap/`: `config`, a `starwalk-config` document (section 7), and `first-person`, a `starwalk-person` document (below). Then it creates the empty file `golive`. A path unit sees it and starts `starwalk-horizon-live` as root, which runs `swh golive`. That opens `config` without following links, checks it with the strict parser, writes `/etc/starwalk/horizon.conf` from the parsed values and not from the file's bytes, starts the web, agent and parse units (or restarts them), and removes `golive`. From then on Horizon answers on its two ports, to certificates only.
- **The test.** The web process imports `first-person` whenever the file exists and setup is not finished, and then deletes the file. If it already holds a person from an earlier import, it replaces that record, because going back makes a new serial (below). When that person has signed in, it creates the empty file `first-signin` in `bootstrap/`. The wizard looks for that file every few seconds. This is the real web process, so no restart is needed at the end.
- **Going back.** A change to the organisation or the address after step 5 repeats step 5. The issuer's `init` runs again, the earlier package is void, a new one is made, and `swh golive` restarts the web and agent units. This works until finish only.
- **Finish.** The program exits. Its unit's `ExecStopPost=+` runs `swh finish-setup` as root. It does nothing unless the program exited with status 0 and left the file `setup/finish`, so a crash, a stop, five wrong codes or a shutdown never finish setup. In `single` mode it installs the node here and runs `swh enrol-local` (below). It enables the web, agent and parse units for boot, removes `bootstrap/` and the setup program's directory without following any link, and creates `setup.done`. The setup unit does not start again while that file exists, and the issuer refuses `init` and removes its setup socket.
- **If it is not finished,** the setup program stays up on the loopback, and so does Horizon. Anyone on the machine would still need the setup code. The installer run again makes a new code.

**`starwalk-person`**, the first person, from the setup program to the web process. Format name `starwalk-person`, version 1. At most 2048 bytes.

| Key | Type | Required | Rule |
|---|---|---|---|
| `name` | `name` | yes | The person's name, and the certificate's common name |
| `role` | `code` | yes | `admin`, `operator`, `viewer` or `auditor`. Setup writes `admin` |
| `hash` | `text` | yes | An argon2id PHC string (C7 7.2) |
| `serial` | `name` | yes | The serial of the person's certificate: 32 lowercase hex characters |
| `digest` | `digest` | yes | The SHA-256 of the whole certificate, as the issuer gave it (C7 12) |
| `key_1` | `pubkey` | no | The signing key pasted in step 4. It becomes the person's first registered key (C8 4) |
| `created` | `time` | yes | |

```
format = starwalk-person
version = 1
name = admin-ops
role = admin
hash = $argon2id$v=19$m=65536,t=3,p=1$SDgGvyIbYk/G9claBBjJBA$hvTKS2f8/svhV0RxYA8QIyuwRcOjTmLm+nhNEpgudBo
serial = 5c1e7b4d0a93f2e86d1b3c5a7f409a02
digest = sha256:280a7655f3abe9e60f977153e9f5509102e8c958a94e649fa29bd54c58ec3c5e
key_1 = sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOej3FoLPZuDIiJow2rfSrLod2+CceMQMNqJVcODeO/QAAAABHNzaDo=
created = 1797603000
```

The hash in the example is random bytes. It is not the hash of any password.

**The local node in `single` mode.** `swh enrol-local` does what C8 6 steps 3 to 6 do, as root, with no SSH and no session. It runs the helper's `enrol-begin`, checks the proof, asks the issuer for a node certificate over the root socket (C7 12), records the node the way the API does, and runs `enrol-finish` with the owner file (C4 3) and the first policy (C3 8) made from the first person's `key_1`. With no key pasted, the node gets a policy with no signer and no owner file, and it reports and does nothing else until root adds them. The node software comes from the release already on this machine, and nothing is downloaded.

## 9. Nodes

`node-install.sh` runs as root on a node. `sw node add` sends it and the node software over the admin's SSH after `sw` has checked them (C8 6). `node-install.sh` runs `starwalk-node-priv install` on the folder it came in, which makes the checks below and installs. `starwalk-node-priv check` makes the checks and changes nothing. It makes the user `swn-agent`, and creates:

| Path | Owner and mode | Holds |
|---|---|---|
| `/usr/lib/starwalk-node/starwalk-node-priv`, `.../starwalk-node`, `.../templates/` | root, 0755 | The helper, the agent, and the root owned templates |
| `/etc/starwalk-node/policy`, `owner`, `node.conf` | root, 0644 | C3, C4 and C8 6 |
| `/var/lib/starwalk-node/` | root, 0700 | The helper's state (C2 6, C10), the journal (C6 4), the report key, `policy.last-good` |
| `/var/lib/starwalk-agent/` | `swn-agent`, 0700 | The agent's own state (C10): the TLS key, the certificate, the root saved at enrolment, and the receipts waiting for `STORED`. At enrolment the helper writes the first key and certificate here, owned by `swn-agent` |
| `/var/lib/starwalk-apps/<user>/` | `<user>`, 0700, in a root owned folder, 0755 | One folder for each app user: its Podman storage, its settings and its log file. It is deleted with the app |
| `/etc/systemd/user/starwalk-<app>.service` | root, 0644 | The app's unit, and `starwalk-<app>.canary.service` while a first check runs. Written by the helper from a template, enabled with `systemctl --global enable` |
| `/usr/lib/starwalk-node/containers-policy.json`, `registries.conf`, `containers.conf` | root, 0644 | The container tools' settings, which an app user's own files cannot override. The helper writes `containers-policy.json` from the registries of the node's policy (one entry for each, and `reject` for everything else) |
| `starwalk-node-priv.socket`, `starwalk-node-priv-root.socket` and `starwalk-node-priv.service` | root | Two Unix sockets (C10 4.1): `/run/starwalk-node/priv.sock`, owner root, group `swn-agent`, mode 0660, for the agent, and `/run/starwalk-node/root.sock`, owner root, mode 0600, for root tools. Both are `Accept=no`: systemd starts the helper once, on the first connection, and hands it both. The helper stays running and is the only writer of its state and the journal. Its key file is `report-key` |
| `starwalk-node.service` | `swn-agent` | The agent, with the same hardening as section 6 |

An app runs as its own system user under rootless Podman, made by the helper. The user is `swa-` and the first 16 hex characters of the SHA-256 of the app's name, for example `swa-3f9a1c0be2d47a58`: 20 characters, inside the 32 that Linux allows, where an app name may be 40. The helper keeps the map from app to user in its state (C10), and refuses an app whose user name is already taken by another app. It makes the user with `useradd --system`, which gives no subuid and subgid ranges, so it adds them (rootless Podman needs them), and it turns on lingering for the user.

**The helper has two doors, and each is a socket** (C10 4). `priv.sock` is for the agent. It accepts the verbs of C5 and C6 (`decide`, `find`, `receipts`, `report`, `logs`) and nothing else. `root.sock` is for root. It accepts `enrol-begin`, `enrol-finish`, `key`, and the hand installs of a policy and a bundle (C3 7, C4 7). The command line `starwalk-node-priv <command>` is a client of `root.sock`, so that the helper stays the only writer. A verb that arrives on the wrong door is refused as `wrong_door`. There is no sudo rule and no setuid file, so the agent's unit keeps `NoNewPrivileges=yes`.

**How an app runs** (spike S1, tried on Debian 13 with Podman 5.4.2 and on Ubuntu 24.04 with Podman 4.9.3):

1. **The user.** `useradd --system --user-group --add-subids-for-system` where that option exists, and otherwise `usermod --add-subuids` and `--add-subgids` with a block of 65536 that starts at 100000 or higher and holds no uid or gid of any account (a block that starts at 0 contains the app's own uid). The helper checks the block itself. Then `loginctl enable-linger`. The home folder is owned by the user: Podman stops if its settings folder is owned by root.
2. **The unit.** The helper writes it from a template under `templates/` into `/etc/systemd/user/`, pinned to the user with `ConditionUser=`. It runs `/usr/bin/podman run` with these fixed flags: `--pull never`, `--security-opt=no-new-privileges`, `--cap-drop all`, `--sysctl net.ipv4.ip_unprivileged_port_start=0`, `--pids-limit 256`, `--memory` and `--cpus` from the intent and the policy, `--memory-swap` equal to `--memory`, so that the app gets no swap, `--publish 127.0.0.1:<port>:<container port>`, `--log-driver k8s-file --log-opt max-size=64k`, the network option that keeps the host's loopback closed (`--network=pasta:--no-map-gw` with Podman 5, `--network=slirp4netns:allow_host_loopback=false` with Podman 4), and the image by digest. There is no `--privileged`, no host network, no volume, no device and no host path. `/usr/bin/podman` is named in full, because Ubuntu's AppArmor profile attaches to that path and a copy elsewhere fails. For systemd the command also has `--name`, `--cidfile`, `--replace`, `--rm`, `--cgroups=split`, `--sdnotify=conmon` and `-d` (spike S1). The unit of a first check has `Restart=no` and `RuntimeMaxSec=900`, so that a helper that stops in one leaves nothing on the port.
3. **No Podman as the helper's child.** The helper's unit keeps `NoNewPrivileges=yes`, and `newuidmap` is setuid, so a Podman started by the helper fails. Every call goes through the user's manager: `systemctl --user --machine=<user>@.host` for start, stop and show, and `systemd-run --user --machine=<user>@.host --wait --pipe` for pull and logs, with the working directory `/` (Podman 4.9.3 stops if it cannot read it). One call is for no app: `podman --version`, for the report. It goes to the system's manager, as a transient unit that runs as a throwaway user with a temporary home (`systemd-run --wait --pipe --collect -p DynamicUser=yes -p PrivateTmp=yes -E HOME=/tmp`), for at most 10 seconds. The answer is kept for an hour, and a failed look is tried again after a minute.
4. **Images.** A pull names the root owned `containers-policy.json`, `registries.conf` and `containers.conf`, because an app user's own files override the system ones: in the spike a plain pull from an unlisted registry succeeded. Before it writes anything, the helper checks the reference itself: a tag is `bad_format`, and a registry that is not in the policy is `policy_denied`.
5. **Limits.** The app user owns its container and can raise its limits. So root also bounds the user's slice, with `systemctl set-property user-<uid>.slice MemoryMax= MemorySwapMax=0 TasksMax= CPUQuota=`: the container's memory plus 64 MiB, no swap, 320 tasks, and the container's CPU. The bound persists across a reboot. While the first check of a new version runs beside the old one (C2 3.1 step 2), the bound is for two containers: twice the container's memory plus 64 MiB, 640 tasks and twice its CPU. It is set back when the check ends.
6. **Remove.** The steps of C2 3.1, then `loginctl disable-linger`, `loginctl terminate-user`, the removal of the slice bound with `systemctl revert` (which also clears a setting made for this boot only), `userdel` and the deletion of the home folder.

**What the node installer checks,** and does not install: systemd as PID 1 with a synchronised clock (C2 5); `/usr/bin/podman`; `uidmap`, for `newuidmap`; `dbus-user-session`, without which root cannot reach a user's manager; `passt` for Podman 5 or `slirp4netns` for Podman 4; user namespaces; and cgroup v2 with `cpu`, `memory` and `pids` delegated to user managers. For each missing item it names the package. A node that lacks one is not enrolled.

## 10. Looking after an install

`swh`, run as root on the Horizon host:

| Command | Does |
|---|---|
| `swh doctor` | Checks units, ports, files and their modes, certificate dates (a warning at 30 days), the denylist, the clock and the disk, and after setup that the issuer is given both CA keys. Says what to fix. Exit 0 or 1 |
| `swh upgrade [version]` | Shows the version and asks. Snapshots config and state to `/var/backups/starwalk`. Checks the release (section 4). Installs it beside the old one, switches `current`, restarts, runs `doctor`. Puts the old one back if that fails. It refuses a version older than the one installed |
| `swh upgrade --rollback` | Switches back to the version before (10.3) |
| `swh uninstall [--dry-run] [--purge]` | Removes the software and units. Keeps `/etc/starwalk` and `/var/lib/starwalk` unless `--purge` |
| `swh backup --output FILE` | Everything a restore needs (10.1), in one file encrypted with a passphrase (10.2) |
| `swh restore --input FILE [--verify-only]` | Restores, or only checks that the file can be restored (10.3) |
| `swh recover <person> [--reset-password]` | C7 11 |
| `swh node revoke <name>` | Puts the node's current and previous certificates on the denylist (C7 12, `revoke`, by name) and ends its session, for when the web pages are not available. C8 has the call for Admins |
| `swh setup` | Starts setup again if it is unfinished. Refuses if it is finished |
| `swh software-keys on --person NAME --key LINE`, `swh software-keys off` | Lets a person approve with a software key, for a trial, and ends that again (10.4) |

Three more commands are run by units and not by people: `swh golive`, `swh finish-setup` and `swh enrol-local` (section 8). There is no command to change the address in version 1.

A backup holds password hashes and the CA keys, all encrypted. It is as sensitive as the host.

### 10.1 What a backup holds

A closed list. Restore takes no path, owner or mode from the file: they come from section 6.

| Name in the file | What it is | At most |
|---|---|---|
| `config` | `/etc/starwalk/horizon.conf` | 2048 bytes |
| `key/access-ca`, `key/agent-ca` | The two CA keys, from the issuer (C7 12, `export-keys`, reason `backup`). A sealed file is not copied, because it opens only on its host | 4096 bytes each |
| `public/access-ca.pem`, `public/agent-ca.pem` | The two CA roots | 16 KiB each |
| `public/denylist` | The denylist | Its own limit (C7 10) |
| `issuer/state`, `issuer/nodes/<node>` | The issuer's address and its record of node serials | 1024 and 512 bytes (C10 8) |
| `agent/<node>` | The servers Horizon knows, with their pinned keys | 1024 bytes (C10 9.4) |
| `listener/<node>` | What Horizon holds from each server. A server sends again whatever is newer | 128 bytes (C10 9.3) |
| `inbox/<file>` | Frames from servers that are not yet in `view.db` | The limit of its type (C5 4), 1 GiB together (C10 9.1) |
| `web/app.db`, `view/view.db` | People, proposals, sign ins. Reports, receipts, logs | 4 GiB each |

A backup without `config`, the two keys, the two roots, the denylist, `issuer/state` or `web/app.db` is refused.

Not in it: the listeners' certificates and keys (the issuer makes new ones), the sealed key files, queued work (the outbox), setup's files, and anything of a node. A node's keys never leave the node.

### 10.2 The backup file

A header, one empty line, then the body in encrypted parts.

**The header** is a C1 document of at most 512 bytes, format name `starwalk-backup`, version 1:

| Key | Type | Rule |
|---|---|---|
| `release` | `version` | The version that made the file |
| `created` | `time` | |
| `salt` | `name` | 32 lowercase hex characters, 16 random bytes |

It is readable without the passphrase. Every part authenticates it, so a change to it is a refusal.

**The key** is argon2id of the passphrase and the salt: 64 MiB, 3 passes, 1 lane, 32 bytes, as C7 7.2. These are fixed for version 1 and are not read from the file.

**The parts** are AES-256-GCM with the header as additional data, each of 65536 bytes of body except the last, which is shorter or equal. The nonce is the part's number, from 0, in 11 bytes, and then one byte that is 1 for the last part and 0 otherwise. A part that is cut off, moved, repeated or left out is a refusal.

**The body** is entries, one after another: a line `<name> <size>` and then `size` bytes. A name is one from 10.1, at most once. The file is at most 8 GiB and holds at most 30000 entries. An unknown name, a second copy or a size past its limit is a refusal.

**The snapshot** that `swh upgrade` takes has the same body without the `key/` entries, not encrypted, behind a header with the format name `starwalk-snapshot`, version 1: `release` (the version in use when it was taken), `created`, and `app_schema` and `view_schema` (`uint`, the versions of the two databases). It is in `/var/backups/starwalk/`, root only, and stays on its host.

### 10.3 What the commands do

**`swh backup --output FILE`** runs after setup has finished. It never writes over a file, and the file is mode 0600. It asks the passphrase twice at the terminal, at least 12 characters, and never takes it from an argument, the environment or a file. It stops the web, listener and parse units, copies, and starts them again, also when it fails. It reads each file without following a link, and refuses one whose owner is not the one section 6 gives.

**`swh restore --input FILE`** needs a Horizon installed from a release at least as new as the file's. It reads the whole file first and writes nothing unless every part, name and size is right. `--verify-only` stops there.

- On a host where setup is not finished, it takes the place of setup.
- On a host that is set up, it asks for `yes`, takes a snapshot, and keeps every denylist entry and every revoked server that the host has. A restore never undoes a removal on the host it runs on.
- It seals the CA keys as golive does, has the issuer make the listeners' certificates, ends every sign in session, starts the units and runs `doctor`.
- On a single machine install restored onto another machine, it enrols this machine as that server, as setup does, with the first person's signing key if there is one, and says so. Other signers and limits are added again by hand.
- It then says what the file cannot bring back. The address must be the same, because the certificates name it. A person or server removed since the backup is back, on a host that does not hold the removal. A server added since must be added again. A person who renewed their certificate since needs `swh recover`. What was approved and not yet delivered is not sent.

**`swh upgrade`** takes a snapshot before it switches. **`--rollback`** switches back to the release before. It keeps today's data when that release reads the same database versions, and restores the snapshot only when it does not. Neither removes a denylist entry or brings a revoked server back.

**`swh uninstall`** keeps the users while it keeps their files, and never touches a node or its apps. When it keeps the data, it says that the installer puts Horizon back (5.5).

### 10.4 A trial key

`swh software-keys on --person admin-ops --key 'ssh-ed25519 AAAA...'` takes the whole line of a `.pub` file and drops the comment. It is for a trial (section 7, C3 6).

1. It refuses a person Horizon does not know or has revoked, and a key that is not `ssh-ed25519`. A security key needs no switch, and it says so.
2. It shows the person, the key's fingerprint and what this gives up: anything that can read the key's file can approve changes. It goes on only after a typed `yes`.
3. It sets `software_keys = yes` in the config, registers the key for that person and restarts the web process.
4. In `single` mode it sets `power_software_keys = yes` in the policy of this machine's node and adds the key: to that person's `[signer]` section if there is one, and otherwise as a new one with `apps = *` and `actions = deploy,remove`, as setup writes it. It raises `policy_version`, has the helper reload, and says whether the rules were taken. Rules that are not taken are put back.
5. In `separate` mode there is no node on the machine. It says what root has to add on each server.

`swh software-keys off` sets both switches to `no`, and takes every software key out of the policy of this machine's node. A signer left with no key goes too. Keys registered in Horizon stay, and no longer sign anyone in. Apps keep running.

Both are safe to run again. If a step fails, the command says which steps are done. The meaning of the switches does not change: off by default, changed only by root, and every approval made with a software key is labelled.

## 11. Worked example

What the installer prints for the steps, as drawn on the Install screen:

```
[1/6] ok Checking this host        Debian GNU/Linux 13, x86_64, systemd 257
[2/6] ok Checking the clock        in sync
[3/6] ok Downloading v0.1.0        checksums and signature match
[4/6] ok Installing the software   nothing is started yet
[5/6] ok Checking ports            8443 and 9443 are free
[6/6] ok Starting setup            on this machine only, 127.0.0.1:7443
```

The config for a single machine is in section 7, the first person in section 8, and the denylist is in C7 10. The files are in `examples/install/`.

## 12. Open points

1. **The names `swh`, `swn-agent` and the paths are working names,** until the founder confirms them.
2. **Where there is no `systemd-creds`, the CA keys sit in a root only file.** That is weaker. Core does the same. That file is passed to the issuer with `LoadCredential=`, so the issuer reads its keys in one way in both cases, and a stolen disk or a copy of the folder gives the keys. Hosts with systemd 250 or later, such as Debian 12 and Ubuntu 24.04, seal them. Ubuntu 22.04 has systemd 249 and does not. Spike S5 tested this on systemd 257 only.
3. **The release workflow's identity** names the owner and the repository (section 3). A rename or a move of the repository changes the identity, and older releases then have to be checked against the old one.
4. **`sw` carries the node software over SSH** instead of the node downloading it. The trust stays on the admin's machine, and a node with no internet works. The cost is that `sw` holds the release.
5. **A first policy needs a registry.** The sample app's registry goes in the first policy (C3 8), and the release names it. Phase 1 decides which.
6. **In single machine mode the local node connects to Horizon's own public address,** because the certificates name that address and nothing else.
7. **A second switch for software keys, on Horizon.** Rohan's decision (18 Dec) is a switch on the node, off by default. Horizon has its own, `software_keys` in the config, also off, so that a stolen software key file cannot log into the API unless root allowed it. A person who tries software keys turns on two switches. My view: keep both.
8. **The wizard has no screen for a host without rootless Podman,** where "This machine" is not offered. It is not drawn.
9. **Horizon runs before setup finishes.** The real sign in test needs it, so it is live from step 5, to certificates only. Design 13.3 already says the test is a real sign in and that no restart is needed. The setup pages say that setup closes for good when it is finished, which stays true.
10. **The agent reaches the helper through a socket, not through sudo.** `docs/design.md` section 4 said one sudo rule. Sudo cannot gain privileges under `NoNewPrivileges=yes`, which every unit here has, and a setuid path would be a second way in. A socket that systemd activates has one door and no setuid file. My view: the socket.
11. **The helper's own service cannot keep every setting of section 6.** It makes users and units, so it needs more write access and some capabilities. Spike S1 settled one setting: it may keep `NoNewPrivileges=yes`, because every Podman call goes through the user's manager. It writes `/etc/starwalk-node`, `/var/lib/starwalk-node`, `/var/lib/starwalk-agent`, `/etc/systemd/user`, `/etc/systemd/system.control` and `/var/lib/starwalk-apps`, and it runs `useradd`, `userdel`, `loginctl`, `systemctl`, `systemd-run` and `timedatectl`. Its exact capability set is measured when the helper is built, in step 1.3, and written here then. Until then the unit has `ProtectSystem=strict` with those write paths, and no capability that has not been shown to be needed. At step 1.2 it holds two capabilities: `CAP_CHOWN`, to give the agent its files, and `CAP_DAC_OVERRIDE`, to write in the agent's folder. At step 1.3 it also writes `/etc/systemd/user`, `/var/lib/starwalk-apps` and `/usr/lib/starwalk-node`, where its programs and templates are read only to it, with the same two capabilities. `useradd`, `usermod`, `userdel` and the removal of an app's home run as transient units of the system's manager. The health check is the helper's own program, run in a transient unit as a throwaway user.

## 13. Tests and fuzz targets for phase 1

- `config_parse`: arbitrary bytes into the config parser. Fuzz.
- `person_parse`: arbitrary bytes into the first person parser. Fuzz.
- `backup_parse`: arbitrary bytes into the header and body readers of a backup and a snapshot. Fuzz.
- `installer_preflight`: each check in section 5.2, passing and failing, on a test image for each supported distribution.
- `installer_verify`: a damaged file, a wrong signature, no `cosign`, no `cosign` with `SW_REQUIRE_SIGNATURE=1`.
- `installer_sw`: `get.sh sw` with a good archive, a damaged one and a wrong signature, on Linux and macOS, as root and not.
- `installer_whole`: the script cut off after every line runs nothing.
- `software_keys`: on and off, in both modes, twice in a row, a person who is not there, a security key.
- `installer_rerun`: before setup, during setup, after setup (exit 3), and after `uninstall` (Horizon is back and the issuer can issue).
- `layout`: every path in section 6 has the owner and mode it lists. Every unit has the hardening it lists.
- `setup_code`: a wrong code, the sixth wrong code, a reused token, a second session.
- `setup_golive`: a bad `config` is refused and nothing starts. A good one starts three units. The first person is imported once and the file is deleted.
- `setup_back`: a changed address after step 5 gives a new CA, a void package and a restart.
- `setup_finish`: the files at the end, `setup.done` exists, setup does not start again, and Horizon answers only to certificates and has no setup route. A crash, a stop and five wrong codes do not finish setup.
- `enrol_local`: with a key, with no key, with a software key (refused).
- `upgrade`: success, failure and rollback, a version older than the one installed.
- `backup`: restore on a clean host, a wrong passphrase, a damaged file.
- `node_install`: the files, the socket and its mode, and that the helper refuses each verb on the wrong door.
- `app_unit`: the unit written from the template has exactly the fixed flags of section 9 and no other, a tag is refused before any file is written, a registry that is not in the policy is refused, and a user's own containers settings do not change a pull.
- `slice_limits`: the slice bound holds when the app user raises the limits of its own container, and it is still there after a restart of the node.
- `app_user`: the user name of an app is `swa-` and 16 hex characters, for a 1 and a 40 character app name, and two apps never share a user.
- `issuer_keys`: seal, write the drop-in, restart, and the issuer reads its keys from the credentials directory. A missing or changed sealed file stops the issuer. The plain file fallback on a host without `systemd-creds`.
- `node_revoke_root`: `swh node revoke` puts the serial on the denylist and ends the session.
- `first_run_time`: a clean machine to the sample app, in CI. The target is about ten minutes.

## 14. What an attacker gets

| If this happens | They get |
|---|---|
| A damaged or swapped release file | A refusal from the checksums, and from the signature where `cosign` is installed. Someone who changes both the download and the checks gets root on the host, as with any installer |
| A fake download address | The same: the installer is only as good as where it came from. The README gives one address |
| Another user on the host during setup | A refusal without the code. With it, the person who ran the installer lost the race |
| A taken setup program | The wizard's answers and the first person's hash. During setup it can ask the issuer for certificates and so make a package for itself. After finish it does not exist |
| A setup left running | A program on the loopback that needs the code, and a web process that answers only to certificates. Nothing on the network can reach the first, and the second shows no page without a valid certificate |
| A taken node agent | The socket, which takes the verbs of C5 and C6 only. The helper decides on everything it is given (C2, C4) |
| A taken web process | `app.db`, and a read of `view/`. It cannot read a CA key or the agent's pinned keys. It can ask the issuer for certificates (C7) |
| A taken agent listener | The inbox, the outbox and the pinned keys, all read or written only as that user. No database, no CA key |
| A taken parse process | `view/`. It has no network, and no key |
| A taken issuer | Both CA keys: Horizon's certificates (C7 15). It has no network |
| An older release offered as an upgrade | A refusal: `swh upgrade` does not install an older version. `--rollback` goes back only to the one that was installed before |
| A stolen backup | Ciphertext under the admin's passphrase. With a weak one: both CA keys, the password hashes, names and history. Still nothing that runs on a server: that takes a signer's key |
| A backup file that someone changed, cut or reordered | A refusal before anything is written |
| A backup file made by someone who knows the passphrase | What they put in the listed files. No other path, owner or mode. Restore needs root, who owns the host already |
| A taken web process before a backup | False rows in the copy. It cannot make root copy another file: links are not followed and owners are checked |
| An old backup restored onto a new host | People and servers removed since are back. The command says so and names the date |
| A rollback after someone was removed | They stay removed |
| A run of the installer on a host that is set up | Exit 3. Nothing is changed |
| Someone takes over `gethorizon.starwalk.tech` | Root on every machine that is installed from it until it is noticed, and a false `sw` on people's computers. The guide shows how to read the script first. The long address of each release on GitHub stays valid, and its signature can be checked by hand |
| A download of the script breaks off | Nothing: no part of it runs until the last line has arrived |
| A program that runs as the person tries to replace `sw` | A refusal: root owns the file. It can still put a false `sw` earlier on the path, as with any command |
| The file of a trial key is copied | With a way to send the change, any deploy or removal that person may sign on that server, until `swh software-keys off` |
