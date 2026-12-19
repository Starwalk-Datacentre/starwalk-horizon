# S1 Rootless Podman from a root helper

Spike result, 19 Dec 2026. Throwaway work, not a contract. Exact commands and unit text: `S1-recipe.txt`.

Tested on Debian 13 (Podman 5.4.2, pasta) and Ubuntu 24.04.5 (Podman 4.9.3, slirp4netns), aarch64 Lima VMs with 2 CPUs and 2 GiB. "Worked" means worked on these versions and nothing more. Ubuntu got a shorter run.

## Answers

1. **Process.** Recommend **design B**, plain user units: root owned files in `/etc/systemd/user/` with `ConditionUser=`, enabled by `systemctl --global enable`. Design A (Quadlet) also worked on both versions and at boot. B wins because the helper writes the whole command line (Quadlet adds flags, and on 5.4.2 a network wait dependency), the unit text is the same on both versions apart from `--network`, and a bad Quadlet file made `daemon-reload` return 0 with the unit missing and the reason only in the journal. Root drives the manager with `systemctl --user --machine=<user>@.host`. That needs the user bus, so `dbus-user-session` is required. After a reboot with nobody logged in the app answered at 4.96 s (Debian) and 8.54 s (Ubuntu).
2. **Users.** `useradd --system --user-group --add-subids-for-system` (Ubuntu gave `100000:65536`), otherwise `usermod --add-subuids` and `--add-subgids` with a block at 100000 or higher that holds no account id. My first allocator produced `0:65536` on a fresh Ubuntu. Then `loginctl enable-linger`. HOME `/var/lib/starwalk-apps/<user>` must be owned by the user: Podman 5.4.2 stops on a root owned `.config`. The installer checks `podman`, `uidmap`, `dbus-user-session` and delegated `cpu memory pids`. An idle user manager costs 5.5 MiB, one whoami container 43 to 71 MiB.
3. **Limits.** `--memory`, `--cpus` and `--pids-limit` in the unit are enforced on both versions: 64m killed a 200 MB loader, 0.5 CPU gave 50 percent, 20 pids refused 22 of 40 execs. But the app user owns its container cgroup and raised its own `memory.max`. The bound it cannot change is on the slice: `systemctl set-property user-<uid>.slice MemoryMax=.. TasksMax=.. CPUQuota=..`. The `OOMKilled` flag is unreliable.
4. **Publishing and reach.** `--publish 127.0.0.1:<port>:<cport>` is held by `pasta` or `rootlessport` on loopback only, and a peer namespace was refused. Host loopback is not reachable from a container by default on either version. It opened only with `allow_host_loopback=true` (slirp4netns), `--map-gw` or `--map-host-loopback` (pasta). The helper passes `--network=pasta:--no-map-gw` or `--network=slirp4netns:allow_host_loopback=false`. Services on 0.0.0.0 stay reachable.
5. **Image rules.** The user's own `policy.json`, `registries.conf` and `containers.conf` override the system ones: a plain pull from an unlisted registry succeeded. Fix: `--signature-policy` on the pull, env `CONTAINERS_REGISTRIES_CONF` and `CONTAINERS_CONF` pointing to root files, `--pull never` in units. A tag passes `policy.json`, so the helper checks the reference itself before it writes anything: tag `bad_format`, unlisted registry `policy_denied`.
6. **Health check.** Read `/proc/net/tcp` for a listener on 127.0.0.1:port owned by the app uid, connect, then read a status line (http) or hold 500 ms (tcp). Both forwarders accept before the app listens: `nc -z` passed at 1.5 s of a 6 s start, the two checks did not, and a root owned squatter was refused.
7. **Switch and rollback.** Canary on a temporary port, check, stop old, start new on the stable port, check twice with a 2 s soak, keep the old image until then. Failed first check: no outage, state unchanged. Upgrade outage 162 ms (Debian) and 61 ms (Ubuntu). A failure after the switch (injected) rolled back, with an outage of about 4.5 s because the second check waited the full `health_wait`.
8. **Removal.** Stop, disable, delete units, `podman rm -a` and `rmi -a`, disable linger, `loginctl terminate-user`, `userdel` (removes the sub id lines), `rm -rf` the home: 1.8 s. Left: journal lines, if journald was the log driver.
9. **Logs.** `--log-driver k8s-file --log-opt max-size=64k`, read with `podman logs --tail 1000` as the app user. The helper caps the bytes, maps every byte outside LF and 0x20 to 0x7E to `?`, and cuts lines at 1000. Journald works but shares one journal.
10. **Long action.** `systemd-run --unit=starwalk-act-<app> --collect -p RuntimeMaxSec=900` started in 21 ms. Reports during it took 110 to 126 ms. A second action on the same app was refused in 14 ms, another app started. Rule: one action per app, none for reads.
11. **Ubuntu only.** With `kernel.apparmor_restrict_unprivileged_userns=1` as installed, rootless Podman worked. The `podman` profile attaches by path to `/usr/bin/podman` (also through `/bin` and a symlink). A copy elsewhere ran under the restrictive profile and failed. The per user Quadlet directory exists in 4.9.3, and design B works there.

## What the contract must change

- C9 section 9: add `/var/lib/starwalk-apps/<user>` (user owned, 0700), the root files `containers-policy.json`, `registries.conf` and `containers.conf` under `/usr/lib/starwalk-node/`, and the unit files in `/etc/systemd/user/`. C9 5.2 preflight adds `uidmap` and `dbus-user-session`.
- C9 11: the helper's unit may keep `NoNewPrivileges=yes` only if Podman never runs as its own child. With `no_new_privs` a direct child failed (`newuidmap: write to uid_map failed`) and a start through `systemd-run --user --machine=<user>@.host` worked. So every Podman call goes that way, with working directory `/` (4.9.3 needs it).
- C3 `apps_max`: system uids allow about 900 apps, and 20 apps cost about 1 GiB. Cap it, or allocate app uids from a fixed range. C1 3.4, G11: 8 hex characters clash about once in 8600 at 1000 apps, so the helper checks its map. G12: the sub id rule (floor, no account ids).
- C2 3.1: write the sequence (canary, two checks, soak, old image kept) and cap the second check at 10 s. C2 `remove`: the user and home are deleted (G2).
- C10 (new): the lock rule, the action unit name and the single writer. C6 7: the log driver and size bound.

## Method and numbers

A bash prototype of the helper ran every scenario (health check in Python), with images by digest: `traefik/whoami` (the 18 Dec index digest is still the one behind `latest`) and `busybox` as the loader. A 20 ms poller measured outages. Single runs: start with the image local 0.16 to 0.25 s, pull of a 6 MB image 6 to 7 s, upgrade 260 to 359 ms by the helper's clock.

## What I could not test

Firewall rules by uid. `CONTAINERS_STORAGE_CONF`. A registry that lies about a digest. `--add-subids-for-system` on Debian. The slice bound across a reboot. Many apps, x86_64, a large image, a real server. On Ubuntu: the pull through `systemd-run --user`, removal, logs, the long action and the slice bound. A third design, system units with `User=` and `Delegate=yes`, needs no user manager or bus and would let root set limits on the unit. Not tried.

## Version differences

| | Debian 13 | Ubuntu 24.04 |
|---|---|---|
| Podman, crun, systemd | 5.4.2, 1.21, 257 | 4.9.3, 1.14.1, 255 |
| Default network, port holder | pasta | slirp4netns, `rootlessport` (pasta selectable) |
| Host loopback by default | closed (`--no-map-gw` added by Podman) | closed (`allow_host_loopback=false`) |
| Per user Quadlet directory | yes | yes |
| Quadlet `Memory=` | no, use `PodmanArgs=` | not checked |
| Generated unit extras | waits for `podman-user-wait-network-online` | none seen |
| `useradd --add-subids-for-system` | listed, not run | worked |
| Controllers delegated to `user@` | cpuset cpu io memory pids | cpu memory pids |
| `OOMKilled` after a memory kill | true | false |
| Working directory unreadable by the app user | worked | Podman stops: use `/` |
| AppArmor user namespace rule | not tested | on, works through `/usr/bin/podman` only |
| Boot to first answer | 4.96 s | 8.54 s |
| `uidmap`, `dbus-user-session` on the image | both | `dbus-user-session` only |

## Again on x86_64, 20 Dec 2026

A virtual machine on x86_64: Debian 13, Podman 5.4.2, 12 CPUs, 8 GiB, 2.5 GiB of swap. The registry test also ran with Ubuntu 24.04's Podman 4.9.3, in a container.

| Question | Result |
|---|---|
| `useradd --add-subids-for-system` on Debian 13? | Worked. 20 users got 20 blocks. |
| Many apps? | 20 apps answered. Making them took 228 s. Available memory fell by 674 MiB, 33 MiB each, well under the estimate above. |
| Who holds an app's port? | The app's own user. |
| How long is an app down when its unit restarts? | 150 to 215 ms over five restarts on an idle machine. 3.3 s once while the machine was fully loaded. |
| Is the host's loopback closed? | Yes: by `host.containers.internal`, by the container's own loopback and by the host's address. A service on `0.0.0.0` was reached, as before. |
| Does a registry that lies about a digest get through? | No, with both Podman versions. A swapped index, platform manifest, config or layer was each refused for its digest. The honest image was pulled. |
| Does `--memory` bound an app on a node with swap? | **No.** `--memory=64m` let a container hold 100 MiB of data: 63 in memory and 37 in swap. With `--memory-swap=64m`, or `MemorySwapMax=0` on the user's slice, it was killed at 64 MiB. |
| Do slice settings go with the user? | **No.** A setting made with `--runtime` outlived `userdel`, and the next user with the same uid got it. `systemctl revert user-<uid>.slice` clears both kinds. |

What the contract must change, not yet approved: C9 9 should pass `--memory-swap` equal to `--memory`, put `MemorySwapMax=0` on the slice, and remove the slice settings with `systemctl revert`. Not tested here: the switch with its canary, the slice settings across a reboot, a large image.


## What an attacker gets

| If this happens | They get |
|---|---|
| A container escape as the app user | That user: its home, sub ids and units. Not root, not another app, not `/var/lib/starwalk-node`. It can change its own Podman config and container limits, and write its own user units, so it can persist across reboots. The slice bound set by root still limits memory, tasks and CPU |
| The app user plants its own `policy.json`, `registries.conf` or `containers.conf` | They apply to a plain `podman` run as that user. The helper's pulls ignore them |
| A tag, a look-alike registry or one not in the policy | A refusal by the helper before any file is written |
| An app container connects to a loopback service on the node | Not reached with the defaults tested. Services on 0.0.0.0 are reachable |
| Another user holds the app's port | A refusal by the uid check |
| A registry that answers a pinned digest with other content | A refusal by Podman, at the index, manifest, config or layer |
| An app on a node with swap, limited by `--memory` alone | Up to twice its ceiling, partly in swap, which other apps then lack |
| A port forwarder answers before the app is up | A bare connect test passes. The hold and status line checks do not |
| An image that eats memory, CPU or processes | Killed or throttled at the container limit and at the slice bound |
| Another `podman` binary on an Ubuntu node | It loses its user namespace capabilities and fails. The helper and units use `/usr/bin/podman` |
| A second action on one app | A refusal by systemd, the unit name is taken |
| A chatty app | With `k8s-file`, a bounded file deleted with the app. With journald, the shared journal rotates out other lines |
