# T2 Older systems and their Podman

Trial result, 27 Dec 2026. Throwaway work, not a contract. It answers the questions of trial T2 in `docs/plan-0.2.0.md`, and what a test on six systems found beside them.

Tested on Debian 13 (Podman 5.4.2), Debian 12 (4.3.1), Ubuntu 24.04 (4.9.3), Ubuntu 22.04 (3.4.4) and Rocky 9.3 (5.8.2), each as a system container on one Debian 13 machine with kernel 6.12, and on one Arch machine of its own (6.2.1, kernel 7.3). All x86_64. "Works" means worked there and nothing more. Ubuntu's own kernel and its AppArmor rules were not part of it. Spike S1 tried those.

## Answers

| | Debian 13 | Ubuntu 24.04 | Debian 12 | Rocky 9 | Arch | Ubuntu 22.04 |
|---|---|---|---|---|---|---|
| Names in an app's network | yes | yes | yes | yes | yes | **no** |
| A setting as a secret, as a variable and as a file | yes | yes | yes | yes | yes | not reached |
| The rule in the packet filter closes the server's own addresses, and names and the outside still work | yes | yes, also with `ufw` on, reloaded and off | yes | yes | yes | not reached |
| Lending a folder, with its owner as the app's user inside | yes | yes | **no** | **no** | yes | **no** |
| An app's user runs units of root with mode 0640 | yes | yes | yes | yes | yes | yes |
| `Delegate=` in the drop-in of the app's user | yes | yes | yes | yes | yes | yes |
| `--oom-score-adj` of 200 and 1000 | yes | yes | yes | yes | yes | not reached |
| A full log goes on in a new file, and a second name keeps the old one | yes | yes | yes | yes | yes | not reached |

1. **Ubuntu 24.04 can do everything that part 2 needs.**
2. **The rule is needed there.** Without it, an app on Podman 4 reaches what listens on the server's own address. On Podman 5 and 6 it did not in this trial.
3. **How much of an image has come.** Podman says nothing useful without a terminal. The folder that the fetch gets for itself grows evenly, so its size is the number. It was read once a second. The files are deleted at the end.
4. **The log.** 6000 lines were written in bursts of 200 into files of 64 KiB, six files in all. None was lost, with a look twice a second.

## What the contracts and part 2 must take from this

- **A secret stands in `podman inspect` on Podman 4** when it is given as a variable, not when it is given as a file. Root and the app's own user can read that. C9 9.2 says that it never does. The helper and the view for reading (C10 5.3) must never hand on the settings part of an inspect.
- **Ubuntu 22.04 cannot run apps of version 2.** Its Podman 3.4 has no `netavark`. The check of the node installer (C9 9.1) must refuse it. Horizon itself runs there.
- **Lending needs `mount` 2.39.** On Debian 12, Ubuntu 22.04 and the RHEL 9 family the option for it is ignored without a word: the folder is mounted and belongs to somebody else. The helper must look at the version, and at the owner after the mount, and answer `cannot_lend`.
- **The drop-in of each app's user carries `Delegate=cpu memory pids`.** Then Ubuntu 22.04 and the RHEL 9 family need no step by hand.
- **Podman 4.3 leaves the file of `--cidfile` behind,** and refuses the next start. Each app that crashes on Debian 12 stays down, and a new version is refused. A drop-in for all app units, `starwalk-.service.d`, deletes it before a start and after a stop.
- **When everything of an app's user is killed at once,** Podman 5.4 does not start its containers again until the server restarts: `invalid internal status`. Its own command for that, `podman system migrate`, crashed. Deleting its temporary state, `/run/user/<uid>/libpod/tmp`, cures it, when no process of it is left. Podman 4.3 and 4.9 came back without it.
- **A resolver that moves port 53 elsewhere,** as inside a Docker container, is closed by the rule. Then apps have no names. It is worth a line in the guide on troubleshooting.

## What an attacker gets

| Who | What they get from this |
|---|---|
| An app on Podman 4 without the rule | What listens on the server's own address. That is why no app of the new form starts without it |
| The app's own user, broken out of the container | The app's settings, as before. On Podman 4 also through `podman inspect` |
| Anybody else | Nothing. The trial left no code in the product |
