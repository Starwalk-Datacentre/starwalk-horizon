# Files, ports and settings

What is where, what the machines need, and what you can change.

## What the machine needs

| | |
|---|---|
| System | Debian 12 or later, Ubuntu 22.04 or later, RHEL, Rocky or Alma 9 or later, a current Fedora, or Arch |
| Tested by us | Debian 12 and 13, Ubuntu 22.04 and 24.04, Rocky 9, and Arch with a current Podman. Ubuntu 22.04 and the RHEL 9 family need [one more step](#ubuntu-2204-and-the-rhel-9-family) before they run apps |
| Processor | x86_64 or aarch64 |
| Memory | 1 GiB for Horizon, and what your apps need |
| Disk | 1 GiB free in `/opt` and in `/var`, and what your images need |
| Clock | In step with time, as systemd keeps it on most systems |
| Podman | On every machine that runs apps. A machine for Horizon alone needs none |

## Podman on other systems

**On the server**, Debian and Ubuntu:

```sh
sudo apt install curl podman uidmap dbus-user-session passt slirp4netns
```

**On the server**, Fedora, RHEL, Rocky and Alma:

```sh
sudo dnf install podman shadow-utils passt
```

**On the server**, Arch:

```sh
sudo pacman -S podman passt
```

### Ubuntu 22.04 and the RHEL 9 family

These systems do not let an app's user limit its own memory and processor time. A machine for Horizon alone does not need that. On a server for apps, allow it once, before you add the server.

**On the server**:

```sh
sudo mkdir -p /etc/systemd/system/user@.service.d
printf '[Service]\nDelegate=cpu memory pids\n' | sudo tee /etc/systemd/system/user@.service.d/delegate.conf
sudo systemctl daemon-reload
```

Ubuntu 22.04 also has no package `passt`, and does not need it.

**On the server**, Ubuntu 22.04:

```sh
sudo apt install curl podman uidmap dbus-user-session slirp4netns
```

## Ports

| Port | Where | Who connects |
|---|---|---|
| 8443 | Horizon's machine | People, with their browser and `sw` |
| 9443 | Horizon's machine | Your servers |
| 7443 | Horizon's machine, on `127.0.0.1` only | You, through SSH, during setup. Nothing listens there afterwards |
| 20000 to 20999 | Each server, on `127.0.0.1` only | Your proxy, or you through SSH. Every app gets one |

Your servers open nothing for Horizon. You can change 8443 and 9443 in step 3 of setup.

## Horizon's settings

Horizon has one settings file, `/etc/starwalk/horizon.conf`. Setup writes it.

| Setting | What it is | Can you change it? |
|---|---|---|
| `org` | The name at the top of the pages | Leave it. The certificates carry it too |
| `address` | Horizon's address | No. The certificates name it. A new address needs a new Horizon |
| `people_port`, `agent_port` | 8443 and 9443 | Set them during setup. Servers and computers remember them |
| `mode` | `single` for one machine, `separate` for Horizon on its own | No |
| `node` | The name of this machine as a server, with `single` | No |
| `software_keys` | `yes` lets people sign in with an ordinary SSH key | Yes. [What you give up](without-a-security-key.md) |
| `created` | When it was written | No |

After a change, run `sudo systemctl restart starwalk-horizon-web`.

A server's settings are its [rules](server-rules.md).

## Files on Horizon's machine

| Path | What it holds |
|---|---|
| `/opt/starwalk` | The software |
| `/etc/starwalk/horizon.conf` | The settings |
| `/var/lib/starwalk` | People, history, certificates and the sealed CA keys |
| `/var/backups/starwalk` | A snapshot from before each upgrade. Nothing deletes old ones, so do that now and then |

## Files on a server

| Path | What it holds |
|---|---|
| `/etc/starwalk-node/policy` | The [rules](server-rules.md) |
| `/etc/starwalk-node/owner` | The [owner keys](rules-for-many-servers.md), if there are any |
| `/usr/lib/starwalk-node` | The software |
| `/var/lib/starwalk-node` | Its key, its records and its receipts. Do not change anything here |
| `/var/lib/starwalk-apps` | The images and logs of your apps |

## Files on your computer

| Path | What it holds |
|---|---|
| `~/.config/starwalk` | What `sw` remembers: the address, your package, still encrypted, and the pinned keys |
| `~/.ssh` | Your signing key's file |

## Services

| Machine | Service | What it does |
|---|---|---|
| Horizon | `starwalk-horizon-web` | The pages |
| Horizon | `starwalk-horizon-agent` | Talks to your servers |
| Horizon | `starwalk-horizon-issuer` | Makes certificates. The only one that holds the CA keys |
| Horizon | `starwalk-horizon-parse` | Reads what servers send, apart from everything else |
| Server | `starwalk-node` | Talks to Horizon. It has no rights of its own |
| Server | `starwalk-node-priv` | Checks signatures and runs your apps |

`sudo journalctl -u NAME -n 50` shows what a service said.
