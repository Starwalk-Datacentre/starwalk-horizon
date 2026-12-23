<div align="center">

<img src=".github/assets/banner.png" alt="StarWalk Horizon, self hosted server platform" width="640">

### Run your apps from one panel that does not hold the keys to your servers

[![Release](https://img.shields.io/github/v/release/Starwalk-Datacentre/starwalk-horizon?include_prereleases&label=release&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-horizon/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Starwalk-Datacentre/starwalk-horizon/rust.yml?branch=main&label=ci&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-horizon/actions/workflows/rust.yml)
[![License](https://img.shields.io/github/license/Starwalk-Datacentre/starwalk-horizon?label=license&style=flat-square&labelColor=000000&color=ffffff)](LICENSE)

[**Install**](#install) · [**Why try it**](#why-try-it) · [**What works today**](#what-works-today) · [**Getting started**](docs/getting-started.md) · [**FAQ**](#faq)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/icon-dark-theme.png">
  <img src=".github/assets/icon-light-theme.png" width="28" height="28" alt="">
</picture>

</div>

**StarWalk Horizon** is a free, self hosted panel for your own Linux servers. You deploy containers
from it, watch their health, read their logs and see who changed what.

Many panels hold root on every server they manage. If someone gets into the panel, they get the
servers too. Horizon works the other way round. The panel can only suggest a change. You approve it
in your own terminal, with a touch of your security key, and the server checks your signature before
it does anything.

<p align="center">
  <img src=".github/assets/proposal.png" width="900" alt="A proposal in Horizon to deploy the app shop on the server app-1. It shows the image, the port and the health check, and the command to sign it in a terminal: sw approve 3ffw3mc7">
</p>

## Install

One Linux machine is enough to try it, and a spare VM is ideal. On Debian or Ubuntu, install Podman,
which runs your apps:

```sh
sudo apt update
sudo apt install curl podman uidmap dbus-user-session passt slirp4netns
```

Then install Horizon with one line:

```sh
curl -fsSL --connect-timeout 20 https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v0.1.0-rc.2/get.sh | sudo bash -s -- 0.1.0-rc.2
```

It ends with an SSH command and a link. Run the one, open the other, and a short setup in your browser
does the rest. Nothing is open to your network until that setup has made your certificate.

> [!NOTE]
> This is an early release. Please try it in a lab first, and read [what works today](#what-works-today).

<details>
<summary><b>Rather read the script before you run it?</b></summary>

We would too:

```sh
curl -fsSL --connect-timeout 20 https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v0.1.0-rc.2/get.sh -o get.sh
less get.sh
sudo bash get.sh 0.1.0-rc.2
```

It checks the download against the release's `SHA256SUMS`, and against its signature if you have
`cosign` installed. [Verifying releases](docs/verifying-releases.md) shows how to do every check
yourself.

</details>

<details>
<summary><b>Fedora, RHEL, Rocky, Alma or Arch</b></summary>

Install Podman with the line for your system, then run the same `curl` line as above.

```sh
sudo dnf install podman shadow-utils passt    # Fedora, RHEL, Rocky, Alma
sudo pacman -S podman passt                   # Arch
```

</details>

**You need** x86_64 or aarch64, systemd, a synchronised clock and 1 GiB free in `/opt` and in `/var`.
We suggest 1 GiB of memory. It supports Debian 12 or later, Ubuntu 22.04 or later, RHEL, Rocky and
Alma 9 or later, current Fedora, and Arch. So far we have tested it on Debian 13 and Ubuntu 24.04.

Next: [Getting started](docs/getting-started.md) takes you from here to your first running app. You
can follow it [without a security key](docs/getting-started.md#no-security-key-yet) too.

## Why try it

- **A break in at the panel stays at the panel.** Horizon holds no SSH key, no root and no password
  for your servers. It cannot make up a command and have a server run it.
- **There is no login page to attack.** Your browser shows a certificate that only you have, and then
  you log in. Without the certificate, the connection is refused and nothing is shown.
- **No ports to open on your servers for it.** Each server connects out to Horizon. It never
  connects to them.
- **You see what you approve.** `sw` prints the full change in your terminal, so you don't have to
  trust a web page about what you are signing.
- **A bad deploy puts itself back.** The new version has to pass its health check. If it doesn't, the
  old one stays or comes back.
- **No Docker socket.** Apps run with rootless Podman, each under its own system user.
- **Small and quiet.** It's a few Rust programs and two SQLite files. There is no database server to
  look after, no JavaScript in the web pages and no telemetry.
- **A history you can check.** Every server signs a receipt for what it did, and `sw receipts` checks
  it on your own computer.
- **Open source.** Every line of our code is in this repository, under Apache 2.0.

## How a deploy works

```mermaid
flowchart LR
  B["<b>Your browser</b><br/>propose a change"]
  T["<b>Your terminal</b><br/>read it, touch your key"]
  H["<b>Horizon</b><br/>passes it on"]
  S["<b>Your server</b><br/>checks your signature<br/>against its own rules"]
  B --> H
  T -->|"signed approval"| H
  S -->|"connects out<br/>and picks it up"| H
```

1. **Propose.** Pick a server, a container image and a health check in the browser. Nothing runs yet.
2. **Approve.** Run `sw approve` with the proposal's code. It shows you the change and waits for your key:

   ```
   Proposal 7k2f9qxm: deploy shop to app-1 (production)
   ...
   node = app-1
   app = shop
   environment = production
   action = deploy
   reason = Release 2026.12.3: checkout fix
   image = registry.example.com/shop@sha256:3f9a41c2...
   ...
   Touch your key to sign as admin-lead, or press Ctrl-C.
   ```

3. **The server decides.** It has its own list of who may sign for what, in a file that only root on
   that server can change. If the signature fits the rules, it starts the new version, checks it and
   switches over.
4. **Look back.** The result shows up in the audit log, with the names of the people who signed.

<p align="center">
  <img src=".github/assets/servers.png" width="900" alt="The Servers page: a fleet map with app-1, web-1 and edge-1 connected to Horizon, and a table with their status, CPU, memory, disk and apps">
</p>

Add another server with one command from your own computer, over the SSH you already use:

```sh
sw node add you@10.0.0.7 --name app-1
```

## If something goes wrong

This is what someone ends up with when Horizon and your servers are on different machines:

| If this happens | What they get |
|---|---|
| Someone finds your Horizon's address | A refused connection. No login page and no version number |
| Your password leaks | Nothing without your certificate as well |
| Horizon is taken over, root included | What Horizon can see: your servers, your apps, their state and their logs. They can propose changes, hold them back, show false pages or cut servers off. They cannot sign for you, so a server refuses their changes |
| One of your servers is taken over, root included | That server and what runs on it. It holds no way into Horizon's machine or your other servers |
| Your security key is stolen | Not enough on its own. They also need the key's file from your computer, and a way to send the change |
| Your computer is taken over | Your open session. They still need a touch of your key to change a server, so read what `sw` shows before you touch it |

**On one machine the promise is smaller.** If Horizon and your apps share a machine, root on that
machine has both. That setup is for trying it out and for small setups. When you come to rely on it,
give Horizon a machine of its own. The [design](docs/design.md) goes through all of this in detail.

## What works today

Horizon is young. Better that you know now than after an evening of setup.

| Works today | Not yet |
|---|---|
| Deploy, update and remove a container, by image digest | Domains and public HTTPS |
| Health checks and automatic rollback | Volumes, so apps cannot keep data yet |
| One server or many | Secrets and databases |
| Logs, server load and app state | Builds from a git push |
| Signed receipts and an audit log | Compose files and one click apps |
| Several people, with roles | [StarWalk CA](https://github.com/Starwalk-Datacentre/starwalk-ca) for certificates between your servers |
| Rules on each server for who may deploy what | |
| Backup, restore, upgrade and uninstall | |

The [roadmap](docs/roadmap.md) has the order. There are no dates in it.

### Known limits

- **Apps listen on 127.0.0.1 only.** To reach one, use an SSH tunnel or a reverse proxy you already
  run on that server.
- **We have not tested it with a physical security key yet.** Signing is tested with software keys and
  a stand-in for the hardware. If you own a YubiKey or similar, your report would help a lot.
- **Nobody outside the project has audited it.** If you find a hole, please
  [tell us privately](SECURITY.md).
- **On a Mac you need OpenSSH from Homebrew** to use a security key, because Apple's own cannot.
  `brew install openssh` is enough.
- **There is no browser terminal**, and there won't be one. A shell in the panel would undo the point
  of it.

## Is it for you?

| A good fit | Probably not yet |
|---|---|
| You run a homelab or a few VMs and don't like one web panel holding root on all of them | You want a full hosting platform tonight. Coolify, Dokploy and CapRover do much more today |
| Your apps are containers that keep no data of their own | You need databases, volumes or automatic HTTPS now |
| Your servers sit behind NAT, but can connect out to Horizon | You run Kubernetes |
| You like reading how a thing is secured, and trying to break it | You need something proven in production |

## FAQ

**How is this different from Coolify?** Coolify connects to your servers over SSH with a private key it
keeps, and needs root or passwordless sudo there. That lets it do a lot, and it does far more than
Horizon today. Horizon keeps no such key. The price is one extra step: you approve each change yourself.

**Do I need a security key?** To use it properly, yes. Any FIDO2 key that works with OpenSSH should do.
To look around, you can allow an ordinary SSH key. That is off until you switch it on as root, and every
approval made that way is labelled. [Here is how](docs/getting-started.md#no-security-key-yet).

**Isn't approving every deploy annoying?** It's one command and one touch. If you deploy forty times a
day from CI, Horizon is not for you yet.

**Which ports does it use?** Horizon listens on 8443 for people and 9443 for servers. You can change both
during setup. Your servers open none for it.

**Can I put it on the internet?** It's built for that: without a certificate nobody gets as far as the
login. It is still an early release with no outside audit, so a private network or a VPN is the
better place for now.

**What if Horizon goes down?** Your apps keep running. You cannot approve changes until it's back.

**What if I lose my certificate?** Run `sudo swh recover` with your username on the Horizon machine. It
makes a new one.

**Does it send data to you?** No. There is no telemetry.

**Is it ready for production?** No. Try it, break it, and tell us what happened.

## Documentation

| Use it | Look inside |
|---|---|
| [Getting started](docs/getting-started.md) | [Design and security model](docs/design.md) |
| [Verifying releases](docs/verifying-releases.md) | [The contracts: every format and protocol](docs/contracts/README.md) |
| [Roadmap](docs/roadmap.md) | [The security bar, from StarWalk CA](docs/reference/core-security-model.md) |
| [Security policy](SECURITY.md) | [What we learned from Coolify's design](docs/reference/coolify-rs-evaluation.md) |

## Community and contributing

Tell us where setup lost you, what broke and what you missed. All of that is useful in
[Issues](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues). If you'd like to follow along,
a star helps other people find the project.

For a change to the code, open an issue first so nobody does the work twice. `cargo xtask ci` runs the
same checks as CI.

<details>
<summary><b>Working on the code: what to read, and where things are</b></summary>

Read in this order:

1. [CLAUDE.md](CLAUDE.md): the rules of this repository.
2. [docs/reference/core-security-model.md](docs/reference/core-security-model.md): the bar, as StarWalk CA sets it.
3. [docs/design.md](docs/design.md): the architecture and the security model.
4. [docs/roadmap.md](docs/roadmap.md): the order of work.
5. [docs/phase0-plan.md](docs/phase0-plan.md): the build plan for the contracts. Done.
6. [docs/contracts/README.md](docs/contracts/README.md): the contracts, with their status.
7. [docs/phase1-plan.md](docs/phase1-plan.md): the build plan for the work in progress.
8. [docs/core-contract.md](docs/core-contract.md): what Horizon needs from StarWalk CA.
9. [docs/ui-direction.md](docs/ui-direction.md) and [docs/mockup/](docs/mockup/): the look of the web pages.
10. [docs/reference/coolify-rs-evaluation.md](docs/reference/coolify-rs-evaluation.md): what Coolify's design does, and what not to copy.
11. [docs/archive/](docs/archive/): earlier plans, kept for history.

| Path | Purpose |
|---|---|
| `crates/` | The Rust workspace: the libraries and programs, and `sw-ref`, the second reader of the contracts |
| `packaging/` | The installers, the systemd units and the templates |
| `xtask/` | The checks, in Rust: `cargo xtask ci` runs what CI runs, and `cargo xtask fuzz` runs every fuzz target (it needs the pinned nightly and `cargo-fuzz`) |
| `fuzz/` | One fuzz target for each fuzz name in the contracts |
| `tests/` | The test vectors and the table of the tests that the contracts name |
| `docs/` | Guides, design, contracts and reference |

</details>

## Security

Found a vulnerability? Please report it privately, never in a public issue: use **Report a
vulnerability** under the repository's Security tab, or write to
[security@starwalk.tech](mailto:security@starwalk.tech). The [security policy](SECURITY.md) says what we
most want to hear about.

## License

StarWalk Horizon is made by [StarWalk Datacentre](https://starwalk.tech) and released under the
[Apache License 2.0](LICENSE).
