<div align="center">

<img src=".github/assets/banner.png" alt="StarWalk Horizon, self hosted server platform" width="640">

### Deploy to your own servers from a panel that cannot log in to them

[![Release](https://img.shields.io/github/v/release/Starwalk-Datacentre/starwalk-horizon?include_prereleases&label=release&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-horizon/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Starwalk-Datacentre/starwalk-horizon/rust.yml?branch=main&label=ci&style=flat-square&labelColor=000000&color=ffffff)](https://github.com/Starwalk-Datacentre/starwalk-horizon/actions/workflows/rust.yml)
[![License](https://img.shields.io/github/license/Starwalk-Datacentre/starwalk-horizon?label=license&style=flat-square&labelColor=000000&color=ffffff)](LICENSE)

[**Install**](#install) · [**Quick start**](docs/guide/quick-start.md) · [**What works today**](#what-works-today) · [**The guide**](docs/guide/README.md) · [**How safe is it?**](docs/guide/security.md)

</div>

You propose a change in the browser. You read it in your own terminal and touch your security key. Your server checks the signature, tries the new version, and only then switches over.

<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset=".github/assets/proposal.png">
    <img src=".github/assets/deploy.gif" width="900" alt="A real deploy in four steps. In the browser, the app blog is proposed for the server app-1. The page shows the command sw approve 30pz0ppr. In a terminal, sw prints the whole change and waits for a touch of the key. Back in the browser, the page says: app-1 applied it.">
  </picture>
</p>

## Install

One Linux machine is enough to try it, and a spare VM is ideal. On Debian or Ubuntu:

```sh
sudo apt update && sudo apt install curl podman uidmap dbus-user-session passt slirp4netns
curl -fsSL https://gethorizon.starwalk.tech | sudo bash -s -- 0.1.0-rc.2
```

[Read the script first](docs/guide/verify-a-release.md#read-the-installer-first), or see [other systems](docs/guide/files-and-ports.md#podman-on-other-systems).

It ends with an SSH command and a link. Run the one, open the other, and a short setup in your browser does the rest. Nothing is open to your network until that setup has made your own certificate. The [quick start](docs/guide/quick-start.md) goes on from there to your first running app. No security key? [Try it without one](docs/guide/without-a-security-key.md).

> [!NOTE]
> This is an early release. Try it in a lab, and tell us what broke.

## Why you might like it

### You read what you approve on your own computer

`sw` runs on your own computer and prints the change that you sign, word for word. Someone who takes over the panel can show you a false web page. That changes nothing here, and they cannot touch your key.

<p align="center">
  <img src=".github/assets/approve.png" width="820" alt="A terminal. The command sw approve 30pz0ppr prints the whole change: server app-1, app blog, environment production, action deploy, the image with its full digest, port and health check. The last line says: Touch your key to sign as admin-ops, or press Ctrl-C.">
</p>

### A bad deploy puts itself back

A new version starts beside the old one and has to pass its health check first. When this one failed, the old version had never stopped. We sent it a request about every two seconds during the test, and it answered every one.

<p align="center">
  <img src=".github/assets/rolled-back.png" width="820" alt="The page of a proposal. A yellow box says: app-1 rolled it back. The new version did not pass its health check, so the old one is running again.">
</p>

### Your servers open no door for it

Each server connects out to Horizon, so it can sit behind your home router. Horizon holds no SSH key, no password and no root on any of them. Adding a server is one command, over the SSH you already use:

```sh
sw node add you@10.0.0.7 --name app-2
```

<p align="center">
  <img src=".github/assets/servers.png" width="820" alt="The Servers page: a map with app-1, web-1 and edge-1 connected to Horizon, and a table with their state, CPU, memory, disk and apps">
</p>

### And there is little to look after

A few Rust programs and two SQLite files. No database server, no Docker socket, no JavaScript in the pages, no telemetry. Without your certificate, a browser does not even get a login page.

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

Every server has its own list of who may sign for what, in a file that only root on that server can change. Horizon cannot add itself to it.

## What works today

Horizon is young. Better that you know now than after an evening of setup.

| Works today | Not yet |
|---|---|
| Deploy, update and remove a container, by image digest | Environment variables and an app's own start command |
| Health checks and automatic rollback | Volumes, so an app cannot keep data yet |
| One server or many | Private images |
| Logs, server load and app state | Domains and public HTTPS. [Your own proxy works](docs/guide/domain-and-https.md) |
| Signed receipts and an audit log | Secrets and databases |
| Several people, with roles | Builds from a git push |
| Rules on each server for who may deploy what | Compose files and one click apps |
| Backup, restore, upgrade and uninstall | [StarWalk CA](https://github.com/Starwalk-Datacentre/starwalk-ca) inside Horizon |

- **We have not tested it with a physical security key yet**, only with software keys and a stand-in for the hardware. If you own a YubiKey or similar, your report would help a lot.
- **Nobody outside the project has audited it.** Do not use it for production.
- **It does far less than Coolify, Dokploy or CapRover** today. If you need databases and automatic HTTPS tonight, use one of those.

**One machine is a smaller promise.** If Horizon and your apps share a machine, root on that machine has both. That is fine for trying it out. When you rely on it, [give Horizon its own machine](docs/guide/own-machine.md).

## Where to go next

| You want to | Start here |
|---|---|
| Try it | [Quick start](docs/guide/quick-start.md), or first [Horizon in five minutes](docs/guide/five-minutes.md) |
| Use it, because someone sent you a file and a passphrase | [You were invited](docs/guide/you-were-invited.md) |
| Run it for others | [The guide](docs/guide/README.md), and [when something does not work](docs/guide/troubleshooting.md) |
| Check its security | [How safe is it?](docs/guide/security.md), the [design](docs/design.md) and the [contracts](docs/contracts/README.md) |
| See what comes next | [Roadmap](docs/roadmap.md) |

## Contributing, security, licence

Tell us where setup lost you, what broke and what you missed, in [Issues](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues). For a change to the code, read [CONTRIBUTING.md](CONTRIBUTING.md).

Found a vulnerability? Please report it privately, never in a public issue. The [security policy](SECURITY.md) says how, or write to [security@starwalk.tech](mailto:security@starwalk.tech).

StarWalk Horizon is made by [StarWalk Datacentre](https://starwalk.tech) and released under the [Apache License 2.0](LICENSE).
