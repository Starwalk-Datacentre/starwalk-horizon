# Horizon in five minutes

What Horizon is, the five words you need, and whether it can run your app today.

Horizon is a panel for your own Linux servers. You deploy containers from it, watch their health, read their logs and see who changed what.

Many panels hold root on every server they manage. Someone who gets into the panel has the servers too. Horizon holds no key to your servers. It can only suggest a change. You approve the change in your own terminal, by touching your security key, and the server checks your signature before it does anything.

## The five words

| Word | What it means |
|---|---|
| **Proposal** | A change that somebody wants: deploy this image, remove that app. You write it in the browser. Nothing runs yet |
| **Approve** | Read a proposal in your terminal with `sw` and sign it with your key |
| **Signing key** | The key you approve with. It is a small USB security key that you touch, so nobody can sign from far away |
| **Server rules** | A file on each server that says who may sign for what. Only root on that server can change it, or the owner with a key of their own |
| **Access package** | The file that lets your browser reach Horizon at all. Without it the connection is refused and nothing is shown |

The commands say `node` where this guide says server. They mean the same thing.

## What a deploy looks like

1. You fill in a form in the browser: which server, which image, which port.
2. Horizon shows you a command, such as `sw approve 7k2f9qxm`.
3. You run it on your own computer. It prints the whole change, and you touch your key.
4. The server fetches the change, checks your signature against its own rules and starts the new version beside the old one.
5. The new version passes its health check and takes over. If it does not pass, the old one keeps running.

## What works today

Horizon is young. Better that you know now than after an evening of setup.

| Works today | Not yet |
|---|---|
| Deploy, update and remove a container, by image digest | Environment variables and an app's own start command |
| Health checks and automatic rollback | Volumes, so an app cannot keep data yet |
| One server or many | Private images |
| Logs, server load and app state | Domains and public HTTPS |
| Signed receipts and an audit log | Secrets and databases |
| Several people, with roles | Builds from a git push |
| Rules on each server for who may deploy what | Compose files and one click apps |
| Backup, restore, upgrade and uninstall | [StarWalk CA](https://github.com/Starwalk-Datacentre/starwalk-ca) inside Horizon |

The [roadmap](../roadmap.md) has the order. There are no dates in it.

## Can it run my app?

Probably, if all of this is true:

- It is a public container image.
- It works with no settings of its own, or has them inside the image.
- It keeps no data, or keeps it somewhere else.
- It needs no root rights when it starts.

[Run your own app](your-own-app.md) shows how to find out in a minute, before you propose anything.

## Is it for you?

| A good fit | Probably not yet |
|---|---|
| You run a homelab or a few servers, and do not like one web panel holding root on all of them | You want a full hosting platform tonight. Coolify, Dokploy and CapRover do much more today |
| Your servers sit behind a home router, and can connect out | You need databases, volumes or automatic HTTPS now |
| You like to read how a thing is secured, and to try to break it | You need something proven in production |

Ready? The [quick start](quick-start.md) takes you from an empty machine to a running app.
