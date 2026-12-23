# How safe is it?

What Horizon protects you from, what it does not, and what an attacker would get.

## The idea

A panel for servers is a good target. Many panels can log in to every server they manage, so whoever takes the panel takes the servers.

Horizon does not hold that power. It has no SSH key, no password and no root on your servers. It can only pass on a change that a person signed with a key Horizon never sees. Each server checks the signature against its own list, in a file that Horizon cannot change.

## One machine or two

| Setup | What a taken Horizon can do to your apps |
|---|---|
| **Horizon on its own machine** | See what your servers report, propose changes, hold changes back and show false pages. It cannot start, change or stop an app |
| **Horizon and apps on one machine** | The programs run as different users, and the rules belong to root. But whoever becomes root on that machine has everything |

One machine is for trying it out and for small setups. When you come to rely on Horizon, [give it its own machine](own-machine.md).

## What an attacker gets

This is for Horizon and your servers on different machines.

| If this happens | They get |
|---|---|
| Someone finds your Horizon's address | A refused connection. No login page and no version number |
| Your password leaks | Nothing without your certificate |
| Your access package leaks, without its passphrase | Nothing they can use |
| The package, the passphrase and your password leak | What you see in Horizon, and the power to propose. No change on a server without your signing key |
| Horizon's machine is taken over, root included | What Horizon can see: your servers, your apps, their state and their logs. They can propose, hold back, show false pages and cut servers off. They cannot sign for you |
| One server is taken over, root included | That server and what runs on it. No way into Horizon's machine or your other servers |
| Your security key is stolen | Not enough alone. They also need the key's file from your computer, and a way to send the change |
| Your computer is taken over | Your open session. They still need your touch to change a server, so read what `sw` shows before you touch |
| Your trial key is copied, an ordinary SSH key | Any change that key may sign on that server. This is why it is off by default |
| Your owner key is stolen, and one owner is enough | The right to let anyone sign on every server that trusts it. Keep it locked away, or ask for two |
| A backup and its passphrase leak | Horizon's CA keys and password hashes. No change on a server without a signing key |
| A release is swapped on the way to you | A refusal from the checksums. [Verify a release](verify-a-release.md) says what that does not catch |
| Someone takes over the address `gethorizon.starwalk.tech` | Everyone who installs from it runs their script as root until it is noticed. [Read the script first](verify-a-release.md#read-the-installer-first), or use the release's own address on GitHub |

## What it cannot protect you from

- **Approving a bad change.** Your signature is the last word. A server checks who signed, and not whether it was a good idea.
- **A bad image.** The digest makes sure that you get what you approved. It does not say that the app inside is safe.
- **Careless rules.** A server that lets everyone sign for everything has only this much protection left.
- **Your app itself.** If you make it public, its own faults are public too.

## What we have not done yet

- Nobody outside the project has audited it.
- Signing is tested with a stand-in for the hardware, and not yet with a physical security key.
- It is a release candidate. Do not use it for production.

The [design](../design.md) has all of this in detail, and the [contracts](../contracts/README.md) hold every format and protocol. If you find a hole, please [tell us privately](../../SECURITY.md).
