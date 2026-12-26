# What changed

What is new in each release, for the people who use it. The newest is first.

## 0.1.2, 27 December 2026

Eight fixes, one of them for security. **Update Horizon first, and soon. If one of your servers runs Debian 12, update that soon too.**

- **Security: a copied server key is shut out when you add the server again.** Somebody who had copied the connection key of a server could renew its certificate until Horizon forgot the first one. That one then still connected to Horizon as your server after `sw node add --replace`, and could push the real server out. It could not run or change anything on a server, and could not sign reports. `sw node revoke` always worked. Updating Horizon is enough for this fix. If you ever added a server again because somebody had been in it, do it once more after the update.
- **Apps start again on Debian 12.** With the Podman of Debian 12, an app that crashed did not come back, and a new version of an app was refused. The old version kept running. Podman 4.3 leaves a small file behind and then refuses to start because of it. The server now removes that file. The update also brings back an app that is stuck because of it.
- **Apps come back on Debian 13 when all of an app was killed at once**, as when the memory runs out. Before, such an app stayed down until the server restarted. The update brings it back.
- **`sw node add --replace` updates the server's software.** The guide said so, but `sw` left the old software in place.
- **Ubuntu 22.04 and the RHEL 9 family can run apps**, after [one more step](files-and-ports.md#ubuntu-2204-and-the-rhel-9-family). They were refused before, whatever you had set.
- **The installer works where nothing may run from `/tmp`.**
- **`sudo swh software-keys off` ends the open sessions of `sw`.** One that began with a software key went on until its hour was over. Everybody who uses `sw` signs in again.
- **Two answers say more.** `sw bundle submit` names the line of a policy that is wrong. `sudo swh doctor` sees when Horizon's part that makes certificates runs without its keys.

[Upgrade](upgrade.md#upgrade) Horizon, then install `sw` again, then update your servers.

Can't update a server today? **On the server**, a restart brings a stuck app back:

```sh
sudo reboot
```

## 0.1.1, 26 December 2026

One fix, for Horizon's machine only. `sw` and your servers can stay on 0.1.0.

- **Horizon no longer stops reading reports.** When several servers reported within a few seconds, Horizon could stop reading what they send. Its pages then showed every server as silent, although nothing was wrong there. Your apps kept running.

[Upgrade](upgrade.md#upgrade) Horizon with `sudo swh upgrade`. That also starts the reading again if it had stopped.

**On Horizon's machine**, this starts it again without the upgrade:

```sh
sudo systemctl restart starwalk-horizon-parse.path
```

## 0.1.0, 23 December 2026

The first full release. It does the same as the last release candidate, and these are new:

- **`sudo swh upgrade` needs no version.** It takes the newest full release.
- **The installer's "Stuck?" link** leads to the guide on GitHub.

It is an early release, so [know its limits](security.md#what-we-have-not-done-yet) first. Signing is not yet tested with a physical security key.

Coming from a release candidate? [Upgrade](upgrade.md#upgrade) Horizon, then install `sw` again, then update your servers.

## 0.1.0-rc.3, 23 December 2026

- **A server's answer no longer gets stuck.** After a change of the server's rules, the answer to the next deploy could stay on the server until its agent was restarted.
- **One line installs `sw`** on your own computer.
- **`swh software-keys`** sets up [a trial without a security key](without-a-security-key.md) in one command, and ends it in one.
- **`reload` says what is wrong.** It names the line of the rules file, and what to write instead.
- **The forms offer only the time that your servers accept**, so an approval no longer fails for being too long.
- **The installer installs the release it came with.** You no longer name a version.
- **Upgrade in this order:** Horizon, then `sw`, then your servers. [Why](upgrade.md#upgrade)
- **An app's page shows the command that opens the app** from your own computer.
- **`sw receipts` no longer says `forged`** of a server that only has newer software.

Coming from 0.1.0-rc.2? [Upgrade](upgrade.md#upgrade) with `sudo swh upgrade 0.1.0-rc.3`, then install `sw` again, then update your servers.

## 0.1.0-rc.2, 23 December 2026

- **The installer no longer hangs.** On some networks one of GitHub's addresses never answers. The installer now gives up on it quickly, tries the next one and shows how far it is.
- **Backup and restore.** [One encrypted file](backup.md) brings your Horizon back.
- **Upgrade and go back.** [One command each](upgrade.md), with a snapshot in between.
- **Uninstall.** It keeps your data unless you ask otherwise. Run the installer again and Horizon is back.
- **`swh doctor` checks more**, and says what to run for each fault.
- **`sw node add` downloads the release by itself.**

Known faults: a server's answer can [stay on its side](troubleshooting.md#a-proposal-stays-on-sent-to) until its agent is restarted, and `reload` [does not say](server-rules.md#check-that-the-new-rules-count) when a rules file has a mistake.

Coming from 0.1.0-rc.1? It has [no `upgrade` command](upgrade.md#from-010-rc1).

## 0.1.0-rc.1, 22 December 2026

The first release candidate. Propose, approve, deploy, roll back, logs, receipts, people and servers.
