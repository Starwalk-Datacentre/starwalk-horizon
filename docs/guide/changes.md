# What changed

What is new in each release, for the people who use it. The newest is first.

## 0.2.0-alpha.1, 30 December 2026

**This is an alpha: early and unfinished.** It shows the first two parts of 0.2.0: the daily buttons, and adding an app by its name. Try it on a test machine. For anything you rely on, stay on [0.1.2](#012-27-december-2026).

New:

- **Add an app by its name.** Press **Add app** and type `nginx`, or run `sw app add app-1 nginx`. You read what it may do, touch your key once, and it runs. No digest to look up, and no proposal to write.
- **StarWalk's window.** A button in Horizon opens it on your own computer. It shows what you approve in sentences, and your key signs it there. It comes with `sw`, on a Mac and on Linux with a desktop.
- **Start, stop, restart, update and undo with one press.** No signature, because you allowed the app once. The same with `sw start`, `sw stop` and `sw restart`, and on the server with `sudo swn`.
- **The server looks for new versions itself.** It holds a new one back for three days, tells you, and takes it when you press **Update**. If the new version does not come up, the old one stays.
- **Change and remove an app on its page.** Memory, ports, settings and updates. Removing keeps the data unless you say otherwise.
- **Lock a server.** It then takes no press from Horizon until you unlock it on the server.
- **New pages.** An overview that starts with what needs attention, apps and servers with their load, a search, logs with times, all activity, people and settings.

Not in it yet:

- **Compose files, apps that keep data, and passwords for an app.** They come in the next parts. The window says so when an image needs one.
- **Domains and HTTPS** from Horizon itself. [Your own proxy](domain-and-https.md) works as before.

Not tried by us yet:

- Signing with a physical security key. We used software keys.
- Servers with an ARM processor.
- The update on anything but Debian 13. A new install was tried on Debian 13 and Ubuntu 24.04.

**The daily buttons are off on a server that comes from 0.1.x** until root allows them there. **On the server:**

```sh
sudo swn rules set production normal
```

`production` is the environment of your apps. If you called it `staging`, write that.

What you give up with that: somebody who takes over Horizon can then start, stop, restart, update and undo the apps of that server. They cannot run anything on it that you have not allowed.

**Start new with the alpha.** The usual address installs 0.1.2, and so does `sudo swh upgrade`. So take the installer of this release. **On the server:**

```sh
curl -fsSL https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v0.2.0-alpha.1/get.sh | sudo bash
```

**On your own computer:**

```sh
curl -fsSL https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v0.2.0-alpha.1/get.sh | sh -s -- sw
```

**Come from 0.1.2**, in this order: [make a backup](backup.md), then Horizon, then `sw` as above, then your servers. **On Horizon's machine:**

```sh
sudo swh upgrade 0.2.0-alpha.1
```

**On Horizon's machine**, if it also runs your apps:

```sh
sudo /opt/starwalk/current/bin/starwalk-node-priv install /opt/starwalk/current/bin
```

**On your own computer**, for each other server:

```sh
sw login
sw node update you@10.0.0.7 --name app-2
```

A proposal that still waits ends with the update.

**Go back to 0.1.2.** Remove the apps that you added with the alpha first. Then Horizon. **On Horizon's machine**:

```sh
sudo swh upgrade --rollback
```

What was added or changed in Horizon since the update is lost. Your apps keep running. Then install the older `sw` again, and run `sw logout` once.

A server that has the new software is put back by hand. Do it once, in this order, and not in part. Take [release 0.1.2](../verifying-releases.md#download) to the server and unpack it. **On the server**, as root, in that folder:

```sh
systemctl stop starwalk-node.service starwalk-node-priv.service starwalk-node-priv.socket starwalk-node-priv-root.socket starwalk-node-lookup.socket
cp -p /var/lib/starwalk-node/state.0.1.0 /var/lib/starwalk-node/state
mv /var/lib/starwalk-node/apps /var/lib/starwalk-node/apps.alpha
mv /var/lib/starwalk-node/policy.last-good /var/lib/starwalk-node/policy.alpha
bin/starwalk-node-priv install "$PWD/bin"
systemctl start starwalk-node-priv.socket starwalk-node-priv-root.socket starwalk-node.service
```

If you changed the server's rules since the update, put your copy of `/etc/starwalk-node/policy` back before the `install` line.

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
