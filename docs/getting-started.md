# Getting started

From an empty Linux machine to a small app that you deployed yourself. The app is `whoami`, a tiny web server that answers with a few lines about the request.

This guide puts Horizon and the app on one machine. That is the quickest way to see it work, and it is meant for trying it out. [Adding a server](#6-add-another-server) comes at the end.

You need:

- A Linux machine to install on, called the server here. A spare VM is ideal. The [README](../README.md#install) lists the systems it supports.
- Your own computer, with a browser and SSH access to that server.
- A FIDO2 security key, such as a YubiKey 5. No key? Read [No security key yet](#no-security-key-yet) first, then come back.

`you@10.0.0.5` stands for your user and your server's address. Put in your own.

> **Early release.** We have not tested signing with a physical security key yet, only with software keys and a stand-in for the hardware. If yours does not work, please [open an issue](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) and say which key it is.

## 1. Install Horizon

On the server, install Podman first. Setup checks for it when you choose to run apps on this machine.

```sh
sudo apt update
sudo apt install curl podman uidmap dbus-user-session passt slirp4netns
```

On Fedora, RHEL, Rocky or Alma it is `sudo dnf install podman shadow-utils passt`. On Arch it is `sudo pacman -S podman passt`.

Then install Horizon:

```sh
curl -fsSL --connect-timeout 20 https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v0.1.0-rc.2/get.sh | sudo bash -s -- 0.1.0-rc.2
```

It checks the machine, downloads the release, checks it and installs it. It ends with two things to do:

```
Setup is ready. Finish it now. If you have to leave, stop this machine.

  1  On your own computer, run:
       ssh -L 7443:127.0.0.1:7443 you@10.0.0.5
  2  Then open this link:
       http://localhost:7443/setup?code=7K2F9QXM
```

If `ufw` or `firewalld` is on, the installer also prints the rules for ports 8443 and 9443. It does not change your firewall. Add the rules now, because setup tests the address at the end.

## 2. Make a signing key

On your own computer, with the security key plugged in:

```sh
ssh-keygen -t ed25519-sk
```

Touch the key when it blinks. This makes two files, `~/.ssh/id_ed25519_sk` and `~/.ssh/id_ed25519_sk.pub`. You will paste the line from the `.pub` file in the next step.

On a Mac, Apple's own `ssh-keygen` cannot use a security key. Install the one from Homebrew and use that:

```sh
brew install openssh
"$(brew --prefix openssh)/bin/ssh-keygen" -t ed25519-sk
```

## 3. Finish setup in your browser

Run the `ssh -L` command that the installer printed, leave it open, and open the link. Setup asks for:

1. **Organisation.** A name for the top of every page.
2. **Login.** Your username, and a password of at least 12 characters.
3. **Address.** The IP address or domain name that you will open in your browser. Setup suggests one. On a cloud server it may be a private address, so check it.
4. **Apps.** Choose **This machine** and give it a name as a server. This guide calls it `app-1`. Then paste the line from your `.pub` file as your signing key.
5. **Access.** Download your access package, a `.p12` file. Its passphrase is shown once, so write it down. Then import the package into your computer or browser.
6. **Finish.** Open Horizon at its real address and sign in. When that works, press **Finish setup**.

On a Mac, import the package in Keychain Access, into the **login** keychain and not into iCloud. Then open the access CA root that came with it, set it to **Always Trust**, and restart the browser. The page of step 5 has the steps for Windows, Linux and Firefox.

If your browser says the connection was refused or that a certificate is needed, it has not picked up the package yet. Restart it and try again before you press **Finish setup**. After that, only root on the server can make a new package.

## 4. Install `sw` on your computer

`sw` is the small program that shows you a change and signs it. This works on Linux and on a Mac:

```sh
v=0.1.0-rc.2
os="$(uname -s | sed 's/Darwin/macos/; s/Linux/linux/')"
arch="$(uname -m | sed 's/arm64/aarch64/')"
base="https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v$v"
curl -fsSLO --connect-timeout 20 "$base/sw-$v-$os-$arch.tar.gz"
curl -fsSLO --connect-timeout 20 "$base/SHA256SUMS"
shasum -a 256 --ignore-missing -c SHA256SUMS
```

The last line must say `OK`. If your Linux has no `shasum`, use `sha256sum --ignore-missing -c SHA256SUMS`. Then:

```sh
tar -xzf "sw-$v-$os-$arch.tar.gz"
sudo install -d /usr/local/bin
sudo install "sw-$v-$os-$arch/sw" /usr/local/bin/sw
```

Sign in once, with your access package and your key. Put your username in the file name:

```sh
sw login --horizon 10.0.0.5 --package ~/Downloads/starwalk-access-NAME.p12 --key ~/.ssh/id_ed25519_sk
```

It asks for the passphrase of the package, then for a touch. It remembers the address, the package and the key, so next time `sw login` is enough.

## 5. Deploy your first app

In Horizon, open **Proposals** and choose **Propose a deploy**. Fill in:

| Field | Value |
|---|---|
| Server | `app-1` |
| App | `whoami` |
| Environment | `staging` |
| Image | `docker.io/traefik/whoami@sha256:43a68d10b9dfcfc3ffbfe4dd42100dc9aeaf29b3a5636c856337a5940f1b4f1c` |
| Container port | `80` |
| Health check | HTTP, with the path `/` |
| Reason | `my first deploy` |
| Expires | In 1 hour |

Leave the rest empty. The long image name is on purpose. A tag such as `latest` can point to something else tomorrow, and a digest cannot.

The next page shows a command. Run it on your computer:

```sh
sw approve 7k2f9qxm
```

Read what it prints, compare it with what you asked for, and touch your key. The server picks up the change, checks your signature, starts the app and checks its health. The proposal's page follows along, and the app then appears under **Apps**, with its port on the server.

Apps listen on the server itself and not on your network. The first one gets port 20000. To see it, open a tunnel from your computer:

```sh
ssh -L 8080:127.0.0.1:20000 you@10.0.0.5
```

Then open `http://localhost:8080`. If you already run a reverse proxy on the server, you can point it at `127.0.0.1:20000` instead.

Three things to try next:

- **Make a deploy fail.** Propose `whoami` again with container port `81`, where nothing answers. The check fails, and the app you have keeps running.
- **Read the log.** `sw logs app-1 whoami` prints the newest lines.
- **Check the record.** `sw receipts app-1` checks what the server signed about each change.

`sw` checks both of these against its own copy of the server's key. On this one machine setup, it has no copy yet. Make it once with `sw node pin app-1`: it shows the key and the command that prints the same key on the server, and asks whether the two match.

## 6. Add another server

The new server needs Podman, a synchronised clock, and a way to reach Horizon on port 9443. Nothing has to be opened on it for Horizon. From your own computer:

```sh
sw node add you@10.0.0.7 --name app-1
```

`sw` uses your own SSH login, once. It shows you the server's host key first, so check that it is the right one. It then downloads the software, checks it, installs it and writes the server's first rules, with your security key as the only one that may sign.

## No security key yet

You can try everything with an ordinary SSH key. This is weaker: anything that can read the file can sign for you. So it is off until root turns it on, and every approval made this way is labelled as a software key. Use it for a trial and not for servers you care about.

On your own computer, make a key for the trial:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/horizon-try
cut -d' ' -f1,2 ~/.ssh/horizon-try.pub
```

Follow the guide from step 1, but skip step 2, and leave the signing key empty in setup. After you press **Finish setup**, open a root shell on the server with `sudo -i`. Set these two to your own username in Horizon and to the line that `cut` printed. That line is the key without the comment at its end, because the server does not accept a comment there:

```sh
name='admin-ops'
pub='ssh-ed25519 AAAA...'
```

Then allow software keys, in Horizon and in the server's own rules, and add yours:

```sh
sed -i 's/^software_keys = no$/software_keys = yes/' /etc/starwalk/horizon.conf
systemctl restart starwalk-horizon-web
sed -i 's/^power_software_keys = no$/power_software_keys = yes/' /etc/starwalk-node/policy
printf '\n[signer %s]\nkey_1 = %s\napps = *\nactions = deploy,remove\n' "$name" "$pub" >>/etc/starwalk-node/policy
/usr/lib/starwalk-node/starwalk-node-priv reload
```

In Horizon, open **Keys and access** and register the same line. Then go on with step 4, and use this key when you sign in:

```sh
sw login --horizon 10.0.0.5 --package ~/Downloads/starwalk-access-NAME.p12 --key ~/.ssh/horizon-try
```

## When something does not work

- **On the server, run `sudo swh doctor`.** It checks the units, the ports and the files, and says what to fix.
- **The setup link has expired or was used already.** `sudo swh setup` prints a new one, as long as setup is unfinished.
- **Setup says something is missing for this machine.** It prints the packages. Install them and go back to that step.
- **You lost your access package or its passphrase.** `sudo swh recover admin-ops` makes a new one. Use your own username.
- **A proposal stays on "Sent to" for more than a few minutes.** The server may have answered, with the answer stuck on its side. This is a known fault in this release. `sudo systemctl restart starwalk-node` on that server sends it.
- **A server refuses a change.** The proposal's page says why. The server has the last word, so the answer is in its own rules, in `/etc/starwalk-node/policy`.

## Back up, upgrade, remove

All of these run on the Horizon server.

```sh
sudo swh backup --output horizon.backup
```

It asks for a passphrase of at least 12 characters and writes Horizon's own data into one encrypted file: people, servers, settings and CA keys. Your apps' containers are not in it. Keep the file off that machine, and the passphrase apart from it. To put a backup back, install Horizon, then run `sudo swh restore --input horizon.backup`.

To move to a newer release, name its version in place of `VERSION`:

```sh
sudo swh upgrade VERSION
```

It downloads the release, checks it, takes a snapshot and installs it. `sudo swh upgrade --rollback` goes back to the release before. The node agents on your servers are not upgraded by this.

`0.1.0-rc.1` has no `upgrade` command. If setup is not finished there, run the newer release's installer again. If it is, download the newer release and run its own `swh`. This takes no snapshot, so there is no rollback.

```sh
v=0.1.0-rc.2
arch="$(uname -m)"
base="https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v$v"
curl -fsSLO --connect-timeout 20 "$base/starwalk-$v-$arch.tar.gz"
curl -fsSLO --connect-timeout 20 "$base/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS && tar -xzf "starwalk-$v-$arch.tar.gz" && sudo "starwalk-$v-$arch/bin/swh" apply "$PWD/starwalk-$v-$arch"
```

```sh
sudo swh uninstall
```

This removes Horizon's software and keeps its data. Run `get.sh` again and Horizon is back on it. With `--purge` the data goes too, and that cannot be undone.

## What an attacker gets

| Attacker | Gets |
|---|---|
| Root on the one machine of this guide | Horizon and your apps, both. Give Horizon a machine of its own when you rely on it |
| Has your access package, without its passphrase | Nothing they can use |
| Has the package, the passphrase and your password | What you see in Horizon, and the power to propose. No change on a server without your signing key |
| Reads your software key file, if you switched those on | With a way to send the change, any deploy or removal the server's rules let you sign. A security key prevents this |
| Has a backup file and its passphrase | Horizon's CA keys and password hashes. Still no change on a server without your signing key |
| Changes the release you download | A refusal from the checksums. [Verifying releases](verifying-releases.md) says what those do not catch |
