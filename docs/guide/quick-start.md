# Quick start

From an empty Linux machine to a small app that you deployed and approved yourself.

Horizon and the app share one machine here. That is the quickest way to see it work, and a smaller promise than two machines: [one machine or two](security.md#one-machine-or-two).

**You need:**

- **A Linux machine**, called the server here. A spare VM is ideal. [Which systems work](files-and-ports.md#what-the-machine-needs)
- **Your own computer**, a Mac or Linux, with a browser and SSH access to the server. There is no Windows version of `sw` yet.
- **A FIDO2 security key**, such as a YubiKey 5. No key? [Try it without one](without-a-security-key.md).

`you@10.0.0.5` stands for your user and your server's address. Put in your own.

> [!NOTE]
> This is an early release. We have tested signing with a stand-in for the hardware, and not yet with a physical security key. If yours does not work, [tell us](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) which key it is.

## 1. Install Horizon

**On the server**, install Podman, which runs your apps:

```sh
sudo apt update
sudo apt install curl podman uidmap dbus-user-session passt slirp4netns
```

This is for Debian and Ubuntu. [Fedora, RHEL, Rocky, Alma and Arch](files-and-ports.md#podman-on-other-systems) have a line of their own.

**On the server**, install Horizon:

```sh
curl -fsSL https://gethorizon.starwalk.tech | sudo bash -s -- 0.1.0-rc.2
```

> [!TIP]
> Would you rather read the script first? So would we. [Here is how](verify-a-release.md#read-the-installer-first).

**You should see** two things to do at the end:

```text
Setup is ready. Finish it now. If you have to leave, stop this machine.

  1  On your own computer, run:
       ssh -L 7443:127.0.0.1:7443 you@10.0.0.5
  2  Then open this link:
       http://localhost:7443/setup?code=7K2F9QXM
```

If it also prints firewall rules, run them now. Something else? [The installer stops](troubleshooting.md#the-installer-stops)

## 2. Make a signing key

You approve every change with this key, by touching it.

**On your own computer**, Linux, with the security key plugged in:

```sh
ssh-keygen -t ed25519-sk
```

**On your own computer**, a Mac. Apple's own `ssh-keygen` cannot use a security key, so this installs one that can:

```sh
brew install openssh
"$(brew --prefix openssh)/bin/ssh-keygen" -t ed25519-sk
```

Touch the key when it blinks, and press Enter at each question to take the default.

**You should see** that it saved two files, `~/.ssh/id_ed25519_sk` and `~/.ssh/id_ed25519_sk.pub`. The second one is public. You paste its line into setup next.

## 3. Finish setup in your browser

**On your own computer**, run the `ssh` command that the installer printed, and leave it open. Then open the link.

| Step | What to do |
|---|---|
| 1. Organisation | A name for the top of every page |
| 2. Login | A username, and a password of at least 12 characters |
| 3. Address | The IP address or domain name you will open in your browser. You cannot change it later. On a cloud server the suggested one may be private, so check it |
| 4. Apps | Choose **This machine**. Name it `app-1`. Paste the line from your `.pub` file as your signing key |
| 5. Access package | Download the file and write down its passphrase. Both are shown once. Then import the file, as below |
| 6. Finish | Open Horizon at its real address and sign in. When that works, press **Finish setup** |

The access package holds your certificate. Without it, Horizon refuses the connection and shows nothing. Import it like this on a Mac:

1. Open Keychain Access and choose **login**. iCloud refuses the file.
2. Choose **File**, then **Import Items**. Pick the file and type the passphrase.
3. Open the access CA root that came with it and set it to **Always Trust**.
4. Restart your browser.

Not on a Mac? Setup shows the steps for Linux, Windows and Firefox beside the download.

**You should see** Horizon's own sign in page, with your username filled in. If the browser says that the connection was refused or that a certificate is needed, restart it and try again. [Still not there](troubleshooting.md#the-browser-does-not-open-horizon)?

> [!WARNING]
> Press **Finish setup** only after you have signed in. After that, only root on the server can make you a new package.

## 4. Install `sw`

`sw` is the small program that shows you a change and signs it.

**On your own computer**, a Mac or Linux:

```sh
v=0.1.0-rc.2
os="$(uname -s | sed 's/Darwin/macos/; s/Linux/linux/')"
arch="$(uname -m | sed 's/arm64/aarch64/')"
base="https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v$v"
curl -fsSLO "$base/sw-$v-$os-$arch.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
shasum -a 256 --ignore-missing -c SHA256SUMS
```

**You should see** a line that ends in `OK`. Stop if it does not. Does your Linux have no `shasum`? Then the last line is `sha256sum --ignore-missing -c SHA256SUMS`.

**On your own computer**, put it in place:

```sh
tar -xzf "sw-$v-$os-$arch.tar.gz"
sudo install -d /usr/local/bin
sudo install "sw-$v-$os-$arch/sw" /usr/local/bin/sw
```

**On your own computer**, sign in once. Put your username in the file name:

```sh
sw login --horizon 10.0.0.5 --package ~/Downloads/starwalk-access-NAME.p12 --key ~/.ssh/id_ed25519_sk
```

It asks for the passphrase of the package, then for a touch. It remembers the rest, so next time `sw login` is enough.

## 5. Deploy your first app

The app is `whoami`, a tiny web server that answers with a few lines about the request.

**Propose it.** In Horizon, open **Proposals** and choose **Propose a deploy**:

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

Leave the rest empty. The long image name is on purpose. A tag such as `latest` can point to something else tomorrow. A digest cannot.

**Approve it.** Nothing runs yet. The next page shows a command with the proposal's own code.

**On your own computer**, run it:

```sh
sw approve 7k2f9qxm
```

It prints the whole change. Read it, compare it with what you asked for, and touch your key.

**You should see** the proposal's page change within half a minute, up to "app-1 applied it". The server checked your signature against its own rules, started the app and tested it.

**Open it.** Apps listen on the server itself and not on your network. The first one gets port 20000.

**On your own computer**, open a tunnel to it:

```sh
ssh -L 8080:127.0.0.1:20000 you@10.0.0.5
```

Then open `http://localhost:8080`. That is your app.

## Where to go now

- **See it save you.** Propose `whoami` again with container port `81`, where nothing answers. The check fails, and the app you have keeps running.
- **[Run your own app](your-own-app.md).** What it must be like, and how to update it.
- **[Give it a domain](domain-and-https.md)**, with HTTPS.
- **[Add a server](add-a-server.md)**, with one command.
- **Starting to rely on it?** [Give Horizon its own machine](own-machine.md) and make a [backup](backup.md).
