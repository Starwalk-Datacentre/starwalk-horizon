# Add a server

At the end another machine takes your deploys. It is one command, and it takes about a minute.

**You need:**

- [`sw` on your own computer](quick-start.md#4-install-sw), and to be an Admin.
- A Linux server you reach over SSH, as root or with a user who may use `sudo`.
- Podman on it. [The line for your system](files-and-ports.md#podman-on-other-systems)
- A way for the server to reach Horizon on port 9443. The server opens no port of its own.

## 1. Run one command

**On your own computer**, with your server's address and the name you want for it:

```sh
sw login
sw node add you@10.0.0.7 --name app-2
```

`sw` uses your own SSH login, once. Horizon never gets it.

It shows the server's host key and asks whether this is the server you mean. Compare it with what your hosting provider shows, or with what the machine's own console prints for this:

**On the new server**, on its console:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Type `yes` only if the two match.

**You should see** six steps, and at the end that the server is enrolled:

```text
[1/6]  Connecting over SSH       you@10.0.0.7
[2/6]  Checking the server       Debian GNU/Linux 13 (trixie)
[3/6]  Installing the agent      unprivileged, with its root helper
[4/6]  Writing the first policy  your signing key is the only signer
[5/6]  Enrolling                 its certificate is installed
[6/6]  Waiting for app-2         it connects out to Horizon
```

## 2. Look at it in Horizon

Open **Servers**. The new one reports every 30 seconds: its load, its apps and its rules.

Its first rules list your signing key as the only one. To let others sign, or to allow more registries, see [Server rules](server-rules.md).

## If it stops

| It says | What to do |
|---|---|
| "sw needs root on the server" | Log in as root, or give your user `sudo` |
| "Horizon refused the enrolment: the server's clock is wrong" | On the server, run `sudo timedatectl set-ntp true`, wait a minute and try again |
| "Horizon knows app-2 already" | Choose another name. If it is the same server, add `--replace` |
| "it has not reported yet" | The server cannot reach Horizon on port 9443. Check the firewall on Horizon's machine |
| "Nobody can sign for it yet" | You signed in with a key that is not a security key. Root adds a signer in [the server's rules](server-rules.md#let-another-person-sign) |

## Remove a server

**On your own computer**:

```sh
sw node revoke app-2
```

Horizon stops talking to it within a minute. Its apps keep running, and nobody can change them through Horizon. If somebody may have copied the server's files, this also shuts out the copy. The **Servers** page has the same under **Remove server**.

To bring it back, run `sw node add` with `--replace`. Its rules stay as root left them.
