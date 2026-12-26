# Troubleshooting

You see something else than this guide says. Find it here.

Start with the doctor. It checks Horizon's programs, ports, files, certificates and clock, and says what to run for each fault.

**On Horizon's machine**:

```sh
sudo swh doctor
```

## The installer stops

| It says | What to do |
|---|---|
| "this host has no time daemon" | The clock is not in step yet. Right after a start, wait a minute and run the installer again. Otherwise run `sudo timedatectl set-ntp true` |
| "is not supported" | [Which systems work](files-and-ports.md#what-the-machine-needs) |
| "less than 1 GiB is free" | Make room in `/opt` and `/var` |
| "could not download" | Your network does not reach GitHub, or the version does not exist. Look at the [list of releases](https://github.com/Starwalk-Datacentre/starwalk-horizon/releases) |
| "does not match SHA256SUMS" or "the signature does not verify" | Nothing was installed. Try again once. If it happens again, [tell us](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) and do not install it |
| A port is in use | Another program holds 7443, 8443 or 9443. `sudo ss -ltnp` shows which one |
| It is set up already | Horizon runs here. For a newer release, [upgrade](upgrade.md) |

## The setup link does not work

- **The page does not open.** The `ssh -L` command must still be running in its terminal. If it says "Address already in use", something else on your computer holds port 7443. Use another one: `ssh -L 17443:127.0.0.1:7443 you@10.0.0.5`, and write 17443 in the link too.
- **"That code was not accepted".** The code is from an earlier run, or was used already. On the server, `sudo swh setup` prints a new link.
- **Setup says something is missing for this machine.** It shows the packages. Install them, then go back to that step.

## The file does not import

- **A Mac says that it cannot import the item.** Choose the **login** keychain first. iCloud refuses the file.
- **The passphrase is wrong.** Type the five words in lowercase, with the hyphens between them.
- **It still does not import.** Ask for a new package, or make one with `sudo swh recover NAME`. Please [tell us](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) which system you use.

## The browser does not open Horizon

- **The connection is refused or a certificate is needed.** The browser has not picked up your package. Quit it completely and start it again. On a Mac, closing the window is not enough.
- **Firefox, or Chrome on Linux.** They keep their own certificates. [Import the package there](you-were-invited.md#on-linux-and-in-firefox-everywhere).
- **The browser warns about the certificate.** The root is not trusted yet. On a Mac, set it to **Always Trust**. Do not click past the warning.
- **It asks again and again which certificate to use.** You picked another one before. Restart the browser and choose the one with your name.
- **The page loads for ever.** A firewall is in the way. Open port 8443 on Horizon's machine. A cloud provider often has a second firewall in its own panel.

## Sign in fails

- **"That did not work".** Five wrong passwords lock your sign in for 15 minutes. Then try again.
- **You were signed out.** That happens after 30 minutes without use, and after 12 hours in any case.
- **You forgot the password.** [Lost something?](lost-something.md)

## `sw` does not work

| It says | What to do |
|---|---|
| "Apple's own ssh-keygen cannot" | `brew install openssh`, then try again |
| "ssh-keygen could not sign" | Plug the key in and touch it when it blinks. Check that `--key` names the right file |
| "Horizon does not know that key as yours" | Register it under **Keys and access**, **Signing keys** |
| "sw has not pinned" | [Pin the server's key](logs-and-receipts.md#pin-a-servers-key) once |
| "command not found" | `/usr/local/bin` is not in your path, or `sw` is not installed. [Install it](quick-start.md#4-install-sw) |

## A proposal stays on "Sent to"

1. A big image takes a while to download. Give it a few minutes.
2. Open **Servers**. Did the server report in the last minute? If not, see below.
3. Its answer may be stuck on its own side, a known fault in 0.1.0-rc.2 and before. **On the server**, this sends it:

   ```sh
   sudo systemctl restart starwalk-node
   ```

The change itself was made or refused long before. Only the answer was late.

## A server does not report

**On the server**, look at what its agent says:

```sh
sudo systemctl status starwalk-node
sudo journalctl -u starwalk-node -n 20
```

It must reach Horizon's address on port 9443. A wrong clock on either side stops it too.

**If every server is silent at once**, Horizon itself may have stopped reading, a known fault in 0.1.0. **On Horizon's machine**, this starts it again, and [the upgrade](upgrade.md) ends the fault:

```sh
sudo systemctl restart starwalk-horizon-parse.path
```

## An app does not start again

On Debian 12, before 0.1.2, an app that crashed or got a new version could not start: its journal says `container id file exists`. [Update the server](upgrade.md#upgrade).

On Debian 13, before 0.1.2, an app did not come back when all of its processes were killed at once, as when the memory runs out. Its journal says `invalid internal status`. The same update helps, and so does a restart of the server.

## A server refused a change

The proposal's page says why. [Why was my change refused?](refusals.md) explains every reason.

## Something else

Search the [issues](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues), or open one. Say what you did, what you saw, and what `sudo swh doctor` prints. Leave out passphrases and codes.

Found a way around the security? Please [report it privately](../../SECURITY.md).
