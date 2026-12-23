# `sw` commands

What each command of `sw` does. `sw` runs on your own computer, a Mac or Linux.

[Install it](quick-start.md#4-install-sw) from the release, never from a Horizon. It is the tool you approve with, so it must not come from the machine that may have been taken over.

## Sign in

| Command | What it does |
|---|---|
| `sw login` | Signs you in for an hour. Asks for the passphrase of your access package, then for a touch |
| `sw logout` | Forgets the unlocked key at once |

The first time, `sw login` also needs these. It remembers them.

| Option | What it is |
|---|---|
| `--horizon HOST[:PORT]` | Horizon's address. The port is 8443 if you leave it out |
| `--package FILE` | Your `starwalk-access-NAME.p12`. `sw` keeps a copy, still encrypted |
| `--key FILE` | Your signing key, such as `~/.ssh/id_ed25519_sk` |

## Changes

| Command | What it does |
|---|---|
| `sw proposals` | Lists what waits for a signature |
| `sw approve REFERENCE` | Shows a proposal in full and signs it when you touch your key. `--key FILE` uses another key this once |

The reference is the first eight characters of the proposal's id, as the page shows it.

## Servers

| Command | What it does |
|---|---|
| `sw node add USER@HOST --name NAME` | [Adds a server](add-a-server.md) over your own SSH login |
| `sw node pin NAME` | [Pins the key](logs-and-receipts.md#pin-a-servers-key) of a server that you did not add from this computer |
| `sw node revoke NAME` | Cuts a server off from Horizon. Its apps keep running. Asks you to type its name |

Options of `sw node add`:

| Option | What it does |
|---|---|
| `--replace` | Enrols a server again that Horizon knows, or that belonged to another Horizon. Its rules stay as they are |
| `--host-key-fp FP` | The host key you expect, as `SHA256:...`. Then `sw` does not ask, and refuses any other |
| `--key FILE` | Writes this signing key into the first rules, in place of your usual one |
| `--owner-key FILE` | Makes the server trust [an owner key](rules-for-many-servers.md) |
| `--release FOLDER` | Uses release files you have downloaded, for a computer that cannot reach GitHub |

## What happened

| Command | What it does |
|---|---|
| `sw receipts NAME` | [Checks what a server decided](logs-and-receipts.md#check-what-a-server-did). `--all` starts from the beginning |
| `sw logs NAME APP` | The newest lines of an app's log. `--lines N`, up to 1000. `--since AGE`, such as `15m`, `2h` or `3d`, up to `7d` |

## Rules

| Command | What it does |
|---|---|
| `sw bundle submit POLICY SIGNATURE...` | [Sends rules signed with an owner key](rules-for-many-servers.md) to the servers they name |

## Other

| Command | What it does |
|---|---|
| `sw version` | Prints the version |

`sw` keeps its files in `~/.config/starwalk`. If `XDG_CONFIG_HOME` is set, they are in `starwalk` inside that folder.

With `SW_REQUIRE_SIGNATURE=1`, `sw node add` installs nothing unless `cosign` has checked its signature.
