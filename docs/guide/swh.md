# `swh` commands

What each command of `swh` does. `swh` runs on Horizon's machine, as root.

| Command | What it does |
|---|---|
| `sudo swh doctor` | Checks the programs, ports, files, certificates, clock and disk, and says what to run for each fault |
| `sudo swh setup` | Prints a new setup link, as long as setup is not finished |
| `sudo swh recover NAME` | Makes [a new access package](lost-something.md#as-root-on-horizons-machine) for a person and stops their old certificate. `--reset-password` also makes an activation code |
| `sudo swh node revoke NAME` | Cuts a server off from Horizon, for when the pages cannot be reached. Its apps keep running |
| `sudo swh software-keys on --person NAME --key 'LINE'` | Lets a person approve with an ordinary SSH key, [for a trial](without-a-security-key.md). It registers the key and, if Horizon shares the machine with your apps, adds it to that machine's rules. `LINE` is the line of the `.pub` file |
| `sudo swh software-keys off` | Takes security keys only again, and removes the ordinary ones from this machine's rules |
| `sudo swh backup --output FILE` | Writes [a backup](backup.md) into one encrypted file |
| `sudo swh restore --input FILE` | Puts a backup back. `--verify-only` only checks the file |
| `sudo swh upgrade VERSION` | [Moves to another release](upgrade.md), after a check, a snapshot and your `yes` |
| `sudo swh upgrade --rollback` | Goes back to the release before |
| `sudo swh uninstall` | Removes the software and keeps the data. `--dry-run` only shows what would go. `--purge` deletes the data too |
| `swh version` | Prints the version |

There are a few more that the installer and Horizon's own services run: `install`, `golive`, `finish-setup`, `enrol-local` and `apply`. You need `apply` once, to [leave 0.1.0-rc.1](upgrade.md#from-010-rc1), and `enrol-local` only when a restore tells you to run it.

With `SW_REQUIRE_SIGNATURE=1`, `swh upgrade` installs nothing unless `cosign` has checked its signature.

## On a server

The software on a server has a command line of its own. You need two of its commands.

| Command | What it does |
|---|---|
| `sudo /usr/lib/starwalk-node/starwalk-node-priv reload` | Reads [the rules](server-rules.md) again after you changed them, and says which line is wrong if they cannot be used |
| `sudo /usr/lib/starwalk-node/starwalk-node-priv key` | Prints the key the server signs with, [to pin it](logs-and-receipts.md#pin-a-servers-key) |
