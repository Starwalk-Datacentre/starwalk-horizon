# Upgrade, go back, uninstall

How to move to a newer release, how to undo that, and how to leave.

## Upgrade

[Make a backup](backup.md) first. Then look at [the releases](https://github.com/Starwalk-Datacentre/starwalk-horizon/releases) for the newest version, and use it in place of `VERSION`.

**On Horizon's machine**:

```sh
sudo swh upgrade VERSION
```

It downloads the release, checks it, takes a snapshot and asks before it starts. Your apps keep running. If the new release does not come up, it puts the old one back by itself.

**You should see** "Upgraded to" and the version.

> [!NOTE]
> Name the version for now. Without one, `swh` looks for the newest finished release, and so far there are only release candidates.

This upgrades Horizon. The software on your servers keeps its version, and so does `sw` on your computer. [Install `sw` again](quick-start.md#4-install-sw) from the same release.

## Go back

**On Horizon's machine**:

```sh
sudo swh upgrade --rollback
```

This returns to the release before. It keeps today's data if the older release can read it, and otherwise uses the snapshot. It never brings back a person or a server that you removed.

## From 0.1.0-rc.1

That release has no `upgrade` command. If you did not finish setup there, run the newer release's installer again. If you did, use the newer release's own `swh`. This takes no snapshot, so there is no way back.

**On Horizon's machine**:

```sh
v=0.1.0-rc.2
arch="$(uname -m)"
base="https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v$v"
curl -fsSLO --connect-timeout 20 "$base/starwalk-$v-$arch.tar.gz"
curl -fsSLO --connect-timeout 20 "$base/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS && tar -xzf "starwalk-$v-$arch.tar.gz" && sudo "starwalk-$v-$arch/bin/swh" apply "$PWD/starwalk-$v-$arch"
```

## Uninstall

**On Horizon's machine**, see first what it would remove:

```sh
sudo swh uninstall --dry-run
```

**On Horizon's machine**, remove the software and keep the data:

```sh
sudo swh uninstall
```

Run the installer again later, and Horizon is back with everything it had.

**On Horizon's machine**, remove the data too:

```sh
sudo swh uninstall --purge
```

> [!WARNING]
> `--purge` deletes the CA keys, the people and the history. That cannot be undone. Only a [backup](backup.md) brings them back.

Your apps keep running after an uninstall, on this machine and on others. If you want them gone, propose their removal before you uninstall. Horizon never logs in to a server, so it cannot clean up there afterwards.
