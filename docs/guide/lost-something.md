# Lost something?

Find what is missing and follow that line. Nothing here needs our help, because we hold nothing of yours.

| You lost | What to do |
|---|---|
| **Your password** | Ask an Admin to reset it. No other Admin? [As root](#as-root-on-horizons-machine), with `--reset-password` |
| **Your access package or its passphrase** | Ask an Admin for a new package. No other Admin? [As root](#as-root-on-horizons-machine) |
| **Your activation code, or it ran out** | Ask your Admin for a new one |
| **The setup link** | On the server, `sudo swh setup` prints a new one, as long as setup is not finished |
| **Your security key** | [Take it out everywhere](signing-keys.md#if-a-key-is-lost-or-stolen), then use your spare |
| **Your only security key** | Make a new key and register it in Horizon. Root then puts its line into [the rules of each server](server-rules.md#change-the-file) |
| **Your laptop** | [See below](#your-laptop) |
| **A server** | [Remove it](add-a-server.md#remove-a-server), add a new one, and deploy your apps to it |
| **Horizon's machine** | [Restore a backup](backup.md#restore) on a new one |
| **Horizon's machine, and there is no backup** | [See below](#horizon-without-a-backup) |

## As root on Horizon's machine

**On Horizon's machine**, with your own username:

```sh
sudo swh recover admin-ops
```

It writes a new access package into the folder you are in, and prints its passphrase once. The old certificate stops working. Add `--reset-password` if the password is lost too. Then it also prints an activation code.

Copy the file to your computer, import it as [when you were invited](you-were-invited.md#1-import-the-file), and delete it from the server.

## Your laptop

Someone who has it may have your access package, your open session and the file of your signing key. They do not have your security key, unless it was plugged in.

1. Ask an Admin to make you a new package because the old one was lost. That ends your sessions and stops the old certificate. If you are the only Admin, use `swh recover`, as above.
2. Change your password: an Admin resets it, or you add `--reset-password`.
3. Was the security key with it? Then [take that key out everywhere](signing-keys.md#if-a-key-is-lost-or-stolen) today.
4. On a new computer, [install `sw`](quick-start.md#4-install-sw), sign in with the new package, and [pin your servers](logs-and-receipts.md#pin-a-servers-key) again.

## Horizon without a backup

Your apps keep running. What is gone is the panel: its people, its settings and its history.

1. [Install a new Horizon](quick-start.md) and finish setup.
2. Add each server again with `sw node add` and `--replace`. Their rules stay as they are, so the keys that could sign before still can.
3. Turn the old machine off for good, or make sure it is gone.
4. [Make a backup](backup.md) this time.
