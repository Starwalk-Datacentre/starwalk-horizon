# Back up and restore

At the end you have one encrypted file from which you can bring your Horizon back.

## What is in it

Horizon's own data: people, servers, settings, proposals, the audit log and Horizon's own CA keys. Your apps are not in it. They run on without Horizon, and keep no data in this version.

## Make a backup

**On Horizon's machine**:

```sh
sudo swh backup --output horizon.backup
```

It asks twice for a passphrase of at least 12 characters. Horizon's pages stop for a moment while it copies. Your apps do not.

**On Horizon's machine**, check that the file can be restored:

```sh
sudo swh restore --input horizon.backup --verify-only
```

**You should see** "The file is whole and can be restored."

Then copy the file to another machine, and put the passphrase in your password manager. A backup that lies on the machine it protects does not help when that machine is gone.

> [!WARNING]
> Whoever has the file and its passphrase can make certificates for your Horizon and try to crack its passwords. They still cannot change a server without a signing key. Keep the two apart.

Make a new backup after you add a person or a server, and before an upgrade. There is no schedule for it yet, because the passphrase is never read from a file.

## Restore

1. Install Horizon on the machine, the same release as before or a newer one. [Step 1 of the quick start](quick-start.md#1-install-horizon). You do not need to finish setup.
2. **On that machine**, put the backup back:

   ```sh
   sudo swh restore --input horizon.backup
   ```

3. Read what it prints at the end. It names what the file cannot bring back.

The machine must be reachable at the same address as before. The certificates name that address, so with a new IP address nobody gets in. That is a good reason to use a DNS name from the start.

After a restore:

- Everyone signs in again.
- A person or server that you removed after the backup is back. Remove them again.
- A server that you added after the backup must be added again, with `--replace`.
- On a new machine, do the same with a server that renewed its certificate after the backup. Servers do that every 45 days. It works at first, and is cut off when that certificate ends, within 90 days.
- Someone who renewed their certificate after the backup needs a new one: `sudo swh recover NAME`.
- If you moved to a new machine, turn the old one off. Its certificate is still good.

Practise this once on a spare machine, while nothing is wrong.
