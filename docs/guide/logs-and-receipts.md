# Logs, receipts and the audit log

How to find out what happened, and how to check that it is true.

## Read an app's log

In Horizon, open **Apps**, then the app, and choose **Logs**. The server sends the newest lines when you ask. Admins and Operators can read them.

**On your own computer**, the same in a terminal:

```sh
sw logs app-1 whoami
sw logs app-1 whoami --lines 500 --since 2h
```

Up to 1000 lines, and up to 7 days back. The first time, `sw` asks you to pin the server's key. That comes next.

A server keeps the log of what runs now. When a new version replaces an app, the old version's log is gone.

## Pin a server's key

Every server signs what it reports with its own key. `sw` checks those signatures against its own copy of the key, so that you do not have to take Horizon's word for it. That copy is the pin.

`sw node add` makes it for you. You make it by hand for the server that setup made, on a second computer, and for servers that another Admin added.

**On your own computer**:

```sh
sw node pin app-1
```

It shows the key that Horizon holds, and asks whether the server prints the same.

**On the server**, print its own:

```sh
sudo /usr/lib/starwalk-node/starwalk-node-priv key | ssh-keygen -lf -
```

Compare the two codes. Type `yes` only if they match.

> [!WARNING]
> Do not type `yes` without looking at the server. The whole point is that the second code does not come from Horizon.

## Check what a server did

For every decision, a server writes a receipt and signs it. Each receipt holds the fingerprint of the one before it, so none can be changed or left out without a trace.

**On your own computer**:

```sh
sw receipts app-1
```

**You should see** a line for each decision, and `ok` at the end:

```text
    2  23 Dec 2026 07:46 UTC  applied  whoami generation 1 intent 0bb21v65, signed by admin-ops
    3  23 Dec 2026 07:48 UTC  rolled_back: health_failed  whoami generation 2 intent 7g9aybxk, signed by admin-ops
app-1: ok
```

Only new receipts are shown. `--all` shows them from the beginning. When the last line is not `ok`:

| It says | What it means |
|---|---|
| `stale` | The newest report is old. The server may be down or cut off, or a clock is wrong |
| `gap` | A receipt is missing. Horizon holds one back, or has lost it. In this release it can also be a false alarm: run `sudo systemctl restart starwalk-node` on the server and look again |
| `restart` | The server's record started again. It was added again, or lost its records. If you know why, type the server's name to accept it |
| `behind` | The server has older rules than the newest you sent. Give it half a minute, then look at what it decided |
| `forged` | Something is not signed by the key you pinned. If an Admin added the server again, pin it again. If nobody did, treat Horizon as taken over. One false alarm: `sw` from 0.1.0-rc.2 or before says this of every server with newer software, so [install `sw` again](quick-start.md#4-install-sw) first |

## The audit log

**Audit log** in Horizon shows the same decisions for all servers, newest first, and who signed in during the last 90 days. It is the quick way to look. `sw receipts` is the way to be sure.
