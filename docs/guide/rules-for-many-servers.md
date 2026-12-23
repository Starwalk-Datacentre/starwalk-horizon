# Rules for many servers

How to change the rules on several servers at once, without logging in to each.

You write the rules once, sign them with a special key, the owner key, and send them through Horizon. Each server checks the signature itself and installs them. Horizon only carries the file. It cannot change it.

## The owner key

The owner key can change who may sign on every server that trusts it. It is the most valuable key you have.

- It must be a security key. An ordinary SSH key is refused.
- Use another one than for daily approvals, and keep it locked away.
- With several people, let two owner keys sign together. `required = 2` in the owner file asks for that.

**On your own computer**, make it on its own security key:

```sh
ssh-keygen -t ed25519-sk -f ~/.ssh/owner_sk
```

On a Mac, use [Homebrew's `ssh-keygen`](signing-keys.md#make-a-key) here and below.

## Make a server trust it

For a new server, name the key when you add it.

**On your own computer**:

```sh
sw node add you@10.0.0.7 --name app-1 --owner-key ~/.ssh/owner_sk.pub
```

For a server you already have, root writes one file. Leave out the comment at the end of the key.

**On the server**, make `/etc/starwalk-node/owner`:

```sh
sudo nano /etc/starwalk-node/owner
```

```ini
format = starwalk-owner
version = 1
required = 1
key_1 = sk-ssh-ed25519@openssh.com AAAA...
```

Nothing that comes over the network can change this file.

## Change the rules

1. Copy the rules from one of the servers to your computer, as `policy.txt`.
2. Change what you want, in [the same strict form](server-rules.md#change-the-file).
3. Raise `policy_version`. It must be higher than on every server that should take it.
4. Set `applies_to` to the servers it is for, such as `app-1,app-2`, or to `*` for all of them.
5. **On your own computer**, sign it and send it:

   ```sh
   ssh-keygen -Y sign -f ~/.ssh/owner_sk -n starwalk-policy policy.txt
   sw bundle submit policy.txt policy.txt.sig
   ```

**You should see** that Horizon hands the version to the servers it names. Half a minute later, `sw receipts app-1` shows what each one decided. **Node policy** in Horizon shows which version every server has.

## What it cannot do

- It cannot switch on software keys, or any other `power_` setting. Only root on the server can. It can switch one off.
- It cannot go back to an older version. Sign the old text again with a higher number.
- It cannot change the owner keys. Root does that, on each server.

> [!NOTE]
> Horizon can hold a bundle back. When you remove someone, check under **Node policy** that every server has the new version. If one does not, change its file by hand.
