# Signing keys

Which key to use, how to make one, and why you want a second.

You approve every change with a signing key. It is a small USB security key that signs only while you touch it. A program that takes over your computer cannot touch it for you.

## Which key to buy

Any FIDO2 security key that works with OpenSSH should do, such as a YubiKey 5 or a similar key from another maker. It must support `ed25519-sk`.

> [!NOTE]
> We have tested signing with a stand-in for the hardware, and not yet with a physical key. If yours works, or does not, [please tell us](https://github.com/Starwalk-Datacentre/starwalk-horizon/issues) which one it is.

## Make a key

**On your own computer**, Linux, with the security key plugged in:

```sh
ssh-keygen -t ed25519-sk
```

**On your own computer**, a Mac. Apple's own `ssh-keygen` cannot use a security key, so this installs one that can:

```sh
brew install openssh
"$(brew --prefix openssh)/bin/ssh-keygen" -t ed25519-sk
```

This makes two files. `~/.ssh/id_ed25519_sk` is useless without the security key itself. `~/.ssh/id_ed25519_sk.pub` is public, and its one line is what you give to others.

On a Mac you need Homebrew's OpenSSH for `sw`, whatever kind of key you use.

## Tell Horizon and the servers

A key counts in two places, and each has its own reason.

| Where | What it is for | Who adds it |
|---|---|---|
| Horizon, under **Keys and access**, **Signing keys** | So that `sw` can sign you in | You, and only you |
| Each server's rules | So that the server accepts your signature | Root on that server |

Setup does both for the first person, when you paste the key there. `sw node add` writes your key into a new server's rules.

Horizon cannot add a key to a server. That is on purpose: someone who takes over Horizon could otherwise add their own.

## A spare key

Get two. If your only key breaks, you cannot approve anything until root has added a new one on every server.

1. Make a key on the second security key, with another file name. Add `-f ~/.ssh/spare_sk` to the command above.
2. Register it in Horizon, like the first.
3. Add it to each server's rules as [a second key of yours](server-rules.md#add-a-second-key-for-a-person).

Keep the spare somewhere else, with a copy of its `~/.ssh/spare_sk` file. To use it:

**On your own computer**:

```sh
sw approve 7k2f9qxm --key ~/.ssh/spare_sk
```

## If a key is lost or stolen

Alone, a stolen security key is not enough. The thief also needs the key's file from your computer, and a way to send the change. Still, take it out the same day:

1. Remove it in Horizon under **Keys and access**, **Signing keys**.
2. Remove it from the rules of every server, or put the spare's line in its place.

No security key at all? [Try Horizon without one](without-a-security-key.md).
