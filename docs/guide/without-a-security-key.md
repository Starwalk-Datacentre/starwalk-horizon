# Try it without a security key

You can try everything with an ordinary SSH key. This page is for a trial, and not for servers you care about.

> [!WARNING]
> What you give up: any program that can read the key's file can approve changes in your name. That is why this is off until root switches it on. Every approval made this way is labelled as a software key.

Follow the [quick start](quick-start.md) with three differences.

## 1. Make an ordinary key instead

This replaces step 2 of the quick start.

**On your own computer**:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/horizon-try
cut -d' ' -f1,2 ~/.ssh/horizon-try.pub
```

The second line prints your public key without the comment at its end. You need it below. On a Mac, also install the OpenSSH that `sw` needs:

**On your own computer**, a Mac:

```sh
brew install openssh
```

## 2. Leave the signing key empty in setup

In step 4 of setup, choose **This machine** and leave **Your signing key** empty. Finish setup as usual.

## 3. Allow software keys, as root

**On the server**, open a root shell:

```sh
sudo -i
```

**On the server**, in that root shell, set your own username in Horizon and the line that `cut` printed:

```sh
name='admin-ops'
pub='ssh-ed25519 AAAA...'
```

**On the server**, still as root, allow software keys in Horizon and in the server's rules, and add yours:

```sh
sed -i 's/^software_keys = no$/software_keys = yes/' /etc/starwalk/horizon.conf
systemctl restart starwalk-horizon-web
sed -i 's/^power_software_keys = no$/power_software_keys = yes/' /etc/starwalk-node/policy
printf '\n[signer %s]\nkey_1 = %s\napps = *\nactions = deploy,remove\n' "$name" "$pub" >>/etc/starwalk-node/policy
/usr/lib/starwalk-node/starwalk-node-priv reload | grep digest
sha256sum /etc/starwalk-node/policy
```

**You should see** the same long code twice. If the two differ, the new rules have a mistake and the old ones stay in force. [Find the mistake](server-rules.md#check-that-the-new-rules-count)

In Horizon, open **Keys and access**, then **Signing keys**, and register the same line there.

Now go on with [step 4 of the quick start](quick-start.md#4-install-sw), and sign in with this key.

**On your own computer**:

```sh
sw login --horizon 10.0.0.5 --package ~/Downloads/starwalk-access-NAME.p12 --key ~/.ssh/horizon-try
```

## Go back to the safe way

When you have a security key, [make and register it](signing-keys.md). Then, on each server, set `power_software_keys = no`, delete the software key's lines from the rules, add the new key, and reload. In `/etc/starwalk/horizon.conf` set `software_keys = no` and restart `starwalk-horizon-web`.
