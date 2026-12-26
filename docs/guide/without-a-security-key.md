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
cat ~/.ssh/horizon-try.pub
```

The second line prints your public key. You need it below. On a Mac, also install the OpenSSH that `sw` needs:

**On your own computer**, a Mac:

```sh
brew install openssh
```

## 2. Leave the signing key empty in setup

In step 4 of setup, choose **This machine** and leave **Your signing key** empty. Finish setup as usual.

## 3. Allow your key, as root

**On the server**, with your own username in Horizon and the line that `cat` printed, in quotes:

```sh
sudo swh software-keys on --person admin-ops --key 'ssh-ed25519 AAAA...'
```

It shows what you give up and waits for you to type `yes`. Then it registers the key and adds it to the server's rules.

**You should see** "This machine took the new rules".

Now go on with [step 4 of the quick start](quick-start.md#4-install-sw), and sign in with this key.

**On your own computer**:

```sh
sw login --horizon 10.0.0.5 --package ~/Downloads/starwalk-access-NAME.p12 --key ~/.ssh/horizon-try
```

## If your apps run on other machines

Every server has its own rules, and this command never changes another machine. It prints what to add on each one. How to [change a server's rules](server-rules.md#change-the-file).

## Go back to the safe way

When you have a security key, [make and register it](signing-keys.md), and [add it to the server's rules](server-rules.md#add-a-second-key-for-a-person). Do this first, or nobody can sign.

**On the server**, then:

```sh
sudo swh software-keys off
```

Horizon and this machine now take security keys only. The software keys are out of its rules, and your apps keep running. Everybody who uses `sw` signs in again. On other servers, set `power_software_keys = no` and delete those keys yourself.
