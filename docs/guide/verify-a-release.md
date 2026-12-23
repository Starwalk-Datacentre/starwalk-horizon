# Verify a release

How to read the installer before you run it, and how to check that a download is really ours.

## Read the installer first

**On the server**, download the script, read it, and only then run it:

```sh
curl -fsSL https://gethorizon.starwalk.tech -o get.sh
less get.sh
sudo bash get.sh
```

The short address leads to the script of the newest release on GitHub. The script installs the release it came with, and one line near its top says which. You can also take it [from there](https://github.com/Starwalk-Datacentre/starwalk-horizon/releases) yourself.

## What it checks by itself

- It checks the release against the list of checksums, `SHA256SUMS`.
- If `cosign` is installed, it also checks the signature of that list. It says at the end which checks it made.
- It installs nothing when a check fails.

To accept only a checked signature, [install `cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) first.

**On the server**, then:

```sh
sudo SW_REQUIRE_SIGNATURE=1 bash get.sh
```

**On your own computer**, the same for `sw`:

```sh
curl -fsSL https://gethorizon.starwalk.tech -o get.sh
SW_REQUIRE_SIGNATURE=1 sh get.sh sw
```

`sw node add` and `swh upgrade` know the same setting.

## What the checks do not catch

The checksums come from the same place as the release. They catch a damaged download, and not somebody who changed both. The signature catches that too: it shows that GitHub built the release from our repository, from that tag.

Neither says that our code has no faults. It is all [in the open](https://github.com/Starwalk-Datacentre/starwalk-horizon), so that you can look.

## Check everything by hand

[Verifying releases](../verifying-releases.md) has every command: the checksums, the signature of each file, where it was built and what is in it.
