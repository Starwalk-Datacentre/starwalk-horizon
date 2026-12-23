# Verifying releases

Every StarWalk Horizon release is built by GitHub Actions from a tag in this repository, on GitHub's own runners, and signed there with [Sigstore](https://www.sigstore.dev). The signing is keyless: there is no long lived signing key that could leak. This page shows how to check a release yourself.

`get.sh` and `sw` make the first check below before they use anything.

## What a release holds

`<v>` is the version. `<arch>` is `x86_64` or `aarch64`. `<os>` is `linux` or `macos`. There is no Windows build.

| File | What it is |
|---|---|
| `get.sh` | The installer. Read it before you run it |
| `starwalk-<v>-<arch>.tar.gz` | Horizon and the node software, with the systemd units, the templates and the word lists |
| `sw-<v>-<os>-<arch>.tar.gz` | `sw` alone, the admin's tool |
| `node-install.sh` | The node installer |
| `starwalk-<v>-<arch>.spdx.json` and `.cdx.json` | The Rust crates in each program of the Linux release, in two common formats (SBOM) |
| `starwalk-<v>.intoto.jsonl` | Build provenance for the archives and the lists of crates |
| `SHA256SUMS` | The SHA-256 of every file above |
| `<file>.sigstore.json` | The signature of `get.sh`, of each archive, of `node-install.sh` and of `SHA256SUMS` |

## Tools

* [cosign](https://docs.sigstore.dev/cosign/system_config/installation/), 3.1.3 or later, or 2.6.5 or later in version 2. Older versions can be fooled by a swapped signature file ([GHSA-fx35-mq7g-6g98](https://github.com/sigstore/cosign/security/advisories/GHSA-fx35-mq7g-6g98)).
* [GitHub CLI](https://cli.github.com), for provenance and the lists of crates. It asks GitHub, so sign in first with `gh auth login`.

`get.sh` and `sw` stop if the `cosign` they find is older than 2.4, or is from 3.0.0 to 3.1.2.

## Download

```sh
v=0.1.0-rc.2
arch="$(uname -m)"   # x86_64 or aarch64. On an Apple silicon Mac, set arch=aarch64
base="https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v$v"
for f in SHA256SUMS SHA256SUMS.sigstore.json "starwalk-$v-$arch.tar.gz" "starwalk-$v.intoto.jsonl"; do
  curl -fsSLO --connect-timeout 20 "$base/$f"
done
```

## 1. Checksums and their signature

This is the check that `get.sh` and `sw` make. On a Mac, use `shasum -a 256` in place of `sha256sum`.

```sh
sha256sum -c --ignore-missing SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Starwalk-Datacentre/starwalk-horizon/.github/workflows/release.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
```

Both must succeed: `OK` for each file you downloaded and `Verified OK` for the signature. Keep the exact version in the identity. A check that accepts any tag would also accept an older release with known faults.

## 2. One file on its own

`get.sh`, each archive and `node-install.sh` also have their own signature. For `get.sh`:

```sh
curl -fsSLO "$base/get.sh" -O "$base/get.sh.sigstore.json"
cosign verify-blob --bundle get.sh.sigstore.json \
  --certificate-identity "https://github.com/Starwalk-Datacentre/starwalk-horizon/.github/workflows/release.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  get.sh
```

## 3. Build provenance

The provenance records which workflow built an archive, from which commit and tag, and on which kind of runner. It is signed by `release-build.yml`, a separate workflow. Its jobs that compile code never hold an identity that can sign.

```sh
gh attestation verify "starwalk-$v-$arch.tar.gz" \
  --repo Starwalk-Datacentre/starwalk-horizon \
  --signer-workflow Starwalk-Datacentre/starwalk-horizon/.github/workflows/release-build.yml \
  --source-ref "refs/tags/v$v" \
  --deny-self-hosted-runners
```

To check against the file that ships with the release, add `--bundle "starwalk-$v.intoto.jsonl"`.

## 4. What is inside

Each program is built with [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable), which records the list of its Rust crates inside it. The list in the release is read from the programs themselves. To read the list that is attested for an archive:

```sh
gh attestation verify "starwalk-$v-$arch.tar.gz" \
  --repo Starwalk-Datacentre/starwalk-horizon \
  --signer-workflow Starwalk-Datacentre/starwalk-horizon/.github/workflows/release-build.yml \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --format json --jq '.[].verificationResult.statement.predicate' > sbom.spdx.json
```

On an installed machine, `cargo audit bin /opt/starwalk/current/bin/*` checks the programs against the RustSec advisory database.

## Installing only what verifies

With `SW_REQUIRE_SIGNATURE=1`, `get.sh` and `sw node add` refuse anything whose signature `cosign` did not verify:

```sh
sudo SW_REQUIRE_SIGNATURE=1 bash get.sh v0.1.0-rc.2
```

Name a pre release like this. Without a version, `get.sh` takes the newest release that is not a pre release.

## What this does and does not prove

It proves that a file was built by this repository's release workflow on GitHub's runners, from the tag in its name, and has not changed since. It does not prove that the code is free of faults. StarWalk Horizon has not had an outside security review yet. [SECURITY.md](../SECURITY.md) says how to report a problem.

## What an attacker gets

| Attacker | Gets |
|---|---|
| Changes a file you download | A refusal from the checksums |
| Changes the file and `SHA256SUMS` | A refusal from the signature, where `cosign` is installed. Without `cosign`, and without `SW_REQUIRE_SIGNATURE=1`, root on the machine you install on, as with any installer |
| Changes `get.sh`, and you run it without reading or checking it | Root on the machine you install on |
| Answers for GitHub, or sits on your connection to it | An older genuine release, if you ask for the newest. Name the version to stop this |
| Takes over a dependency that runs during the build | A release with their code in it, which passes these checks. The signature says where a file was built, not that its code is good |
| Takes over an account that can tag this repository | A signed release of their own code. Nothing on this page stops it |
