#!/bin/sh
# Installs StarWalk Horizon on this machine. Read it before you run it.
#
# It takes a release, checks the signature of its list of checksums when cosign is installed, checks the
# release against that list, unpacks it and hands over to swh, which does the rest and says what it does. It
# installs software only: nothing listens on the network until you finish setup.
#
# Usage: sudo bash get.sh                  the newest release
#        sudo bash get.sh 0.1.0            that version
#        sudo bash get.sh FILE             a release file on this machine, with its SHA256SUMS beside it
#
# With SW_REQUIRE_SIGNATURE=1 it installs nothing whose signature cosign did not verify.
set -eu
umask 022

repository=Starwalk-Datacentre/starwalk-horizon
issuer=https://token.actions.githubusercontent.com

fail() {
    echo "get.sh: $2" >&2
    exit "$1"
}

[ "$(id -u)" -eq 0 ] || fail 2 "run it with sudo"
[ "$(uname -s)" = Linux ] || fail 2 "Horizon runs on Linux"
case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) fail 2 "$(uname -m) is not supported: x86_64 or aarch64" ;;
esac
[ "$#" -le 1 ] || fail 64 "usage: sudo bash get.sh [version or release file]"

# Everything is checked and unpacked in a folder that only root writes.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Digits and dots, with a pre release of letters, digits, dots and dashes or without.
version_is() {
    case "$1" in
        *[!0-9A-Za-z.-]*) fail 64 "$1 is not a version" ;;
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) fail 64 "$1 is not a version" ;;
    esac
}

# GitHub answers from several addresses, and a network can have one that never answers. Without a time limit
# curl waits minutes on it and says nothing. With 20 seconds for connecting it leaves a dead address after 10
# and takes the next. A transfer that stops for 30 seconds is dropped and tried again.
get() {
    curl -fL --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --connect-timeout 20 --speed-limit 1000 --speed-time 30 --retry 3 "$@"
}

fetch() {
    # The release itself is large: on a terminal it shows how far it is.
    shown=-sS
    if [ "$1" = "$name" ] && [ -t 2 ]; then shown=--progress-bar; fi
    echo "get.sh: downloading $1" >&2
    get "$shown" -o "$work/$1" "https://github.com/$repository/releases/download/v$version/$1" \
        || fail 1 "could not download $1 of release v$version"
}

if [ "$#" -eq 1 ] && [ -f "$1" ]; then
    name=$(basename "$1")
    from=$(dirname "$1")
    version=${name#starwalk-}
    version=${version%-"$arch".tar.gz}
    [ "$name" = "starwalk-$version-$arch.tar.gz" ] || fail 64 "$name is not a release for $arch"
    version_is "$version"
    [ -f "$from/SHA256SUMS" ] || fail 1 "SHA256SUMS is not beside $name"
    cp "$1" "$work/$name"
    cp "$from/SHA256SUMS" "$work/SHA256SUMS"
    [ ! -f "$from/SHA256SUMS.sigstore.json" ] || cp "$from/SHA256SUMS.sigstore.json" "$work/"
else
    command -v curl >/dev/null 2>&1 || fail 1 "curl is needed to download the release"
    version=${1:-}
    if [ -z "$version" ]; then
        version=$(get -sS "https://api.github.com/repos/$repository/releases/latest" \
            | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -n 1)
        [ -n "$version" ] || fail 1 "could not find the newest release: name a version"
    fi
    version=${version#v}
    version_is "$version"
    name=starwalk-$version-$arch.tar.gz
    fetch SHA256SUMS
    ! command -v cosign >/dev/null 2>&1 || fetch SHA256SUMS.sigstore.json
    fetch "$name"
fi

# The signature of the list, by the release workflow at the tag of this version.
if ! command -v cosign >/dev/null 2>&1; then
    unsigned="cosign is not installed"
elif [ ! -f "$work/SHA256SUMS.sigstore.json" ]; then
    unsigned="there is no signature beside it"
else
    unsigned=
    # Before 2.4 cosign cannot read this signature, and from 3.0.0 to 3.1.2 a swapped signature file can fool
    # it (GHSA-fx35-mq7g-6g98). Version 2 is told to read only the form that cannot be used that way.
    form=
    case "$(cosign version 2>/dev/null | awk '$1 == "GitVersion:" { print $2 }')" in
        v[01].* | v2.[0-3].* | v3.0.* | v3.1.[0-2] | v3.1.[0-2][-+]*)
            fail 1 "this cosign cannot be trusted with the check: update it to 3.1.3 or later, or remove it" ;;
        v2.*) form=--new-bundle-format ;;
    esac
    echo "get.sh: checking the signature" >&2
    if ! said=$(cosign verify-blob ${form:+"$form"} --bundle "$work/SHA256SUMS.sigstore.json" \
        --certificate-identity "https://github.com/$repository/.github/workflows/release.yml@refs/tags/v$version" \
        --certificate-oidc-issuer "$issuer" "$work/SHA256SUMS" 2>&1); then
        echo "$said" >&2
        fail 1 "the signature of SHA256SUMS does not verify: nothing was installed"
    fi
fi
if [ -z "$unsigned" ]; then
    checked="checksums and signature match"
else
    [ "${SW_REQUIRE_SIGNATURE:-0}" != 1 ] || fail 1 "SW_REQUIRE_SIGNATURE=1, and $unsigned"
    checked="checksums match, the signature is not checked: $unsigned"
fi

wanted=$(awk -v file="$name" '$2 == file || $2 == "*" file { print $1 }' "$work/SHA256SUMS")
[ -n "$wanted" ] || fail 1 "SHA256SUMS does not list $name"
got=$(sha256sum "$work/$name" | awk '{ print $1 }')
[ "$got" = "$wanted" ] || fail 1 "$name does not match SHA256SUMS"

tar -xzf "$work/$name" -C "$work" --no-same-owner
folder=$work/${name%.tar.gz}
[ -x "$folder/bin/swh" ] || fail 1 "$name holds no release"

status=0
"$folder/bin/swh" install "$folder" --checked "$checked" || status=$?
exit "$status"
