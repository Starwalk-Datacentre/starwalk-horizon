#!/bin/sh
# Installs StarWalk Horizon on this machine. Read it before you run it.
#
# It checks the release file against its SHA-256, unpacks it and hands over to swh, which does the rest and
# says what it does. It installs software only: nothing listens on the network until you finish setup.
#
# Usage: sudo sh get.sh [starwalk-<version>-<arch>.tar.gz]
# This build installs from a file on this machine. Downloading a release comes with the first one.
set -eu
umask 022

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

if [ "$#" -ge 1 ]; then
    tarball=$1
else
    here=$(dirname "$0")
    tarball=
    for found in "$here"/starwalk-*-"$arch".tar.gz; do
        [ -f "$found" ] || continue
        [ -z "$tarball" ] || fail 64 "more than one release beside this script: name the one to install"
        tarball=$found
    done
    [ -n "$tarball" ] || fail 64 "name the release file: sudo sh get.sh starwalk-<version>-$arch.tar.gz"
fi
[ -f "$tarball" ] || fail 1 "$tarball is not there"

name=$(basename "$tarball")
sums=$(dirname "$tarball")/SHA256SUMS
[ -f "$sums" ] || fail 1 "SHA256SUMS is not beside $name"
wanted=$(awk -v file="$name" '$2 == file || $2 == "*" file { print $1 }' "$sums")
[ -n "$wanted" ] || fail 1 "SHA256SUMS does not list $name"
got=$(sha256sum "$tarball" | awk '{ print $1 }')
[ "$got" = "$wanted" ] || fail 1 "$name does not match SHA256SUMS"
checked="checksums match, a local file without a signature"
[ "${SW_REQUIRE_SIGNATURE:-0}" != 1 ] || fail 1 "SW_REQUIRE_SIGNATURE=1: this local file has no signature"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -xzf "$tarball" -C "$work" --no-same-owner
folder=$work/${name%.tar.gz}
[ -x "$folder/bin/swh" ] || fail 1 "$name holds no release"

status=0
"$folder/bin/swh" install "$folder" --checked "$checked" || status=$?
exit "$status"
