#!/bin/bash
# Spike S4 (docs/phase1-plan.md, step 1.0): three real signatures from your security key.
#
# Run it yourself, in a terminal, with the key plugged in. You touch the key four times:
# once to make a throwaway credential and once for each of three signatures.
# The credential has nothing to do with your SSH logins. Its private half stays on the key,
# and the small file that points to it is deleted when the script ends.
# What is kept in the repo: the public key, three messages, three signatures and the
# allowed_signers file. Nothing else. If any step fails, nothing is kept.
#
# On a Mac, Apple's own ssh-keygen cannot use a security key. Install OpenSSH from Homebrew
# once. The second command leaves your everyday ssh as it is:
#
#   brew install openssh && brew unlink openssh
#
# This script finds that copy by its path. Then, from the repo folder:
#
#   bash docs/spikes/s4-run.sh
#
# To use some other OpenSSH, set SSH_KEYGEN to its ssh-keygen. S4_OUT changes where the
# results go (the tests of this script use both).
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
out="${S4_OUT:-$repo/docs/spikes/s4-data}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

pick_keygen() {
  local c
  if [ -n "${SSH_KEYGEN:-}" ]; then
    printf '%s\n' "$SSH_KEYGEN"
    return 0
  fi
  for c in /opt/homebrew/opt/openssh/bin/ssh-keygen /usr/local/opt/openssh/bin/ssh-keygen; do
    if [ -x "$c" ]; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  command -v ssh-keygen || true
}

kg="$(pick_keygen)"
if [ -z "$kg" ] || [ ! -x "$kg" ]; then
  echo "ssh-keygen was not found. Install OpenSSH 8.2 or later, then run this again."
  exit 1
fi

if [ "$(uname -s)" = Darwin ] && [ "$kg" = /usr/bin/ssh-keygen ] && [ -z "${SSH_SK_PROVIDER:-}" ]; then
  echo "This Mac has only Apple's own ssh-keygen. It cannot use a security key:"
  echo "it stops with 'No FIDO SecurityKeyProvider specified'. Nothing was touched."
  echo
  echo "Install OpenSSH from Homebrew once. The second command leaves your everyday ssh as it is:"
  echo
  echo "  brew install openssh && brew unlink openssh"
  echo
  echo "Then run this script again. It finds that copy by its path."
  exit 1
fi

echo "ssh-keygen: $kg"
sshbin="$(dirname "$kg")/ssh"
if [ -x "$sshbin" ]; then
  echo "OpenSSH: $("$sshbin" -V 2>&1)"
fi

echo
echo "Step 1 of 4: making a throwaway credential on your key. Touch it when it blinks."
if ! "$kg" -q -t ed25519-sk -N '' -C 'starwalk-s4-test' -O application=ssh:starwalk-s4-test -f "$work/key"; then
  echo
  echo "Making the credential failed. Nothing was kept. Check that the key is plugged in,"
  echo "touch it within a few seconds of the blink, and enter its PIN if it asks."
  exit 1
fi

n=0
for ns in starwalk-intent starwalk-policy starwalk-request; do
  n=$((n + 1))
  printf 'starwalk spike S4, message %s, namespace %s\n' "$n" "$ns" > "$work/m$n"
  echo
  echo "Step $((n + 1)) of 4: signing message $n with namespace $ns. Touch the key."
  if ! "$kg" -q -Y sign -f "$work/key" -n "$ns" "$work/m$n"; then
    echo
    echo "Signing failed. Nothing was kept."
    exit 1
  fi
done

echo
echo "Checking the signatures with OpenSSH:"
printf 's4 namespaces="starwalk-intent,starwalk-policy,starwalk-request" %s\n' "$(cut -d' ' -f1,2 "$work/key.pub")" > "$work/allowed_signers"
n=0
for ns in starwalk-intent starwalk-policy starwalk-request; do
  n=$((n + 1))
  "$kg" -Y verify -f "$work/allowed_signers" -I s4 -n "$ns" -s "$work/m$n.sig" < "$work/m$n"
done

mkdir -p "$out"
cp "$work/key.pub" "$work/allowed_signers" "$work/m1" "$work/m2" "$work/m3" "$work/m1.sig" "$work/m2.sig" "$work/m3.sig" "$out/"

echo
echo "Done. Kept in $out: the public key, three messages, three signatures and the allowed_signers file."
echo "Nothing here is secret: the private half never leaves your key."
