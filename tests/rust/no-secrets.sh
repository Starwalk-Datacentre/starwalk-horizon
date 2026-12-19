#!/bin/bash
# tests/rust/no-secrets.sh: no private key may be in the tree. The only certificates are the public
# ones under docs/contracts/examples/ (CLAUDE.md: no secrets, keys or tokens in this repo).
set -euo pipefail
cd "$(dirname "$0")/../.."
bad=0
files="$(git ls-files --cached --others --exclude-standard | grep -v '^tests/rust/no-secrets.sh$' || true)"
if [ -n "$files" ]; then
  hits="$(printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 grep -I -l -E 'BEGIN [A-Z0-9 ]*PRIVATE KEY' 2>/dev/null || true)"
  if [ -n "$hits" ]; then echo "private key material in: $hits"; bad=1; fi
  names="$(printf '%s\n' "$files" | grep -E '(^|/)(id_(rsa|ed25519|ecdsa)(_sk)?|.*\.(key|p12|pfx))$' || true)"
  if [ -n "$names" ]; then echo "key file names: $names"; bad=1; fi
fi
[ "$bad" = 0 ] && echo "no private keys in the tree"
exit "$bad"
