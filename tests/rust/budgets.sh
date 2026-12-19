#!/bin/bash
# tests/rust/budgets.sh <dir with the release binaries>
# Size budgets for the static binaries, and on Linux the check that they are static and start fast.
# The numbers are proposals (docs/phase1-plan.md section 8) and become final after step 1.2 measures them.
set -euo pipefail
dir="${1:?usage: budgets.sh <dir with the release binaries>}"
fail=0
os="$(uname -s)"
size_of() { wc -c < "$1" | tr -d ' '; }
now_ms() { echo $(( $(date +%s%N) / 1000000 )); }

check() {   # <binary> <budget in bytes>
  local f="$dir/$1" size
  if [ ! -f "$f" ]; then echo "[-] $1: not built, skipped"; return; fi
  size="$(size_of "$f")"
  if [ "$size" -gt "$2" ]; then echo "[x] $1: $size bytes, budget $2"; fail=1
  else echo "[ok] $1: $size bytes (budget $2)"; fi
  if [ "$os" = Linux ] && command -v readelf >/dev/null; then
    if readelf -lW "$f" | grep -q INTERP || readelf -dW "$f" | grep -q NEEDED; then
      echo "[x] $1 is not static (it needs a loader or shared libraries)"; fail=1
    fi
  fi
}

mib=$((1024 * 1024))
check sw                        $((8 * mib))
check swh                       $((8 * mib))
check starwalk-node             $((3 * mib))
check starwalk-node-priv        $((3 * mib))
check starwalk-horizon-web    $((12 * mib))
check starwalk-horizon-agent  $((12 * mib))
check starwalk-horizon-parse  $((12 * mib))
check starwalk-horizon-issuer $((12 * mib))
check starwalk-horizon-setup  $((12 * mib))

# start-up: best of 20 runs, in milliseconds. Only meaningful on Linux, where date has nanoseconds.
if [ "$os" = Linux ] && [ -x "$dir/sw" ]; then
  best=999999
  for _ in $(seq 20); do
    t0="$(now_ms)"; "$dir/sw" >/dev/null; t1="$(now_ms)"
    ms=$(( t1 - t0 )); [ "$ms" -lt "$best" ] && best=$ms
  done
  if [ "$best" -gt 10 ]; then echo "[x] sw start-up takes ${best} ms (budget 10)"; fail=1
  else echo "[ok] sw start-up: ${best} ms (budget 10)"; fi
fi
exit "$fail"
