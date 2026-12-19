#!/bin/bash
# tests/rust/names.sh [--step N.N] [--report]
# Every test and fuzz target that the contracts name must exist (docs/phase1-plan.md section 14).
# The table is tests/rust/names.tsv. With --step, only names whose step is at or before N.N are required.
# With --report, missing names are listed and the exit status is still 0.
set -euo pipefail
cd "$(dirname "$0")/../.."
upto=999; report=0
while [ $# -gt 0 ]; do
  case "$1" in
    --step) upto="${2#1.}"; shift 2 ;;
    --report) report=1; shift ;;
    *) echo "usage: names.sh [--step 1.N] [--report]" >&2; exit 64 ;;
  esac
done
missing=0; checked=0; present=0
while IFS=$'\t' read -r contract name step kind; do
  case "$contract" in '#'*|'') continue ;; esac
  [ "${step#1.}" -le "$upto" ] || continue
  checked=$((checked + 1))
  found=0
  if [ "$kind" = fuzz ]; then
    [ -f "fuzz/fuzz_targets/$name.rs" ] && found=1
  else
    if [ -d crates ] && grep -rqE "fn[[:space:]]+$name[[:space:]]*\(" crates --include='*.rs'; then found=1; fi
  fi
  if [ "$found" = 1 ]; then present=$((present + 1)); else missing=$((missing + 1)); [ "$report" = 1 ] || echo "missing: $contract $name (step $step, $kind)"; fi
done < tests/rust/names.tsv
echo "named tests: $checked required, $present present, $missing missing"
if [ "$report" = 0 ] && [ "$missing" -gt 0 ]; then exit 1; fi
exit 0
