#!/bin/bash
# tests/ci.sh [--fast]: what CI runs, run locally. Stops at the first failure.
# --fast skips cargo audit (it fetches the advisory database) and the release build.
set -euo pipefail
cd "$(dirname "$0")/.."
fast=0; [ "${1:-}" = "--fast" ] && fast=1
step() { printf '\n== %s\n' "$*"; }

step "no private keys in the tree";   tests/rust/no-secrets.sh
step "docs style";                    python3 -I tests/rust/docs-style.py
step "rustfmt";                       cargo fmt --all --check
step "clippy";                        cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
step "tests";                         cargo test --locked --workspace --all-features
step "cargo deny";                    cargo deny --locked check
if [ "$fast" = 0 ]; then
  step "cargo audit";                 cargo audit --deny warnings
fi
step "named tests (report)";          tests/rust/names.sh --report
if [ "$fast" = 0 ]; then
  # every program is built on its own: cargo unifies features in one build, and legacy-des (spike S3) must not reach the node programs
  step "release build and budgets";   cargo build --locked --release -p sw-cli
                                      tests/rust/budgets.sh target/release
fi
printf '\nall checks passed\n'
