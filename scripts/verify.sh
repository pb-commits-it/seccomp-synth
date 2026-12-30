#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="$ROOT/.toolchain/bin:$HOME/.cargo/bin:$PATH"

if command -v rustup >/dev/null 2>&1 && rustup toolchain list | grep -q '^1\.85\.0'; then
  echo "[verify] cargo +1.85.0 fmt --all -- --check"
  cargo +1.85.0 fmt --all -- --check

  echo "[verify] cargo +1.85.0 clippy --workspace --all-targets --locked -- -D warnings"
  cargo +1.85.0 clippy --workspace --all-targets --locked -- -D warnings

  echo "[verify] cargo +1.85.0 test --workspace --locked --release"
  cargo +1.85.0 test --workspace --locked --release

  if [ "$(uname -s)" = "Linux" ]; then
    echo "[verify] cargo +1.85.0 test --test linux_escape_runner --locked --release -- --nocapture"
    cargo +1.85.0 test --test linux_escape_runner --locked --release -- --nocapture
  fi
fi

echo "[verify] cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "[verify] cargo clippy --workspace --all-targets --locked -- -D warnings"
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "[verify] cargo test --workspace --locked --release"
cargo test --workspace --locked --release

if command -v gitleaks >/dev/null 2>&1; then
  echo "[verify] gitleaks dir"
  gitleaks dir --redact --exit-code 1 --no-banner .
  if git rev-parse --verify HEAD >/dev/null 2>&1; then
    echo "[verify] gitleaks git"
    gitleaks git --redact --exit-code 1 --no-banner --log-opts=--all .
  fi
fi

if command -v cargo-audit >/dev/null 2>&1; then
  echo "[verify] cargo-audit"
  audit_args=(audit --file Cargo.lock)
  if [ "${CARGO_NET_OFFLINE:-false}" = "true" ] || [ -n "${RUSTSEC_ADVISORY_DB:-}" ]; then
    audit_args+=(--no-fetch)
  fi
  if [ -n "${RUSTSEC_ADVISORY_DB:-}" ]; then
    audit_args+=(--db "$RUSTSEC_ADVISORY_DB")
  fi
  cargo-audit "${audit_args[@]}"
fi

echo "[verify] PASS"
