#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

QUICK_BENCH=false
for arg in "$@"; do
  case "$arg" in
    --quick-bench) QUICK_BENCH=true ;;
    *)
      echo "usage: $0 [--quick-bench]" >&2
      exit 2
      ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="$ROOT/.toolchain/bin:$HOME/.cargo/bin:$PATH"

HAS_MSRV=false
if command -v rustup >/dev/null 2>&1; then
  TOOLCHAINS="$(rustup toolchain list)"
  if grep -Eq '^1\.85\.0' <<< "$TOOLCHAINS"; then
    HAS_MSRV=true
  fi
fi

if [ "$HAS_MSRV" = "true" ]; then
  echo "[verify] cargo +1.85.0 fmt --all -- --check"
  cargo +1.85.0 fmt --all -- --check

  echo "[verify] cargo +1.85.0 clippy --workspace --all-targets --locked -- -D warnings"
  cargo +1.85.0 clippy --workspace --all-targets --locked -- -D warnings

  echo "[verify] RUSTDOCFLAGS=-D warnings cargo +1.85.0 doc --workspace --no-deps --locked"
  RUSTDOCFLAGS="-D warnings" cargo +1.85.0 doc --workspace --no-deps --locked

  echo "[verify] cargo +1.85.0 bench --bench filter_eval --locked --no-run"
  cargo +1.85.0 bench --bench filter_eval --locked --no-run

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

echo "[verify] RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

echo "[verify] cargo bench --bench filter_eval --locked --no-run"
cargo bench --bench filter_eval --locked --no-run

echo "[verify] cargo test --workspace --locked --release"
cargo test --workspace --locked --release

# End-to-end v0.2 CLI pipeline smoke test in an isolated self-cleaning temporary directory.
SMOKE_DIR="$(mktemp -d)"
trap 'rm -rf "${SMOKE_DIR}"' EXIT

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="${TARGET_DIR}/release/seccomp-synth"
cargo build --release --locked --bin seccomp-synth

echo "[verify] end-to-end v0.2 CLI smoke test"
cat > "${SMOKE_DIR}/app.strace" <<'EOF'
100 read(3, "ok", 2) = 2
100 write(1, "ok", 2) = 2
100 mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x1000
100 ioctl(1, TCGETS, 0x7fff) = 0
100 socket(AF_INET, SOCK_STREAM, 0) = 4
100 exit_group(0) = ?
EOF

"$BIN" learn "${SMOKE_DIR}/app.strace" --arch x86_64 --name smoke -o "${SMOKE_DIR}/learned.caps"
"$BIN" audit "${SMOKE_DIR}/learned.caps" --format sarif --deny-warnings > "${SMOKE_DIR}/audit.sarif"
"$BIN" compile "${SMOKE_DIR}/learned.caps" --canonical --format raw-bpf -o "${SMOKE_DIR}/learned.bpf"
"$BIN" compile "${SMOKE_DIR}/learned.caps" --format oci-json -o "${SMOKE_DIR}/learned.json"
"$BIN" import "${SMOKE_DIR}/learned.json" --arch x86_64 --canonical -o "${SMOKE_DIR}/reimported.caps"
"$BIN" verify "${SMOKE_DIR}/learned.caps" "${SMOKE_DIR}/learned.bpf" --arch x86_64 --samples 500 > "${SMOKE_DIR}/verify_x86.txt"
"$BIN" verify "${SMOKE_DIR}/learned.json" "${SMOKE_DIR}/learned.bpf" --arch x86_64 --samples 500 > "${SMOKE_DIR}/verify_oci.txt"

cat > "${SMOKE_DIR}/arm.caps" <<'EOF'
arch = aarch64
default_action = errno(ENOSYS)
allow syscall read
allow syscall write
allow syscall clone where (arg0 & 0x7e020000) == 0
allow syscall exit_group
EOF
"$BIN" compile "${SMOKE_DIR}/arm.caps" --canonical --format raw-bpf -o "${SMOKE_DIR}/arm.bpf"
"$BIN" verify "${SMOKE_DIR}/arm.caps" "${SMOKE_DIR}/arm.bpf" --arch aarch64 --samples 500 > "${SMOKE_DIR}/verify_arm.txt"

# Clean diff (exit 0)
"$BIN" diff "${SMOKE_DIR}/learned.json" "${SMOKE_DIR}/reimported.caps" --arch x86_64 --fail-on-widening --fail-on-new-findings > "${SMOKE_DIR}/diff_clean.txt"

# Widened diff MUST fail closed with exit code 3
cat > "${SMOKE_DIR}/widened.caps" <<'EOF'
arch = x86_64
default_action = errno(ENOSYS)
allow syscall read
allow syscall write
allow syscall ioctl
allow syscall unshare
allow syscall mount
allow syscall exit_group
EOF
set +e
"$BIN" diff "${SMOKE_DIR}/learned.caps" "${SMOKE_DIR}/widened.caps" --arch x86_64 --fail-on-widening --fail-on-new-findings > "${SMOKE_DIR}/diff_wide.txt"
DIFF_RC=$?
set -e
if [ "$DIFF_RC" -ne 3 ]; then
  echo "FAIL: expected diff --fail-on-widening exit 3 on widened policy, got ${DIFF_RC}" >&2
  exit 1
fi

# Commit-metadata check (skips with notice on public clones lacking maintainer signing key/identity).
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  SIGNING_KEY="$(git config user.signingkey 2>/dev/null || true)"
  USER_EMAIL="$(git config user.email 2>/dev/null || true)"
  if [ -n "$SIGNING_KEY" ] && [ -f "$SIGNING_KEY" ] && [ "$USER_EMAIL" = "288492227+pb-commits-it@users.noreply.github.com" ]; then
    echo "[verify] commit metadata & SSH signature hygiene on HEAD"
    SIGNERS="${SMOKE_DIR}/allowed_signers"
    printf '%s %s\n' "$USER_EMAIL" "$(cat "$SIGNING_KEY")" > "$SIGNERS"
    META="$(git show -s --format='%an|%ae|%ai|%ci' HEAD)"
    if grep -Eq '^pb-commits-it\|288492227\+pb-commits-it@users\.noreply\.github\.com\|.* \+0000\|.* \+0000$' <<< "$META"; then
      :
    else
      echo "FAIL: bad author/timestamp metadata on HEAD: ${META}" >&2
      exit 1
    fi
    SIG="$(git -c gpg.ssh.allowedSignersFile="$SIGNERS" show -s --format='%G?' HEAD)"
    if [ "$SIG" != "G" ]; then
      echo "FAIL: invalid or missing SSH signature (%G?=${SIG}) on HEAD" >&2
      exit 1
    fi
    COMMIT_MSG="$(git show -s --format='%B' HEAD)"
    if grep -Eiq '^co-authored[ -]by:|generated with' <<< "$COMMIT_MSG"; then
      echo "FAIL: forbidden attribution trailer in HEAD commit message" >&2
      exit 1
    fi
  else
    echo "[verify] notice: skipping maintainer SSH commit-metadata check (maintainer signing key/identity not configured in this clone)"
  fi
else
  echo "[verify] notice: skipping maintainer SSH commit-metadata check (not inside a git checkout)"
fi

if [ "$QUICK_BENCH" = "true" ]; then
  echo "[verify] cargo bench --bench filter_eval --locked -- --quick"
  cargo bench --bench filter_eval --locked -- --quick
fi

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
