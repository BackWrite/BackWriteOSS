#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Automated per-file and workspace production-readiness gate verifier.
set -eu

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

FAIL=0

echo "==> [Gate 1/7] Per-file static audit (SPDX, zero prod unwrap/expect/panic, // SAFETY: on unsafe)"
for f in $(find crates xtask -name '*.rs' | sort); do
  # 1. SPDX header on line 1
  if ! head -n 1 "$f" | grep -q '^// SPDX-License-Identifier: Apache-2.0$'; then
    echo "FAIL [$f]: missing '// SPDX-License-Identifier: Apache-2.0' on line 1"
    FAIL=1
  fi

  # Extract only non-test code (everything before `#[cfg(test)]` or `#[cfg(all(test, ...))]`)
  PROD_CODE="$(awk '/^#\[cfg\((test|all\(test,)/{exit} {print}' "$f")"

  # 2. Zero unwrap/expect/panic/todo/unimplemented in non-test code
  case "$f" in
    */tests/*) ;;
    *)
      if printf '%s\n' "$PROD_CODE" | grep -nE '\.(unwrap|expect)\(|panic!\(|todo!\(|unimplemented!\(' >/dev/null 2>&1; then
        echo "FAIL [$f]: forbidden unwrap()/expect()/panic!() found in non-test code:"
        printf '%s\n' "$PROD_CODE" | grep -nE '\.(unwrap|expect)\(|panic!\(|todo!\(|unimplemented!\('
        FAIL=1
      fi
      ;;
  esac

  # 3. Every `unsafe {` in non-test code must have a `// SAFETY:` comment within 2 lines above
  UNSAFE_LINES="$(printf '%s\n' "$PROD_CODE" | grep -n 'unsafe {' | cut -d: -f1 || true)"
  for ln in $UNSAFE_LINES; do
    START=$((ln > 2 ? ln - 2 : 1))
    CTX="$(printf '%s\n' "$PROD_CODE" | sed -n "${START},${ln}p")"
    if ! printf '%s\n' "$CTX" | grep -q '// SAFETY:'; then
      echo "FAIL [$f:$ln]: unsafe block missing '// SAFETY:' justification comment"
      FAIL=1
    fi
  done

  echo "  OK  $f"
done

if [ "$FAIL" -ne 0 ]; then
  echo "Static per-file gate FAILED."
  exit 1
fi

CARGO_FLAGS=""
if [ "${OFFLINE:-1}" = "1" ]; then
  CARGO_FLAGS="--offline"
fi

echo "==> [Gate 2/7] Formatting (cargo fmt --all -- --check)"
cargo fmt --all -- --check

echo "==> [Gate 3/7] Clippy strict lint (cargo clippy --workspace --all-targets -- -D warnings)"
cargo clippy $CARGO_FLAGS --workspace --all-targets -- -D warnings

echo "==> [Gate 4/7] Rustdoc zero warnings (RUSTDOCFLAGS='-D warnings' cargo doc)"
RUSTDOCFLAGS="-D warnings" cargo doc $CARGO_FLAGS --workspace --no-deps

echo "==> [Gate 5/7] Unit & Integration Tests (cargo test --workspace)"
cargo test $CARGO_FLAGS --workspace

echo "==> [Gate 6/7] Build binaries (backwrite + xtask)"
cargo build $CARGO_FLAGS --workspace

echo "==> [Gate 7/7] Catalog invariant & digest gate (cargo xtask verify-catalog)"
if [ "${REQUIRE_DIGESTS:-0}" = "1" ]; then
  cargo run $CARGO_FLAGS --package xtask -- verify-catalog --require-digests
else
  cargo run $CARGO_FLAGS --package xtask -- verify-catalog
fi

echo "ALL 7 PRODUCTION-READINESS GATES PASSED."
