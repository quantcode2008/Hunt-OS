#!/usr/bin/env bash
# ============================================================================
# Hunt OS - HuntDoc Parser, Renderer, Capability & Fuzz Verification Gate
# Usage:
#   ./tests/test_huntdoc.sh              # Quick CI gate (all tests + 10s fuzz smoke)
#   FUZZ_SECONDS=3600 ./tests/test_huntdoc.sh  # Full 1-hour cargo-fuzz campaign
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

FUZZ_SECONDS="${FUZZ_SECONDS:-10}"

echo "==> 1. Running HuntDoc Host Round-Trip, Limits & Malformed-Corpus Tests..."
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml huntdoc

echo "==> 2. Running HuntDoc Under Miri & AddressSanitizer..."
cargo +nightly-2024-11-01 miri test --manifest-path host_audit/Cargo.toml huntdoc
RUSTFLAGS="-Zsanitizer=address" cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml --target x86_64-unknown-linux-gnu huntdoc

echo "==> 3. Running cargo-fuzz on fuzz_huntdoc for ${FUZZ_SECONDS}s (libFuzzer + ASan)..."
mkdir -p fuzz/corpus/fuzz_huntdoc fuzz/artifacts/fuzz_huntdoc
(cd fuzz && cargo +nightly-2024-11-01 fuzz run fuzz_huntdoc -- -max_total_time="${FUZZ_SECONDS}" -print_final_stats=1)

echo "==> 4. Verifying In-Kernel no_std HuntDoc Suite & CNode Owner Macro Confinement in QEMU..."
./tests/test_unit_and_stress.sh
./tests/test_gui_milestone.sh

echo "==> [HUNTDOC PASSED] Spec, round-trip, malformed corpus, Miri/ASan, cargo-fuzz (${FUZZ_SECONDS}s) & CNode macro gating verified!"
exit 0
