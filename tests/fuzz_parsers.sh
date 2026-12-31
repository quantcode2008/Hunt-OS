#!/usr/bin/env bash
# ============================================================================
# Hunt OS - Multi-Target Parser Fuzzing Campaign (>= 1 hour per target default)
# Usage:
#   ./tests/fuzz_parsers.sh                 # Default: 3600s per parser target
#   FUZZ_SECONDS=10 ./tests/fuzz_parsers.sh # Quick smoke test
#   INCLUDE_ALL_FUZZ=1 ./tests/fuzz_parsers.sh
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

FUZZ_SECONDS="${FUZZ_SECONDS:-3600}"
TARGETS=("fuzz_huntdoc" "fuzz_fs_and_app_parsers" "fuzz_browser_parsers")
if [[ "${INCLUDE_ALL_FUZZ:-0}" == "1" ]]; then
    TARGETS+=("fuzz_syscall_abi" "fuzz_net_leak_filter")
fi

echo "==> Starting Parser Fuzzing Campaign (${FUZZ_SECONDS}s per target across ${#TARGETS[@]} targets)..."
for tgt in "${TARGETS[@]}"; do
    echo "  -> Running libFuzzer+ASan target '${tgt}' for ${FUZZ_SECONDS}s..."
    mkdir -p "fuzz/corpus/${tgt}" "fuzz/artifacts/${tgt}"
    (cd fuzz && cargo +nightly-2024-11-01 fuzz run "${tgt}" -- -max_total_time="${FUZZ_SECONDS}" -print_final_stats=1)
    echo "  [OK] Target '${tgt}' completed ${FUZZ_SECONDS}s with 0 crashes."
done

echo "==> [PARSER FUZZ PASSED] All ${#TARGETS[@]} targets completed ${FUZZ_SECONDS}s each cleanly!"
exit 0
