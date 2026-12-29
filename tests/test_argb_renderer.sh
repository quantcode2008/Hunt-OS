#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host SSE2 ARGB 5-Primitive Golden Hash & Native GOP Benchmarks (<8 ms full / <2 ms damage)..."
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml --release -- argb_glass --nocapture

echo "==> 2. Booting QEMU Native GOP (1024x768x32) to Verify Hardware SSE2 ARGB & Once-Blurred Glass Cache..."
DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e

if [[ "${CODE}" -ne 33 ]]; then
    cat "${LOG_FILE}"
    echo "FAIL: QEMU exited with code ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "[ARGB-GOLDEN] fnv64_5prim=0xc365d34426657af2 flat_fnv64=0xaca9c77b1d03ec95" \
    "[ARGB-PERF] native_w=1024 native_h=768" \
    "[ARGB-GLASS] Native-GOP 32-bit ARGB, SSE2 blend, AA rounded rects, 1px borders, glow sprites, damage, 60fps & once-blurred Glass cache PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing ARGB Glass renderer marker: ${marker}"
        exit 1
    fi
done

echo "==> [ARGB RENDERER PASSED] Native-GOP 32-bit ARGB, SSE2, Cached Glass, 5-Primitive Golden Hash & <8ms/<2ms Benchmarks PASSED!"
exit 0
