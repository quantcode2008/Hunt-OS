#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Verifying Build-Time Asset Pipeline & < 8 MiB Asset Budget..."
python3 tools/build_assets.py

echo "==> 2. Running Host Asset Suite (SIL OFL Sans/Mono TTF Cache, PNG Wallpaper, 42x4 SVG Atlas, Fox Vector+Bitmaps & Placeholders)..."
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml --release -- ui2_assets_fonts_png_atlas_and_placeholders --nocapture

echo "==> 3. Booting QEMU to Verify In-Kernel Asset Decoding & Missing-Asset Placeholder Safety..."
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
    "[ASSETS-QEMU] icons=42x4sizes" \
    "[ASSETS-UI2] Open-licensed Sans/Mono TTF cache, PNG wallpaper, SVG red/white atlas (16/24/32/48), Fox vector+bitmap & missing-asset placeholder PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing asset verification marker: ${marker}"
        exit 1
    fi
done

echo "==> [ASSETS PASSED] Open-licensed Sans/Mono fonts, PNG wallpaper, 42x4 SVG red/white atlas, Fox vector+bitmaps & <8MB budget PASSED!"
exit 0
