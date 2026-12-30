#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host 80x60 Tiling & Floating Z-Order WM Tests..."
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml wm_grid_focus_persona_color_and_bounds
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml floating_wm_zorder_drag_resize_and_controls

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 2. Booting QEMU to verify 80x60 WM & 100x Ring 3 Compositor Kill/Recovery..."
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
    "[WM-GRID] 80x60 Tiling WM (single/double frames, persona color, kbd/mouse focus) PASSED" \
    "[SUPERVISOR-100X] Killed compositor 100/100 times (#UD/#PF/SIGKILL); recovered & restored 80x60 layout every time; kernel & Trusted Bar unaffected PASSED" \
    "[SHM-ISOLATION] Malicious write to foreign app surface trapped (#PF vec=14) & surface intact PASSED" \
    "[SHM-ISOLATION] Malicious app write to Trusted Bar trapped (#PF vec=14) & bar intact PASSED" \
    "[FLOAT-SHM-WM] Z-order SHM compositing, floating min/max/close/focus/drag/resize, foreign-surface & Trusted Bar #PF isolation PASSED" \
    "[TRUSTED-BAR] Kernel owns rows 0..24 (640x480x16, U=0); Ring 3 write faulted (#PF vec=14) & rejected cleanly"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing WM/supervisor marker: ${marker}"
        exit 1
    fi
done

echo "==> [WM & SUPERVISOR 100X PASSED] 80x60 Tiling WM + 100/100 Ring 3 Compositor Kills Recovered Cleanly!"
exit 0
