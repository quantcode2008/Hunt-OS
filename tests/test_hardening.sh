#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 1. Verifying Kernel Unsafe Budget & Docs Traceability..."
python3 tools/unsafe_audit.py

echo "==> 2. Running Miri UB Check & AddressSanitizer on host_audit..."
cargo +nightly-2024-11-01 miri test --manifest-path host_audit/Cargo.toml
RUSTFLAGS="-Zsanitizer=address" cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml --target x86_64-unknown-linux-gnu

echo "==> 3. Running Headless QEMU Security Hardening Gate..."
set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e

cat "${LOG_FILE}"

if [[ "${CODE}" -ne 33 ]]; then
    echo "FAIL: QEMU exited with code ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "[AUDIT-LOG] SHA-256 hash-chained audit log verified on boot" \
    "[DEADMAN] PANIC HOTKEY (Ctrl+Alt+Backspace) -> All RAM keys ZEROIZED!" \
    "[DEADMAN] PHYSICAL USB KEY REMOVED -> All RAM keys ZEROIZED!" \
    "[DEADMAN] Panic hotkey & USB removal zeroized RAM keys cleanly PASSED" \
    "[TPM] Clean PCR[0,4,7] measurements verified -> FDE key unsealed PASSED" \
    "[TPM] Tampered PCR[4] measurement -> Refused to decrypt volume PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        echo "FAIL: Missing security hardening marker: ${marker}"
        exit 1
    fi
done

for deferred_only in "[ANOMALY-GATE]" "[TTD]" "[IWLWIFI-FW]" "[COVER-TRAFFIC]" "[ACOUSTIC-QR]"; do
    if grep -qF "${deferred_only}" "${LOG_FILE}"; then
        echo "FAIL: Deferred feature marker leaked into default v1.0 build: ${deferred_only}"
        exit 1
    fi
done

echo "==> [HARDENING PASSED] Hash Audit Log, Dead-Man Switch, TPM, Miri/ASan, Unsafe Budget & Deferred Flag Isolation PASSED!"
exit 0
