#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host Adversarial F1 Break-Attempt Tests..."
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml f1_adversarial_security_regression

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 2. Booting QEMU to Verify F1 Adversarial Regression Suite (Zero CRITICAL BUGs)..."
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

if grep -qF "CRITICAL BUG:" "${LOG_FILE}"; then
    cat "${LOG_FILE}"
    echo "FAIL: CRITICAL BUG detected in security regression!"
    exit 1
fi

for marker in \
    "[SEC-REGRESSION] All 6 adversarial break-attempt suites blocked (CRITICAL BUG count = 0) PASSED" \
    "[HAPP-LOADER] Unsigned app bundle REJECTED cleanly (UnsignedApp)" \
    "[HAPP-LOADER] Signed over-privileged app REJECTED cleanly (OverPrivilegedManifest)" \
    "[xHCI-FIREWALL] SECURITY ALERT: Rogue Vendor-Specific USB device BLOCKED!" \
    "[KILLSWITCH] Tor circuit DOWN -> All Tor egress BLOCKED (fail-closed)" \
    "[DURESS] Passphrase 3 opt-in key wipe verified (Real/Decoy keys permanently destroyed)"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing F1 security regression marker: ${marker}"
        exit 1
    fi
done

echo "==> [F1 SECURITY REGRESSION PASSED] Every capability, signed .happ loader, USB firewall, DMA, kill switch & duress attack rejected (0 CRITICAL BUGs)!"
exit 0
