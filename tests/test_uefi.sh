#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

ESP_IMG="target/uefi_esp.img"
OVMF_BIOS=""
for candidate in \
    /usr/share/ovmf/OVMF.fd \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_CODE.fd \
    /usr/share/qemu/OVMF.fd; do
    if [[ -f "${candidate}" ]]; then
        OVMF_BIOS="${candidate}"
        break
    fi
done

if [[ ! -f "${ESP_IMG}" ]]; then
    echo "ERROR: UEFI ESP image ${ESP_IMG} not found. Run 'make uefi' first."
    exit 1
fi

if [[ -z "${OVMF_BIOS}" || ! -f "${OVMF_BIOS}" ]]; then
    echo "ERROR: OVMF firmware not found in /usr/share/ovmf or /usr/share/OVMF."
    exit 1
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running automated UEFI Boot Test in headless QEMU with OVMF..."
set +e
qemu-system-x86_64 \
    -bios "${OVMF_BIOS}" \
    -drive format=raw,file="${ESP_IMG}" \
    -serial stdio \
    -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
QEMU_EXIT_CODE=$?
set -e

cat "${LOG_FILE}"

EXPECTED_EXIT_CODE=33
if [[ "${QEMU_EXIT_CODE}" -ne "${EXPECTED_EXIT_CODE}" ]]; then
    echo "FAIL: Expected QEMU exit code ${EXPECTED_EXIT_CODE}, but got ${QEMU_EXIT_CODE}."
    exit 1
fi

grep -q "\[UEFI\] Hunt OS UEFI Second Boot Path Initialized successfully" "${LOG_FILE}" || {
    echo "FAIL: Missing UEFI boot marker."
    exit 1
}

echo "==> [UEFI TEST PASSED] Hunt OS successfully booted via UEFI OVMF path!"
exit 0
