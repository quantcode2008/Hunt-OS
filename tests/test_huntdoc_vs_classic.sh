#!/usr/bin/env bash
# ============================================================================
# Hunt OS - Side-by-Side Parity Proof: HuntDoc UI vs Classic UI (`ui-classic`)
# Boots BOTH images in QEMU with identical kernel/shell/persona operations and
# proves identical observable behavior + HuntDoc interactive extensions.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Building & Booting HuntDoc UI (Ring 3 80x60 Compositor) in QEMU..."
make disk
HUNTDOC_LOG="target/parity_huntdoc.log"
CLASSIC_LOG="target/parity_classic.log"

set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file=target/disk.img \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${HUNTDOC_LOG}" 2>&1
RC_HD=$?
set -e
if [[ "${RC_HD}" -ne 33 ]]; then
    tail -n 30 "${HUNTDOC_LOG}"
    echo "FAIL: HuntDoc QEMU run exited ${RC_HD} (expected 33)"
    exit 1
fi

echo "==> 2. Building & Booting Classic UI (--features ui-classic) in QEMU..."
OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi
CARGO_CFG_CURVE25519_DALEK_BACKEND=serial \
CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=${REPO_ROOT}/target/interrupts.o --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" \
cargo +nightly-2024-11-01 build \
    --target "${REPO_ROOT}/x86_64-hunt.json" -Zbuild-std=core,compiler_builtins \
    -Zbuild-std-features=compiler-builtins-mem --bin hunt_kernel_elf --release --features ui-classic ${OFFLINE_FLAG}
objcopy --strip-all target/x86_64-hunt/release/hunt_kernel_elf target/hunt_kernel_classic.elf
dd if=/dev/zero of=target/kernel_classic_padded.bin bs=512 count=1920 2>/dev/null
dd if=target/hunt_kernel_classic.elf of=target/kernel_classic_padded.bin conv=notrunc 2>/dev/null
cat target/stage1.bin target/stage2.bin target/kernel_classic_padded.bin > target/disk_classic.img

set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file=target/disk_classic.img \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${CLASSIC_LOG}" 2>&1
RC_CL=$?
set -e
if [[ "${RC_CL}" -ne 33 ]]; then
    tail -n 30 "${CLASSIC_LOG}"
    echo "FAIL: Classic UI QEMU run exited ${RC_CL} (expected 33)"
    exit 1
fi

echo "==> 3. Side-by-Side Parity Diff ([PARITY-VECTOR] HuntDoc UI vs Classic UI)..."
VEC_HD=$(grep -F "[PARITY-VECTOR]" "${HUNTDOC_LOG}" | tr -d '\r')
VEC_CL=$(grep -F "[PARITY-VECTOR]" "${CLASSIC_LOG}" | tr -d '\r')

echo "  [HUNTDOC] ${VEC_HD}"
echo "  [CLASSIC] ${VEC_CL}"

if [[ -z "${VEC_HD}" || -z "${VEC_CL}" || "${VEC_HD}" != "${VEC_CL}" ]]; then
    echo "FAIL: Parity mismatch between HuntDoc UI and Classic UI!"
    diff -u <(printf "%s\n" "${VEC_CL}") <(printf "%s\n" "${VEC_HD}") || true
    exit 1
fi

grep -qF "[GUI-MODE] Ring 3 compositor active" "${HUNTDOC_LOG}"
grep -qF "[HUNTDOC-UI] Terminal, QuickSettings(CNode-cap), PersonaSwitcher, why/kmem/hex/disasm/jobs & clickable CapCard/PID PASSED" "${HUNTDOC_LOG}"
grep -qF "[GUI-MODE] Classic in-kernel GUI active (feature ui-classic)" "${CLASSIC_LOG}"

echo "==> [SIDE-BY-SIDE PARITY PASSED] HuntDoc UI & Classic UI produced 100% identical behavior + HuntDoc clickable cap/PID & CNode gating verified!"
exit 0
