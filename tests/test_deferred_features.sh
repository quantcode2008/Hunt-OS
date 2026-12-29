#!/usr/bin/env bash
# ============================================================================
# Hunt OS - F2 Deferred Features Verification Gate (Post-v1.0 Only)
# Verifies every deferred feature compiles cleanly behind its own Cargo flag
# and executes end-to-end when `--features deferred-all` is enabled:
#   1) deferred-wifi          (Intel AX210/AX211 firmware verification + DMA)
#   2) deferred-cover-traffic (Constant-rate 512B Tor/WG chaff scheduler)
#   3) deferred-ml-anomaly    (Userland Ring 3 int8 LSTM+NGram, flag-only)
#   4) deferred-ttd           (Deterministic Time-Travel Debugging replay)
#   5) deferred-acoustic-qr   (BFSK acoustic + HQR1 CRC32 air-gap transfer)
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi

if [[ ! -f "target/stage1.bin" || ! -f "target/stage2.bin" || ! -f "target/hello_app.happ" ]]; then
    make disk
fi

echo "==> 1. Verifying Individual F2 Feature Flags Compile Cleanly..."
for feat in deferred-wifi deferred-cover-traffic deferred-ml-anomaly deferred-ttd deferred-acoustic-qr; do
    CARGO_CFG_CURVE25519_DALEK_BACKEND=serial \
    CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
    RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=${REPO_ROOT}/target/interrupts.o --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" \
    cargo +nightly-2024-11-01 check \
        --target "${REPO_ROOT}/x86_64-hunt.json" \
        -Zbuild-std=core,compiler_builtins \
        -Zbuild-std-features=compiler-builtins-mem \
        --bin hunt_kernel_elf --release --features "${feat}" ${OFFLINE_FLAG}
    echo "  [OK] Feature flag '--features ${feat}' verified."
done

echo "==> 2. Building Combined Post-v1.0 Kernel (--features deferred-all)..."
CARGO_CFG_CURVE25519_DALEK_BACKEND=serial \
CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=${REPO_ROOT}/target/interrupts.o --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" \
cargo +nightly-2024-11-01 build \
    --target "${REPO_ROOT}/x86_64-hunt.json" \
    -Zbuild-std=core,compiler_builtins \
    -Zbuild-std-features=compiler-builtins-mem \
    --bin hunt_kernel_elf --release --features deferred-all ${OFFLINE_FLAG}

objcopy --strip-all target/x86_64-hunt/release/hunt_kernel_elf target/hunt_kernel_deferred.elf
dd if=/dev/zero of=target/kernel_deferred_padded.bin bs=512 count=1680 2>/dev/null
dd if=target/hunt_kernel_deferred.elf of=target/kernel_deferred_padded.bin conv=notrunc 2>/dev/null
cat target/stage1.bin target/stage2.bin target/kernel_deferred_padded.bin > target/disk_deferred.img

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 3. Running QEMU Verification Across All 5 Deferred Features..."
set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file=target/disk_deferred.img \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e

if [[ "${CODE}" -ne 33 ]]; then
    cat "${LOG_FILE}"
    echo "FAIL: QEMU deferred-all exited with code ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "[IWLWIFI-FW] Intel AX210/AX211 SHA-256 verified firmware load + DMA containment PASSED" \
    "[COVER-TRAFFIC] Constant-rate 512B Tor/WG chaff scheduler active (deferred flag) PASSED" \
    "[ANOMALY-SERVICE] Userland Int8 PyTorch LSTM+NGram active (CPL=3" \
    "[ANOMALY-GATE] Userland-only int8 PyTorch LSTM+NGram detector verified (flag-only, never-kill) PASSED" \
    "[TTD] Deterministic syscall/interrupt record & bit-identical replay PASSED" \
    "[ACOUSTIC-QR] BFSK 1200/2200Hz modem + HQR1 CRC32 air-gap round-trip PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing deferred feature verification marker: ${marker}"
        exit 1
    fi
done

echo "==> [F2 DEFERRED PASSED] All 5 post-v1.0 deferred features verified cleanly behind feature flags!"
exit 0
