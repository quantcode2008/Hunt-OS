#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi

echo "==> 1. Building Ring 3 Prerequisite Probe (alloc, hunt_std, sockets, futex, vault)..."
CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C target-feature=-sse,-sse2 -C relocation-model=static -C link-arg=-no-pie -C link-arg=-T${REPO_ROOT}/userland/user.ld" \
cargo +nightly-2024-11-01 build \
    --manifest-path userland/prereq_probe/Cargo.toml \
    --target x86_64-unknown-none --release ${OFFLINE_FLAG}

mkdir -p target
objcopy --strip-all userland/prereq_probe/target/x86_64-unknown-none/release/prereq_probe target/prereq_probe.elf

echo "==> 2. Packaging Signed + Tampered HNTHAPP2 Bundles onto ATA Disk (target/apps_disk.img)..."
python3 tools/pack_happ_disk.py \
    --elf target/prereq_probe.elf \
    --name prereq_probe \
    --max-pages 2048 \
    --out-happ target/prereq_probe.happ \
    --out-disk target/apps_disk.img

if [[ ! -f "target/disk.img" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 3. Booting QEMU with Secondary ATA App Disk + Intel e1000 & Verifying Ring 3 Prereqs..."
set +e
qemu-system-x86_64 \
    -drive format=raw,file=target/disk.img \
    -drive index=1,if=ide,format=raw,file=target/apps_disk.img \
    -netdev user,id=net0 \
    -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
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
    "[DISK-HAPP] Detected HNTHAPP2 external app disk on Secondary ATA" \
    "[PREREQ-PROBE] All Ring3 std/heap/net/futex/vault checks PASSED" \
    "[DISK-HAPP] Capability-less app denied SYS_NET_SOCKET (-1 EPERM) PASSED" \
    "[DISK-HAPP] Rejected tampered external .happ bundle (Ed25519 verify_strict failed)" \
    "[DISK-HAPP] Ring 3 mid-transfer kernel kill switch (-101 ENETUNREACH) PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        echo "FAIL: Missing prerequisite marker: ${marker}"
        exit 1
    fi
done

echo "==> [PREREQ INFRA PASSED] 12 MiB Ring3 arena, alloc/heap, sockets/poll, CSPRNG, futex, scrubbed vault & ATA Ed25519 disk loader verified!"
exit 0
