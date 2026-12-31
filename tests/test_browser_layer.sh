#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi

echo "==> 1. Running Host hunt_browser Engine Unit Tests (Transport trait + test-only MockTransport, HTTP/1.1, HTML5, CSS, PNG/GIF/JPEG, Scrubbing)..."
cargo +nightly-2024-11-01 test --manifest-path userland/hunt_browser/Cargo.toml --features mock-transport ${OFFLINE_FLAG}

echo "==> 2. Building Shipped Ring 3 tor_browser.happ (UnavailableTransport ONLY, ZERO MockTransport)..."
CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C target-feature=-sse,-sse2 -C relocation-model=static -C link-arg=-no-pie -C link-arg=-T${REPO_ROOT}/userland/user.ld" \
cargo +nightly-2024-11-01 build \
    --manifest-path userland/tor_browser/Cargo.toml \
    --target x86_64-unknown-none --release ${OFFLINE_FLAG}

mkdir -p target
objcopy --strip-all userland/tor_browser/target/x86_64-unknown-none/release/tor_browser target/tor_browser.elf

if grep -q "MockTransport\|\.onion" userland/tor_browser/target/x86_64-unknown-none/release/tor_browser target/tor_browser.elf; then
    echo "FAIL: Forbidden MockTransport symbol or fake .onion claim found inside shipped tor_browser!" >&2
    exit 1
fi
echo "  [OK] Verified tor_browser ELF ships zero MockTransport and zero .onion claims."

echo "==> 3. Building & Packaging Signed prereq_probe + tor-browser Bundles onto ATA Disk..."
CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C target-feature=-sse,-sse2 -C relocation-model=static -C link-arg=-no-pie -C link-arg=-T${REPO_ROOT}/userland/user.ld" \
cargo +nightly-2024-11-01 build \
    --manifest-path userland/prereq_probe/Cargo.toml \
    --target x86_64-unknown-none --release ${OFFLINE_FLAG}
objcopy --strip-all userland/prereq_probe/target/x86_64-unknown-none/release/prereq_probe target/prereq_probe.elf

python3 tools/pack_happ_disk.py \
    --elf target/prereq_probe.elf \
    --browser-elf target/tor_browser.elf \
    --out-disk target/apps_disk.img

if [[ ! -f "target/disk.img" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 4. Booting QEMU with Signed tor_browser.happ on ATA Disk..."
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

if [[ "${CODE}" -ne 33 ]]; then
    cat "${LOG_FILE}"
    echo "FAIL: QEMU exited with code ${CODE} (expected 33)." >&2
    exit 1
fi

for marker in \
    "[TOR-BROWSER] Signed Ring3 shell active (Network: not available)" \
    "[DISK-HAPP] Verified & executed external .happ: tor-browser" \
    "[PREREQ-PROBE] All Ring3 std/heap/net/futex/vault checks PASSED" \
    "[DISK-HAPP] Rejected tampered external .happ bundle (Ed25519 verify_strict failed)"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing browser test marker: ${marker}" >&2
        exit 1
    fi
done

echo "==> 5. Validating Vendoring Script Syntax..."
bash -n tools/vendor_browser_deps.sh

echo "==> [BROWSER LAYER PASSED] Signed tor_browser.happ, UnavailableTransport, parsers, layout, images, scrubbers & zero fake onion claims verified!"
exit 0
