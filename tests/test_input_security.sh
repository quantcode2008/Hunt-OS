#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host Hit-Testing & Input Tests..."
OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml ${OFFLINE_FLAG} huntdoc_click_hit_testing_bounds

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
TMP_DIR=$(mktemp -d)
trap 'rm -rf "${LOG_FILE}" "${TMP_DIR}"' EXIT

echo "==> 2. Booting QEMU to verify Trusted Input Path (Malicious Unfocused + Overlay Interception Denied)..."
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
    echo "FAIL: QEMU exited with ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "[USER-RING3] Malicious unfocused pid=104 keystroke read DENIED (EACCES)" \
    "[COMP-RING3] Overlay keystroke intercept DENIED cleanly (EPERM)" \
    "[USER-RING3] Focused app received direct kernel keystroke OK" \
    "[INPUT-LATENCY] Kernel PS/2->Ring3->Present cycle telemetry bounded" \
    "[TRUSTED-INPUT-DIRECT] 16x16 cursor, hit-testing, scroll wheel, key repeat, shortcuts & malicious-unfocused/overlay keystroke block PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing Trusted Input verification marker: ${marker}"
        exit 1
    fi
done

echo "==> 3. Measuring Interactive Ring 3 GUI Input-to-Present Wall-Clock Latency (< 50 ms gate)..."
CARGO_CFG_CURVE25519_DALEK_BACKEND=serial \
CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=${REPO_ROOT}/target/interrupts.o --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" \
cargo +nightly-2024-11-01 build \
  --target "${REPO_ROOT}/x86_64-hunt.json" \
  -Zbuild-std=core,compiler_builtins \
  -Zbuild-std-features=compiler-builtins-mem \
  --bin hunt_kernel_elf --release --features gui-hold ${OFFLINE_FLAG}

objcopy --strip-all target/x86_64-hunt/release/hunt_kernel_elf target/hunt_kernel_gui.elf
dd if=/dev/zero of=target/kernel_gui_padded.bin bs=512 count=2048 2>/dev/null
dd if=target/hunt_kernel_gui.elf of=target/kernel_gui_padded.bin conv=notrunc 2>/dev/null
cat target/stage1.bin target/stage2.bin target/kernel_gui_padded.bin > target/disk_gui.img

python3 - "${TMP_DIR}" << 'PY'
import os, re, socket, subprocess, sys, time

tmp = sys.argv[1]
sock_path = os.path.join(tmp, "qmon.sock")
ser_path = os.path.join(tmp, "serial.log")

proc = subprocess.Popen(
    [
        "qemu-system-x86_64",
        "-vga", "std",
        "-drive", "format=raw,file=target/disk_gui.img",
        "-display", "none",
        "-serial", f"file:{ser_path}",
        "-monitor", f"unix:{sock_path},server,nowait",
    ],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.PIPE,
)
try:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if os.path.isfile(ser_path) and "[GUI] Interactive Ring 3" in open(ser_path, errors="ignore").read():
            break
        time.sleep(0.02)
    else:
        raise RuntimeError("Timed out waiting for interactive Ring 3 GUI loop")

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.recv(1024)

    latencies_ms = []
    # Warmup key first so monitor socket & PS/2 path are warm, then measure 8 keys
    keys = ["a", "b", "c", "f1", "f2", "f3", "f6", "ret"]
    for idx, key in enumerate(keys):
        before_data = open(ser_path, errors="ignore").read()
        prev_frames = len(re.findall(r"\[INPUT-FRAME\] frame=(\d+)", before_data))
        t0 = time.monotonic()
        s.sendall(f"sendkey {key}\n".encode())
        # Poll quickly (0.5ms intervals) for exact kernel frame-present ack
        ack_deadline = t0 + 1.0
        measured = None
        while time.monotonic() < ack_deadline:
            cur = open(ser_path, errors="ignore").read()
            cur_frames = len(re.findall(r"\[INPUT-FRAME\] frame=(\d+)", cur))
            if cur_frames > prev_frames:
                measured = (time.monotonic() - t0) * 1000.0
                break
            time.sleep(0.0005)
        assert measured is not None, f"Timed out waiting for [INPUT-FRAME] on sendkey {key}"
        if idx > 0:
            latencies_ms.append(measured)
        time.sleep(0.04)

    s.sendall(b"quit\n")
    s.close()
    proc.wait(timeout=5)
finally:
    if proc.poll() is None:
        proc.kill()

max_ms = max(latencies_ms)
avg_ms = sum(latencies_ms) / len(latencies_ms)
print(f"[INPUT-LATENCY-QEMU] {len(latencies_ms)} keystrokes avg={avg_ms:.2f} ms, max={max_ms:.2f} ms (limit < 50.00 ms)")
assert max_ms < 50.0, f"FAIL: Input latency {max_ms:.2f} ms exceeded 50.00 ms limit!"
PY

echo "==> [TRUSTED INPUT SECURITY PASSED] 16x16 cursor, scroll wheel, hit-testing, key repeat, shortcuts, latency < 50ms & malicious rejection verified!"
exit 0
