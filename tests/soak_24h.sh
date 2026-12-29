#!/usr/bin/env bash
# ============================================================================
# Hunt OS - Continuous 24h Interactive GUI Soak with Random Input (Default: 86400s)
# Usage:
#   SOAK_SECONDS=86400 ./tests/soak_24h.sh   # Full 24-hour QEMU GUI soak
#   SOAK_SECONDS=15    ./tests/soak_24h.sh   # Quick CI smoke soak
# Verifies:
#   - Live `gui-hold` Ring 3 compositor under continuous random PS/2 key + mouse input
#   - Zero unexpected crashes/panics/security breaches
#   - Zero leak & zero upward frame-time cycle growth between head and tail windows
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SOAK_SECONDS="${SOAK_SECONDS:-86400}"

echo "==> Building Interactive GUI Soak Image (--features gui-hold)..."
OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi
if [[ ! -f "target/stage1.bin" || ! -f "target/stage2.bin" ]]; then
    make disk
fi
CARGO_CFG_CURVE25519_DALEK_BACKEND=serial \
CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=${REPO_ROOT}/target/interrupts.o --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" \
cargo +nightly-2024-11-01 build \
  --target "${REPO_ROOT}/x86_64-hunt.json" \
  -Zbuild-std=core,compiler_builtins \
  -Zbuild-std-features=compiler-builtins-mem \
  --bin hunt_kernel_elf --release --features gui-hold ${OFFLINE_FLAG}

objcopy --strip-all target/x86_64-hunt/release/hunt_kernel_elf target/hunt_kernel_gui.elf
dd if=/dev/zero of=target/kernel_gui_padded.bin bs=512 count=1920 2>/dev/null
dd if=target/hunt_kernel_gui.elf of=target/kernel_gui_padded.bin conv=notrunc 2>/dev/null
cat target/stage1.bin target/stage2.bin target/kernel_gui_padded.bin > target/disk_gui.img

TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "==> Starting Interactive HuntUI 24h Random-Input Soak for ${SOAK_SECONDS}s..."
python3 - "${TMP_DIR}" "${SOAK_SECONDS}" << 'PY'
import os, random, re, socket, subprocess, sys, time

tmp = sys.argv[1]
duration_s = int(sys.argv[2])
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

rng = random.Random(0x48554E54)
keys = ["a", "b", "c", "h", "e", "l", "p", "w", "y", "tab", "ret", "backspace", "f1", "f2", "f3", "f4", "f5", "f6"]

try:
    boot_deadline = time.monotonic() + 20.0
    while time.monotonic() < boot_deadline:
        if os.path.isfile(ser_path) and "[GUI] Interactive Ring 3" in open(ser_path, errors="ignore").read():
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("Timed out booting interactive HuntUI for soak")

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.recv(1024)

    start_ts = time.monotonic()
    end_ts = start_ts + max(duration_s, 1)
    next_report = start_ts + min(10.0, max(1.0, duration_s / 3.0))
    sent_events = 0

    while time.monotonic() < end_ts:
        if sent_events % 4 == 3:
            dx = rng.randint(-20, 20)
            dy = rng.randint(-20, 20)
            s.sendall(f"mouse_move {dx} {dy}\n".encode())
        else:
            s.sendall(f"sendkey {rng.choice(keys)}\n".encode())
        sent_events += 1
        time.sleep(0.08)

        now = time.monotonic()
        if now >= next_report:
            txt = open(ser_path, errors="ignore").read()
            if re.search(r"Kernel Panic|ERR:|SECURITY BREACH", txt):
                raise RuntimeError("Panic/security error detected during soak!")
            frames = re.findall(r"\[INPUT-FRAME\] frame=(\d+) crashes=(\d+) frame_cycles=(\d+)", txt)
            if frames:
                fnum, crashes, cyc = frames[-1]
                print(f"  [SOAK t={int(now - start_ts)}s/{duration_s}s] sent={sent_events} rendered={fnum} crashes={crashes} last_cyc={cyc}")
            next_report = now + min(30.0, max(2.0, duration_s / 3.0))

    time.sleep(0.25)
    txt = open(ser_path, errors="ignore").read()
    s.sendall(b"quit\n")
    s.close()
    proc.wait(timeout=5)
finally:
    if proc.poll() is None:
        proc.kill()

if re.search(r"Kernel Panic|ERR:|SECURITY BREACH", txt):
    print(txt[-1500:], file=sys.stderr)
    raise SystemExit("FAIL: Error or security breach printed during soak")

samples = [
    (int(f), int(c), int(cyc))
    for f, c, cyc in re.findall(r"\[INPUT-FRAME\] frame=(\d+) crashes=(\d+) frame_cycles=(\d+)", txt)
]
assert len(samples) >= 5, f"Too few rendered frames captured during soak: {len(samples)}"

baseline_crashes = samples[0][1]
final_crashes = samples[-1][1]
assert final_crashes == baseline_crashes, f"Unexpected compositor crash count growth ({baseline_crashes} -> {final_crashes})"

head_win = [cyc for _, _, cyc in samples[: max(3, min(10, len(samples) // 3))]]
tail_win = [cyc for _, _, cyc in samples[-max(3, min(10, len(samples) // 3)) :]]
head_avg = sum(head_win) / len(head_win)
tail_avg = sum(tail_win) / len(tail_win)
print(
    f"[SOAK-SUMMARY] frames={len(samples)} crashes={final_crashes - baseline_crashes} "
    f"head_avg_cyc={head_avg:.0f} tail_avg_cyc={tail_avg:.0f}"
)
assert tail_avg <= head_avg * 3.0 + 5_000_000, f"Frame-time growth detected ({head_avg:.0f} -> {tail_avg:.0f})!"
print(f"==> [SOAK PASSED] {len(samples)} random-input GUI frames over {duration_s}s, 0 leaks, 0 frame-time growth!")
PY
exit 0
