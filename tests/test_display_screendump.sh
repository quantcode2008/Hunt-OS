#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

# Load committed Golden-image SHA-256 expectations
# shellcheck source=tests/golden/display_hashes.txt
source "${REPO_ROOT}/tests/golden/display_hashes.txt"

echo "==> Building Hunt OS Display Layer Golden-Image Kernel (--features display-pattern)..."
OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi
CARGO_CFG_CURVE25519_DALEK_BACKEND=serial \
CARGO_HOME="${REPO_ROOT}/.cargo-cache" \
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/hunt-os --remap-path-prefix=${REPO_ROOT}/.cargo-cache=/cargo-home -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=${REPO_ROOT}/target/interrupts.o --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" \
cargo +nightly-2024-11-01 build \
  --target "${REPO_ROOT}/x86_64-hunt.json" \
  -Zbuild-std=core,compiler_builtins \
  -Zbuild-std-features=compiler-builtins-mem \
  --bin hunt_kernel_elf --release --features display-pattern ${OFFLINE_FLAG}

objcopy --strip-all target/x86_64-hunt/release/hunt_kernel_elf target/hunt_kernel_pattern.elf
dd if=/dev/zero of=target/kernel_pattern_padded.bin bs=512 count=1920 2>/dev/null
dd if=target/hunt_kernel_pattern.elf of=target/kernel_pattern_padded.bin conv=notrunc 2>/dev/null
cat target/stage1.bin target/stage2.bin target/kernel_pattern_padded.bin > target/disk_pattern.img

TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT

# 1. Capture Golden Frame 1 (Cursor ON + Initial Scroll + Box-Drawing + 16 Colors) & Golden Frame 2 (Scrolled+1 + Cursor OFF)
python3 - "${TMP_DIR}" "${GOLDEN_1_SHA256}" "${GOLDEN_2_SHA256}" << 'PY'
import hashlib, os, socket, subprocess, sys, time

tmp, exp_h1, exp_h2 = sys.argv[1], sys.argv[2], sys.argv[3]
sock_path = os.path.join(tmp, "qmon.sock")
ser_path = os.path.join(tmp, "serial.log")
ppm1 = os.path.join(tmp, "golden1.ppm")
ppm2 = os.path.join(tmp, "golden2.ppm")

proc = subprocess.Popen(
    [
        "qemu-system-x86_64",
        "-vga", "std",
        "-drive", "format=raw,file=target/disk_pattern.img",
        "-display", "none",
        "-serial", f"file:{ser_path}",
        "-monitor", f"unix:{sock_path},server,nowait",
    ],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.PIPE,
)
try:
    deadline = time.monotonic() + 15.0
    ready1 = False
    while time.monotonic() < deadline:
        if os.path.isfile(ser_path) and "[DISPLAY-PATTERN] Golden Frame 1" in open(ser_path, errors="ignore").read():
            ready1 = True
            break
        time.sleep(0.05)
    assert ready1, "Timed out waiting for Golden Frame 1 READY"

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.recv(1024)
    s.sendall(f"screendump {ppm1}\n".encode())
    for _ in range(200):
        if os.path.isfile(ppm1) and os.path.getsize(ppm1) == 2359312:
            break
        time.sleep(0.05)

    # Trigger PS/2 input via QEMU monitor to advance scroll + toggle cursor blink OFF for Golden Frame 2
    s.sendall(b"sendkey a\n")
    deadline2 = time.monotonic() + 10.0
    ready2 = False
    while time.monotonic() < deadline2:
        if "[DISPLAY-PATTERN] Golden Frame 2" in open(ser_path, errors="ignore").read():
            ready2 = True
            break
        time.sleep(0.05)
    assert ready2, "Timed out waiting for Golden Frame 2 READY"

    s.sendall(f"screendump {ppm2}\n".encode())
    for _ in range(200):
        if os.path.isfile(ppm2) and os.path.getsize(ppm2) == 2359312:
            break
        time.sleep(0.05)
    s.sendall(b"quit\n")
    s.close()
    proc.wait(timeout=5)
finally:
    if proc.poll() is None:
        proc.kill()

d1 = open(ppm1, "rb").read()
d2 = open(ppm2, "rb").read()
for label, raw in (("Golden 1", d1), ("Golden 2", d2)):
    hdr, _, pixels = raw.partition(b"\n255\n")
    assert hdr == b"P6\n1024 768", f"{label} unexpected PPM header: {hdr!r}"
    assert len(pixels) == 1024 * 768 * 3

def px(pixels, gx, gy):
    off = (gy * 1024 + gx) * 3
    return (pixels[off], pixels[off + 1], pixels[off + 2])

_, _, px1 = d1.partition(b"\n255\n")
_, _, px2 = d2.partition(b"\n255\n")

# Verify Obsidian letterbox + Trusted Bar 4x4 boot fingerprint grid + 16-color Hunt palette strip + Kernel Trusted Bar divider
assert px(px1, 10, 10) == (0x07, 0x0A, 0x10)
assert px(px1, 192 + 5, 144 + 5) != (0x07, 0x0A, 0x10), "Trusted Bar 4x4 boot grid missing!"
assert px(px1, 192 + 100, 144 + 22) == (0x38, 0xBD, 0xF8)
expected_rgb = [
    (0x07, 0x0A, 0x10), (0x0E, 0x14, 0x1F), (0x18, 0x22, 0x34), (0x33, 0x41, 0x55),
    (0x94, 0xA3, 0xB8), (0xE2, 0xE8, 0xF0), (0xF8, 0xFA, 0xFC), (0xB9, 0x1C, 0x1C),
    (0xFF, 0x6B, 0x6B), (0x15, 0x80, 0x3D), (0x4A, 0xDE, 0x80), (0xB4, 0x53, 0x09),
    (0xFB, 0xBF, 0x24), (0x43, 0x38, 0xCA), (0x38, 0xBD, 0xF8), (0xC0, 0x84, 0xFC),
]
for idx, exp in enumerate(expected_rgb):
    got = px(px1, 192 + 32 + idx * 36 + 8, 144 + 320)
    assert got == exp, f"Palette index {idx} mismatch: expected {exp}, got {got}"

# Verify Cursor ON in Golden 1 vs Cursor OFF in Golden 2 at cursor cell (col=50 => x=400, row=27 => y=216)
assert px(px1, 192 + 400, 144 + 216) == (0x38, 0xBD, 0xF8), "Cursor ON block missing in Golden 1"
assert px(px2, 192 + 400, 144 + 216) == (0x0E, 0x14, 0x1F), "Cursor OFF cell did not clear in Golden 2"

# Verify every 4x4 Trusted Bar boot-grid cell is a valid Hunt palette swatch before normalizing
# the build-digest-dependent 16x16 box (x=4..20, y=3..19 logical) for cross-distro Golden hashes.
palette_set = set(expected_rgb)
for gr in range(4):
    for gc in range(4):
        cell_rgb = px(px1, 192 + 4 + gc * 4 + 1, 144 + 3 + gr * 4 + 1)
        assert cell_rgb in palette_set, f"Boot grid cell ({gr},{gc}) invalid color {cell_rgb}"

def canonical_golden_bytes(raw: bytes) -> bytes:
    hdr_bytes, sep, pix = raw.partition(b"\n255\n")
    buf = bytearray(pix)
    for gy in range(144 + 3, 144 + 19):
        for gx in range(192 + 4, 192 + 20):
            off = (gy * 1024 + gx) * 3
            buf[off : off + 3] = b"\x00\x00\x00"
    return hdr_bytes + sep + bytes(buf)

# Exact Golden-image SHA-256 hash comparison (machine-independent across nasm/lld/CI distros)
h1 = hashlib.sha256(canonical_golden_bytes(d1)).hexdigest()
h2 = hashlib.sha256(canonical_golden_bytes(d2)).hexdigest()
print(f"[GOLDEN-1] sha256={h1} (expected={exp_h1})")
print(f"[GOLDEN-2] sha256={h2} (expected={exp_h2})")
assert h1 == exp_h1, f"Golden Frame 1 hash mismatch!\n  got:      {h1}\n  expected: {exp_h1}"
assert h2 == exp_h2, f"Golden Frame 2 hash mismatch!\n  got:      {h2}\n  expected: {exp_h2}"
assert h1 != h2
print("==> [SCREENDUMP PASSED] Exact Golden-image QEMU screendump hashes verified (scroll + cursor blink)!")
PY

# 2. Verify Compositor write to Kernel Trusted Bar (`0x00A0_0000`, U=0) faults (#PF vec=14)
echo "==> Verifying Trusted Bar hardware page-fault (#PF vec=14)..."
set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file=target/disk.img \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${TMP_DIR}/fault.log" 2>&1
RC_FAULT=$?
set -e
if [[ "${RC_FAULT}" -ne 33 ]]; then
    echo "FAIL: Fault test run exited with ${RC_FAULT} (expected 33)"
    exit 1
fi
grep -qF "[FAULT-ISOLATION] Ring 3 fault vec=14 trapped & unwound safely" "${TMP_DIR}/fault.log"
grep -qF "[TRUSTED-BAR] Kernel owns rows 0..24 (640x480x16, U=0); Ring 3 write faulted (#PF vec=14) & rejected cleanly" "${TMP_DIR}/fault.log"
echo "[OK] Hardware page-table Trusted Bar write fault (#PF vec=14) verified."

# 3. Verify graceful Text Console Fallback when display initialization fails (-vga none)
echo "==> Verifying Display Init Failure Text Console Fallback (-vga none)..."
set +e
qemu-system-x86_64 \
    -vga none \
    -drive format=raw,file=target/disk.img \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${TMP_DIR}/nofb.log" 2>&1
RC_NOFB=$?
set -e
if [[ "${RC_NOFB}" -ne 33 ]]; then
    echo "FAIL: -vga none fallback run exited with ${RC_NOFB} (expected 33)"
    tail -n 30 "${TMP_DIR}/nofb.log"
    exit 1
fi
grep -qF "[CONSOLE-FALLBACK] Kernel VGA 80x25 + Serial text console active | Persona=Anon-Tor | SAS=ACTIVE | cmd=fb-init-failed-fallback" "${TMP_DIR}/nofb.log"
echo "[OK] Display init failure cleanly fell back to Text Console (-vga none)."

echo "==> [DISPLAY LAYER PASSED] 8x8 const font (ASCII+box), 16-color text cells, cursor blink, scroll, golden screendumps & #PF fault PASSED!"
