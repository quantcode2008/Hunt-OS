#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host Pixel Console Per-Pane Golden Tests, Scaling & Fixed Skin Assertions..."
OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml ${OFFLINE_FLAG} pixel_console_per_pane_golden_screenshots_and_fixed_skin

echo "==> 2. Building Interactive Direct-Framebuffer GUI Disk Image (--features gui-hold)..."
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
dd if=/dev/zero of=target/kernel_gui_padded.bin bs=512 count=2048 2>/dev/null
dd if=target/hunt_kernel_gui.elf of=target/kernel_gui_padded.bin conv=notrunc 2>/dev/null
cat target/stage1.bin target/stage2.bin target/kernel_gui_padded.bin > target/disk_gui.img

TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "==> 3. Booting QEMU, Switching Ctrl+Alt+F1 to No-Compositor Direct-FB Pixel Console & Capturing Per-Pane Golden Screendumps..."
GOLDEN_FILE="${REPO_ROOT}/tests/golden/pixel_console_hashes.txt"
python3 - "${TMP_DIR}" "${GOLDEN_FILE}" "${UPDATE_GOLDEN:-0}" << 'PY'
import hashlib, os, re, socket, subprocess, sys, time
from PIL import Image

tmp, golden_path, update_mode = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
sock_path = os.path.join(tmp, "qmon.sock")
ser_path = os.path.join(tmp, "serial.log")
ppm_glass = os.path.join(tmp, "glass.ppm")
ppm_pix1 = os.path.join(tmp, "pixel1.ppm")
ppm_pix2 = os.path.join(tmp, "pixel2.ppm")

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

def wait_frames(min_frames, timeout=8.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        txt = open(ser_path, errors="ignore").read() if os.path.isfile(ser_path) else ""
        frames = re.findall(r"\[INPUT-FRAME\] frame=(\d+) crashes=(\d+)", txt)
        if len(frames) >= min_frames:
            return [(int(f), int(c)) for f, c in frames]
        time.sleep(0.02)
    raise RuntimeError(f"Timed out waiting for >= {min_frames} [INPUT-FRAME] events")

try:
    t0 = time.monotonic()
    while time.monotonic() - t0 < 20.0:
        if os.path.isfile(ser_path) and "[GUI] Interactive Ring 3" in open(ser_path, errors="ignore").read():
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("Timed out booting interactive HuntUI")

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.recv(1024)

    # 1. Verify Glass Desktop's Terminal card has locked Pixel Console skin (purple double-line, Obsidian bg, no red card)
    s.sendall(f"screendump {ppm_glass}\n".encode())
    time.sleep(0.25)
    im_glass = Image.open(ppm_glass)
    assert im_glass.size == (1920, 1080), f"Unexpected Glass size: {im_glass.size}"
    # Right Terminal border pixel (rt.x=1569..1903, rt.y=90 in 1920x1080): must be purple (#C084FC), never red glass (#C5191B)
    rt_edge = im_glass.getpixel((1620, 90))
    assert rt_edge == (0xC0, 0x84, 0xFC), f"Expected locked Pixel Console purple border on Terminal tile, got {rt_edge}"

    # 2. Press Ctrl+Alt+F1 -> enter Direct-FB 640x480 Pixel Console (2x integer scaled at pad_x=320, pad_y=60) with NO compositor!
    s.sendall(b"sendkey ctrl-alt-f1\n")
    frames1 = wait_frames(1)
    baseline_crashes = frames1[-1][1]
    time.sleep(0.15)
    s.sendall(f"screendump {ppm_pix1}\n".encode())
    time.sleep(0.25)
    im_p1 = Image.open(ppm_pix1)
    assert im_p1.size == (1920, 1080)

    # Check Obsidian letterbox margins around integer-scaled 1280x960 viewport
    assert im_p1.getpixel((10, 10)) == (0x07, 0x0A, 0x10), f"Expected Obsidian integer-scale margin, got {im_p1.getpixel((10, 10))}"

    # 6 exact Pixel Console panes in 640x480 logical coords mapped by (pad_x=320, pad_y=60, scale=2)
    panes = [
        ("top_status",      0,   0, 640,  24),
        ("terminal",        0,  24, 376, 432),
        ("quick_settings", 376, 24, 264, 144),
        ("apps",           376, 168, 264, 160),
        ("capability_card",376, 328, 264, 128),
        ("fkey_bar",         0, 456, 640,  24),
    ]

    def pane_sha256(im, name, lx, ly, lw, lh):
        px0, py0 = 320 + lx * 2, 60 + ly * 2
        crop = im.crop((px0, py0, px0 + lw * 2, py0 + lh * 2)).copy()
        if name == "top_status":
            # Normalize ONLY the dynamic 16x16 boot-digest color grid at logical (68..84, 3..19)
            g0x, g0y = 68 * 2, 3 * 2
            for yy in range(g0y, g0y + 32):
                for xx in range(g0x, g0x + 32):
                    crop.putpixel((xx, yy), (0, 0, 0))
        return hashlib.sha256(crop.tobytes()).hexdigest()

    got_hashes = {}
    for name, lx, ly, lw, lh in panes:
        got_hashes[name] = pane_sha256(im_p1, name, lx, ly, lw, lh)
        print(f"[PIXEL-PANE-GOLDEN] {name:16s} sha256={got_hashes[name]}")

    # Also save visual preview in scratch when requested
    if os.environ.get("SAVE_PIXEL_PREVIEW"):
        im_p1.save(os.environ["SAVE_PIXEL_PREVIEW"])

    if update_mode or not os.path.isfile(golden_path):
        os.makedirs(os.path.dirname(golden_path), exist_ok=True)
        with open(golden_path, "w", encoding="utf-8") as gf:
            for name, _, _, _, _ in panes:
                gf.write(f"{name}={got_hashes[name]}\n")
        print(f"[GOLDEN-UPDATED] Wrote {golden_path}")
    else:
        expected = dict(line.strip().split("=", 1) for line in open(golden_path, encoding="utf-8") if "=" in line)
        for name, _, _, _, _ in panes:
            assert got_hashes[name] == expected[name], f"Pane {name} golden mismatch: got={got_hashes[name]} expected={expected[name]}"
        print("[GOLDEN-PANES] All 6 Pixel Console panes matched checked-in golden SHA-256 hashes!")

    # 3. Verify real interactive shell command + F3 Persona inside NO-compositor Pixel Console (0 crashes added)
    for k in ["k", "m", "e", "m", "spc", "f3"]:
        s.sendall(f"sendkey {k}\n".encode())
        time.sleep(0.05)
    frames2 = wait_frames(7)
    assert frames2[-1][1] == baseline_crashes, "Compositor should NOT run/crash in direct-FB Pixel Console!"
    time.sleep(0.15)
    s.sendall(f"screendump {ppm_pix2}\n".encode())
    time.sleep(0.25)
    im_p2 = Image.open(ppm_pix2)
    assert pane_sha256(im_p2, "terminal", 0, 24, 376, 432) != got_hashes["terminal"], "Terminal pane did not update on shell typing!"
    assert pane_sha256(im_p2, "quick_settings", 376, 24, 264, 144) != got_hashes["quick_settings"], "Quick Settings pane did not update on F3 persona!"
    assert pane_sha256(im_p2, "top_status", 0, 0, 640, 24) != got_hashes["top_status"], "Top Status line did not update on F3 persona!"
    assert pane_sha256(im_p2, "fkey_bar", 0, 456, 640, 24) == got_hashes["fkey_bar"], "F-key bar changed unexpectedly!"

    # Save post-interaction screenshot if requested
    s.sendall(b"quit\n")
    s.close()
    proc.wait(timeout=5)
finally:
    if proc.poll() is None:
        proc.kill()
PY

echo "==> [PIXEL CONSOLE PASSED] Fixed Terminal skin, direct-FB Ctrl+Alt+F1, integer scaling, 4 panes & per-pane golden tests verified!"
exit 0
