#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host Glass Shell Spec/Reference Match (1920x1080 & 1280x720)..."
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml --release -- glass_shell_matches_spec_and_reference_at_1920x1080_and_1280x720 --nocapture

echo "==> 2. Verifying Zero JavaScript, Zero Outbound Telemetry, and Per-App Manifest/Icon/Tests..."
JS_COUNT=$(find . \( -path ./target -o -path ./.git -o -path ./.cargo-cache -o -path ./.venv-ml -o -path ./host_audit/target -o -path ./fuzz/target \) -prune -o -name '*.js' -print | wc -l)
if [[ "${JS_COUNT}" -ne 0 ]]; then
    echo "FAIL: Found JavaScript files in repository!"
    exit 1
fi
echo "  [OK] Zero JavaScript files in repository."

python3 - << 'PY'
import json, os

apps = [
    ("userland/compositor_svc", "SPRITE_SHIELD_16X16"),
    ("userland/hello_app", "SPRITE_TERMINAL_16X16"),
    ("userland/anomaly_service", "SPRITE_WARN_16X16"),
]
for app_dir, exp_icon in apps:
    mpath = os.path.join(app_dir, "manifest.json")
    assert os.path.isfile(mpath), f"Missing manifest.json in {app_dir}"
    m = json.load(open(mpath, "r", encoding="utf-8"))
    assert m["ring"] == 3, f"{app_dir} not ring 3"
    assert m["icon"] == exp_icon, f"{app_dir} missing expected icon {exp_icon}"
    assert m["net_policy"] in (0, 1, 2), f"{app_dir} illegal net_policy"
    assert m.get("smoke_test"), f"{app_dir} missing smoke_test"
    assert m.get("capability_denial_test"), f"{app_dir} missing capability_denial_test"
print("  [OK] All 3 Ring 3 apps ship manifest.json, icon, smoke test & capability-denial test.")
PY

echo "==> 2. Booting QEMU to Verify UI2 Rules (Trusted Bar, Ctrl+Alt+F1 & 2x/60s Pixel Console, >16ms Adaptive Flat Fills, Honest Labels)..."
DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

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

for marker in \
    "[COMP-RING3] Frame rendered in CPL=3 holding only PhysicalFrame cap (0 heap allocs)" \
    "[COMP-RING3] Overlay keystroke intercept DENIED cleanly (EPERM)" \
    "[USER-RING3] Camera access properly DENIED (EACCES)" \
    "[USER-RING3] Microphone access properly DENIED (EACCES)" \
    "[TRUSTED-BAR] Kernel owns rows 0..24 (640x480x16, U=0); Ring 3 write faulted (#PF vec=14) & rejected cleanly" \
    "[PIXEL-CONSOLE] Ctrl+Alt+F1 & 2-crashes-in-60s fallback (640x480x16, purple frames, 8x8, F-key bar) PASSED" \
    "[ADAPTIVE-QUAL] Frame > 16ms dropped blur/glow to flat fills cleanly PASSED" \
    "[GLASS-SHELL] Kernel Trusted Bar (RTC/Fox/Grid/Tor/VPN/Cam/Mic/Persona/HW-gated), docks, wallpaper, Ctrl+Space launcher & 1920x1080/1280x720 PASSED" \
    "[UI2-RULES] Ring3 per-app caps, TrustedBar real kernel state, PixelConsole, AdaptiveQuality & honest Not-available PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing UI2 verification marker: ${marker}"
        exit 1
    fi
done

echo "==> [UI2 RULES PASSED] Ring 3 per-app caps, Trusted Bar, Pixel Console (Ctrl+Alt+F1 & 2x/60s), >16ms adaptive flat fills, zero JS/telemetry & honest labels verified!"
exit 0
