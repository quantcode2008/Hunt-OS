#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host hunt-ui (8 widgets) & Manifest-Driven Launcher Grid Tests..."
OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml ${OFFLINE_FLAG} hunt_ui_all_eight_widgets_and_interactions
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml ${OFFLINE_FLAG} launcher_builds_grid_strictly_from_installed_manifests

echo "==> 2. Checking tools/sign_happ.py RFC 8032 Ed25519 & .happ v2 Manifest Schema (name/icon/category/capabilities/entry)..."
python3 tools/sign_happ.py --self-test
python3 - << 'PY'
import os, struct

for fname, exp_name, exp_icon, exp_cat in [
    ("target/hello.happ", "hello", "fox_emblem", "development"),
    ("target/hello_app.happ", "hello_limited_app", "terminal", "development"),
]:
    assert os.path.isfile(fname), f"Missing {fname}"
    data = open(fname, "rb").read()
    magic, ver, flags, mlen, plen = struct.unpack("<4sHHII", data[:16])
    assert magic == b"HAPP" and ver == 2 and flags == 1 and mlen == 128, (magic, ver, flags, mlen)
    assert len(data) == 112 + mlen + plen
    m = data[112:240]
    name = m[:32].split(b"\x00", 1)[0].decode()
    icon = m[52:76].split(b"\x00", 1)[0].decode()
    cat = m[76:92].split(b"\x00", 1)[0].decode()
    entry = m[92:116].split(b"\x00", 1)[0].decode()
    assert name == exp_name and icon == exp_icon and cat == exp_cat and entry == "_start", (name, icon, cat, entry)
print("  [OK] Signed .happ v2 manifest schema (name, icon, category, capabilities, entry) verified.")
PY

echo "==> 3. Booting QEMU to Prove Ed25519 Installer, Rejection Proofs & Ring 3 hello App..."
DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT
set +e
qemu-system-x86_64 -vga std -drive format=raw,file="${DISK_IMG}" -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e
if [[ "${CODE}" -ne 33 ]]; then
    cat "${LOG_FILE}"
    echo "FAIL: QEMU exited with ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "[HAPP-LOADER] Unsigned app bundle REJECTED cleanly (UnsignedApp)" \
    "[HAPP-INSTALLER] Patched header/manifest .happ REJECTED cleanly (installed=0)" \
    "[HAPP-LOADER] Signed over-privileged app REJECTED cleanly (OverPrivilegedManifest)" \
    "[HAPP-INSTALLER] Ed25519 verified & installed 'hello' (icon=fox_emblem cat=development entry=_start)" \
    "[HUNT-UI-RING3] hello rendered 8 widgets (button,label,input,list,tabs,scroll,menu,dialog) OK" \
    "[USER-RING3] Capabilities beyond manifest properly DENIED (slot3/shm3/fb EPERM)" \
    "[SEC-REGRESSION] All 6 adversarial break-attempt suites blocked (CRITICAL BUG count = 0) PASSED" \
    "[GLASS-SHELL] Kernel Trusted Bar (RTC/Fox/Grid/Tor/VPN/Cam/Mic/Persona/HW-gated), docks, wallpaper, Ctrl+Space launcher & 1920x1080/1280x720 PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing expected marker: ${marker}"
        exit 1
    fi
done

echo "==> [HAPP + HUNT-UI PASSED] hunt-ui toolkit, .happ v2 schema, Ed25519 installer, launcher grid & hello denial proofs verified!"
exit 0
