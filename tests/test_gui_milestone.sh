#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running Desktop GUI, Tiling WM, Shell/Tools, Personas, libc-lite Ring 3 & Signed .happ Milestone Test..."
set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e

cat "${LOG_FILE}"

if [[ "${CODE}" -ne 33 ]]; then
    echo "FAIL: QEMU exited with code ${CODE} (expected 33)."
    exit 1
fi
echo "[OK] QEMU isa-debug-exit returned code 33."

for marker in \
    "[PERSONA] Verified Anon-Tor <-> Work-WG <-> Research switch" \
    "[HAPP-LOADER] Unsigned app bundle REJECTED cleanly (UnsignedApp)" \
    "[HAPP-LOADER] Signed over-privileged app REJECTED cleanly (OverPrivilegedManifest)" \
    "[HAPP-LOADER] Ed25519 signature & capability manifest verified for 'hello_limited_app'" \
    "[USER-RING3] hello_app started via libc-lite _start (CPL=3)" \
    "[USER-RING3] libc-lite malloc(64) verified" \
    "[USER-RING3] Camera access properly DENIED (EACCES)" \
    "[USER-RING3] Microphone access properly DENIED (EACCES)" \
    "[LIBC-LITE] Ring 3 hello_app ran in CPL=3 via syscall/sysretq & exited 0 PASSED" \
    "[SHELL] Tab completion ('dis' -> 'disasm') PASSED" \
    "[SHELL] History, Pipes, Job Control, ANSI Colors & Scripting PASSED" \
    "[TOOLS] hex, disasm, kmem & why (origin/caps/connections) PASSED" \
    "[FB] Bochs VBE linear framebuffer initialized (1024x768x32)" \
    "[WM] Master-Stack Tiling WM verified" \
    "[TRUSTED-INPUT] Untrusted background toggle REJECTED cleanly" \
    "[TRUSTED-INPUT] Hardware SAS (Ctrl+Alt+Home) verified -> Kernel Trusted Path ACTIVE" \
    "[GUI-MODE] Ring 3 compositor active (PhysicalFrame cap only, 0 heap alloc)" \
    "[TRUSTED-BAR] Kernel owns rows 0..24 (640x480x16, U=0); Ring 3 write faulted (#PF vec=14) & rejected cleanly" \
    "[DISPLAY] Logical 640x480x16 double-buffer, damage rects & 30 fps cap verified" \
    "[WATCHDOG] Ring 3 compositor crashed -> triggering automatic restart" \
    "[WATCHDOG] Compositor restarted cleanly & rendered healthy frame in CPL=3" \
    "[BOOT-GUI] First Ring 3 HuntUI desktop frame & Trusted Bar presented" \
    "[WM-GRID] 80x60 Tiling WM (single/double frames, persona color, kbd/mouse focus) PASSED" \
    "[SUPERVISOR-100X] Killed compositor 100/100 times (#UD/#PF/SIGKILL); recovered & restored 80x60 layout every time; kernel & Trusted Bar unaffected PASSED" \
    "[FLOAT-SHM-WM] Z-order SHM compositing, floating min/max/close/focus/drag/resize, foreign-surface & Trusted Bar #PF isolation PASSED" \
    "[MANUAL-F1-SPRITES] 5-page HuntDoc manual (F1) + 8x 16x16 4-bit original sprites PASSED" \
    "[PERSONA-1000X] Verified 1000/1000 HuntUI persona switches" \
    "[INPUT-LATENCY] Kernel PS/2->Ring3->Present cycle telemetry bounded" \
    "[BOOT-SCREEN] Stage 1/7 Crypto & Kernel SHA-256 Digest -> [ OK ]" \
    "[BOOT-SCREEN] Stage 5/7 HuntUI Ring 3 Desktop & Shell -> [ OK ]" \
    "[BOOT-SCREEN] Stage 7/7 Network Tor / WireGuard & Hardening -> [ OK ]" \
    "[HUNTDOC-UI] Terminal, QuickSettings(CNode-cap), PersonaSwitcher, why/kmem/hex/disasm/jobs & clickable CapCard/PID PASSED" \
    "[TRUSTED-INPUT-DIRECT] 16x16 cursor, hit-testing, scroll wheel, key repeat, shortcuts & malicious-unfocused/overlay keystroke block PASSED" \
    "[TRUSTED-BAR-FULL] 4x4 boot grid, persona, Tor/VPN/cam/mic lights, kill-switch & focused CAPS count PASSED" \
    "[CAP-CARD-PROC] Clickable per-process Capability Card (caps, rights, conn, origin, sig) PASSED" \
    "[HUNTSCRIPT-F5] F5 sandboxed HuntScript with declared manifest + mismatch refusal PASSED" \
    "[PARITY-VECTOR] " \
    "[COMP-RING3] Frame rendered in CPL=3 holding only PhysicalFrame cap (0 heap allocs)" \
    "[CONSOLE-FALLBACK] Kernel VGA 80x25 + Serial text console active" \
    "[GUI-MILESTONE] Booted to GUI Compositor & Tiling WM (1024x768x32) PASSED" \
    "[GUI-MILESTONE] Hunt Terminal (\`hsh\`) rendered with ANSI tools & scripts PASSED" \
    "[GUI-MILESTONE] Quick-Settings Tor/VPN toggled cleanly via Trusted Input Path PASSED" \
    "[GUI-MILESTONE] Signed Limited-Capability Ring 3 app executed & confined PASSED" \
    "[HUNTDOC] Spec, round-trip, scroll & CNode-confined [run: cmd] macros PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        echo "FAIL: Missing GUI/Userland milestone marker: ${marker}"
        exit 1
    fi
done

echo "==> [MILESTONE PASSED] Boot to GUI, Terminal, Tor/VPN Toggle, Personas, Signed App & libc-lite PASSED!"
exit 0
