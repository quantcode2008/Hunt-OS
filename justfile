# Hunt OS Justfile
# Supports custom x86_64 target, BIOS MBR, and UEFI

default: build

# Build kernel image, MBR boot sector, and disk image
build:
	make build

# Run custom BIOS kernel in headless QEMU
run:
	make run

# Boot interactively into fullscreen Glass Desktop (1920x1080x32)
run-gui:
	make run-gui

# Boot QEMU with external swtpm TPM 2.0 emulator socket (/tmp/hunt_swtpm/swtpm-sock)
run-tpm:
	make run-tpm

# Run QEMU in debug mode (GDB server listening on :1234, paused waiting for debugger)
debug:
	make debug

# Run Step 0 automated test (verifies 512-byte boot sector, VGA and COM1 serial "Hunt OS")
test:
	make test-step0

# Run Step 1 automated test (verifies GDT, TSS, IST, IDT, #BP exception, Local APIC timer ticks)
test-step1:
	make test-step1

# Run Capability Isolation Adversary test (verifies 6 attack vectors thwarted)
test-capability:
	make test-capability

# Run Driver Subsystem & Security Milestone test (verifies keyboard/mouse work and unknown USB blocked)
test-drivers:
	make test-drivers

# Run Audited Cryptography, RFC/Wycheproof Vectors, CSPRNG & Dudect test
test-crypto:
	make test-crypto

# Run Filesystem, FDE, Shamir & Duress Boot Milestone test (boots Real or Decoy by passphrase)
test-fs:
	make test-fs

# Run Networking, smoltcp, WireGuard, Tor Isolation & Kill Switch Milestone test
test-net:
	make test-net

# Run Outside Host Packet Capture & IP/DNS/WebRTC Leak Audit (e1000 + filter-dump PCAP)
test-leak:
	make test-leak

# Run Compositor GUI, Tiling WM, Shell/Tools, libc-lite Ring 3 & Signed .happ Milestone test
test-gui:
	make test-gui

# Verify classic in-kernel GUI remains selectable via --features ui-classic
test-gui-classic:
	make test-gui-classic

# Run 640x480x16 Display Layer verification (QEMU screendump pattern hash, #PF fault, text fallback)
test-display:
	make test-display

# Run Native-GOP 32-bit ARGB Glass Renderer (SSE2, AA rects, 1px borders, glow sprites, cached blur, 60fps & <8ms/<2ms benchmarks)
test-argb:
	make test-argb

# Run Bundled Fonts (SIL OFL Sans/Mono + TTF Cache), PNG Wallpaper, SVG Red/White Atlas (16/24/32/48), Fox Vector & Missing Placeholder Tests
test-assets:
	make test-assets

# Run HuntDoc spec, no_std parser/renderer round-trip, malformed corpus, capability & fuzz smoke tests
test-huntdoc:
	make test-huntdoc

# Run long cargo-fuzz HuntDoc campaign (default 3600s = 1 hour; override FUZZ_SECONDS=N)
fuzz-huntdoc:
	make fuzz-huntdoc

# Run >= 1h per target parser fuzzing campaign across fuzz_huntdoc & fuzz_fs_and_app_parsers
fuzz-parsers:
	make fuzz-parsers

# Verify 5-page F1 HuntDoc manual & 8x original 16x16 4-bit sprites
test-manual:
	make test-manual

# Verify 80x60 Tiling WM (single/double frames, persona colors, kbd/mouse focus) & 50x compositor kill recovery in QEMU
test-wm:
	make test-wm

# Run side-by-side QEMU parity proof comparing HuntDoc UI vs Classic UI (ui-classic)
test-parity:
	make test-parity

# Verify 16x16 cursor, hit-testing, scroll wheel, key repeat, shortcuts & malicious unfocused/overlay input rejection
test-input:
	make test-input

# Verify Trusted Bar 4x4 grid/lights/caps, per-process Capability Cards, Staged Boot Screen & F5 HuntScript sandbox
test-features:
	make test-features

# Run Security Hardening Suite (Hash Audit Log, Dead-Man Switch, TPM, Miri/ASan, Unsafe Budget & Deferred Gate)
test-hardening:
	make test-hardening

# Run F1 Adversarial Security Regression (attempts to break every capability, .happ loader, USB firewall, DMA, kill switch & duress boot)
test-sec-regression:
	make test-sec-regression

# Run F2 Deferred Features Gate (Wi-Fi firmware, cover traffic, ML anomaly flag-only, TTD, acoustic/QR) strictly after v1.0 tests pass
test-deferred:
	make test-deferred

# Run UI2 Rules Gate (Ring 3 per-app caps/manifests/icons, Pixel Console Ctrl+Alt+F1 & 2x/60s, >16ms adaptive flat fills, honest labels)
test-ui2:
	make test-ui2

# Run host unit & fixed-bug regression tests + in-kernel no_std unit & stress suite
test-unit:
	make test-unit

# Run performance gates (boot < 1.0s to shell, kernel < 1MB, base ISO < 50MB without Tor)
test-perf:
	make test-perf

# Run 24-hour soak test (override SOAK_SECONDS=N for quick runs)
soak-24h:
	make soak-24h

# Run 100x QEMU Power-Cut LFS crash-consistency test
test-powercut:
	make test-powercut

# Run tamper-evident visualizer test (verifies identical boots and avalanche effect on 1-byte flip)
test-tamper:
	make test-tamper

# Run hardware/hypervisor emulation matrix (Intel, AMD, KVM host, Q35, VMware SVGA, ISO, serial-less)
test-hw-matrix:
	make test-hw-matrix

# Verify 100% bit-identical reproducible builds across 2 clean builds
test-repro:
	make test-repro

# Build and Ed25519-sign release ISO, USB raw image & SHA256SUMS
sign-release:
	make sign-release

# Verify signed ISO, USB raw image & SHA256SUMS + tamper rejection
test-release:
	make test-release

# Run pre-publication documentation, key-hygiene & release verification audit
pre-publish-check:
	make pre-publish-check

# Verify hunt-ui toolkit (8 widgets), .happ v2 manifest schema, Ed25519 installer, launcher grid & hello denial proofs
test-happ:
	make test-happ

# Verify Pixel Console (640x480x16, 4 panes, F-key bar, fixed Terminal skin, Ctrl+Alt+F1 direct FB, golden pane screenshots)
test-pixel-console:
	make test-pixel-console

# Run all automated test suites (Step 0, Step 1 custom stages, UEFI, Limine, Multiboot, Tamper)
test-all:
	make test-all

# Build UEFI ESP image
uefi:
	make uefi

# Run UEFI image in QEMU with OVMF
run-uefi:
	make run-uefi

# Clean build artifacts
clean:
	make clean
