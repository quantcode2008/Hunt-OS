export RUSTUP_TOOLCHAIN := nightly-2024-11-01
export CARGO_CFG_CURVE25519_DALEK_BACKEND := serial
export LC_ALL := C
export TZ := UTC
export SOURCE_DATE_EPOCH ?= 1733270400
CARGO ?= cargo
CARGO_HOME ?= $(CURDIR)/.cargo-cache
OFFLINE_FLAG := $(if $(wildcard $(CARGO_HOME)/registry),--offline,)
REMAP_FLAGS := --remap-path-prefix=$(CURDIR)=/hunt-os --remap-path-prefix=$(CARGO_HOME)=/cargo-home
NASM ?= nasm
LD ?= ld
OBJCOPY ?= objcopy
QEMU ?= qemu-system-x86_64

TARGET_JSON := $(CURDIR)/x86_64-hunt.json
TARGET_DIR := target
KERNEL_ELF := $(TARGET_DIR)/hunt_os.bin
KERNEL_ELF32 := $(TARGET_DIR)/hunt_os32.bin
BOOT_OBJ := $(TARGET_DIR)/boot.o
RUST_LIB := $(TARGET_DIR)/x86_64-unknown-none/debug/libhunt_kernel.a

STAGE1_BIN := $(TARGET_DIR)/stage1.bin
STAGE2_BIN := $(TARGET_DIR)/stage2.bin
INTERRUPTS_OBJ := $(TARGET_DIR)/interrupts.o
KERNEL_ELF64 := $(TARGET_DIR)/x86_64-hunt/release/hunt_kernel_elf
KERNEL_PADDED := $(TARGET_DIR)/kernel_padded.bin
DISK_IMG := $(TARGET_DIR)/disk.img
MBR_BIN := $(TARGET_DIR)/mbr512.bin

UEFI_BIN := $(TARGET_DIR)/x86_64-unknown-uefi/debug/hunt_uefi.efi
UEFI_ESP := $(TARGET_DIR)/uefi_esp.img

.PHONY: all build run run-gui run-gui-classic run-tpm debug iso sign-release pre-publish-check test test-step0 test-step1 test-capability test-drivers test-crypto test-fs test-net test-leak test-gui test-gui-classic test-display test-argb test-assets test-huntdoc fuzz-huntdoc fuzz-parsers test-manual test-wm test-parity test-input test-features test-hardening test-sec-regression test-deferred test-ui2 test-happ test-pixel-console test-unit test-stress test-perf soak-24h test-powercut test-hw-matrix test-repro test-release test-custom test-uefi test-limine test-legacy test-tamper test-all clean disk uefi

all: build disk uefi

$(TARGET_DIR):
	mkdir -p $(TARGET_DIR)

$(BOOT_OBJ): boot/boot.asm | $(TARGET_DIR)
	$(NASM) -f elf64 -o $(BOOT_OBJ) boot/boot.asm

$(INTERRUPTS_OBJ): boot/interrupts.asm | $(TARGET_DIR)
	$(NASM) -f elf64 -o $(INTERRUPTS_OBJ) boot/interrupts.asm

$(RUST_LIB): Cargo.toml rust-toolchain.toml kernel/src/lib.rs
	CARGO_CFG_CURVE25519_DALEK_BACKEND=serial CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="$(REMAP_FLAGS) --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" $(CARGO) build --target x86_64-unknown-none --lib $(OFFLINE_FLAG)

$(KERNEL_ELF): $(BOOT_OBJ) $(RUST_LIB) boot/linker_multiboot.ld
	$(LD) -n -T boot/linker_multiboot.ld -o $(KERNEL_ELF) $(BOOT_OBJ) $(RUST_LIB)

$(KERNEL_ELF32): $(KERNEL_ELF)
	$(OBJCOPY) -O elf32-i386 $(KERNEL_ELF) $(KERNEL_ELF32)

$(STAGE1_BIN): boot/stage1.asm | $(TARGET_DIR)
	$(NASM) -f bin -o $(STAGE1_BIN) boot/stage1.asm

$(STAGE2_BIN): boot/stage2.asm | $(TARGET_DIR)
	$(NASM) -f bin -o $(STAGE2_BIN) boot/stage2.asm

USER_HAPP := $(TARGET_DIR)/hello_app.happ

$(USER_HAPP): userland/libc_lite/src/lib.rs userland/hunt_ui/src/lib.rs userland/hello_app/src/main.rs userland/anomaly_service/src/main.rs userland/anomaly_service/src/weights.rs userland/compositor_svc/src/main.rs userland/compositor_svc/src/assets.rs kernel/src/gui/font.rs kernel/src/gui/sprites.rs kernel/src/gui/text_cell.rs kernel/src/gui/wm.rs kernel/src/gui/huntdoc.rs userland/user.ld tools/sign_happ.py | $(TARGET_DIR)
	CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="$(REMAP_FLAGS) -C target-feature=-sse,-sse2 -C relocation-model=static -C link-arg=-no-pie -C link-arg=-T$(CURDIR)/userland/user.ld" $(CARGO) build --manifest-path userland/hello_app/Cargo.toml --target x86_64-unknown-none --release $(OFFLINE_FLAG)
	$(OBJCOPY) --strip-all userland/hello_app/target/x86_64-unknown-none/release/hello_app $(TARGET_DIR)/hello_app.elf
	CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="$(REMAP_FLAGS) -C target-feature=-sse,-sse2 -C relocation-model=static -C link-arg=-no-pie -C link-arg=-T$(CURDIR)/userland/user.ld" $(CARGO) build --manifest-path userland/anomaly_service/Cargo.toml --target x86_64-unknown-none --release $(OFFLINE_FLAG)
	$(OBJCOPY) --strip-all userland/anomaly_service/target/x86_64-unknown-none/release/anomaly_service $(TARGET_DIR)/anomaly_service.elf
	CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="$(REMAP_FLAGS) -C target-feature=-sse,-sse2 -C relocation-model=static -C link-arg=-no-pie -C link-arg=-T$(CURDIR)/userland/user.ld" $(CARGO) build --manifest-path userland/compositor_svc/Cargo.toml --target x86_64-unknown-none --release $(OFFLINE_FLAG)
	$(OBJCOPY) --strip-all userland/compositor_svc/target/x86_64-unknown-none/release/compositor_svc $(TARGET_DIR)/compositor_svc.elf
	python3 tools/sign_happ.py --elf $(TARGET_DIR)/hello_app.elf --anomaly-elf $(TARGET_DIR)/anomaly_service.elf --compositor-elf $(TARGET_DIR)/compositor_svc.elf --out-dir $(TARGET_DIR)

$(KERNEL_ELF64): Cargo.toml rust-toolchain.toml $(USER_HAPP) userland/desktop_apps.json kernel/src/main.rs kernel/src/sec_regression.rs kernel/src/no_std_tests.rs kernel/src/stress.rs kernel/src/audit_log.rs kernel/src/deadman.rs kernel/src/ttd.rs kernel/src/gdt.rs kernel/src/idt.rs kernel/src/apic.rs kernel/src/interrupts.rs kernel/src/capability.rs kernel/src/syscall.rs kernel/src/app_loader.rs kernel/src/persona.rs kernel/src/tools.rs kernel/src/shell/mod.rs kernel/src/gui/mod.rs kernel/src/gui/glass_shell.rs kernel/src/gui/argb.rs kernel/src/gui/assets.rs kernel/src/gui/assets_manifest.rs kernel/src/gui/png_dec.rs kernel/src/gui/ttf_font.rs kernel/src/gui/display.rs kernel/src/gui/boot_screen.rs kernel/src/gui/compositor.rs kernel/src/gui/wm.rs kernel/src/gui/font.rs kernel/src/gui/sprites.rs kernel/src/gui/text_cell.rs kernel/src/gui/huntdoc.rs kernel/src/gui/huntdoc_views.rs kernel/src/gui/huntscript.rs kernel/src/gui/pixel_console.rs kernel/src/gui/trusted_input.rs kernel/src/drivers/framebuffer.rs kernel/src/drivers/ps2.rs kernel/src/crypto/mod.rs kernel/src/crypto/tpm.rs kernel/src/crypto/fde.rs kernel/src/crypto/shamir.rs kernel/src/crypto/duress.rs kernel/src/crypto/csprng.rs kernel/src/crypto/locked_keys.rs kernel/src/crypto/hw_mem_enc.rs kernel/src/crypto/dudect.rs kernel/src/crypto/vectors.rs kernel/src/drivers/mod.rs kernel/src/drivers/pci.rs kernel/src/drivers/iommu.rs kernel/src/drivers/usb/firewall.rs kernel/src/drivers/net/e1000.rs kernel/src/drivers/net/iwlwifi.rs kernel/src/drivers/storage/ata_pio.rs kernel/src/fs/mod.rs kernel/src/fs/vfs.rs kernel/src/fs/ext2.rs kernel/src/fs/lfs.rs kernel/src/fs/ephemeral.rs kernel/src/fs/scrub.rs kernel/src/fs/canary.rs kernel/src/net/mod.rs kernel/src/net/smol_stack.rs kernel/src/net/wireguard.rs kernel/src/net/wire_leak_probe.rs kernel/src/net/killswitch.rs kernel/src/net/identity.rs kernel/src/net/arti_tor.rs kernel/src/net/telemetry.rs kernel/src/net/acoustic_qr.rs boot/linker.ld $(TARGET_JSON) $(INTERRUPTS_OBJ)
	rm -f $(KERNEL_ELF64) target/x86_64-hunt/release/deps/hunt_kernel_elf*
	CARGO_CFG_CURVE25519_DALEK_BACKEND=serial CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="$(REMAP_FLAGS) -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=$(CURDIR)/$(INTERRUPTS_OBJ) --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" $(CARGO) build --target $(TARGET_JSON) -Zbuild-std=core,compiler_builtins -Zbuild-std-features=compiler-builtins-mem --bin hunt_kernel_elf --release
	$(OBJCOPY) --strip-all $(KERNEL_ELF64) $(TARGET_DIR)/hunt_kernel_stripped.elf

$(KERNEL_PADDED): $(KERNEL_ELF64)
	dd if=/dev/zero of=$(KERNEL_PADDED) bs=512 count=2048 2>/dev/null
	dd if=$(TARGET_DIR)/hunt_kernel_stripped.elf of=$(KERNEL_PADDED) conv=notrunc 2>/dev/null

$(DISK_IMG): $(STAGE1_BIN) $(STAGE2_BIN) $(KERNEL_PADDED)
	cat $(STAGE1_BIN) $(STAGE2_BIN) $(KERNEL_PADDED) > $(DISK_IMG)

disk: $(DISK_IMG)

iso: disk
	python3 tools/build_iso.py --disk $(DISK_IMG) --out $(TARGET_DIR)/hunt_base_no_tor.iso

sign-release: iso
	python3 tools/sign_release.py sign --disk $(DISK_IMG) --iso $(TARGET_DIR)/hunt_base_no_tor.iso --out-dir $(TARGET_DIR)/release

pre-publish-check:
	python3 tools/pre_publish_check.py

$(MBR_BIN): $(STAGE1_BIN)
	cp $(STAGE1_BIN) $(MBR_BIN)

$(UEFI_BIN): Cargo.toml rust-toolchain.toml kernel/src/uefi_main.rs
	CARGO_CFG_CURVE25519_DALEK_BACKEND=serial CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="$(REMAP_FLAGS) --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" $(CARGO) build --target x86_64-unknown-uefi --bin hunt_uefi

$(UEFI_ESP): $(UEFI_BIN)
	dd if=/dev/zero of=$(UEFI_ESP) bs=1M count=32 2>/dev/null
	/usr/sbin/mkfs.vfat $(UEFI_ESP) >/dev/null
	mmd -i $(UEFI_ESP) ::/EFI ::/EFI/BOOT 2>/dev/null || true
	mcopy -i $(UEFI_ESP) $(UEFI_BIN) ::/EFI/BOOT/BOOTX64.EFI

uefi: $(UEFI_ESP)

build: $(KERNEL_ELF32) $(DISK_IMG) $(MBR_BIN)

run: disk
	$(QEMU) -drive format=raw,file=$(DISK_IMG) -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04; rc=$$?; if [ $$rc -eq 33 ]; then exit 0; else exit $$rc; fi

run-tpm: disk
	$(QEMU) -chardev socket,id=chrtpm,path=/tmp/hunt_swtpm/swtpm-sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 -drive format=raw,file=$(DISK_IMG) -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04; rc=$$?; if [ $$rc -eq 33 ]; then exit 0; else exit $$rc; fi

run-gui: $(STAGE1_BIN) $(STAGE2_BIN) $(USER_HAPP) $(INTERRUPTS_OBJ)
	CARGO_CFG_CURVE25519_DALEK_BACKEND=serial CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="-C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=$(CURDIR)/$(INTERRUPTS_OBJ) --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" $(CARGO) build --target $(TARGET_JSON) -Zbuild-std=core,compiler_builtins -Zbuild-std-features=compiler-builtins-mem --bin hunt_kernel_elf --release --features gui-hold
	$(OBJCOPY) --strip-all $(KERNEL_ELF64) $(TARGET_DIR)/hunt_kernel_gui.elf
	dd if=/dev/zero of=$(TARGET_DIR)/kernel_gui_padded.bin bs=512 count=2048 2>/dev/null
	dd if=$(TARGET_DIR)/hunt_kernel_gui.elf of=$(TARGET_DIR)/kernel_gui_padded.bin conv=notrunc 2>/dev/null
	cat $(STAGE1_BIN) $(STAGE2_BIN) $(TARGET_DIR)/kernel_gui_padded.bin > $(TARGET_DIR)/disk_gui.img
	$(QEMU) -machine accel=kvm:tcg -vga std -display gtk,zoom-to-fit=on,show-cursor=off -full-screen -drive format=raw,file=$(TARGET_DIR)/disk_gui.img -serial stdio -device isa-debug-exit,iobase=0xf4,iosize=0x04; rc=$$?; if [ $$rc -eq 33 ]; then exit 0; else exit $$rc; fi

run-gui-classic: $(STAGE1_BIN) $(STAGE2_BIN) $(USER_HAPP) $(INTERRUPTS_OBJ)
	CARGO_CFG_CURVE25519_DALEK_BACKEND=serial CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="$(REMAP_FLAGS) -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=$(CURDIR)/$(INTERRUPTS_OBJ) --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" $(CARGO) build --target $(TARGET_JSON) -Zbuild-std=core,compiler_builtins -Zbuild-std-features=compiler-builtins-mem --bin hunt_kernel_elf --release --features gui-hold,ui-classic
	$(OBJCOPY) --strip-all $(KERNEL_ELF64) $(TARGET_DIR)/hunt_kernel_gui_classic.elf
	dd if=/dev/zero of=$(TARGET_DIR)/kernel_gui_classic.bin bs=512 count=2048 2>/dev/null
	dd if=$(TARGET_DIR)/hunt_kernel_gui_classic.elf of=$(TARGET_DIR)/kernel_gui_classic.bin conv=notrunc 2>/dev/null
	cat $(STAGE1_BIN) $(STAGE2_BIN) $(TARGET_DIR)/kernel_gui_classic.bin > $(TARGET_DIR)/disk_gui_classic.img
	$(QEMU) -vga std -drive format=raw,file=$(TARGET_DIR)/disk_gui_classic.img -serial stdio -device isa-debug-exit,iobase=0xf4,iosize=0x04; rc=$$?; if [ $$rc -eq 33 ]; then exit 0; else exit $$rc; fi

run-uefi: uefi
	$(QEMU) -bios /usr/share/ovmf/OVMF.fd -drive format=raw,file=$(UEFI_ESP) -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04; rc=$$?; if [ $$rc -eq 33 ]; then exit 0; else exit $$rc; fi

debug: disk
	$(QEMU) -drive format=raw,file=$(DISK_IMG) -serial stdio -s -S

test-step0: disk $(MBR_BIN)
	@chmod +x tests/test_step0.sh
	@./tests/test_step0.sh

test-step1: disk
	@chmod +x tests/test_step1_core.sh
	@./tests/test_step1_core.sh

test-capability: disk
	@chmod +x tests/test_capability.sh
	@./tests/test_capability.sh

test-drivers: disk
	@chmod +x tests/test_drivers.sh
	@./tests/test_drivers.sh

test-crypto: disk
	@chmod +x tests/test_crypto_audit.sh
	@./tests/test_crypto_audit.sh

test-fs: disk
	@chmod +x tests/test_fs_crypto.sh
	@./tests/test_fs_crypto.sh

test-net: disk
	@chmod +x tests/test_net.sh
	@./tests/test_net.sh

test-leak: disk
	@chmod +x tests/test_leak_audit.sh net/vps/external_leak_audit.py
	@./tests/test_leak_audit.sh

test-gui: disk
	@chmod +x tests/test_gui_milestone.sh
	@./tests/test_gui_milestone.sh

test-gui-classic: $(STAGE1_BIN) $(STAGE2_BIN) $(USER_HAPP) $(INTERRUPTS_OBJ)
	CARGO_CFG_CURVE25519_DALEK_BACKEND=serial CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="$(REMAP_FLAGS) -C relocation-model=static -C link-arg=-no-pie -C link-arg=-Tboot/linker.ld -C link-arg=$(CURDIR)/$(INTERRUPTS_OBJ) --cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" $(CARGO) build --target $(TARGET_JSON) -Zbuild-std=core,compiler_builtins -Zbuild-std-features=compiler-builtins-mem --bin hunt_kernel_elf --release --features ui-classic
	$(OBJCOPY) --strip-all $(KERNEL_ELF64) $(TARGET_DIR)/hunt_kernel_classic.elf
	dd if=/dev/zero of=$(TARGET_DIR)/kernel_classic_padded.bin bs=512 count=2048 2>/dev/null
	dd if=$(TARGET_DIR)/hunt_kernel_classic.elf of=$(TARGET_DIR)/kernel_classic_padded.bin conv=notrunc 2>/dev/null
	cat $(STAGE1_BIN) $(STAGE2_BIN) $(TARGET_DIR)/kernel_classic_padded.bin > $(TARGET_DIR)/disk_classic.img
	$(QEMU) -vga std -drive format=raw,file=$(TARGET_DIR)/disk_classic.img -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04 > $(TARGET_DIR)/gui_classic.log 2>&1; rc=$$?; if [ $$rc -ne 33 ]; then cat $(TARGET_DIR)/gui_classic.log; exit $$rc; fi
	grep -qF "[GUI-MODE] Classic in-kernel GUI active (feature ui-classic)" $(TARGET_DIR)/gui_classic.log
	@echo "==> [CLASSIC UI PASSED] Feature flag ui-classic verified cleanly!"

test-display: $(STAGE1_BIN) $(STAGE2_BIN) $(USER_HAPP) $(INTERRUPTS_OBJ) disk
	@chmod +x tests/test_display_screendump.sh
	@./tests/test_display_screendump.sh

test-argb: disk
	@chmod +x tests/test_argb_renderer.sh
	@./tests/test_argb_renderer.sh

test-assets: disk
	@chmod +x tests/test_assets.sh
	@./tests/test_assets.sh

test-huntdoc: disk
	@chmod +x tests/test_huntdoc.sh
	@FUZZ_SECONDS=$${FUZZ_SECONDS:-5} ./tests/test_huntdoc.sh

fuzz-huntdoc:
	cd fuzz && cargo +nightly-2024-11-01 fuzz run fuzz_huntdoc -- -max_total_time=$${FUZZ_SECONDS:-3600} -print_final_stats=1

fuzz-parsers:
	@chmod +x tests/fuzz_parsers.sh
	@FUZZ_SECONDS=$${FUZZ_SECONDS:-3600} ./tests/fuzz_parsers.sh

test-manual: disk
	@chmod +x tests/test_manual_and_sprites.sh
	@./tests/test_manual_and_sprites.sh

test-wm: disk
	@chmod +x tests/test_wm_supervisor.sh
	@./tests/test_wm_supervisor.sh

test-parity: $(STAGE1_BIN) $(STAGE2_BIN) $(USER_HAPP) $(INTERRUPTS_OBJ)
	@chmod +x tests/test_huntdoc_vs_classic.sh
	@./tests/test_huntdoc_vs_classic.sh

test-input: disk
	@chmod +x tests/test_input_security.sh
	@./tests/test_input_security.sh

test-features: disk
	@chmod +x tests/test_milestone_4features.sh
	@./tests/test_milestone_4features.sh

test-hardening: disk
	@chmod +x tests/test_hardening.sh
	@./tests/test_hardening.sh

test-sec-regression: disk
	@chmod +x tests/test_security_regression.sh
	@./tests/test_security_regression.sh

test-deferred: disk
	@chmod +x tests/test_deferred_features.sh
	@./tests/test_deferred_features.sh

test-ui2: disk
	@chmod +x tests/test_ui2_rules.sh
	@./tests/test_ui2_rules.sh

test-happ: disk
	@chmod +x tests/test_happ_toolkit.sh
	@./tests/test_happ_toolkit.sh

test-pixel-console: disk
	@chmod +x tests/test_pixel_console.sh
	@./tests/test_pixel_console.sh

test-unit: disk
	@chmod +x tests/test_unit_and_stress.sh
	@./tests/test_unit_and_stress.sh

test-stress: test-unit

test-perf: iso
	@chmod +x tests/test_perf_gates.sh tools/perf_gates.py
	@./tests/test_perf_gates.sh

soak-24h: disk
	@chmod +x tests/soak_24h.sh
	@./tests/soak_24h.sh

test-powercut: disk
	@chmod +x tests/test_powercut.sh
	@./tests/test_powercut.sh

test-legacy: build
	@chmod +x tests/test_step1.sh
	@./tests/test_step1.sh

test-custom: disk
	@chmod +x tests/test_commit1.sh tests/test_commit2.sh tests/test_commit3.sh tests/test_commit4.sh
	@./tests/test_commit1.sh
	@./tests/test_commit2.sh
	@./tests/test_commit3.sh
	@./tests/test_commit4.sh

test-uefi: uefi
	@chmod +x tests/test_uefi.sh
	@./tests/test_uefi.sh

test-limine:
	CARGO_CFG_CURVE25519_DALEK_BACKEND=serial CARGO_HOME=$(CARGO_HOME) RUSTFLAGS="--cfg curve25519_dalek_backend=\"serial\" --cfg poly1305_force_soft --cfg chacha20_force_soft --cfg polyval_force_soft --cfg aes_force_soft" $(CARGO) check --target $(TARGET_JSON) -Zbuild-std=core,compiler_builtins -Zbuild-std-features=compiler-builtins-mem --bin hunt_kernel_elf --features limine

test-tamper: disk
	@chmod +x tests/test_tamper.sh
	@./tests/test_tamper.sh

test-hw-matrix: iso
	@chmod +x tests/test_hw_matrix.sh
	@./tests/test_hw_matrix.sh

test-repro:
	@chmod +x tests/test_reproducible.sh
	@./tests/test_reproducible.sh

test-release: sign-release
	@chmod +x tests/test_release_signing.sh
	@./tests/test_release_signing.sh

test-prereq: disk
	@chmod +x tests/test_prereq_infra.sh
	@./tests/test_prereq_infra.sh

test-browser: disk
	@chmod +x tests/test_browser_layer.sh
	@./tests/test_browser_layer.sh

test: test-step0

test-all: test-step0 test-step1 test-capability test-sec-regression test-drivers test-crypto test-fs test-net test-leak test-prereq test-browser test-gui test-gui-classic test-display test-argb test-assets test-huntdoc test-manual test-wm test-parity test-input test-features test-ui2 test-happ test-pixel-console test-hardening test-unit test-perf test-hw-matrix test-release test-custom test-uefi test-limine test-legacy test-tamper

clean:
	rm -rf $(TARGET_DIR) userland/hello_app/target userland/anomaly_service/target userland/compositor_svc/target userland/prereq_probe/target userland/tor_browser/target userland/hunt_browser/target
