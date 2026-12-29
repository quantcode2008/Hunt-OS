# Hunt OS — Architecture Guide

## 1. System Overview

Hunt OS is a clean-room, capability-secured, privacy-first `x86_64` operating system implemented in Rust (`#![no_std]` kernel + `libc-lite` Ring 3 userland) and NASM assembly. It eliminates POSIX ambient authority (`root` / UID 0), isolates hardware/network identities per task and persona, fails closed on tunnel/privacy failures, and verifies boot integrity with cryptographic proofs.

```text
+-------------------------------------------------------------------------+
| Boot Chain (BIOS/CSM or UEFI Stub)                                      |
|  Stage 1 MBR (0x7C00, 512B) -> Stage 2 ELF64 Loader (0x7E00, 16KB)      |
|  E820 map (0x0600) | 4-level Paging (0..1GB + 3..4GB MMIO) | BootInfo   |
+------------------------------------+------------------------------------+
                                     | RDI = 0x5000 (&BootInfo)
                                     v
+-------------------------------------------------------------------------+
| Ring 0 Microkernel Core (0x100000, hunt_kernel_stripped.elf < 1 MB)     |
|  - GDT/TSS/IST1 + 256-entry IDT + Local APIC / IOAPIC (timer + #BP)     |
|  - Capability Engine (256-slot CNodes, CDT revocation, volatile wipe)   |
|  - Syscall / Sysretq Dispatcher (`IA32_STAR`/`LSTAR`/`FMASK`/`GS_BASE`) |
|  - Audited Crypto (SHA-256/512, BLAKE2/3, ChaCha20Poly1305, AES-GCM,    |
|    X25519, Ed25519, Argon2id, HKDF, RDTSC Jitter CSPRNG, Dudect gate)   |
|  - Storage & Plausible Deniability (FDE, LFS, Shamir SSS, Duress Vol)   |
|  - Network Isolation (`smoltcp`, WireGuard Noise, Arti/Tor, Kill Switch)|
|  - Security Services (PCI Ed25519 Whitelist, Compositor/WM, Trusted     |
|    Input SAS, Hash Audit Log, Dead-Man Switch, TPM PCR Gate, F1 Suite) |
|  - Post-v1.0 Feature Flags (`deferred-wifi`, `deferred-cover-traffic`, |
|    `deferred-ml-anomaly`, `deferred-ttd`, `deferred-acoustic-qr`)        |
+------------------------------------+------------------------------------+
                                     | CPL=3 syscall/sysretq
                                     v
+-------------------------------------------------------------------------+
| Ring 3 Confined Userland (`0x00800000..0x00A00000`)                      |
|  - Signed `.happ` v1 bundles (`112B` hdr + `64B` CapabilityManifest)    |
|  - `libc-lite` POSIX-like C ABI (`hello_app.happ`)                      |
|  - Int8 PyTorch LSTM + N-Gram Anomaly Service (`flag-only, never-kill`) |
+-------------------------------------------------------------------------+
```

---

## 2. Bootloader & Memory Map

1. **Stage 1 MBR (`boot/stage1.asm`)**:
   - Loaded at `0x7C00` (512 bytes, `0x55AA` signature).
   - Preserves `boot_drive`, prints `"Hunt OS"` to `0xB8000` VGA and `0x3F8` COM1 (bounded `0xFFFF` poll loop so serial-less laptops never hang), loads 32 sectors of Stage 2 to `0x7E00` using `INT 13h AH=42h` (LBA) with automatic `AH=02h` (CHS) fallback, enables the A20 gate, and jumps to Stage 2 with `AX = 0x4855` (`'HU'`).
2. **Stage 2 Loader (`boot/stage2.asm`)**:
   - Loads `1680` kernel sectors (`LBA 33..1712`) to physical `0x400000` via Unreal Mode bounce buffer (`0x10000`), supporting both fast `AH=42h` LBA (30-sector chunks) and `AH=08h`/`AH=02h` CHS fallback for El Torito Hard Disk Emulation ISOs (`hunt_base_no_tor.iso`).
   - Collects the ACPI `INT 15h EAX=E820h` memory map at `0x0600`.
   - Zeroes `0x2000..0x6FFF` and builds 4-level identity page tables mapping `0x00000000..0x3FFFFFFF` (first 1 GB) and `0xC0000000..0xFFFFFFFF` (4th GB for LAPIC/IOAPIC/PCI MMIO BARs) via 2 MB huge pages.
   - Enables IA-32e Long Mode (`CR4.PAE`, `IA32_EFER.LME`, `CR0.PG`), populates `BootInfo` at `0x5000`, parses the ELF64 headers at `0x400000`, loads segments to `0x100000`, zeros `.bss`, and invokes `kmain(&BootInfo)`.
3. **UEFI Secondary Path (`kernel/src/uefi_main.rs`)**:
   - Compiles for `x86_64-unknown-uefi` (`BOOTX64.EFI` inside `target/uefi_esp.img`) and verifies clean OVMF execution. Full bare-metal GPU/chainloading still uses Legacy BIOS / UEFI CSM (`disk.img` / `hunt_base_no_tor.iso`).

---

## 3. Protection Rings, Interrupts & System Calls

- **GDT & TSS (`kernel/src/gdt.rs`, `kernel/src/idt.rs`, `kernel/src/apic.rs`)**:
  - 64-bit GDT with Ring 0 & Ring 3 code/data segments plus Task State Segment (`TSS`) configuring dedicated Interrupt Stack Table (`IST1`) for Double Fault (`Vector 8`), verifying `#BP` exception recovery, disabling legacy 8259 PIC, and arming Local APIC + IOAPIC periodic timers on `Vector 32`.
- **Fast System Calls (`kernel/src/syscall.rs`, `docs/SYSCALLS.md`)**:
  - Configures `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK` (clears `IF`), and `IA32_KERNEL_GS_BASE`.
  - Executes Ring 3 ELF64 binaries inside `0x00800000..0x00A00000` (`CPL=3`), validating every user pointer and scrubbing the user arena cleanly upon `sys_exit`.

---

## 4. Capability Security, Signed Apps & Personas

- **Capability Engine (`kernel/src/capability.rs`, `docs/CAPABILITIES.md`)**:
  - Zero ambient root authority. Fixed 256-slot `CNode`s store 16-byte aligned `Capability` tokens with `Rights` bitmasks, immutable `badge` tags, `CapabilityDerivationTree` (`parent_slot`) transitive revocation, and volatile `CWE-14` zeroization.
- **Signed `.happ` v1 Loader (`kernel/src/app_loader.rs`)**:
  - Refuses unsigned apps (`flags bit0 == 0`), untrusted keys (`!= TRUSTED_APP_SIGNING_PUBKEY`), invalid RFC 8032 Ed25519 signatures over `(manifest || payload)`, sensor requests (`allow_camera` / `allow_mic`), forbidden types (`UntypedMemory`, `PhysicalFrame`, `PageTable`, `TCB`, `CNode`, `IOPort`, `IrqHandler`), `MINT`/`REVOKE`/`GRANT` requests, or memory budgets `> 512` pages before mapping a single byte.
- **Persona Engine (`kernel/src/persona.rs`)**:
  - Switches `Anon-Tor`, `Work-WG`, and `Research` profiles atomically updating network routes, jittered coarse clock offsets, isolated VFS roots, settings, and cryptographic wipe on `Research` ephemeral exit.

---

## 5. Cryptography, Storage & Hardware Isolation

- **Cryptographic Layer (`kernel/src/crypto/`)**:
  - Verified against NIST/RFC/Wycheproof vectors on boot (`SHA-256`, `SHA-512`, `BLAKE2b/s`, `BLAKE3`, `ChaCha20-Poly1305`, `AES-256-GCM`, `X25519`, strict `Ed25519`, `Argon2id`, `HKDF-SHA256`, `ChaCha20Rng` seeded from serialized `RDTSC` jitter when `RDRAND` is unavailable).
  - Enforces locked RAM-only zeroized key containers (`LockedKey`), Dudect-style constant-time Welch *t*-test (`|t| < 4.50` across up to 3 rounds), Shamir Secret Sharing, and Real vs Decoy Plausible Deniability Volumes (`fde.rs`, `duress.rs`).
- **Crash-Consistent LFS & Hardware Policies (`kernel/src/fs/`, `kernel/src/drivers/`)**:
  - Power-cut tested (100/100 `kill -9` mid-write recoveries) Log-Structured Filesystem (`lfs.rs`), ephemeral RAM-only persona volume, filesystem scrubber, and ransomware canaries.
  - PCI bus audit checks active devices against an Ed25519-signed manifest (`0xCF8`/`0xCFC`); Camera/Microphone are denied by default (`EACCES`), and rogue USB devices are quarantined cleanly.

---

## 6. Networking, Compositor GUI & Hardening

- **Networking (`kernel/src/net/`)**:
  - `smoltcp` TCP/UDP/ARP/DHCP/DNS integration over e1000/VirtIO-net, pure Rust Noise `WireGuard` (`wireguard.rs`), `Arti/Tor` stream-isolated circuit abstraction (`arti_tor.rs`), randomized per-session MAC/hostname & coarse clocks (`identity.rs`), and a **fail-closed Kernel Kill Switch** dropping all packets when the selected tunnel goes down.
- **Compositor, WM & Shell (`kernel/src/gui/`, `kernel/src/shell/`, `kernel/src/tools.rs`)**:
  - Bochs VBE (`1024x768x32`) linear framebuffer (with 80×25 VGA text fallback), Master-Stack Tiling WM leaving a kernel-reserved top status bar, non-overlayable hardware `CAM`/`MIC` privacy indicator, hardware Secure Attention Sequence (`Ctrl+Alt+Home`) Trusted Input Path gating Quick-Settings toggles, plus the `hsh` shell with `hex`, `disasm`, `kmem`, and `why`.
- **Hardening, Security Regression & Deferred Flags (`audit_log.rs`, `deadman.rs`, `tpm.rs`, `sec_regression.rs`, `just test-deferred`)**:
  - v1.0 active: SHA-256 hash-chained audit log verified on boot, panic-hotkey / USB-removal Dead-Man's Switch RAM key zeroization, TPM PCR measured boot gate, and F1 adversarial break-attempt regression checks (`Capability`, `.happ` loader, USB firewall, IOMMU DMA isolation, Kill Switch, Duress Boot).
  - Post-v1.0 Cargo feature flags (tested strictly after v1.0 gates pass via `just test-deferred`): `deferred-wifi` (`iwlwifi.rs` firmware verification), `deferred-cover-traffic` (`telemetry.rs`), `deferred-ml-anomaly` (Ring 3 int8 PyTorch LSTM + N-Gram flag-only service), `deferred-ttd` (`ttd.rs` deterministic syscall/IRQ replay), and `deferred-acoustic-qr` (`acoustic_qr.rs`).
