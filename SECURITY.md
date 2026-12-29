# Hunt OS Security Policy

## 1. Supported Release Artifacts

Security fixes and advisories apply to builds generated from the pinned toolchain (`nightly-2024-11-01` in `rust-toolchain.toml`) on `main` and verified release artifacts:
- Raw USB disk image: `hunt-os-usb-raw.img` (`target/disk.img`)
- Bootable El Torito ISO (no Tor bundled): `hunt-os-base-no-tor.iso` (`target/hunt_base_no_tor.iso`)
- Stripped Ring 0 ELF64 kernel: `hunt_kernel_stripped.elf`
- Signed Ring 3 applications: `*.happ` (`HAPP` v1 bundles)

Every official release publishes:
- `SHA256SUMS` (sorted canonical SHA-256 digests)
- Detached RFC 8032 Ed25519 signatures (`SHA256SUMS.ed25519.sig`, `hunt-os-base-no-tor.iso.ed25519.sig`, `hunt-os-usb-raw.img.ed25519.sig`)
- Release public key metadata (`RELEASE_PUBLIC_KEY.ed25519.json`)
- Bit-identical reproducible build provenance verified across two independent clean builds (`just test-repro`)

Verify downloaded release media before booting or flashing:
```bash
python3 tools/sign_release.py verify --release-dir target/release
```

---

## 2. Coordinated Vulnerability Disclosure Policy

Hunt OS follows a **90-day coordinated disclosure** policy. Please **do not** open public GitHub issues, pull requests, or forum posts for unpatched security vulnerabilities.

### Reporting a Vulnerability
Send encrypted or private reports via:
- **GitHub Security Advisories** (private vulnerability reporting on this repository's *Security* tab), or
- **Maintainer Security Contact**: `security@hunt-os.local` (replace with your published PGP key fingerprint and security mailbox when hosting publicly).

Include:
1. Affected component or subsystem (e.g., `boot/stage2.asm`, `kernel/src/capability.rs`, `kernel/src/syscall.rs`, `kernel/src/net/killswitch.rs`, `kernel/src/app_loader.rs`, `kernel/src/crypto/`).
2. Minimal reproduction steps, QEMU configuration / target hardware, or `.happ`/ELF proof-of-concept.
3. Observed impact (e.g., Ring 3 -> Ring 0 privilege escalation, capability rights bypass, pre-tunnel IP/DNS leak, CSPRNG bias, or non-deterministic build drift).

### Response Timeline (SLAs)
- **Acknowledgement**: Within **48 hours** of receipt.
- **Initial Triage & Severity Assessment**: Within **7 calendar days**.
- **Patch Development & Regression Test**: Critical/High issues prioritized with a dedicated permanent regression test in `host_audit/` and/or QEMU integration suites.
- **Coordinated Public Advisory**: Published **90 days** after initial report, or earlier upon mutual agreement once fixes and signed images are released.

---

## 3. Scope & Security Boundaries

### In Scope
- Capability isolation, CDT revocation, badge immutability, or `CNode` bounds bugs (`kernel/src/capability.rs`).
- `syscall`/`sysretq` validation gaps, Ring 3 pointer escape outside `0x00800000..0x00A00000`, or IDT/GDT/IST escalation (`kernel/src/syscall.rs`, `kernel/src/gdt.rs`, `kernel/src/idt.rs`).
- Bypass of the fail-closed Kernel Kill Switch, Tor stream isolation, or WireGuard Noise handshake/transport (`kernel/src/net/`).
- Signed application `.happ` verification bypasses or over-privileged manifest acceptance (`kernel/src/app_loader.rs`).
- USB firewall descriptor bypasses, cross-device IOMMU DMA boundary leaks, or duress wipe policy bypasses (`kernel/src/drivers/usb/firewall.rs`, `kernel/src/drivers/iommu.rs`, `kernel/src/crypto/duress.rs`, verified continuously by `just test-sec-regression`).
- Cryptographic implementation errors, timing side-channels (`dudect`), CSPRNG weakness, key non-zeroization, or LFS/FDE duress leakage (`kernel/src/crypto/`, `kernel/src/fs/`).
- Build non-determinism or signature/hash verification bypasses (`tools/sign_release.py`, `tests/test_reproducible.sh`).
- Post-v1.0 feature isolation violations (`deferred-wifi`, `deferred-cover-traffic`, `deferred-ml-anomaly`, `deferred-ttd`, `deferred-acoustic-qr` leaking into default builds).

### Out of Scope
- Denial-of-service requiring local Ring 0 / physical console sabotage outside `docs/THREAT_MODEL.md`.
- Physical cold-boot RAM extraction on hardware without configured SME/TME (`hw_mem_enc`) or Dead-Man's Switch triggers.
- Upstream silicon/microcode vulnerabilities (Spectre/Meltdown/Downfall) or external VPS compromises outside Hunt OS endpoints.
- Deliberately unprivileged `.happ` refusal errors or documented quarantine warnings for unsigned/unrecognized PCI devices (`docs/HARDWARE_TEST_LOG.md`).

---

## 4. Safe Harbor

Good-faith security research conducted against local VMs, test images built from this repository, or hardware you own/control is welcomed and will not face legal action. Do not test against third-party VPS endpoints or networks without explicit authorization.
