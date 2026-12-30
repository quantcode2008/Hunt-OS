# Hunt OS Application SDK & Ring 3 Developer Guide

Hunt OS runs unprivileged userland software inside **Ring 3 (`CPL=3`)** hardware isolation packaged as signed **`.happ` (`HAPP` v2)** application bundles backed by the **`libc-lite`** runtime, **`hunt-ui`** widget toolkit, and native `x86_64` `syscall`/`sysretq` ABI.

---

## 1. SDK Repository Layout

- `userland/libc_lite/src/lib.rs` — Core `#![no_std]` C-ABI & Rust syscall wrappers + static bump/arena allocator.
- `userland/hunt_ui/src/lib.rs` — Pure `#![no_std]` Glass widget toolkit (`Button`, `Label`, `TextInput`, `ListView`, `Tabs`, `ScrollView`, `Menu`, `Dialog`) with zero `unsafe`.
- `userland/hello_app/` — Reference `"hello"` / `"hello_limited_app"` signed `.happ` application using `hunt-ui` and proving capability denials beyond its manifest.
- `userland/anomaly_service/` — Reference isolated Ring 3 telemetry analysis daemon (int8 PyTorch LSTM + n-gram).
- `userland/user.ld` — Linker script placing Ring 3 code/rodata/data inside the verified `0x00800000..0x00A00000` user arena.
- `tools/keygen_happ.py` — Offline air-gapped 256-bit Ed25519 key generator.
- `tools/sign_happ.py` — Deterministic RFC 8032 Ed25519 `.happ` v2 bundle packager and signer.

---

## 2. `libc-lite` Runtime API Reference

Exported symbols from `hunt_libc_lite` (`userland/libc_lite/src/lib.rs`):

| Function | Signature / Backing Syscall | Behavior |
| :--- | :--- | :--- |
| `_start()` | Entry trampoline | Calls app `main()` and traps cleanly via `exit(status)` (`SYS_EXIT`). |
| `write(fd, buf, count)` | `SYS_WRITE` (`0x5F`) | Streams capability-checked Ring 3 buffer (`0x00800000..0x00A00000`) to app window & console. |
| `read(fd, buf, count)` | `SYS_READ` (`0x62`) | Capability-checked read into validated userland buffer. |
| `getpid()` | `SYS_GETPID` (`0x60`) | Returns current Ring 3 task PID. |
| `clock_gettime(id, tp)` | `SYS_TIME` (`0x51`) | Populates `Timespec { tv_sec, tv_nsec }` with persona-offset coarse jittered clock. |
| `cap_identify(slot)` | `SYS_CAP_IDENTIFY` (`0x06`) | Queries granted type/rights bitmask for CNode slot index (`0..3`). |
| `hunt_request_sensor(id)` | `SYS_SENSOR_OPEN` (`0x63`) | Requests hardware camera/mic (`0`/`1`); returns `-13` (`EACCES`) unless explicitly authorized. |
| `exit(code)` | `SYS_EXIT` (`0x61`) | Terminates Ring 3 execution and triggers user arena scrub. |
| `malloc` / `free` | Static Ring 3 heap | Isolated 64 KB user-arena allocator (`ptr::write_bytes` clear on allocation). |
| `strlen` / `memcpy` / `memset` | Standard C intrinsics | Safe byte primitives compatible with `-Zbuild-std=core` free of SSE/AVX assumptions. |

Refer to `docs/SYSCALLS.md` for raw `RAX/RDI/RSI/RDX/R10/R8/R9` register assignments.

---

## 3. `.happ` v2 Binary Bundle Format

Every bundle must match this exact little-endian layout (total fixed envelope = `240` bytes + stripped ELF64 payload):

```text
Offset   Size  Field
0x0000     4   magic        = b"HAPP"
0x0004     2   version      = 2
0x0006     2   flags        = bit0: signed (1) / unsigned (0)
0x0008     4   manifest_len = 128
0x000C     4   payload_len  = len(elf_bytes)
0x0010    32   pubkey       = Ed25519 verifying key (must match kernel TRUSTED_APP_SIGNING_PUBKEY)
0x0020    64   signature    = RFC 8032 Ed25519(seed, manifest[0..128] || elf[0..payload_len])
0x0070   128   manifest     = CapabilityManifest:
                                - name[32] (UTF-8, zero-padded, non-empty)
                                - cap_count[u8] (<= 4)
                                - allow_camera[u8] (must be 0 for standard apps)
                                - allow_mic[u8] (must be 0 for standard apps)
                                - net_policy[u8] (0=None, 1=Tor, 2=WireGuard)
                                - max_mem_pages[u32] (<= 512)
                                - cap_types[u8; 4]
                                - cap_rights[u16; 4]
                                - icon[24] (UTF-8 icon asset key, non-empty)
                                - category[16] (UTF-8 launcher category, non-empty)
                                - entry[24] (UTF-8 entrypoint symbol, non-empty)
                                - entry_offset[u32] (optional ELF e_entry check from 0x800000)
                                - reserved[8] (must be zero)
0x00F0     N   payload      = Stripped x86_64 ELF64 (`userland/user.ld`)
```

---

## 4. Building & Signing Your Own App

### Step 1: Compile a Statically Linked Ring 3 ELF64
Notice SSE/SSE2 must be disabled in Ring 3 (`-C target-feature=-sse,-sse2`) to prevent FPU state leaks across `sysretq`:

```bash
RUSTFLAGS="-C target-feature=-sse,-sse2 -C relocation-model=static -C link-arg=-no-pie -C link-arg=-T$(pwd)/userland/user.ld" \
cargo +nightly-2024-11-01 build --manifest-path userland/hello_app/Cargo.toml \
  --target x86_64-unknown-none --release --offline
objcopy --strip-all userland/hello_app/target/x86_64-unknown-none/release/hello_app target/my_app.elf
```

### Step 2: Generate an Offline Signing Key & Package `.happ`
Run on an air-gapped signing host:
```bash
python3 tools/keygen_happ.py --out .keys/app_signing.key
# Copy printed TRUSTED_APP_SIGNING_PUBKEY array into kernel/src/app_loader.rs before building OS
python3 tools/sign_happ.py --elf target/my_app.elf --key .keys/app_signing.key --out-dir target
```

### Step 3: Verify Rejection & Execution Guarantees
Verify against Host Miri/ASan and Ring 3 execution in QEMU:
```bash
just test-unit
just test-gui
```
The loader automatically verifies negative regression cases on boot: unsigned bundles (`UnsignedApp`) and over-privileged manifests (`OverPrivilegedManifest`) are denied before any userland mapping.
