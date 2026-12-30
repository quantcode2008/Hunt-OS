# Hunt OS Ring 3 `std` & External `.happ` Prerequisite Infrastructure

Status: **Implemented & Verified (`tests/test_prereq_infra.sh`)**

This document details the OS-level prerequisite layer implemented so multi-MiB, heap-allocating, network-capable Ring 3 Rust applications (such as future `rustls` and `arti-client` browser binaries) can link and execute strictly under Hunt OS capability isolation without violating the `< 1 MiB` kernel ELF gate.

## 1. Memory Map & Extended Ring 3 Arena (`12 MiB` + `4 MiB` Staging)

| Physical / Virtual Window | Mapping | Purpose |
|---|---|---|
| `0x0010_0000 .. 0x007F_FFFF` | `U=0` Supervisor-Only | Hunt OS Kernel & Static Subsystems (`< 1 MiB` stripped ELF) |
| `0x0080_0000 .. 0x009F_FFFF` (`PD1[4]`) | `U=1` during Ring 3 | Base `2 MiB` Ring 3 ELF Arena & Stack (`0x009F_0000`) |
| `0x00A0_0000 .. 0x00BF_FFFF` (`PD1[5]`) | Split `4 KiB` PT (`U=0`/`U=1`) | Trusted Bar (`U=0`), Compositor FB, and Per-App Shared Surfaces |
| `0x0300_0000 .. 0x03BF_FFFF` (`PD1[24..30]`) | `U=1` only up to mapped pages | Extended Dynamic Ring 3 Heap / ELF Arena (`max_mem_pages <= 3072` = `12 MiB`) |
| `0x03C0_0000 .. 0x03FF_FFFF` (`PD1[30..32]`) | **Always `U=0`** | Supervisor-only staging window for ATA disk `.happ` Ed25519 verification |

On `SYS_EXIT` or any Ring 3 fault (`#PF`/`#GP`/`#UD`), all mapped extended PDEs revert to `U=0`, TLB reloads (`CR3`), and user memory is zeroized.

## 2. Userland Runtime Stack (`userland/libc_lite` & `userland/hunt_std`)

- **`userland/libc_lite`**:
  - Coalescing free-list heap allocator (`malloc`, `calloc`, `realloc`, `free`) drawing first from the `64 KiB` fallback pool and automatically growing into `0x0300_0000` via `SYS_MMAP_EXT` (`0x78`).
  - Optional `#[global_allocator]` (`feature = "alloc-global"`) enabling `extern crate alloc` (`Vec`, `String`, `BTreeMap`, `Box`) in Ring 3 while keeping existing zero-heap services (`compositor_svc`, `anomaly_service`) untouched.
  - C-ABI + Rust syscall wrappers (`hunt_socket`, `hunt_connect`, `hunt_send`, `hunt_recv`, `hunt_close`, `hunt_poll`, `hunt_getrandom`, `hunt_futex_wait`, `hunt_futex_wake`, `hunt_thread_spawn`, `hunt_vault_write`, `hunt_vault_read`, `sched_yield`).
- **`userland/hunt_std`**:
  - Ergonomic `#![no_std]` + `alloc` runtime layer providing `hunt_std::{net::TcpStream, poll::wait_one, rand::fill_random, sync::FutexMutex, fs::{write_vault_scrubbed, read_vault}, time::Instant}`.

## 3. Capability-Checked Socket & Kill-Switch Broker (`kernel/src/net/ring3_net.rs`)

- Every Ring 3 socket open (`SYS_NET_SOCKET`) requires `CapabilityType::Network` with `READ | WRITE`. Callers lacking it are denied with `-1 EPERM`.
- Under Tor isolation (`net_policy == 1`):
  - Raw `SOCK_DGRAM` UDP sockets are rejected (`-1 EPERM`) to prevent WebRTC / clearnet UDP leaks.
  - Port `53` DNS connections are rejected (`-1 EPERM`) so DNS never leaves the Tor stream layer.
  - Each connected stream is bound to an `ArtiTorController::allocate_isolated_stream` token.
- Every `SYS_NET_CONNECT` and `SYS_NET_SEND` atomically evaluates `KernelKillSwitch::check_egress`. Dropping the tunnel mid-transfer returns `-101 ENETUNREACH` before emitting frames and surfaces `POLLERR | POLLHUP` on `SYS_NET_POLL`.
- Intel `e1000` hardware driver (`kernel/src/drivers/net/e1000.rs`) now provisions both TX and RX (`RDBAL`/`RDBAH`/`RDLEN`/`RCTL`) descriptor rings.

## 4. Disk-Loaded Signed `.happ` Container (`HNTHAPP2`)

- `tools/pack_happ_disk.py` packs signed `.happ` bundles into an ATA PIO container image (`target/apps_disk.img`) rather than embedding large binaries inside the kernel ELF via `include_bytes!`.
- `kernel/src/app_loader.rs::run_external_disk_happ_if_present` reads bundles into supervisor-only `0x03C0_0000` RAM, verifies RFC 8032 Ed25519 signatures and least-privilege manifests (`MAX_EXTENDED_PAGES = 3072`), rejects tampered payloads, and launches verified ELFs in Ring 3.

## 5. Remaining Work Before Full `arti-client` + `rustls` Tor Browser

1. **Vendor `rustls`, `webpki`, and `arti-client` (`onion-service-client`)** into offline `.cargo-cache` / workspace deps and create a target `std` PAL / custom target spec wiring `hunt_std` to Rust `std::sys` (or async executor adapter for `tokio`/`smol` + real Tor guard TCP bridging over `e1000` + SLIRP/live NIC).
2. **HTML5/CSS subset + PNG/JPEG/GIF browser UI** packaged as `tor_browser.happ` inside `target/apps_disk.img`, with `docs/BROWSER.md` and `fuzz_html_css` 1-hour CI fuzz campaign.
