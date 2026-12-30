# Hunt OS System Call Interface Specification

**Status**: Draft v0.1  
**Target Architecture**: Bare-metal x86_64  
**Classification**: ABI & System Specification  
**References**:
- Intel 64 and IA-32 Architectures Software Developer's Manual (SDM), Vol. 2B (SYSCALL / SYSRET).
- Intel SDM, Vol. 3A Chapter 5 (Interrupt and Exception Handling).
- Intel SDM, Vol. 3B Chapter 18 (Model-Specific Registers).

---

## 1. Low-Level Hardware Interface

Hunt OS uses the native x86_64 `syscall` and `sysretq` instructions for transitions between User Mode (Ring 3) and Kernel Mode (Ring 0).

### Relevant Model-Specific Registers (MSRs)
- **`IA32_STAR` (`0xC0000081`)**:
  - Bits `47:32`: Kernel CS and SS selectors for `syscall`.
  - Bits `63:48`: User CS and SS selectors for `sysret`.
- **`IA32_LSTAR` (`0xC0000082`)**:
  - Target 64-bit instruction pointer (`RIP`) jumped to when `syscall` executes.
- **`IA32_FMASK` (`0xC0000084`)**:
  - RFLAGS mask. Hunt OS clears bit 9 (`IF` - Interrupt Flag) on entry to ensure atomic entry before kernel stack initialization.
- **`IA32_KERNEL_GS_BASE` (`0xC0000102`)**:
  - Swapped via `swapgs` on kernel entry to access per-CPU local storage (including the kernel stack pointer).

---

## 2. Register Calling Convention

Hunt OS adopts a convention derived from the System V AMD64 ABI, adapting register usage for capability passing and hardware constraints.

### Syscall Invocation (User to Kernel)
| Register | Purpose | Description |
|:---------|:--------|:------------|
| `RAX`    | Syscall ID | Numeric identifier of the requested syscall. |
| `RDI`    | Capability Handle | 32-bit slot index of the primary capability in the calling CSpace. |
| `RSI`    | Argument 1 | Secondary capability handle, IPC descriptor, or parameter. |
| `RDX`    | Argument 2 | Memory address, length, or data word. |
| `R10`    | Argument 3 | Replaces `RCX` (as hardware `syscall` overwrites `RCX` with return `RIP`). |
| `R8`     | Argument 4 | Additional parameter. |
| `R9`     | Argument 5 | Additional parameter. |

### Clobbered Registers (Hardware-Defined)
- **`RCX`**: Overwritten by the CPU with the user return address (`RIP`).
- **`R11`**: Overwritten by the CPU with the user flags (`RFLAGS`).

### Syscall Return (Kernel to User)
| Register | Purpose | Description |
|:---------|:--------|:------------|
| `RAX`    | Return Code | `0` = Success; negative value (`< 0`) indicates error code. |
| `RDX`    | Secondary Value | Bytes transferred, minted capability handle, or badge ID. |

---

## 3. Initial Syscall Table

### Group 1: Capability Operations (`0x01` - `0x0F`)
- `0x01` — `cap_mint(dest_cnode, dest_slot, src_cnode, src_slot, new_rights, badge)`
- `0x02` — `cap_copy(dest_cnode, dest_slot, src_cnode, src_slot)`
- `0x03` — `cap_move(dest_cnode, dest_slot, src_cnode, src_slot)`
- `0x04` — `cap_revoke(cnode, slot)`
- `0x05` — `cap_delete(cnode, slot)`
- `0x06` — `cap_identify(cnode, slot)`

### Group 2: Inter-Process Communication (IPC) (`0x10` - `0x1F`)
- `0x10` — `ipc_call(endpoint_cap, msg_info, data0, data1, data2)`: Atomic synchronous send + wait for reply.
- `0x11` — `ipc_reply_recv(endpoint_cap, reply_info, data0, data1, data2)`: Reply to caller and wait for next message.
- `0x12` — `ipc_send(endpoint_cap, msg_info, data0, data1, data2)`: Non-blocking synchronous send.
- `0x13` — `ipc_recv(endpoint_cap)`: Block until a message arrives.
- `0x14` — `notify_signal(notification_cap, bitmask)`: Atomically OR bitmask into target notification object.
- `0x15` — `notify_wait(notification_cap)`: Block until notification bitmask is non-zero, then atomically consume and return it.

### Group 3: Memory & Virtual Address Spaces (`0x20` - `0x2F`)
- `0x20` — `mem_retype(untyped_cap, new_type, size_bits, dest_cnode, dest_slot)`: Retype raw memory into frames or tables.
- `0x21` — `mem_map(frame_cap, vspace_cap, vaddr, rights)`: Map physical frame into virtual address space.
- `0x22` — `mem_unmap(frame_cap)`: Remove frame from page table.

### Group 4: Thread Control (`0x30` - `0x3F`)
- `0x30` — `tcb_configure(tcb_cap, cspace_root, vspace_root, ip, sp)`: Configure execution state.
- `0x31` — `tcb_resume(tcb_cap)`: Mark thread runnable.
- `0x32` — `tcb_suspend(tcb_cap)`: Pause thread execution.
- `0x33` — `tcb_read_registers(tcb_cap, reg_buffer_ptr)`
- `0x34` — `tcb_write_registers(tcb_cap, reg_buffer_ptr)`

### Group 5: Hardware & Device Access (`0x40` - `0x4F`)
- `0x40` — `ioport_in(ioport_cap, port, size)`: Read 8/16/32 bits from I/O port.
- `0x41` — `ioport_out(ioport_cap, port, size, value)`: Write 8/16/32 bits to I/O port.
- `0x42` — `irq_bind(irq_cap, notification_cap, vector)`: Bind hardware IRQ line to notification object.
- `0x43` — `irq_ack(irq_cap)`: Acknowledge and unmask hardware IRQ.

### Group 6: System, Ring 3 I/O & Telemetry (`0x50` - `0x6F`)
- `0x50` — `sys_yield()`: Cooperative yield to scheduler / poll loop.
- `0x51` — `sys_time()`: Return persona-adjusted coarse monotonic time in milliseconds.
- `0x5F` — `sys_write(fd, ptr, len)`: Validate Ring 3 buffer within authorized user arena (`0x00800000..0x00A00000` or mapped `0x03000000..`) and stream output to app tile & serial.
- `0x60` — `sys_getpid()`: Return active Ring 3 task PID.
- `0x61` — `sys_exit(code)`: Terminate Ring 3 execution via syscall trampoline and zeroize user arenas.
- `0x62` — `sys_read(fd, ptr, len)`: Capability-checked Ring 3 buffer read.
- `0x63` — `sys_sensor_open(sensor_id)`: Capability-checked Camera/Mic request (returns `-13 EACCES` for least-privilege apps).
- `0x65` — `sys_fb_state(fb_cap, dst_ptr, len)`: PhysicalFrame-checked compositor snapshot read.
- `0x66` — `sys_fb_present(fb_cap, dmg_ptr, count)`: PhysicalFrame-checked damage submission (forbids Trusted Bar writes).
- `0x67` — `sys_read_key(buf, len)`: Trusted Input delivery to focused PID only (`-13 EACCES` unfocused, `-1 EPERM` overlays).
- `0x68` — `sys_surface_info(shm_cap, desc_ptr, len)`: Query SharedSurface descriptor backing slot `0..3`.

### Group 7: `hunt_std`, Network Sockets, CSPRNG, Extended Heap & Vault (`0x70` - `0x7C`)
- `0x70` — `sys_net_socket(net_cap, domain, sock_type)`: Requires `CapabilityType::Network (READ|WRITE)`. Under Tor isolation (`net_policy=1`), raw UDP (`SOCK_DGRAM`) is blocked (`-1 EPERM`) to prevent WebRTC/clearnet DNS leaks.
- `0x71` — `sys_net_connect(fd, ipv4_be, port)`: Enforces kernel kill-switch (`-101 ENETUNREACH` if tunnel DOWN) and blocks port `53` under Tor-only DNS isolation (`-1 EPERM`). Binds per-socket `ArtiTorController` stream-isolation token.
- `0x72` — `sys_net_send(fd, ptr, len)`: Checks `KernelKillSwitch::check_egress` before queuing every packet (`-101 ENETUNREACH` if tunnel drops mid-transfer).
- `0x73` — `sys_net_recv(fd, ptr, len)`: Non-blocking read from socket buffer (`-11 EAGAIN` if empty, `-101` if tunnel down).
- `0x74` — `sys_net_close(fd)`: Close socket descriptor cleanly.
- `0x75` — `sys_net_poll(pollfds_ptr, nfds, timeout_ms)`: Poll readiness (`POLLIN | POLLOUT | POLLERR | POLLHUP`). Sets `POLLERR|POLLHUP` immediately on tunnel drop.
- `0x76` — `sys_getrandom(buf_ptr, len)`: Fills caller buffer from kernel `HuntCsprng` (ChaCha20 + RDSEED/RDRAND).
- `0x77` — `sys_vault_write(file_cap, req_ptr, req_len)`: Capability-checked vault write requiring `CapabilityType::File (READ|WRITE)` and metadata scrubbing (`EXIF:`, `tEXt:`, `Author:` removal).
- `0x78` — `sys_mmap_ext(bytes)`: Dynamically maps `U=1` pages inside Extended Ring 3 Arena (`0x0300_0000..0x03BF_FFFF`, `12 MiB` ceiling) strictly within manifest `max_mem_pages`, zeroized on exit.
- `0x79` — `sys_thread_spawn(entry_ptr)`: Registers and bounds-checks Ring 3 task entrypoint inside user memory (`-14 EFAULT` on kernel pointers).
- `0x7A` — `sys_futex_wait(uaddr, expected, timeout_ms)`: Compare-and-wait synchronization primitive (`-11 EAGAIN` if `*uaddr != expected`).
- `0x7B` — `sys_futex_wake(uaddr, count)`: Wake waiting Ring 3 tasks on `uaddr`.
- `0x7C` — `sys_vault_read(file_cap, req_ptr, req_len)`: Capability-checked read from scrubbed kernel vault slots.

---

## 4. Key Architectural Decisions Needed

The following syscall ABI decisions require user confirmation before implementing Phase 2 (Kernel Core & Context Switch):

### [DECISION NEEDED - SYS-1] IPC Message Passing Mechanism
- **Option 1 (Recommended - Zero-Copy Register IPC)**: Small messages (up to 4 registers / 32 bytes) are passed directly through CPU registers (`RSI`, `RDX`, `R8`, `R9`) without copying through memory. For larger transfers (bulk network/disk data), processes share a `PhysicalFrame` capability.
- **Option 2 (IPC Buffer Page)**: Each thread has a dedicated 512-byte IPC buffer page mapped in both user and kernel address space, simplifying variable-length message serialization.

### [DECISION NEEDED - SYS-2] Kernel Stack Management on `syscall`
- **Option 1 (Recommended - Per-CPU Kernel Stacks with `swapgs`)**: Use `swapgs` to swap to `IA32_KERNEL_GS_BASE`, read `cpu.kernel_stack_top` into `RSP`, save user `RSP` and `RIP`. Fast and standard for x86_64 OSes.
- **Option 2 (Per-Thread Kernel Stacks)**: Switch to a unique kernel stack allocated per TCB upon thread scheduling.

### [DECISION NEEDED - SYS-3] Error Code Representation
- **Option 1 (Recommended - Negative Unix-style errno integers)**: `0` = Success, negative values indicate standard capability error enums (`-1 = ERR_INVALID_CAP`, `-2 = ERR_INSUFFICIENT_RIGHTS`, `-3 = ERR_SLOT_OCCUPIED`, `-4 = ERR_MEMORY_EXHAUSTED`).
- **Option 2 (Structured 64-bit Result)**: Pack error status in bits `31:0` and failing capability slot or sub-error in bits `63:32`.
