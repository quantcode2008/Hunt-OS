# Hunt OS Capability-Based Security Specification

**Status**: Implemented v1.0  
**Target Architecture**: Bare-metal `x86_64`  
**Implementation**: `kernel/src/capability.rs`, `kernel/src/app_loader.rs`, `kernel/src/syscall.rs`

---

## 1. Security Model & Core Invariants

Hunt OS implements a strict object-capability security model with zero ambient authority (no superuser UID `0`, no unrestricted global path namespace, and no implicit device or network access).

1. **Unforgeability**: Capabilities live solely inside kernel-owned Capability Nodes (`CNode`). Userland code references capabilities only by `usize` slot index inside its assigned `CNode`; raw kernel pointers and forging integers cannot construct a valid capability.
2. **Closed-World Least Privilege**: Every resource invocation (memory mapping, I/O ports, IRQs, IPC endpoints, VFS files, sockets, hardware sensors) checks the caller's slot bounds, non-null type, non-revoked status, and exact required `rights` bitmask.
3. **Monotonic Attenuation**: Deriving a capability via `mint` can only preserve or *reduce* rights (`(new_rights & src.rights) == new_rights`). Escalating rights returns `CapabilityError::RightsEscalation`.
4. **Immutable Badges**: Once a non-zero `badge` (`u16`) is attached during `mint`, derived copies or re-mints cannot overwrite it (`CapabilityError::BadgeImmutable`).
5. **Transitive Cascading Revocation & Zeroization**: Every derived capability records its `parent_slot`. Invoking `revoke` recursively invalidates all transitive descendants (bounded by `MAX_DERIVATION_DEPTH = 32`) and wipes freed slots using volatile `CWE-14` `Capability::zeroize()`.

---

## 2. Kernel Capability Representation

Implemented in `kernel/src/capability.rs` (`#[repr(C, align(16))] pub struct Capability`):

| Field | Type | Description |
| :--- | :--- | :--- |
| `cap_type` | `CapabilityType` (`u8`) | Type tag of the referenced kernel object |
| `rights` | `u8` | Bitmask of allowed operations |
| `badge` | `u16` | Immutable caller/isolation tag attached at mint time |
| `generation` | `u32` | Epoch / generation counter |
| `object_ptr` | `u64` | Kernel object address, physical frame, or resource handle |
| `parent_slot` | `Option<u16>` | CDT parent slot index inside the `CNode` for cascading revocation |
| `is_revoked` | `bool` | Immediate revocation tombstone flag |

Each `CNode` has fixed static capacity `MAX_CNODE_SLOTS = 256` to prevent unbounded kernel heap growth attacks.

### Capability Types (`CapabilityType`)

| Value | Variant | Purpose |
| :--- | :--- | :--- |
| `0x00` | `Null` | Empty / zeroized slot |
| `0x01` | `UntypedMemory` | Raw contiguous physical memory region retypable into kernel objects |
| `0x02` | `PhysicalFrame` | 4 KB or 2 MB physical memory page frame |
| `0x03` | `PageTable` | `x86_64` paging structure (`PML4`, `PDPT`, `PD`, `PT`) |
| `0x04` | `Endpoint` | Synchronous IPC rendezvous endpoint / service channel |
| `0x05` | `Notification` | Asynchronous atomic signal bitmask |
| `0x06` | `TCB` | Thread Control Block (context, CSpace, VSpace root) |
| `0x07` | `CNode` | Capability table container (256 slots) |
| `0x08` | `IOPort` | Authorized x86 I/O port range |
| `0x09` | `IrqHandler` | Hardware IRQ bind/acknowledge token |
| `0x0A` | `Network` | Per-identity virtual network route/socket token (`Tor` / `WireGuard`) |
| `0x0B` | `File` | Capability-scoped file/directory descriptor within active persona VFS root |

### Rights Bitmask (`mod rights`)

| Bit | Constant | Value | Meaning |
| :--- | :--- | :--- | :--- |
| Bit 0 | `READ` | `0x01` | Inspect data / receive messages / read stream |
| Bit 1 | `WRITE` | `0x02` | Modify data / send messages / write stream |
| Bit 2 | `EXECUTE` | `0x04` | Execute mapped pages (`NX` cleared) |
| Bit 3 | `GRANT` | `0x08` | Duplicate/delegate capability via `copy` |
| Bit 4 | `MINT` | `0x10` | Derive reduced-rights child capability via `mint` |
| Bit 5 | `REVOKE` | `0x20` | Recursively revoke child subtree via `revoke` |
| Mask | `ALL` | `0x3F` | `READ \| WRITE \| EXECUTE \| GRANT \| MINT \| REVOKE` |

---

## 3. Primitive Operations & Error Semantics

All CNode mutations enforce strict precondition checks (`CapabilityError`):

1. **`mint(dest_slot, src_slot, new_rights, new_badge)`**
   - Requires `rights::MINT` on `src_slot` (`MissingMintRight`).
   - Requires `dest_slot` unoccupied (`SlotOccupied`) and in range (`InvalidSlot`).
   - Requires `(new_rights & src.rights) == new_rights` (`RightsEscalation`).
   - Denies altering an existing non-zero `src.badge` (`BadgeImmutable`).
   - Links `child.parent_slot = Some(src_slot as u16)`.
2. **`copy(dest_slot, src_slot)`**
   - Requires `rights::GRANT` on `src_slot` (`MissingGrantRight`).
   - Duplicates descriptor while inheriting parent link.
3. **`move_cap(dest_slot, src_slot)`**
   - Moves capability to `dest_slot` and calls `src.zeroize()` (`CWE-14` volatile scrub).
4. **`revoke(slot)`**
   - Requires `rights::REVOKE` on `slot` (`MissingRevokeRight`).
   - BFS/DFS CDT traversal up to `MAX_DERIVATION_DEPTH = 32` (`MaxDerivationDepthExceeded`), zeroizing all descendants.
5. **`delete(slot)`**
   - Clears single slot and zeroizes descriptor metadata.

---

## 4. Application Manifest Capability Policy (`.happ` v1)

When loading Ring 3 applications (`kernel/src/app_loader.rs`), `verify_and_inspect_happ` enforces least privilege statically *after* Ed25519 signature verification and *before* Ring 3 ELF mapping:
- **Maximum Grants**: `cap_count <= 4` slots per manifest.
- **Forbidden Types for Normal Apps**: `UntypedMemory`, `PhysicalFrame`, `IOPort`, `IrqHandler`, `TCB`, `CNode`, `PageTable` are rejected (`OverPrivilegedManifest`).
- **Forbidden Rights Escalation**: Neither `rights::MINT`, `rights::REVOKE`, nor `rights::GRANT` may be requested in `.happ` app manifests (`net_policy` restricted to `0..=2`).
- **Sensor Isolation**: `allow_camera != 0` or `allow_mic != 0` manifests are refused; runtime sensor syscalls (`SYS_SENSOR_OPEN`) return `-13` (`EACCES`).
- **Memory Cap**: `max_mem_pages <= 512` (`2 MB` ceiling inside Ring 3 arena `0x00800000..0x00A00000`).
- **Compositor `.happ` Specialization**: Only `compositor_svc.happ` may be verified via `verify_and_inspect_compositor_happ`, holding strictly `cap_count == 1` (`PhysicalFrame`, `READ | WRITE`, `net_policy == 0`).
