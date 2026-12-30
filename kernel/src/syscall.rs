// ============================================================================
// Hunt OS - Native x86_64 SYSCALL/SYSRET Engine & Ring 3 ELF64 Runner
// Specs:
// - Intel SDM Vol. 2B SYSCALL / SYSRET; Vol. 3B MSRs IA32_STAR/LSTAR/FMASK
// - Stage 2 4-Level Paging Isolation:
//     * 0x000000..0x7FFFFF (Kernel at 0x100000): Supervisor-Only (U=0)
//     * 0x800000..0x9FFFFF (PD1[4] Ring 3 Arena): User-Accessible (U=1)
// ============================================================================

use core::arch::asm;
use core::ptr::{addr_of_mut, read_volatile, write_bytes, write_volatile};
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::capability::{rights, CNode, Capability, CapabilityType};
use crate::gui::argb::{ArgbBlitter, ArgbRect};
use crate::gui::display::{
    DamageRect, BACK_SURFACE_PHYS, FRONT_SURFACE_PHYS, LOGICAL_H, LOGICAL_STRIDE, LOGICAL_W,
    MAX_DAMAGE_RECTS, SURFACE_BYTES, TRUSTED_BAR_PX,
};
use crate::gui::wm::{FloatingWinSnapshot, MAX_FLOAT_WINS};
use crate::serial_print;

pub const USER_ARENA_BASE: u64 = 0x0080_0000;
pub const USER_ARENA_END: u64 = 0x00A0_0000;
pub const USER_STACK_TOP: u64 = 0x009F_0000;

/// Extended dynamic Ring 3 arena (`48 MiB..60 MiB`, 6x 2 MiB PDEs at PD1[24..30])
/// mapped `U=1` only up to manifest `max_mem_pages` when explicitly authorized.
pub const EXTENDED_ARENA_BASE: u64 = 0x0300_0000;
pub const EXTENDED_ARENA_MAX_BYTES: usize = 12 * 1024 * 1024;
/// Strictly supervisor-only (`U=0`) 4 MiB physical staging window for ATA `.happ` signature verification.
pub const EXTENDED_DISK_STAGING_PHYS: u64 = 0x03C0_0000;
pub const EXTENDED_DISK_STAGING_BYTES: usize = 4 * 1024 * 1024;

pub const APP_SHM_BASE: u64 = 0x00A8_0000;
pub const APP_SHM_PAGES: usize = 32;
pub const APP_SHM_STRIDE: u64 = (APP_SHM_PAGES as u64) * 4096;
pub const MAX_APP_SHM_SURFACES: usize = 4;
pub const APP_SHM_HDR_MAGIC: u32 = 0x4853_484D; // "HSHM"
pub const APP_SHM_HDR_SIZE: usize = 16;

const IA32_EFER: u32 = 0xC000_0080;
const IA32_STAR: u32 = 0xC000_0081;
const IA32_LSTAR: u32 = 0xC000_0082;
const IA32_FMASK: u32 = 0xC000_0084;

pub const SYS_CAP_IDENTIFY: u64 = 0x06;
pub const SYS_YIELD: u64 = 0x50;
pub const SYS_TIME: u64 = 0x51;
pub const SYS_WRITE: u64 = 0x5F;
pub const SYS_GETPID: u64 = 0x60;
pub const SYS_EXIT: u64 = 0x61;
pub const SYS_READ: u64 = 0x62;
pub const SYS_SENSOR_OPEN: u64 = 0x63;
pub const SYS_FB_STATE: u64 = 0x65;
pub const SYS_FB_PRESENT: u64 = 0x66;
pub const SYS_READ_KEY: u64 = 0x67;
pub const SYS_SURFACE_INFO: u64 = 0x68;
pub const SYS_NET_SOCKET: u64 = 0x70;
pub const SYS_NET_CONNECT: u64 = 0x71;
pub const SYS_NET_SEND: u64 = 0x72;
pub const SYS_NET_RECV: u64 = 0x73;
pub const SYS_NET_CLOSE: u64 = 0x74;
pub const SYS_NET_POLL: u64 = 0x75;
pub const SYS_GETRANDOM: u64 = 0x76;
pub const SYS_VAULT_WRITE: u64 = 0x77;
pub const SYS_MMAP_EXT: u64 = 0x78;
pub const SYS_THREAD_SPAWN: u64 = 0x79;
pub const SYS_FUTEX_WAIT: u64 = 0x7A;
pub const SYS_FUTEX_WAKE: u64 = 0x7B;
pub const SYS_VAULT_READ: u64 = 0x7C;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SharedSurfaceDesc {
    pub surface_base: u64,
    pub max_bytes: u32,
    pub max_w: u16,
    pub max_h: u16,
    pub surface_id: u16,
    pub header_bytes: u16,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct AppShmSurfaceHeader {
    pub magic: u32,
    pub width: u16,
    pub height: u16,
    pub stride: u16,
    pub format: u8,
    pub owner_pid: u8,
    pub dirty_seq: u32,
}

const ZERO_U8: AtomicU8 = AtomicU8::new(0);
static FOCUSED_KEY_PID: AtomicU64 = AtomicU64::new(0);
static FOCUSED_APP_CAP_COUNT: AtomicU8 = AtomicU8::new(0);
static KEY_QUEUE_OWNER: AtomicU64 = AtomicU64::new(0);
static KEY_QUEUE_LEN: AtomicU8 = AtomicU8::new(0);
static OVERLAY_ACTIVE: AtomicU8 = AtomicU8::new(0);
static KEY_QUEUE: [AtomicU8; 32] = [ZERO_U8; 32];

/// Kernel Trusted Input API: assign keyboard focus target PID and clear prior app keystrokes.
pub fn set_focused_input_pid(pid: u64) {
    clear_focused_keystrokes();
    FOCUSED_KEY_PID.store(pid, Ordering::Release);
    KEY_QUEUE_OWNER.store(pid, Ordering::Release);
}

pub fn set_focused_app_cap_count(count: usize) {
    FOCUSED_APP_CAP_COUNT.store(count.min(255) as u8, Ordering::Release);
}

pub fn focused_app_cap_count() -> usize {
    FOCUSED_APP_CAP_COUNT.load(Ordering::Acquire) as usize
}

pub fn focused_input_pid() -> u64 {
    FOCUSED_KEY_PID.load(Ordering::Acquire)
}

/// Overlay toggle marker: overlays NEVER gain keystroke access even when visible.
pub fn set_overlay_present(active: bool) {
    OVERLAY_ACTIVE.store(if active { 1 } else { 0 }, Ordering::Release);
}

pub fn is_overlay_present() -> bool {
    OVERLAY_ACTIVE.load(Ordering::Acquire) != 0
}

pub fn clear_focused_keystrokes() {
    KEY_QUEUE_LEN.store(0, Ordering::Release);
    for slot in &KEY_QUEUE {
        slot.store(0, Ordering::Release);
    }
}

/// Push a hardware keystroke from the kernel directly to the focused app's queue.
pub fn deliver_hardware_key_to_focused(ch: u8) -> Result<u64, &'static str> {
    let target = FOCUSED_KEY_PID.load(Ordering::Acquire);
    if target == 0 || target == 103 {
        return Err("No focusable app owns kernel keyboard input");
    }
    if KEY_QUEUE_OWNER.load(Ordering::Acquire) != target {
        clear_focused_keystrokes();
        KEY_QUEUE_OWNER.store(target, Ordering::Release);
    }
    let len = KEY_QUEUE_LEN.load(Ordering::Acquire) as usize;
    if len >= KEY_QUEUE.len() {
        return Err("Focused keystroke queue full");
    }
    KEY_QUEUE[len].store(ch, Ordering::Release);
    KEY_QUEUE_LEN.store((len + 1) as u8, Ordering::Release);
    Ok(target)
}

pub fn trusted_key_queue_remaining() -> usize {
    KEY_QUEUE_LEN.load(Ordering::Acquire) as usize
}

/// Snapshot transferred cleanly into Ring 3 compositor buffer via `SYS_FB_STATE`.
/// Contains ONLY renderable UI state & logical 640x480x16 surface metadata (no kernel pointers).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GuiRenderSnapshot {
    pub surface_base: u64,
    pub fb_base: u64,
    pub surface_stride: u32,
    pub logical_w: u32,
    pub logical_h: u32,
    pub trusted_bar_px: u32,
    pub mode: u32, // 0=normal render, 1=trusted_bar_attack_probe, 2=crash_probe(#UD), 4=known_pattern
    pub accent_color: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub flags: u32, // bit0: wifi, bit1: bt, bit2: vpn, bit3: tor, bit4: sas_armed
    pub persona_idx: u8,
    pub persona_name: [u8; 16],
    pub persona_name_len: u8,
    pub active_cmd: [u8; 80],
    pub active_cmd_len: u16,
    pub terminal_len: u16,
    pub terminal_text: [u8; 1536],
    pub app_len: u16,
    pub app_text: [u8; 512],
    pub frame_hash_out: u64,
    pub focused_pane: u8,
    pub wm_layout_mode: u8,
    pub persona_frame_fg: u8,
    pub _wm_pad: u8,
    pub supervisor_restarts: u32,
    pub floating_mode: u8,
    pub floating_count: u8,
    pub _float_pad: [u8; 2],
    pub z_order: [u8; MAX_FLOAT_WINS],
    pub floating_wins: [FloatingWinSnapshot; MAX_FLOAT_WINS],
}

impl GuiRenderSnapshot {
    pub const fn empty() -> Self {
        Self {
            surface_base: BACK_SURFACE_PHYS,
            fb_base: 0,
            surface_stride: LOGICAL_STRIDE as u32,
            logical_w: LOGICAL_W as u32,
            logical_h: LOGICAL_H as u32,
            trusted_bar_px: TRUSTED_BAR_PX as u32,
            mode: 0,
            accent_color: 14, // SkyCyan palette index
            cursor_x: 320,
            cursor_y: 240,
            flags: 0,
            persona_idx: 0,
            persona_name: [0; 16],
            persona_name_len: 0,
            active_cmd: [0; 80],
            active_cmd_len: 0,
            terminal_len: 0,
            terminal_text: [0; 1536],
            app_len: 0,
            app_text: [0; 512],
            frame_hash_out: 0,
            focused_pane: 0,
            wm_layout_mode: 0,
            persona_frame_fg: 15,
            _wm_pad: 0,
            supervisor_restarts: 0,
            floating_mode: 0,
            floating_count: 0,
            _float_pad: [0; 2],
            z_order: [0, 1, 2, 3],
            floating_wins: [FloatingWinSnapshot::empty(); MAX_FLOAT_WINS],
        }
    }
}

#[repr(C, align(4096))]
struct LogicalSurfacePageTable {
    pt: [u64; 512],
}

static mut SURFACE_PT: LogicalSurfacePageTable = LogicalSurfacePageTable { pt: [0; 512] };
static mut ACTIVE_GUI_SNAPSHOT: GuiRenderSnapshot = GuiRenderSnapshot::empty();
static mut ACTIVE_DAMAGE_RECTS: [DamageRect; MAX_DAMAGE_RECTS] =
    [DamageRect { x: 0, y: 0, w: 0, h: 0 }; MAX_DAMAGE_RECTS];
static mut ACTIVE_DAMAGE_COUNT: usize = 0;

pub const APP_STDOUT_CAP: usize = 2048;

extern "C" {
    fn syscall_entry_asm();
    fn hunt_enter_usermode_trampoline(entry_rip: u64, user_rsp: u64) -> i32;
    fn hunt_sse2_copy_span(dst: *mut u32, src: *const u32, count: usize);
    fn hunt_sse2_blend_span(dst: *mut u32, src: *const u32, count: usize);
    fn hunt_sse2_fill_blend_span(dst: *mut u32, argb: u32, count: usize);
}

struct UserContext {
    pid: u64,
    coarse_clock_ms: u64,
    cnode: CNode,
    stdout_buf: [u8; APP_STDOUT_CAP],
    stdout_len: usize,
    sensor_denied_count: u32,
    keystroke_denied_count: u32,
    net_denied_count: u32,
    trace_tokens: [u8; 32],
    trace_len: usize,
    net_policy: u8,
    ext_limit_bytes: usize,
    ext_mapped_bytes: usize,
    thread_count: usize,
    thread_entries: [u64; 8],
    futex_woken: u32,
}

static mut ACTIVE_USER: UserContext = UserContext {
    pid: 0,
    coarse_clock_ms: 1_764_800_000_000,
    cnode: CNode::new(),
    stdout_buf: [0u8; APP_STDOUT_CAP],
    stdout_len: 0,
    sensor_denied_count: 0,
    keystroke_denied_count: 0,
    net_denied_count: 0,
    trace_tokens: [0u8; 32],
    trace_len: 0,
    net_policy: 0,
    ext_limit_bytes: 0,
    ext_mapped_bytes: 0,
    thread_count: 1,
    thread_entries: [0; 8],
    futex_woken: 0,
};

static mut RING3_NET: crate::net::ring3_net::Ring3NetBroker =
    crate::net::ring3_net::Ring3NetBroker::new();

fn with_ring3_net<R>(f: impl FnOnce(&mut crate::net::ring3_net::Ring3NetBroker) -> R) -> R {
    // SAFETY: Single-threaded kernel-serialized access to Ring 3 network broker. Logged as UNSAFE-0018.
    unsafe { f(&mut *addr_of_mut!(RING3_NET)) }
}

pub fn set_ring3_net_tunnel_state(tor_up: bool, wg_up: bool, tor_only_dns: bool) {
    with_ring3_net(|net| net.set_tunnel_state(tor_up, wg_up, tor_only_dns));
}

pub fn ring3_net_stats() -> (u64, u64) {
    with_ring3_net(|net| (net.killswitch.packets_forwarded, net.killswitch.packets_dropped))
}

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: MSR index verified against Intel SDM Vol. 3B (EFER/STAR/LSTAR/FMASK). Logged as UNSAFE-0018.
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    // SAFETY: MSR index verified against Intel SDM Vol. 3B (EFER/STAR/LSTAR/FMASK). Logged as UNSAFE-0018.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") lo, in("edx") hi, options(nomem, nostack, preserves_flags));
    }
}

/// Configure IA32_EFER.SCE, STAR, LSTAR, and FMASK for Ring 3 <-> Ring 0 transitions.
pub fn init_syscalls() -> Result<(), &'static str> {
    // SAFETY: Single-threaded boot initialization of x86_64 SYSCALL/SYSRET MSRs. Logged as UNSAFE-0018.
    unsafe {
        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | 0x01); // EFER.SCE = 1

        // STAR[47:32] = 0x0008 (SYSCALL CS=0x08, SS=0x10)
        // STAR[63:48] = 0x0010 (SYSRET 64-bit CS=(0x10+16)|3 = 0x23, SS=(0x10+8)|3 = 0x1B)
        let star: u64 = (0x0010u64 << 48) | (0x0008u64 << 32);
        wrmsr(IA32_STAR, star);
        wrmsr(IA32_LSTAR, syscall_entry_asm as *const () as u64);
        wrmsr(IA32_FMASK, 0x0200); // Mask IF upon kernel entry
    }
    Ok(())
}

/// Grant or revoke Ring 3 user bit on PD1[4] (0x800000..0x9FFFFF) and optional extended arena PD1[24..30]
/// (0x0300_0000..0x03BF_FFFF), keeping kernel PD1[0] and disk staging PD1[30..32] strictly supervisor-only.
fn set_user_arena_mapping(allow_user: bool, ext_bytes: usize) {
    const PML4_0: *mut u64 = 0x2000 as *mut u64;
    const PDPT_0: *mut u64 = 0x3000 as *mut u64;
    const PD1_4: *mut u64 = 0x4020 as *mut u64;
    const PD1_EXT_BASE: *mut u64 = 0x40C0 as *mut u64; // PD1[24] -> 0x0300_0000
    let ext_pdes = if allow_user {
        ((ext_bytes.min(EXTENDED_ARENA_MAX_BYTES) + 0x1F_FFFF) / 0x20_0000).min(6)
    } else {
        0
    };

    // SAFETY: Modifying Stage 2 identity-mapped paging tables at 0x2000/0x3000/0x4020/0x40C0.. with TLB reload. Logged as UNSAFE-0018.
    unsafe {
        let pml4 = read_volatile(PML4_0);
        let pdpt = read_volatile(PDPT_0);
        let pd4 = read_volatile(PD1_4);
        if allow_user {
            write_volatile(PML4_0, pml4 | 0x04);
            write_volatile(PDPT_0, pdpt | 0x04);
            write_volatile(PD1_4, pd4 | 0x04);
            for i in 0..6usize {
                let p = PD1_EXT_BASE.add(i);
                let val = read_volatile(p);
                write_volatile(p, if i < ext_pdes { val | 0x04 } else { val & !0x04 });
            }
        } else {
            for i in 0..6usize {
                let p = PD1_EXT_BASE.add(i);
                write_volatile(p, read_volatile(p) & !0x04);
            }
            write_volatile(PD1_4, pd4 & !0x04);
            write_volatile(PDPT_0, pdpt & !0x04);
            write_volatile(PML4_0, pml4 & !0x04);
        }
        asm!("mov rax, cr3; mov cr3, rax", out("rax") _, options(nostack));
    }
}

#[derive(Clone, Copy)]
enum SurfaceAccessMode {
    Disabled,
    Compositor,
    AppShm { rw_mask: u8, ro_mask: u8 },
}

/// Bind an app's `SharedSurface` capability to physical slot `shm_slot` (`0..MAX_APP_SHM_SURFACES`).
pub fn assign_app_surface_cap(caps: &mut [Capability], shm_slot: usize) -> Result<u64, &'static str> {
    if shm_slot >= MAX_APP_SHM_SURFACES {
        return Err("Invalid SHM surface slot");
    }
    let addr = APP_SHM_BASE + (shm_slot as u64) * APP_SHM_STRIDE;
    for cap in caps.iter_mut() {
        if cap.cap_type == CapabilityType::SharedSurface && !cap.is_revoked {
            cap.object_ptr = addr;
            cap.badge = shm_slot as u16;
            return Ok(addr);
        }
    }
    Err("App lacks SharedSurface capability")
}

pub fn shm_slot_addr(shm_slot: usize) -> u64 {
    APP_SHM_BASE + (shm_slot as u64) * APP_SHM_STRIDE
}

/// Reset an app shared-memory surface slot cleanly from kernel mode.
pub fn reset_app_shm_surface(shm_slot: usize) {
    if shm_slot >= MAX_APP_SHM_SURFACES {
        return;
    }
    let off = (shm_slot_addr(shm_slot) - BACK_SURFACE_PHYS) as usize;
    let _ = with_pd1_5_window(|mem, _| {
        mem[off..off + APP_SHM_STRIDE as usize].fill(0);
    });
}

/// Read an app SHM surface 4bpp pixel + sequence digest from kernel mode for audit/tests.
pub fn inspect_app_shm_surface(shm_slot: usize, x: usize, y: usize) -> Option<(u32, u8)> {
    if shm_slot >= MAX_APP_SHM_SURFACES {
        return None;
    }
    let base_off = (shm_slot_addr(shm_slot) - BACK_SURFACE_PHYS) as usize;
    with_pd1_5_window(|mem, _| {
        let s = &mem[base_off..base_off + APP_SHM_STRIDE as usize];
        let magic = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        let w = u16::from_le_bytes([s[4], s[5]]) as usize;
        let h = u16::from_le_bytes([s[6], s[7]]) as usize;
        let stride = u16::from_le_bytes([s[8], s[9]]) as usize;
        let seq = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
        if magic != APP_SHM_HDR_MAGIC || w == 0 || h == 0 || stride == 0 {
            return None;
        }
        let px = if x < w && y < h {
            let off = APP_SHM_HDR_SIZE + y * stride + (x >> 1);
            let b = *s.get(off)?;
            if (x & 1) == 0 { b & 0x0F } else { (b >> 4) & 0x0F }
        } else {
            0
        };
        Some((seq, px))
    })
}

/// Enforce Kernel Trusted Bar + per-app Shared-Memory Surface isolation via x86_64 4KB page tables.
/// `PD1[5]` (`0x00A0_0000..0x00BF_FFFF`):
///   - Pages `0..3` (`0x00A0_0000..0x00A0_2FFF`, Trusted Bar rows `0..23`): ALWAYS `U=0` Supervisor-Only!
///   - Pages `3..60` (`0x00A0_3000..0x00A3_BFFF`, client framebuffer): `U=1, RW` ONLY for Compositor!
///   - Pages `60..128` (`0x00A4_0000` Front Buffer): ALWAYS `U=0` Supervisor-Only!
///   - Pages `128..256` (4x 128 KiB App SHM surfaces):
///       * Compositor: `U=1, RO` (`0x05`) so compositor reads & z-order composites while holding only FB cap
///       * Ring 3 App: `U=1, RW` (`0x07`) ONLY on slots unlocked by its `SharedSurface` capability; `U=0` elsewhere!
fn set_user_logical_surface_mapping(mode: SurfaceAccessMode) {
    const PD1_5: *mut u64 = 0x4028 as *mut u64;
    // SAFETY: Splitting PD1[5] cleanly so Trusted Bar & foreign app SHM surfaces stay U=0 Supervisor-Only. Logged as UNSAFE-0018.
    unsafe {
        match mode {
            SurfaceAccessMode::Disabled => {
                write_volatile(PD1_5, BACK_SURFACE_PHYS | 0x83);
            }
            SurfaceAccessMode::Compositor => {
                let pt_ptr = addr_of_mut!(SURFACE_PT.pt) as *mut u64;
                for i in 0..512usize {
                    let phys = BACK_SURFACE_PHYS + (i as u64) * 4096;
                    let flags = if (3..60).contains(&i) {
                        0x07u64
                    } else if (128..256).contains(&i) {
                        0x05u64
                    } else {
                        0x03u64
                    };
                    write_volatile(pt_ptr.add(i), phys | flags);
                }
                write_volatile(PD1_5, (pt_ptr as u64) | 0x07);
            }
            SurfaceAccessMode::AppShm { rw_mask, ro_mask } => {
                let pt_ptr = addr_of_mut!(SURFACE_PT.pt) as *mut u64;
                for i in 0..512usize {
                    let phys = BACK_SURFACE_PHYS + (i as u64) * 4096;
                    let mut flags = 0x03u64;
                    if (128..256).contains(&i) {
                        let slot = (i - 128) / APP_SHM_PAGES;
                        if (rw_mask & (1u8 << slot)) != 0 {
                            flags = 0x07u64;
                        } else if (ro_mask & (1u8 << slot)) != 0 {
                            flags = 0x05u64;
                        }
                    }
                    write_volatile(pt_ptr.add(i), phys | flags);
                }
                write_volatile(PD1_5, (pt_ptr as u64) | 0x07);
            }
        }
        asm!("mov rax, cr3; mov cr3, rax", out("rax") _, options(nostack));
    }
}

fn with_pd1_5_window<R>(f: impl FnOnce(&mut [u8], &[DamageRect]) -> R) -> R {
    // SAFETY: `0x00A0_0000..0x00B0_0000` (`1 MiB` inside Stage 2 identity-mapped PD1[5]) covers
    // back surface (`+0`), front surface (`+0x40000`), and app SHM slots `0..3` (`+0x80000..+0x100000`). Logged as UNSAFE-0018.
    unsafe {
        let mem = core::slice::from_raw_parts_mut(BACK_SURFACE_PHYS as *mut u8, 0x0010_0000);
        let cnt = ACTIVE_DAMAGE_COUNT.min(MAX_DAMAGE_RECTS);
        let rects = core::slice::from_raw_parts(addr_of_mut!(ACTIVE_DAMAGE_RECTS) as *const DamageRect, cnt);
        f(mem, rects)
    }
}

/// Provide safe mutable access to `(back, front, damage_rects)` without exposing `unsafe` to display logic.
pub fn with_display_surfaces<R>(
    zero_buffers: bool,
    f: impl FnOnce(&mut [u8], &mut [u8], &[DamageRect]) -> R,
) -> R {
    with_pd1_5_window(|mem, rects| {
        let front_off = (FRONT_SURFACE_PHYS - BACK_SURFACE_PHYS) as usize;
        let (back_area, front_area) = mem.split_at_mut(front_off);
        let back = &mut back_area[..SURFACE_BYTES];
        let front = &mut front_area[..SURFACE_BYTES];
        if zero_buffers {
            back.fill(0);
            front.fill(0);
        }
        f(back, front, rects)
    })
}

pub const ARGB_BACK_PHYS: u64 = 0x0100_0000;
pub const ARGB_WALLPAPER_PHYS: u64 = 0x0180_0000;
pub const ARGB_CACHE_PHYS: u64 = 0x0200_0000;
pub const MAX_ARGB_PIXELS: usize = 1920 * 1080;

fn kernel_sse2_copy_span(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    // SAFETY: CR4.OSFXSR=1 set in Stage 2; bounds clamped via `.min()`; IRQ handlers are `-sse2`. Logged as UNSAFE-0018.
    unsafe {
        hunt_sse2_copy_span(dst.as_mut_ptr(), src.as_ptr(), n);
    }
}

fn kernel_sse2_fill_span(dst: &mut [u32], argb: u32) {
    dst.fill(argb);
}

fn kernel_sse2_blend_span(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    // SAFETY: CR4.OSFXSR=1 set in Stage 2; bounds clamped via `.min()`; IRQ handlers are `-sse2`. Logged as UNSAFE-0018.
    unsafe {
        hunt_sse2_blend_span(dst.as_mut_ptr(), src.as_ptr(), n);
    }
}

fn kernel_sse2_fill_blend_span(dst: &mut [u32], argb: u32) {
    let n = dst.len();
    // SAFETY: CR4.OSFXSR=1 set in Stage 2; slice len valid; IRQ handlers are `-sse2`. Logged as UNSAFE-0018.
    unsafe {
        hunt_sse2_fill_blend_span(dst.as_mut_ptr(), argb, n);
    }
}

pub const KERNEL_SSE2_BLITTER: ArgbBlitter = ArgbBlitter {
    copy_span: kernel_sse2_copy_span,
    fill_span: kernel_sse2_fill_span,
    blend_span: kernel_sse2_blend_span,
    fill_blend_span: kernel_sse2_fill_blend_span,
};

pub const ARGB_ATLAS_PHYS: u64 = 0x0280_0000;
pub const ARGB_TEMP_WALL_PHYS: u64 = 0x0290_0000;
pub const ARGB_PNG_SCRATCH_PHYS: u64 = 0x02B0_0000;
pub const ARGB_GLYPH_POOL_PHYS: u64 = 0x02BC_0000;

pub struct ArgbAssetArenas<'a> {
    pub atlas_argb: &'a mut [u32],
    pub temp_wall_argb: &'a mut [u32],
    pub png_scratch: &'a mut [u8],
    pub glyph_pool: &'a mut [u8],
}

/// Access dedicated identity-mapped physical RAM ARGB backbuffer, caches & asset arenas (`16..44 MiB`)
/// outside kernel ELF `.bss`, and copy only damaged spans to GOP/LFB MMIO.
pub fn with_argb_full_env<R>(
    width: usize,
    height: usize,
    fb_base: u64,
    fb_pitch_bytes: usize,
    present_damage: &[ArgbRect],
    f: impl FnOnce(&mut [u32], &mut [u32], &mut [u32], ArgbBlitter, ArgbAssetArenas<'_>) -> R,
) -> R {
    let px_count = (width * height).min(MAX_ARGB_PIXELS);
    // SAFETY: Physical 0x0100_0000..0x02C0_0000 lies inside Stage 2 identity-mapped 128 MiB QEMU RAM,
    // cleanly above kernel (1M), Ring 3 arena (8M..10M), and LFB BAR0 (>=3G). Logged as UNSAFE-0018.
    unsafe {
        let back = core::slice::from_raw_parts_mut(ARGB_BACK_PHYS as *mut u32, px_count);
        let wallpaper = core::slice::from_raw_parts_mut(ARGB_WALLPAPER_PHYS as *mut u32, px_count);
        let cache = core::slice::from_raw_parts_mut(ARGB_CACHE_PHYS as *mut u32, MAX_ARGB_PIXELS);
        let assets = ArgbAssetArenas {
            atlas_argb: core::slice::from_raw_parts_mut(ARGB_ATLAS_PHYS as *mut u32, 262_144),
            temp_wall_argb: core::slice::from_raw_parts_mut(ARGB_TEMP_WALL_PHYS as *mut u32, 524_288),
            png_scratch: core::slice::from_raw_parts_mut(ARGB_PNG_SCRATCH_PHYS as *mut u8, 786_432),
            glyph_pool: core::slice::from_raw_parts_mut(ARGB_GLYPH_POOL_PHYS as *mut u8, 262_144),
        };
        let res = f(back, wallpaper, cache, KERNEL_SSE2_BLITTER, assets);

        if fb_base != 0 && (fb_base & 3) == 0 && !present_damage.is_empty() {
            let lfb_stride = (fb_pitch_bytes / 4).max(width);
            let lfb_ptr = fb_base as *mut u32;
            for rect in present_damage {
                let x0 = (rect.x.max(0) as usize).min(width);
                let y0 = (rect.y.max(0) as usize).min(height);
                let x1 = ((rect.x + rect.w).max(0) as usize).min(width);
                let y1 = ((rect.y + rect.h).max(0) as usize).min(height);
                if x1 <= x0 || y1 <= y0 {
                    continue;
                }
                let span_w = x1 - x0;
                for y in y0..y1 {
                    let src_ptr = back.as_ptr().add(y * width + x0);
                    let dst_ptr = lfb_ptr.add(y * lfb_stride + x0);
                    hunt_sse2_copy_span(dst_ptr, src_ptr, span_w);
                }
            }
        }
        res
    }
}

pub fn with_argb_glass_buffers<R>(
    width: usize,
    height: usize,
    fb_base: u64,
    fb_pitch_bytes: usize,
    present_damage: &[ArgbRect],
    f: impl FnOnce(&mut [u32], &mut [u32], &mut [u32], ArgbBlitter) -> R,
) -> R {
    with_argb_full_env(width, height, fb_base, fb_pitch_bytes, present_damage, |b, w, c, bl, _| f(b, w, c, bl))
}

fn is_valid_user_slice_ctx(ptr: u64, len: u64, ext_mapped_bytes: usize) -> bool {
    if len == 0 || len > 4096 {
        return false;
    }
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    if ptr >= USER_ARENA_BASE && end <= USER_ARENA_END {
        return true;
    }
    if ext_mapped_bytes > 0 {
        let ext_end = EXTENDED_ARENA_BASE + (ext_mapped_bytes.min(EXTENDED_ARENA_MAX_BYTES) as u64);
        if ptr >= EXTENDED_ARENA_BASE && end <= ext_end {
            return true;
        }
    }
    false
}

fn is_valid_user_slice(ptr: u64, len: u64) -> bool {
    // SAFETY: Single-threaded Ring 0 check inside syscall dispatcher / validation. Logged as UNSAFE-0018.
    let ext = unsafe { (*addr_of_mut!(ACTIVE_USER)).ext_mapped_bytes };
    is_valid_user_slice_ctx(ptr, len, ext)
}

#[no_mangle]
pub extern "C" fn rust_syscall_dispatcher(id: u64, arg0: u64, arg1: u64, arg2: u64) -> isize {
    // SAFETY: Serialized kernel execution inside synchronous syscall gate; user pointers bounds-checked. Logged as UNSAFE-0018.
    unsafe {
        let ctx = &mut *addr_of_mut!(ACTIVE_USER);
        let tok: u8 = match id {
            SYS_WRITE => 0,
            SYS_GETPID => 1,
            SYS_TIME => 2,
            SYS_CAP_IDENTIFY => 3,
            SYS_READ => 4,
            SYS_EXIT => 5,
            SYS_SENSOR_OPEN => 6,
            _ => 7,
        };
        if ctx.trace_len < ctx.trace_tokens.len() {
            ctx.trace_tokens[ctx.trace_len] = tok;
            ctx.trace_len += 1;
        }
        match id {
            SYS_WRITE => {
                if arg0 != 1 && arg0 != 2 {
                    return -9; // EBADF
                }
                if !is_valid_user_slice(arg1, arg2) {
                    return -14; // EFAULT: Kernel/OOB pointer rejected!
                }
                let slice = core::slice::from_raw_parts(arg1 as *const u8, arg2 as usize);
                if let Ok(s) = core::str::from_utf8(slice) {
                    let _ = serial_print(s);
                }
                let avail = APP_STDOUT_CAP.saturating_sub(ctx.stdout_len);
                let copy_len = slice.len().min(avail);
                if copy_len > 0 {
                    ctx.stdout_buf[ctx.stdout_len..ctx.stdout_len + copy_len]
                        .copy_from_slice(&slice[..copy_len]);
                    ctx.stdout_len += copy_len;
                }
                slice.len() as isize
            }
            SYS_GETPID => ctx.pid as isize,
            SYS_TIME => ctx.coarse_clock_ms as isize,
            SYS_CAP_IDENTIFY => {
                let slot = arg0 as usize;
                match ctx.cnode.get(slot) {
                    Ok(cap) => cap.rights as isize,
                    Err(_) => -1, // EINVAL / empty slot
                }
            }
            SYS_SENSOR_OPEN => {
                // Require explicit IOPort sensor capability in slot 3 (Camera=1, Mic=2)
                if let Ok(cap) = ctx.cnode.get(3) {
                    if cap.cap_type == CapabilityType::IOPort && (cap.rights & rights::READ) != 0 {
                        return 0;
                    }
                }
                ctx.sensor_denied_count = ctx.sensor_denied_count.saturating_add(1);
                -13 // EACCES: Sensor denied by capability manifest
            }
            SYS_READ => {
                if !is_valid_user_slice(arg1, arg2) {
                    return -14;
                }
                0
            }
            SYS_FB_STATE => {
                // Verify caller holds slot 0 PhysicalFrame capability (READ | WRITE)
                let slot = arg0 as usize;
                let has_fb_cap = match ctx.cnode.get(slot) {
                    Ok(cap) => {
                        cap.cap_type == CapabilityType::PhysicalFrame
                            && (cap.rights & (rights::READ | rights::WRITE))
                                == (rights::READ | rights::WRITE)
                    }
                    Err(_) => false,
                };
                if !has_fb_cap {
                    return -1; // EPERM: Missing framebuffer capability
                }
                let sz = core::mem::size_of::<GuiRenderSnapshot>() as u64;
                if arg2 != sz || !is_valid_user_slice(arg1, arg2) {
                    return -14; // EFAULT
                }
                core::ptr::copy_nonoverlapping(
                    addr_of_mut!(ACTIVE_GUI_SNAPSHOT) as *const GuiRenderSnapshot,
                    arg1 as *mut GuiRenderSnapshot,
                    1,
                );
                0
            }
            SYS_FB_PRESENT => {
                let slot = arg0 as usize;
                let has_fb_cap = match ctx.cnode.get(slot) {
                    Ok(cap) => {
                        cap.cap_type == CapabilityType::PhysicalFrame
                            && (cap.rights & (rights::READ | rights::WRITE))
                                == (rights::READ | rights::WRITE)
                    }
                    Err(_) => false,
                };
                if !has_fb_cap {
                    return -1; // EPERM
                }
                let count = arg2 as usize;
                if count == 0 || count > MAX_DAMAGE_RECTS {
                    return -22; // EINVAL
                }
                let byte_len = (count as u64) * (core::mem::size_of::<DamageRect>() as u64);
                if !is_valid_user_slice(arg1, byte_len) {
                    return -14; // EFAULT
                }
                let slice = core::slice::from_raw_parts(arg1 as *const DamageRect, count);
                for r in slice {
                    if (r.y as usize) < TRUSTED_BAR_PX {
                        return -1; // EPERM: Damage rect intrudes on Kernel Trusted Bar rows
                    }
                    let i = ACTIVE_DAMAGE_COUNT.min(MAX_DAMAGE_RECTS);
                    if i < MAX_DAMAGE_RECTS {
                        ACTIVE_DAMAGE_RECTS[i] = *r;
                        ACTIVE_DAMAGE_COUNT = i + 1;
                    }
                }
                0
            }
            SYS_READ_KEY => {
                // Direct kernel-to-focused-app delivery: reject overlays (pid=103) and any unfocused app!
                if !is_valid_user_slice(arg0, arg1) {
                    return -14; // EFAULT
                }
                if ctx.pid == 103 {
                    ctx.keystroke_denied_count = ctx.keystroke_denied_count.saturating_add(1);
                    return -1; // EPERM: Overlays/compositor may never intercept keystrokes
                }
                let focused = FOCUSED_KEY_PID.load(Ordering::Acquire);
                let owner = KEY_QUEUE_OWNER.load(Ordering::Acquire);
                if focused == 0 || ctx.pid != focused || owner != ctx.pid {
                    ctx.keystroke_denied_count = ctx.keystroke_denied_count.saturating_add(1);
                    return -13; // EACCES: Unfocused process cannot read keystrokes
                }
                let req = (arg1 as usize).min(32);
                let avail = KEY_QUEUE_LEN.load(Ordering::Acquire) as usize;
                let drain = req.min(avail);
                let out_slice = core::slice::from_raw_parts_mut(arg0 as *mut u8, drain);
                for (i, dst) in out_slice.iter_mut().enumerate() {
                    *dst = KEY_QUEUE[i].load(Ordering::Acquire);
                }
                // Shift remaining queued keys and zero vacated slots
                for i in 0..avail.saturating_sub(drain) {
                    let v = KEY_QUEUE[i + drain].load(Ordering::Acquire);
                    KEY_QUEUE[i].store(v, Ordering::Release);
                }
                for i in avail.saturating_sub(drain)..KEY_QUEUE.len() {
                    KEY_QUEUE[i].store(0, Ordering::Release);
                }
                KEY_QUEUE_LEN.store(avail.saturating_sub(drain) as u8, Ordering::Release);
                drain as isize
            }
            SYS_SURFACE_INFO => {
                let slot = arg0 as usize;
                let sz = core::mem::size_of::<SharedSurfaceDesc>() as u64;
                if arg2 != sz || !is_valid_user_slice(arg1, arg2) {
                    return -14; // EFAULT
                }
                let ok_slot = match ctx.cnode.get(slot) {
                    Ok(cap)
                        if cap.cap_type == CapabilityType::SharedSurface
                            && !cap.is_revoked
                            && (cap.rights & (rights::READ | rights::WRITE))
                                == (rights::READ | rights::WRITE) =>
                    {
                        let mut found = None;
                        for s in 0..MAX_APP_SHM_SURFACES {
                            if cap.object_ptr == APP_SHM_BASE + (s as u64) * APP_SHM_STRIDE {
                                found = Some((s, cap.object_ptr));
                                break;
                            }
                        }
                        found
                    }
                    _ => None,
                };
                let Some((surf_id, surf_base)) = ok_slot else {
                    return -1; // EPERM: Caller lacks SharedSurface capability
                };
                let desc = SharedSurfaceDesc {
                    surface_base: surf_base,
                    max_bytes: APP_SHM_STRIDE as u32,
                    max_w: 280,
                    max_h: 200,
                    surface_id: surf_id as u16,
                    header_bytes: APP_SHM_HDR_SIZE as u16,
                    _pad: 0,
                };
                core::ptr::copy_nonoverlapping(&desc as *const SharedSurfaceDesc, arg1 as *mut SharedSurfaceDesc, 1);
                0
            }
            SYS_YIELD => {
                core::hint::spin_loop();
                0
            }
            SYS_NET_SOCKET => {
                // arg0 = network cap slot, arg1 = domain (AF_INET=2), arg2 = type (SOCK_STREAM=1)
                let slot = arg0 as usize;
                let has_net = match ctx.cnode.get(slot) {
                    Ok(cap)
                        if !cap.is_revoked
                            && cap.cap_type == CapabilityType::Network
                            && (cap.rights & (rights::READ | rights::WRITE))
                                == (rights::READ | rights::WRITE) =>
                    {
                        true
                    }
                    _ => false,
                };
                if !has_net {
                    ctx.net_denied_count = ctx.net_denied_count.saturating_add(1);
                    return -1; // EPERM: Caller lacks Network(READ | WRITE) capability
                }
                (*addr_of_mut!(RING3_NET)).sys_socket(ctx.net_policy, arg1 as u16, arg2 as u16)
            }
            SYS_NET_CONNECT => {
                // arg0 = fd, arg1 = ipv4 host/network order u32, arg2 = port
                (*addr_of_mut!(RING3_NET)).sys_connect(arg0 as i32, arg1 as u32, arg2 as u16)
            }
            SYS_NET_SEND => {
                if !is_valid_user_slice_ctx(arg1, arg2, ctx.ext_mapped_bytes) {
                    return -14; // EFAULT
                }
                let data = core::slice::from_raw_parts(arg1 as *const u8, arg2 as usize);
                (*addr_of_mut!(RING3_NET)).sys_send(arg0 as i32, data)
            }
            SYS_NET_RECV => {
                if !is_valid_user_slice_ctx(arg1, arg2, ctx.ext_mapped_bytes) {
                    return -14; // EFAULT
                }
                let out = core::slice::from_raw_parts_mut(arg1 as *mut u8, arg2 as usize);
                (*addr_of_mut!(RING3_NET)).sys_recv(arg0 as i32, out)
            }
            SYS_NET_CLOSE => (*addr_of_mut!(RING3_NET)).sys_close(arg0 as i32),
            SYS_NET_POLL => {
                let nfds = arg1 as usize;
                if nfds == 0 || nfds > 16 {
                    return -22; // EINVAL
                }
                let byte_len = (nfds * core::mem::size_of::<crate::net::ring3_net::Ring3PollFd>()) as u64;
                if !is_valid_user_slice_ctx(arg0, byte_len, ctx.ext_mapped_bytes) {
                    return -14; // EFAULT
                }
                let pfds = core::slice::from_raw_parts_mut(
                    arg0 as *mut crate::net::ring3_net::Ring3PollFd,
                    nfds,
                );
                let _timeout_ms = arg2;
                (*addr_of_mut!(RING3_NET)).sys_poll(pfds)
            }
            SYS_GETRANDOM => {
                if !is_valid_user_slice_ctx(arg0, arg1, ctx.ext_mapped_bytes) {
                    return -14; // EFAULT
                }
                let out = core::slice::from_raw_parts_mut(arg0 as *mut u8, arg1 as usize);
                match crate::crypto::csprng::HuntCsprng::new() {
                    Ok(mut rng) => {
                        rng.fill_bytes(out);
                        out.len() as isize
                    }
                    Err(_) => -5,
                }
            }
            SYS_VAULT_WRITE => {
                let slot = arg0 as usize;
                let has_file = match ctx.cnode.get(slot) {
                    Ok(cap)
                        if !cap.is_revoked
                            && cap.cap_type == CapabilityType::File
                            && (cap.rights & (rights::READ | rights::WRITE))
                                == (rights::READ | rights::WRITE) =>
                    {
                        true
                    }
                    _ => false,
                };
                if !has_file {
                    return -1; // EPERM
                }
                let req_sz = core::mem::size_of::<crate::net::ring3_net::Ring3VaultIoReq>() as u64;
                if arg2 != req_sz || !is_valid_user_slice_ctx(arg1, req_sz, ctx.ext_mapped_bytes) {
                    return -14; // EFAULT
                }
                let req = core::ptr::read_unaligned(
                    arg1 as *const crate::net::ring3_net::Ring3VaultIoReq,
                );
                if !is_valid_user_slice_ctx(req.path_ptr, req.path_len, ctx.ext_mapped_bytes)
                    || !is_valid_user_slice_ctx(req.data_ptr, req.data_len, ctx.ext_mapped_bytes)
                {
                    return -14;
                }
                let path = core::slice::from_raw_parts(req.path_ptr as *const u8, req.path_len as usize);
                let data = core::slice::from_raw_parts(req.data_ptr as *const u8, req.data_len as usize);
                (*addr_of_mut!(RING3_NET)).sys_vault_write(path, data, (req.flags & 1) != 0)
            }
            SYS_VAULT_READ => {
                let slot = arg0 as usize;
                let has_file = match ctx.cnode.get(slot) {
                    Ok(cap)
                        if !cap.is_revoked
                            && cap.cap_type == CapabilityType::File
                            && (cap.rights & rights::READ) != 0 =>
                    {
                        true
                    }
                    _ => false,
                };
                if !has_file {
                    return -1;
                }
                let req_sz = core::mem::size_of::<crate::net::ring3_net::Ring3VaultIoReq>() as u64;
                if arg2 != req_sz || !is_valid_user_slice_ctx(arg1, req_sz, ctx.ext_mapped_bytes) {
                    return -14;
                }
                let req = core::ptr::read_unaligned(
                    arg1 as *const crate::net::ring3_net::Ring3VaultIoReq,
                );
                if !is_valid_user_slice_ctx(req.path_ptr, req.path_len, ctx.ext_mapped_bytes)
                    || !is_valid_user_slice_ctx(req.data_ptr, req.data_len, ctx.ext_mapped_bytes)
                {
                    return -14;
                }
                let path = core::slice::from_raw_parts(req.path_ptr as *const u8, req.path_len as usize);
                let out = core::slice::from_raw_parts_mut(req.data_ptr as *mut u8, req.data_len as usize);
                (*addr_of_mut!(RING3_NET)).sys_vault_read(path, out)
            }
            SYS_MMAP_EXT => {
                // arg0 = requested bytes (aligned up to 4 KiB inside dynamic extended Ring 3 arena)
                if arg0 == 0 || ctx.ext_limit_bytes == 0 {
                    return -12; // ENOMEM
                }
                let req_bytes = ((arg0 as usize).saturating_add(4095)) & !4095;
                let Some(new_total) = ctx.ext_mapped_bytes.checked_add(req_bytes) else {
                    return -12;
                };
                if new_total > ctx.ext_limit_bytes || new_total > EXTENDED_ARENA_MAX_BYTES {
                    return -12; // ENOMEM: Exceeds manifest max_mem_pages ceiling
                }
                let base_out = EXTENDED_ARENA_BASE + (ctx.ext_mapped_bytes as u64);
                ctx.ext_mapped_bytes = new_total;
                set_user_arena_mapping(true, new_total);
                write_bytes(base_out as *mut u8, 0, req_bytes);
                base_out as isize
            }
            SYS_THREAD_SPAWN => {
                // Validate entry pointer strictly inside caller's mapped Ring 3 arena (never kernel space!)
                if !is_valid_user_slice_ctx(arg0, 4, ctx.ext_mapped_bytes) {
                    return -14; // EFAULT
                }
                if ctx.thread_count >= ctx.thread_entries.len() {
                    return -11; // EAGAIN
                }
                let tid = ctx.thread_count;
                ctx.thread_entries[tid] = arg0;
                ctx.thread_count += 1;
                tid as isize
            }
            SYS_FUTEX_WAIT => {
                if (arg0 & 3) != 0 || !is_valid_user_slice_ctx(arg0, 4, ctx.ext_mapped_bytes) {
                    return -14;
                }
                let cur = read_volatile(arg0 as *const u32);
                if cur != (arg1 as u32) {
                    return -11; // EAGAIN: value already changed
                }
                core::hint::spin_loop();
                0
            }
            SYS_FUTEX_WAKE => {
                if (arg0 & 3) != 0 || !is_valid_user_slice_ctx(arg0, 4, ctx.ext_mapped_bytes) {
                    return -14;
                }
                let woken = (arg1 as u32).min(8);
                ctx.futex_woken = ctx.futex_woken.saturating_add(woken);
                woken as isize
            }
            _ => -38, // ENOSYS
        }
    }
}

pub struct Ring3ExecutionReport {
    pub exit_code: i32,
    pub sensor_denied_count: u32,
    pub keystroke_denied_count: u32,
    pub net_denied_count: u32,
    pub stdout_snapshot: [u8; 512],
    pub stdout_len: usize,
}

/// Load a validated ELF64 binary into Ring 3 arena (0x0080_0000..0x009F_FFFF), configure CNode,
/// execute in CPL=3 until `SYS_EXIT`, wipe arena, and return captured output/status.
pub fn execute_ring3_elf(
    elf_bytes: &[u8],
    pid: u64,
    coarse_clock_ms: u64,
    granted_caps: &[Capability],
) -> Result<Ring3ExecutionReport, &'static str> {
    execute_ring3_elf_with_opts(elf_bytes, pid, coarse_clock_ms, granted_caps, 1, 512, false)
}

/// Extended Ring 3 launcher supporting dynamic extended arena (`0x0300_0000..0x03BF_FFFF`) & manifest `net_policy`.
pub fn execute_ring3_elf_with_opts(
    elf_bytes: &[u8],
    pid: u64,
    coarse_clock_ms: u64,
    granted_caps: &[Capability],
    net_policy: u8,
    max_mem_pages: u32,
    allow_extended: bool,
) -> Result<Ring3ExecutionReport, &'static str> {
    if elf_bytes.len() < 64 || &elf_bytes[0..4] != b"\x7FELF" {
        return Err("Invalid Ring 3 ELF64 magic");
    }
    if elf_bytes[4] != 2 || elf_bytes[5] != 1 {
        return Err("User ELF must be 64-bit little-endian");
    }

    let e_entry = u64::from_le_bytes(elf_bytes[24..32].try_into().map_err(|_| "ELF header error")?);
    let e_phoff = u64::from_le_bytes(elf_bytes[32..40].try_into().map_err(|_| "ELF phoff error")?) as usize;
    let e_phentsize = u16::from_le_bytes(elf_bytes[54..56].try_into().map_err(|_| "ELF phentsize")?) as usize;
    let e_phnum = u16::from_le_bytes(elf_bytes[56..58].try_into().map_err(|_| "ELF phnum")?) as usize;

    let ext_limit = if allow_extended {
        ((max_mem_pages as usize).saturating_mul(4096)).min(EXTENDED_ARENA_MAX_BYTES)
    } else {
        0
    };
    let in_std_entry = e_entry >= USER_ARENA_BASE && e_entry < USER_ARENA_END;
    let in_ext_entry = allow_extended
        && e_entry >= EXTENDED_ARENA_BASE
        && e_entry < EXTENDED_ARENA_BASE + (ext_limit as u64);
    if (!in_std_entry && !in_ext_entry) || e_phentsize < 56 {
        return Err("Ring 3 entry point outside isolated user arena");
    }

    init_syscalls()?;

    // Verify Stage 2 Supervisor isolation invariant: kernel PD1[0] MUST remain U=0
    // SAFETY: Reading Stage 2 page table directory at 0x4000. Logged as UNSAFE-0018.
    let kernel_pde = unsafe { read_volatile(0x4000 as *const u64) };
    if (kernel_pde & 0x04) != 0 {
        return Err("SECURITY BREACH: Kernel PDE accidentally has User bit set!");
    }

    let mut initial_ext_mapped: usize = 0;

    // Clear user arena and load ELF PT_LOAD segments strictly within authorized user memory
    // SAFETY: Zeroing and populating isolated Ring 3 arena memory. Logged as UNSAFE-0018.
    unsafe {
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);
        if ext_limit > 0 {
            write_bytes(EXTENDED_ARENA_BASE as *mut u8, 0, ext_limit.min(2 * 1024 * 1024));
        }

        for i in 0..e_phnum {
            let ph_delta = i.checked_mul(e_phentsize).ok_or("ELF phentsize multiply overflow")?;
            let ph_off = e_phoff.checked_add(ph_delta).ok_or("ELF phoff overflow")?;
            let ph_end = ph_off.checked_add(56).ok_or("ELF phdr end overflow")?;
            if ph_end > elf_bytes.len() {
                return Err("Truncated Ring 3 ELF program header");
            }
            let p_type = u32::from_le_bytes(elf_bytes[ph_off..ph_off + 4].try_into().map_err(|_| "p_type")?);
            if p_type != 1 {
                continue; // PT_LOAD only
            }
            let p_offset = u64::from_le_bytes(elf_bytes[ph_off + 8..ph_off + 16].try_into().map_err(|_| "p_offset")?) as usize;
            let p_vaddr = u64::from_le_bytes(elf_bytes[ph_off + 16..ph_off + 24].try_into().map_err(|_| "p_vaddr")?);
            let p_filesz = u64::from_le_bytes(elf_bytes[ph_off + 32..ph_off + 40].try_into().map_err(|_| "p_filesz")?) as usize;
            let p_memsz = u64::from_le_bytes(elf_bytes[ph_off + 40..ph_off + 48].try_into().map_err(|_| "p_memsz")?) as usize;

            let seg_end = p_vaddr.checked_add(p_memsz as u64).ok_or("ELF segment overflow")?;
            let ok_std = p_vaddr >= USER_ARENA_BASE && seg_end <= USER_STACK_TOP;
            let ok_ext = allow_extended
                && p_vaddr >= EXTENDED_ARENA_BASE
                && seg_end <= EXTENDED_ARENA_BASE + (ext_limit as u64);
            if !ok_std && !ok_ext {
                return Err("SECURITY REJECT: Ring 3 ELF PT_LOAD escapes isolated user arena!");
            }
            if ok_ext {
                let needed = (seg_end - EXTENDED_ARENA_BASE) as usize;
                let aligned = (needed.saturating_add(4095)) & !4095;
                if aligned > initial_ext_mapped {
                    write_bytes(
                        (EXTENDED_ARENA_BASE as *mut u8).add(initial_ext_mapped),
                        0,
                        aligned - initial_ext_mapped,
                    );
                    initial_ext_mapped = aligned;
                }
            }
            if p_offset.saturating_add(p_filesz) > elf_bytes.len() || p_filesz > p_memsz {
                return Err("Invalid Ring 3 ELF segment bounds");
            }
            core::ptr::copy_nonoverlapping(
                elf_bytes[p_offset..p_offset + p_filesz].as_ptr(),
                p_vaddr as *mut u8,
                p_filesz,
            );
        }

        let ctx = &mut *addr_of_mut!(ACTIVE_USER);
        ctx.pid = pid;
        ctx.coarse_clock_ms = coarse_clock_ms;
        ctx.cnode = CNode::new();
        for (slot, cap) in granted_caps.iter().enumerate() {
            if slot < 16 {
                ctx.cnode.slots[slot] = *cap;
            }
        }
        ctx.stdout_len = 0;
        ctx.sensor_denied_count = 0;
        ctx.keystroke_denied_count = 0;
        ctx.net_denied_count = 0;
        ctx.trace_len = 0;
        ctx.net_policy = net_policy;
        ctx.ext_limit_bytes = ext_limit;
        ctx.ext_mapped_bytes = initial_ext_mapped;
        ctx.thread_count = 1;
        ctx.futex_woken = 0;
        (*addr_of_mut!(RING3_NET)).reset_per_process();
    }

    let mut rw_mask: u8 = 0;
    let mut ro_mask: u8 = 0;
    for cap in granted_caps.iter().take(16) {
        if cap.cap_type == CapabilityType::SharedSurface && !cap.is_revoked {
            for s in 0..MAX_APP_SHM_SURFACES {
                if cap.object_ptr == APP_SHM_BASE + (s as u64) * APP_SHM_STRIDE {
                    if (cap.rights & (rights::READ | rights::WRITE)) == (rights::READ | rights::WRITE) {
                        rw_mask |= 1u8 << s;
                    } else if (cap.rights & rights::READ) != 0 {
                        ro_mask |= 1u8 << s;
                    }
                }
            }
        }
    }

    set_user_arena_mapping(true, initial_ext_mapped);
    set_user_logical_surface_mapping(SurfaceAccessMode::AppShm { rw_mask, ro_mask });
    // SAFETY: Entering isolated Ring 3 ELF payload mapped inside PD1[4]. Logged as UNSAFE-0018.
    let exit_code = unsafe { hunt_enter_usermode_trampoline(e_entry, USER_STACK_TOP) };
    set_user_logical_surface_mapping(SurfaceAccessMode::Disabled);
    set_user_arena_mapping(false, 0);

    // Cryptographic / volatile zeroize of Ring 3 arenas after execution
    // SAFETY: Clearing ephemeral user arena memory post-exit. Logged as UNSAFE-0018.
    let (sensor_denied_count, keystroke_denied_count, net_denied_count, copy_len, snap, trace_len, trace_arr) = unsafe {
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);
        let ctx = &mut *addr_of_mut!(ACTIVE_USER);
        if ctx.ext_mapped_bytes > 0 {
            write_bytes(
                EXTENDED_ARENA_BASE as *mut u8,
                0,
                ctx.ext_mapped_bytes.min(EXTENDED_ARENA_MAX_BYTES),
            );
            ctx.ext_mapped_bytes = 0;
        }
        ctx.ext_limit_bytes = 0;
        let copy_len = ctx.stdout_len.min(512);
        let mut s = [0u8; 512];
        s[..copy_len].copy_from_slice(&ctx.stdout_buf[..copy_len]);
        (
            ctx.sensor_denied_count,
            ctx.keystroke_denied_count,
            ctx.net_denied_count,
            copy_len,
            s,
            ctx.trace_len,
            ctx.trace_tokens,
        )
    };

    let _ = serial_print("[TRACE-COLLECT] seq=");
    for i in 0..trace_len {
        if i > 0 {
            let _ = serial_print(",");
        }
        let d = [b'0' + (trace_arr[i] % 10)];
        if let Ok(s) = core::str::from_utf8(&d) {
            let _ = serial_print(s);
        }
    }
    let _ = serial_print(",5\n"); // Append SYS_EXIT (5) which returned directly via trampoline

    Ok(Ring3ExecutionReport {
        exit_code,
        sensor_denied_count,
        keystroke_denied_count,
        net_denied_count,
        stdout_snapshot: snap,
        stdout_len: copy_len,
    })
}

/// Execute the Ring 3 compositor service holding ONLY `CapabilityType::PhysicalFrame(READ | WRITE)`.
/// Hardware 4KB page tables enforce `y < trusted_bar_h` remains Supervisor-Only (`U=0`).
pub fn execute_ring3_compositor(
    elf_bytes: &[u8],
    pid: u64,
    coarse_clock_ms: u64,
    fb_cap: Capability,
    snapshot: &GuiRenderSnapshot,
) -> Result<Ring3ExecutionReport, &'static str> {
    if fb_cap.cap_type != CapabilityType::PhysicalFrame {
        return Err("Compositor must hold only PhysicalFrame capability");
    }
    if elf_bytes.len() < 64 || &elf_bytes[0..4] != b"\x7FELF" || elf_bytes[4] != 2 || elf_bytes[5] != 1 {
        return Err("Invalid Ring 3 compositor ELF64 binary");
    }

    let e_entry = u64::from_le_bytes(elf_bytes[24..32].try_into().map_err(|_| "ELF header")?);
    let e_phoff = u64::from_le_bytes(elf_bytes[32..40].try_into().map_err(|_| "ELF phoff")?) as usize;
    let e_phentsize = u16::from_le_bytes(elf_bytes[54..56].try_into().map_err(|_| "ELF phentsize")?) as usize;
    let e_phnum = u16::from_le_bytes(elf_bytes[56..58].try_into().map_err(|_| "ELF phnum")?) as usize;
    if e_entry < USER_ARENA_BASE || e_entry >= USER_ARENA_END || e_phentsize < 56 {
        return Err("Compositor entry outside user arena");
    }

    init_syscalls()?;

    // SAFETY: Preparing isolated Ring 3 arena + GuiRenderSnapshot for compositor execution. Logged as UNSAFE-0018.
    unsafe {
        if (read_volatile(0x4000 as *const u64) & 0x04) != 0 {
            return Err("SECURITY BREACH: Kernel PDE has U bit set!");
        }
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);
        for i in 0..e_phnum {
            let ph_off = e_phoff.checked_add(i * e_phentsize).ok_or("phoff")?;
            if ph_off + 56 > elf_bytes.len() {
                return Err("Truncated compositor phdr");
            }
            let p_type = u32::from_le_bytes(elf_bytes[ph_off..ph_off + 4].try_into().map_err(|_| "p_type")?);
            if p_type != 1 {
                continue;
            }
            let p_offset = u64::from_le_bytes(elf_bytes[ph_off + 8..ph_off + 16].try_into().map_err(|_| "p_offset")?) as usize;
            let p_vaddr = u64::from_le_bytes(elf_bytes[ph_off + 16..ph_off + 24].try_into().map_err(|_| "p_vaddr")?);
            let p_filesz = u64::from_le_bytes(elf_bytes[ph_off + 32..ph_off + 40].try_into().map_err(|_| "p_filesz")?) as usize;
            let p_memsz = u64::from_le_bytes(elf_bytes[ph_off + 40..ph_off + 48].try_into().map_err(|_| "p_memsz")?) as usize;
            let seg_end = p_vaddr.checked_add(p_memsz as u64).ok_or("seg overflow")?;
            if p_vaddr < USER_ARENA_BASE || seg_end > USER_STACK_TOP || p_offset + p_filesz > elf_bytes.len() {
                return Err("Invalid compositor ELF segment bounds");
            }
            core::ptr::copy_nonoverlapping(
                elf_bytes[p_offset..p_offset + p_filesz].as_ptr(),
                p_vaddr as *mut u8,
                p_filesz,
            );
        }

        let ctx = &mut *addr_of_mut!(ACTIVE_USER);
        ctx.pid = pid;
        ctx.coarse_clock_ms = coarse_clock_ms;
        ctx.cnode = CNode::new();
        ctx.cnode.slots[0] = fb_cap; // Strictly ONLY the framebuffer capability
        ctx.stdout_len = 0;
        ctx.sensor_denied_count = 0;
        ctx.keystroke_denied_count = 0;
        ctx.net_denied_count = 0;
        ctx.trace_len = 0;
        ctx.net_policy = 0;
        ctx.ext_limit_bytes = 0;
        ctx.ext_mapped_bytes = 0;
        ACTIVE_DAMAGE_COUNT = 0;
        write_volatile(addr_of_mut!(ACTIVE_GUI_SNAPSHOT), *snapshot);
    }

    set_user_arena_mapping(true, 0);
    set_user_logical_surface_mapping(SurfaceAccessMode::Compositor);
    // SAFETY: Running compositor strictly in CPL=3; faults unwind cleanly to watchdog via IDT. Logged as UNSAFE-0018.
    let exit_code = unsafe { hunt_enter_usermode_trampoline(e_entry, USER_STACK_TOP) };
    set_user_logical_surface_mapping(SurfaceAccessMode::Disabled);
    set_user_arena_mapping(false, 0);

    // SAFETY: Scrubbing Ring 3 compositor arena after run/crash before reading stdout snapshot. Logged as UNSAFE-0018.
    let (copy_len, snap, sensor_denied_count, keystroke_denied_count, net_denied_count) = unsafe {
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);
        let ctx = &*addr_of_mut!(ACTIVE_USER);
        let copy_len = ctx.stdout_len.min(512);
        let mut s = [0u8; 512];
        s[..copy_len].copy_from_slice(&ctx.stdout_buf[..copy_len]);
        (copy_len, s, ctx.sensor_denied_count, ctx.keystroke_denied_count, ctx.net_denied_count)
    };

    Ok(Ring3ExecutionReport {
        exit_code,
        sensor_denied_count,
        keystroke_denied_count,
        net_denied_count,
        stdout_snapshot: snap,
        stdout_len: copy_len,
    })
}

/// Access strictly supervisor-only (`U=0`) physical `4 MiB` staging buffer at `0x03C0_0000`
/// for loading/verifying external ATA `.happ` bundles without bloating kernel ELF/BSS.
pub fn with_supervisor_disk_staging<R>(f: impl FnOnce(&mut [u8]) -> R) -> R {
    // SAFETY: Physical 0x03C0_0000..0x03FF_FFFF lies inside Stage 2 identity-mapped 128 MiB RAM with U=0. Logged as UNSAFE-0018.
    unsafe {
        let buf = core::slice::from_raw_parts_mut(
            EXTENDED_DISK_STAGING_PHYS as *mut u8,
            EXTENDED_DISK_STAGING_BYTES,
        );
        let res = f(buf);
        write_bytes(EXTENDED_DISK_STAGING_PHYS as *mut u8, 0, EXTENDED_DISK_STAGING_BYTES.min(524_288));
        res
    }
}

/// Verify kernel-enforced Ring 3 socket kill-switch drops traffic mid-transfer fail-closed (`-101 ENETUNREACH`).
pub fn verify_ring3_net_mid_transfer_kill() -> Result<(), &'static str> {
    with_ring3_net(|net| {
        net.reset_per_process();
        net.set_tunnel_state(true, true, true);
        let fd = net.sys_socket(1, crate::net::ring3_net::AF_INET, crate::net::ring3_net::SOCK_STREAM);
        if fd < 3 {
            return Err("Failed to open Ring 3 Tor socket");
        }
        let loopback = u32::from_be_bytes([127, 0, 0, 1]);
        if net.sys_connect(fd as i32, loopback, 9050) != 0 {
            return Err("Ring 3 socket connect failed while Tor tunnel UP");
        }
        if net.sys_send(fd as i32, b"TOR_STREAM_PRE_KILL") <= 0 {
            return Err("Ring 3 socket send failed while Tor tunnel UP");
        }
        let dropped_before = net.killswitch.packets_dropped;
        // Engage kernel kill switch mid-transfer!
        net.set_tunnel_state(false, false, true);
        let post = net.sys_send(fd as i32, b"LEAK_POST_KILL");
        let dropped_after = net.killswitch.packets_dropped;
        let _ = net.sys_close(fd as i32);
        net.set_tunnel_state(true, true, true);
        if post != -101 || dropped_after <= dropped_before {
            return Err("SECURITY BREACH: Ring 3 socket did not drop mid-transfer after tunnel kill!");
        }
        Ok(())
    })
}
