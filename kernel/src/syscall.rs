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
use crate::serial_print;

pub const USER_ARENA_BASE: u64 = 0x0080_0000;
pub const USER_ARENA_END: u64 = 0x00A0_0000;
pub const USER_STACK_TOP: u64 = 0x009F_0000;

const IA32_EFER: u32 = 0xC000_0080;
const IA32_STAR: u32 = 0xC000_0081;
const IA32_LSTAR: u32 = 0xC000_0082;
const IA32_FMASK: u32 = 0xC000_0084;

pub const SYS_CAP_IDENTIFY: u64 = 0x06;
pub const SYS_TIME: u64 = 0x51;
pub const SYS_WRITE: u64 = 0x5F;
pub const SYS_GETPID: u64 = 0x60;
pub const SYS_EXIT: u64 = 0x61;
pub const SYS_READ: u64 = 0x62;
pub const SYS_SENSOR_OPEN: u64 = 0x63;
pub const SYS_FB_STATE: u64 = 0x65;
pub const SYS_FB_PRESENT: u64 = 0x66;
pub const SYS_READ_KEY: u64 = 0x67;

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
    trace_tokens: [u8; 32],
    trace_len: usize,
}

static mut ACTIVE_USER: UserContext = UserContext {
    pid: 0,
    coarse_clock_ms: 1_764_800_000_000,
    cnode: CNode::new(),
    stdout_buf: [0u8; APP_STDOUT_CAP],
    stdout_len: 0,
    sensor_denied_count: 0,
    keystroke_denied_count: 0,
    trace_tokens: [0u8; 32],
    trace_len: 0,
};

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

/// Grant or revoke Ring 3 user bit strictly on PD1[4] (0x800000..0x9FFFFF), leaving kernel PD1[0] supervisor-only.
fn set_user_arena_mapping(allow_user: bool) {
    const PML4_0: *mut u64 = 0x2000 as *mut u64;
    const PDPT_0: *mut u64 = 0x3000 as *mut u64;
    const PD1_4: *mut u64 = 0x4020 as *mut u64;

    // SAFETY: Modifying Stage 2 identity-mapped paging tables at 0x2000/0x3000/0x4020 with TLB reload. Logged as UNSAFE-0018.
    unsafe {
        let pml4 = read_volatile(PML4_0);
        let pdpt = read_volatile(PDPT_0);
        let pd4 = read_volatile(PD1_4);
        if allow_user {
            write_volatile(PML4_0, pml4 | 0x04);
            write_volatile(PDPT_0, pdpt | 0x04);
            write_volatile(PD1_4, pd4 | 0x04);
        } else {
            write_volatile(PD1_4, pd4 & !0x04);
            write_volatile(PDPT_0, pdpt & !0x04);
            write_volatile(PML4_0, pml4 & !0x04);
        }
        asm!("mov rax, cr3; mov cr3, rax", out("rax") _, options(nostack));
    }
}

/// Enforce Kernel Trusted Bar on the logical 640x480x16 surface via x86_64 4KB page tables.
/// `PD1[5]` (`0x00A0_0000..0x00BF_FFFF`):
///   - Pages `0..3` (`0x00A0_0000..0x00A0_2FFF`, logical rows `0..23`): `U=0` Supervisor-Only!
///   - Pages `3..60` (`0x00A0_3000..0x00A3_BFFF`, logical rows `24..479`): `U=1` User-Writable!
///   - Pages `60..512` (including Front Buffer `0x00A4_0000`): `U=0` Supervisor-Only!
fn set_user_logical_surface_mapping(allow_user: bool) {
    const PD1_5: *mut u64 = 0x4028 as *mut u64;
    // SAFETY: Splitting PD1[5] cleanly so Trusted Bar rows 0..23 remain U=0 Supervisor-Only. Logged as UNSAFE-0018.
    unsafe {
        if allow_user {
            let pt_ptr = addr_of_mut!(SURFACE_PT.pt) as *mut u64;
            for i in 0..512usize {
                let phys = BACK_SURFACE_PHYS + (i as u64) * 4096;
                let flags = if (3..60).contains(&i) { 0x07u64 } else { 0x03u64 };
                write_volatile(pt_ptr.add(i), phys | flags);
            }
            write_volatile(PD1_5, (pt_ptr as u64) | 0x07);
        } else {
            write_volatile(PD1_5, BACK_SURFACE_PHYS | 0x83);
        }
        asm!("mov rax, cr3; mov cr3, rax", out("rax") _, options(nostack));
    }
}

/// Provide safe mutable access to `(back, front, damage_rects)` without exposing `unsafe` to display logic.
pub fn with_display_surfaces<R>(
    zero_buffers: bool,
    f: impl FnOnce(&mut [u8], &mut [u8], &[DamageRect]) -> R,
) -> R {
    // SAFETY: BACK_SURFACE_PHYS (0x00A00000) & FRONT_SURFACE_PHYS (0x00A40000) lie inside
    // Stage 2 identity-mapped PD1[5] (0..1GB), isolated from kernel (0x100000) and Ring 3 arena. Logged as UNSAFE-0018.
    unsafe {
        let back = core::slice::from_raw_parts_mut(BACK_SURFACE_PHYS as *mut u8, SURFACE_BYTES);
        let front = core::slice::from_raw_parts_mut(FRONT_SURFACE_PHYS as *mut u8, SURFACE_BYTES);
        if zero_buffers {
            back.fill(0);
            front.fill(0);
        }
        let cnt = ACTIVE_DAMAGE_COUNT.min(MAX_DAMAGE_RECTS);
        let rects = core::slice::from_raw_parts(addr_of_mut!(ACTIVE_DAMAGE_RECTS) as *const DamageRect, cnt);
        f(back, front, rects)
    }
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

fn is_valid_user_slice(ptr: u64, len: u64) -> bool {
    if len == 0 || len > 4096 {
        return false;
    }
    match ptr.checked_add(len) {
        Some(end) => ptr >= USER_ARENA_BASE && end <= USER_ARENA_END,
        None => false,
    }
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
            _ => -38, // ENOSYS
        }
    }
}

pub struct Ring3ExecutionReport {
    pub exit_code: i32,
    pub sensor_denied_count: u32,
    pub keystroke_denied_count: u32,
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

    if e_entry < USER_ARENA_BASE || e_entry >= USER_ARENA_END || e_phentsize < 56 {
        return Err("Ring 3 entry point outside isolated user arena");
    }

    init_syscalls()?;

    // Verify Stage 2 Supervisor isolation invariant: kernel PD1[0] MUST remain U=0
    // SAFETY: Reading Stage 2 page table directory at 0x4000. Logged as UNSAFE-0018.
    let kernel_pde = unsafe { read_volatile(0x4000 as *const u64) };
    if (kernel_pde & 0x04) != 0 {
        return Err("SECURITY BREACH: Kernel PDE accidentally has User bit set!");
    }

    // Clear user arena and load ELF PT_LOAD segments strictly within [0x0080_0000 .. 0x00A0_0000)
    // SAFETY: Zeroing and populating isolated 2 MiB user arena at physical 0x00800000. Logged as UNSAFE-0018.
    unsafe {
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);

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
            if p_vaddr < USER_ARENA_BASE || seg_end > USER_STACK_TOP {
                return Err("SECURITY REJECT: Ring 3 ELF PT_LOAD escapes isolated user arena!");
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
        ctx.trace_len = 0;
    }

    set_user_arena_mapping(true);
    // SAFETY: Entering isolated Ring 3 ELF payload mapped inside PD1[4]. Logged as UNSAFE-0018.
    let exit_code = unsafe { hunt_enter_usermode_trampoline(e_entry, USER_STACK_TOP) };
    set_user_arena_mapping(false);

    // Cryptographic / volatile zeroize of Ring 3 arena after execution
    // SAFETY: Clearing ephemeral user arena memory post-exit. Logged as UNSAFE-0018.
    unsafe {
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);
    }

    // Export real collected Ring 3 syscall trace tokens for ML training/verification
    // SAFETY: Single-threaded read of finished Ring 3 trace buffer after exiting CPL=3. Logged as UNSAFE-0018.
    let (sensor_denied_count, keystroke_denied_count, copy_len, snap, trace_len, trace_arr) = unsafe {
        let ctx = &*addr_of_mut!(ACTIVE_USER);
        let copy_len = ctx.stdout_len.min(512);
        let mut s = [0u8; 512];
        s[..copy_len].copy_from_slice(&ctx.stdout_buf[..copy_len]);
        (
            ctx.sensor_denied_count,
            ctx.keystroke_denied_count,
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
        ctx.trace_len = 0;
        ACTIVE_DAMAGE_COUNT = 0;
        write_volatile(addr_of_mut!(ACTIVE_GUI_SNAPSHOT), *snapshot);
    }

    set_user_arena_mapping(true);
    set_user_logical_surface_mapping(true);
    // SAFETY: Running compositor strictly in CPL=3; faults unwind cleanly to watchdog via IDT. Logged as UNSAFE-0018.
    let exit_code = unsafe { hunt_enter_usermode_trampoline(e_entry, USER_STACK_TOP) };
    set_user_logical_surface_mapping(false);
    set_user_arena_mapping(false);

    // SAFETY: Scrubbing Ring 3 compositor arena after run/crash before reading stdout snapshot. Logged as UNSAFE-0018.
    let (copy_len, snap, sensor_denied_count, keystroke_denied_count) = unsafe {
        write_bytes(USER_ARENA_BASE as *mut u8, 0, (USER_ARENA_END - USER_ARENA_BASE) as usize);
        let ctx = &*addr_of_mut!(ACTIVE_USER);
        let copy_len = ctx.stdout_len.min(512);
        let mut s = [0u8; 512];
        s[..copy_len].copy_from_slice(&ctx.stdout_buf[..copy_len]);
        (copy_len, s, ctx.sensor_denied_count, ctx.keystroke_denied_count)
    };

    Ok(Ring3ExecutionReport {
        exit_code,
        sensor_denied_count,
        keystroke_denied_count,
        stdout_snapshot: snap,
        stdout_len: copy_len,
    })
}
