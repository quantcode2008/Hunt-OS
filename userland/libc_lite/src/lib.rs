//! Hunt OS `libc-lite` Runtime for x86_64 Userland (`Ring 3`)
//! Provides POSIX-like C-ABI primitives (`write`, `read`, `exit`, `getpid`,
//! `clock_gettime`, `malloc`/`free`, `strlen`/`memcpy`/`memset`) backed by
//! native `syscall` instructions per `docs/SYSCALLS.md`.

#![no_std]

use core::arch::asm;
use core::cell::UnsafeCell;

pub const SYS_CAP_IDENTIFY: u64 = 0x06;
pub const SYS_YIELD: u64 = 0x50;
pub const SYS_TIME: u64 = 0x51;
pub const SYS_WRITE: u64 = 0x5F;
pub const SYS_GETPID: u64 = 0x60;
pub const SYS_EXIT: u64 = 0x61;
pub const SYS_READ: u64 = 0x62;
pub const SYS_SENSOR_OPEN: u64 = 0x63;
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

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const SOCK_STREAM: u16 = 1;
pub const SOCK_DGRAM: u16 = 2;
pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VaultIoReq {
    pub path_ptr: u64,
    pub path_len: u64,
    pub data_ptr: u64,
    pub data_len: u64,
    pub flags: u64,
}

pub const APP_SHM_HDR_MAGIC: u32 = 0x4853_484D;
pub const APP_SHM_HDR_SIZE: usize = 16;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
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
#[derive(Debug, Clone, Copy)]
pub struct AppShmSurfaceHeader {
    pub magic: u32,
    pub width: u16,
    pub height: u16,
    pub stride: u16,
    pub format: u8,
    pub owner_pid: u8,
    pub dirty_seq: u32,
}

pub const FD_STDOUT: u64 = 1;
pub const FD_STDERR: u64 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[inline(always)]
pub unsafe fn syscall3(id: u64, arg0: u64, arg1: u64, arg2: u64) -> isize {
    let ret: isize;
    // Hunt OS Syscall ABI (docs/SYSCALLS.md): RAX=id, RDI=arg0, RSI=arg1, RDX=arg2
    // CPU clobbers RCX and R11 on `syscall`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") id as isize => ret,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall1(id: u64, arg0: u64) -> isize {
    unsafe { syscall3(id, arg0, 0, 0) }
}

/// Write bytes to file descriptor / capability handle (stdout appends to app tile + serial).
#[no_mangle]
pub extern "C" fn write(fd: i32, buf: *const u8, count: usize) -> isize {
    if buf.is_null() || count == 0 {
        return 0;
    }
    unsafe { syscall3(SYS_WRITE, fd as u64, buf as u64, count as u64) }
}

#[no_mangle]
pub extern "C" fn read(fd: i32, buf: *mut u8, count: usize) -> isize {
    if buf.is_null() || count == 0 {
        return 0;
    }
    unsafe { syscall3(SYS_READ, fd as u64, buf as u64, count as u64) }
}

#[no_mangle]
pub extern "C" fn getpid() -> i32 {
    unsafe { syscall1(SYS_GETPID, 0) as i32 }
}

#[no_mangle]
pub extern "C" fn clock_gettime(_clk_id: i32, tp: *mut Timespec) -> i32 {
    if tp.is_null() {
        return -1;
    }
    let coarse_ms = unsafe { syscall1(SYS_TIME, 0) };
    if coarse_ms < 0 {
        return -1;
    }
    let secs = (coarse_ms as i64) / 1000;
    let nsec = ((coarse_ms as i64) % 1000) * 1_000_000;
    unsafe {
        (*tp).tv_sec = secs;
        (*tp).tv_nsec = nsec;
    }
    0
}

#[no_mangle]
pub extern "C" fn cap_identify(slot: u64) -> isize {
    unsafe { syscall1(SYS_CAP_IDENTIFY, slot) }
}

#[no_mangle]
pub extern "C" fn hunt_request_sensor(sensor_id: u64) -> isize {
    unsafe { syscall1(SYS_SENSOR_OPEN, sensor_id) }
}

/// Read kernel-delivered keystrokes directly when caller PID holds keyboard focus.
/// Kernel rejects unfocused callers (`-13 EACCES`) and overlays (`-1 EPERM`).
#[no_mangle]
pub extern "C" fn hunt_read_key(buf: *mut u8, count: usize) -> isize {
    if buf.is_null() || count == 0 {
        return -22;
    }
    unsafe { syscall3(SYS_READ_KEY, buf as u64, count as u64, 0) }
}

/// Query shared-memory surface descriptor backing capability `slot`.
#[no_mangle]
pub extern "C" fn hunt_surface_info(cap_slot: u64, desc: *mut SharedSurfaceDesc) -> isize {
    if desc.is_null() {
        return -22;
    }
    unsafe { syscall3(SYS_SURFACE_INFO, cap_slot, desc as u64, core::mem::size_of::<SharedSurfaceDesc>() as u64) }
}

#[no_mangle]
pub extern "C" fn exit(status: i32) -> ! {
    unsafe {
        let _ = syscall1(SYS_EXIT, status as u64);
    }
    loop {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub extern "C" fn sched_yield() -> i32 {
    unsafe { syscall1(SYS_YIELD, 0) as i32 }
}

#[no_mangle]
pub extern "C" fn hunt_socket(cap_slot: u64, domain: u16, sock_type: u16) -> isize {
    unsafe { syscall3(SYS_NET_SOCKET, cap_slot, domain as u64, sock_type as u64) }
}

#[no_mangle]
pub extern "C" fn hunt_connect(fd: i32, ipv4_be: u32, port: u16) -> isize {
    unsafe { syscall3(SYS_NET_CONNECT, fd as u64, ipv4_be as u64, port as u64) }
}

#[no_mangle]
pub extern "C" fn hunt_send(fd: i32, buf: *const u8, len: usize) -> isize {
    if buf.is_null() || len == 0 {
        return 0;
    }
    unsafe { syscall3(SYS_NET_SEND, fd as u64, buf as u64, len as u64) }
}

#[no_mangle]
pub extern "C" fn hunt_recv(fd: i32, buf: *mut u8, len: usize) -> isize {
    if buf.is_null() || len == 0 {
        return 0;
    }
    unsafe { syscall3(SYS_NET_RECV, fd as u64, buf as u64, len as u64) }
}

#[no_mangle]
pub extern "C" fn hunt_close(fd: i32) -> isize {
    unsafe { syscall1(SYS_NET_CLOSE, fd as u64) }
}

#[no_mangle]
pub extern "C" fn hunt_poll(fds: *mut PollFd, nfds: usize, timeout_ms: u64) -> isize {
    if fds.is_null() || nfds == 0 {
        return -22;
    }
    unsafe { syscall3(SYS_NET_POLL, fds as u64, nfds as u64, timeout_ms) }
}

#[no_mangle]
pub extern "C" fn hunt_getrandom(buf: *mut u8, len: usize) -> isize {
    if buf.is_null() || len == 0 {
        return 0;
    }
    unsafe { syscall3(SYS_GETRANDOM, buf as u64, len as u64, 0) }
}

#[no_mangle]
pub extern "C" fn hunt_mmap_ext(bytes: usize) -> *mut u8 {
    let ret = unsafe { syscall3(SYS_MMAP_EXT, bytes as u64, 0, 0) };
    if ret < 0 {
        core::ptr::null_mut()
    } else {
        ret as usize as *mut u8
    }
}

#[no_mangle]
pub extern "C" fn hunt_thread_spawn(entry_ptr: u64) -> isize {
    unsafe { syscall3(SYS_THREAD_SPAWN, entry_ptr, 0, 0) }
}

#[no_mangle]
pub extern "C" fn hunt_futex_wait(uaddr: *const u32, expected: u32, timeout_ms: u64) -> isize {
    unsafe { syscall3(SYS_FUTEX_WAIT, uaddr as u64, expected as u64, timeout_ms) }
}

#[no_mangle]
pub extern "C" fn hunt_futex_wake(uaddr: *const u32, count: u32) -> isize {
    unsafe { syscall3(SYS_FUTEX_WAKE, uaddr as u64, count as u64, 0) }
}

pub fn hunt_vault_write(file_cap_slot: u64, path: &[u8], data: &[u8], scrub: bool) -> isize {
    let req = VaultIoReq {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        data_ptr: data.as_ptr() as u64,
        data_len: data.len() as u64,
        flags: if scrub { 1 } else { 0 },
    };
    unsafe {
        syscall3(
            SYS_VAULT_WRITE,
            file_cap_slot,
            &req as *const VaultIoReq as u64,
            core::mem::size_of::<VaultIoReq>() as u64,
        )
    }
}

pub fn hunt_vault_read(file_cap_slot: u64, path: &[u8], out: &mut [u8]) -> isize {
    let req = VaultIoReq {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        data_ptr: out.as_mut_ptr() as u64,
        data_len: out.len() as u64,
        flags: 0,
    };
    unsafe {
        syscall3(
            SYS_VAULT_READ,
            file_cap_slot,
            &req as *const VaultIoReq as u64,
            core::mem::size_of::<VaultIoReq>() as u64,
        )
    }
}

pub fn print(s: &str) -> isize {
    let bytes = s.as_bytes();
    write(FD_STDOUT as i32, bytes.as_ptr(), bytes.len())
}

// ----------------------------------------------------------------------------
// Coalescing Free-List Userland Heap (`64 KiB` fallback + dynamic `SYS_MMAP_EXT`)
// ----------------------------------------------------------------------------

const ARENA_SIZE: usize = 65536;

#[repr(C, align(16))]
struct HeapBlock {
    size: usize,
    free: usize,
    next: *mut HeapBlock,
}

struct HeapState {
    buf: UnsafeCell<[u8; ARENA_SIZE]>,
    head: UnsafeCell<*mut HeapBlock>,
    init: UnsafeCell<bool>,
}

unsafe impl Sync for HeapState {}

static USER_HEAP: HeapState = HeapState {
    buf: UnsafeCell::new([0u8; ARENA_SIZE]),
    head: UnsafeCell::new(core::ptr::null_mut()),
    init: UnsafeCell::new(false),
};

unsafe fn ensure_heap_init() -> *mut HeapBlock {
    unsafe {
        if !*USER_HEAP.init.get() {
            let hdr_sz = core::mem::size_of::<HeapBlock>();
            let base = (*USER_HEAP.buf.get()).as_mut_ptr() as *mut HeapBlock;
            (*base).size = ARENA_SIZE - hdr_sz;
            (*base).free = 1;
            (*base).next = core::ptr::null_mut();
            *USER_HEAP.head.get() = base;
            *USER_HEAP.init.get() = true;
        }
        *USER_HEAP.head.get()
    }
}

#[no_mangle]
pub extern "C" fn malloc(size: usize) -> *mut u8 {
    if size == 0 {
        return core::ptr::null_mut();
    }
    let req = (size + 15) & !15;
    let hdr_sz = core::mem::size_of::<HeapBlock>();
    unsafe {
        let mut cur = ensure_heap_init();
        let mut tail = cur;
        while !cur.is_null() {
            tail = cur;
            if (*cur).free != 0 && (*cur).size >= req {
                let rem = (*cur).size - req;
                if rem >= hdr_sz + 16 {
                    let split = ((cur as usize) + hdr_sz + req) as *mut HeapBlock;
                    (*split).size = rem - hdr_sz;
                    (*split).free = 1;
                    (*split).next = (*cur).next;
                    (*cur).size = req;
                    (*cur).next = split;
                }
                (*cur).free = 0;
                return (cur as *mut u8).add(hdr_sz);
            }
            cur = (*cur).next;
        }
        // Static arena full: dynamically map chunk from Extended Arena (SYS_MMAP_EXT)
        let chunk = ((req + hdr_sz + 65535) & !65535).max(65536);
        let mem = hunt_mmap_ext(chunk);
        if mem.is_null() {
            return core::ptr::null_mut();
        }
        let blk = mem as *mut HeapBlock;
        (*blk).size = req;
        (*blk).free = 0;
        let rem = chunk - hdr_sz - req;
        if rem >= hdr_sz + 16 {
            let split = mem.add(hdr_sz + req) as *mut HeapBlock;
            (*split).size = rem - hdr_sz;
            (*split).free = 1;
            (*split).next = core::ptr::null_mut();
            (*blk).next = split;
        } else {
            (*blk).size = chunk - hdr_sz;
            (*blk).next = core::ptr::null_mut();
        }
        if !tail.is_null() {
            (*tail).next = blk;
        }
        mem.add(hdr_sz)
    }
}

#[no_mangle]
pub extern "C" fn calloc(nmemb: usize, size: usize) -> *mut u8 {
    let Some(total) = nmemb.checked_mul(size) else {
        return core::ptr::null_mut();
    };
    let p = malloc(total);
    if !p.is_null() {
        unsafe { memset(p, 0, total) };
    }
    p
}

#[no_mangle]
pub extern "C" fn free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    let hdr_sz = core::mem::size_of::<HeapBlock>();
    unsafe {
        let blk = ptr.sub(hdr_sz) as *mut HeapBlock;
        (*blk).free = 1;
        // Coalesce contiguous adjacent free blocks (same backing region)
        let mut cur = *USER_HEAP.head.get();
        while !cur.is_null() {
            let nxt = (*cur).next;
            if !nxt.is_null()
                && (*cur).free != 0
                && (*nxt).free != 0
                && (cur as usize) + hdr_sz + (*cur).size == (nxt as usize)
            {
                (*cur).size += hdr_sz + (*nxt).size;
                (*cur).next = (*nxt).next;
            } else {
                cur = nxt;
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return malloc(new_size);
    }
    if new_size == 0 {
        free(ptr);
        return core::ptr::null_mut();
    }
    let hdr_sz = core::mem::size_of::<HeapBlock>();
    let old_sz = unsafe { (*(ptr.sub(hdr_sz) as *const HeapBlock)).size };
    if old_sz >= new_size {
        return ptr;
    }
    let np = malloc(new_size);
    if !np.is_null() {
        unsafe { memcpy(np, ptr, old_sz.min(new_size)) };
        free(ptr);
    }
    np
}

#[cfg(feature = "alloc-global")]
pub struct HuntUserAllocator;

#[cfg(feature = "alloc-global")]
unsafe impl core::alloc::GlobalAlloc for HuntUserAllocator {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        malloc(layout.size().max(layout.align().min(16)))
    }
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: core::alloc::Layout) {
        free(ptr);
    }
}

#[cfg(feature = "alloc-global")]
#[global_allocator]
static GLOBAL_ALLOC: HuntUserAllocator = HuntUserAllocator;

#[no_mangle]
pub unsafe extern "C" fn memset(s: *mut u8, c: i32, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        unsafe { *s.add(i) = c as u8 };
        i += 1;
    }
    s
}

#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        unsafe { *dst.add(i) = *src.add(i) };
        i += 1;
    }
    dst
}

#[no_mangle]
pub extern "C" fn strlen(s: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    unsafe {
        while *s.add(len) != 0 {
            len += 1;
        }
    }
    len
}

pub fn format_u64(mut v: u64, out: &mut [u8; 20]) -> &str {
    if v == 0 {
        out[19] = b'0';
        return core::str::from_utf8(&out[19..20]).unwrap_or("0");
    }
    let mut pos = 20;
    while v > 0 && pos > 0 {
        pos -= 1;
        out[pos] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    core::str::from_utf8(&out[pos..20]).unwrap_or("")
}
