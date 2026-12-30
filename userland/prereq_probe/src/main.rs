#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::panic::PanicInfo;
use hunt_std::fs::{read_vault, write_vault_scrubbed};
use hunt_std::net::TcpStream;
use hunt_std::poll::wait_one;
use hunt_std::rand::fill_random;
use hunt_std::sync::FutexMutex;
use hunt_std::time::Instant;
use hunt_std::{
    format_u64, hunt_futex_wait, hunt_futex_wake, hunt_mmap_ext, hunt_thread_spawn, print,
    sched_yield, POLLIN, POLLOUT,
};
use libc_lite::{exit, free, hunt_send, hunt_socket, malloc, realloc, AF_INET, SOCK_DGRAM};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // 1. Extended dynamic arena mapping (SYS_MMAP_EXT -> 0x0300_0000+) & coalescing heap + Rust `alloc::vec::Vec`
    let ext_ptr = hunt_mmap_ext(262_144);
    if ext_ptr.is_null() {
        print("[PREREQ-PROBE] mmap_ext denied or static-only mode\n");
        exit(10);
    }

    let mut v: Vec<u32> = Vec::with_capacity(24_000); // > 96 KiB -> forces expansion into extended arena!
    for i in 0..24_000u32 {
        v.push(i ^ 0x5A5A);
    }
    if v[0] != 0x5A5A || v[23_999] != (23_999 ^ 0x5A5A) {
        print("[PREREQ-PROBE] Extended Vec check failed\n");
        exit(11);
    }
    drop(v);

    // Verify malloc / realloc / free
    unsafe {
        let p = malloc(128);
        if p.is_null() {
            exit(12);
        }
        *p = 0xAB;
        let p2 = realloc(p, 512);
        if p2.is_null() || *p2 != 0xAB {
            exit(13);
        }
        free(p2);
    }

    // 2. Kernel CSPRNG (SYS_GETRANDOM) + Time
    let mut rnd = [0u8; 32];
    if fill_random(&mut rnd).is_err() || rnd == [0u8; 32] {
        print("[PREREQ-PROBE] getrandom failed\n");
        exit(14);
    }
    let _now = Instant::now();

    // 3. Futex Mutex + Thread descriptor validation + Yield
    let mutex = FutexMutex::new(41u32);
    let val = mutex.lock(|x| {
        *x += 1;
        *x
    });
    if val != 42 {
        exit(15);
    }
    let mut fut_word = 7u32;
    if hunt_futex_wait(&fut_word as *const u32, 9, 0) != -11 {
        // Expected EAGAIN when word != expected
        exit(16);
    }
    fut_word = 7;
    let _ = hunt_futex_wake(&fut_word as *const u32, 1);
    let worker_fn = _start as usize as u64;
    if hunt_thread_spawn(worker_fn) <= 0 {
        exit(17);
    }
    if hunt_thread_spawn(0x0010_0000) != -14 {
        // Kernel text pointer MUST return -14 EFAULT
        exit(18);
    }
    let _ = sched_yield();

    // 4. Socket capability check & Tor DNS/UDP leak blocks
    // Under Tor policy (`net_policy = 1`), raw UDP sockets MUST fail (-1 EPERM)!
    let udp_res = hunt_socket(0, AF_INET, SOCK_DGRAM);
    if udp_res >= 0 {
        // If caller holds no Network cap (denial test), SYS_NET_SOCKET also returns -1;
        // either way raw UDP under Tor MUST never succeed!
        exit(19);
    }
    // Attempt TCP connect with slot 0 Network capability -> fails cleanly with -1 if app holds 0 caps
    let mut stream = match TcpStream::connect_ipv4(0, [127, 0, 0, 1], 9050) {
        Ok(s) => s,
        Err(_) => {
            print("[PREREQ-PROBE] Capability-less socket open denied (-1 EPERM)\n");
            exit(20);
        }
    };

    // Port 53 clearnet DNS attempt MUST fail (-1 EPERM)
    if TcpStream::connect_ipv4(0, [1, 1, 1, 1], 53).is_ok() {
        exit(21);
    }

    // Kernel pointer EFAULT test on SYS_NET_SEND
    if hunt_send(stream.fd(), 0x0010_0000 as *const u8, 32) != -14 {
        exit(22);
    }

    // Round-trip HTTP/1.1 frame over smoltcp-bridged Ring 3 Tor loopback + poll
    let req = b"GET / HTTP/1.1\r\nHost: check.torproject.org\r\n\r\n";
    if stream.write_all(req).is_err() {
        exit(23);
    }
    match wait_one(stream.fd(), POLLIN | POLLOUT, 10) {
        Ok(ev) if (ev & POLLIN) != 0 => {}
        _ => exit(24),
    }
    let mut rx = [0u8; 64];
    let n = stream.read(&mut rx).unwrap_or(0);
    if n != req.len() || &rx[..n] != req {
        exit(25);
    }
    drop(stream);

    // 5. Scrubbed Vault File I/O (Capability slot 1 = File)
    let dirty = b"Author:SecretDev\nEXIF:GPS=0,0\ndownload_payload_ok";
    if write_vault_scrubbed(1, "vault/sample.txt", dirty).is_err() {
        exit(26);
    }
    let mut vout = [0u8; 64];
    let vlen = read_vault(1, "vault/sample.txt", &mut vout).unwrap_or(0);
    if &vout[..vlen] != b"download_payload_ok" {
        exit(27);
    }

    let mut num_b = [0u8; 20];
    let _ = format_u64(val as u64, &mut num_b);
    print("[PREREQ-PROBE] All Ring3 std/heap/net/futex/vault checks PASSED\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    print("[PREREQ-PROBE] PANIC\n");
    exit(99);
}
