//! Hunt OS `hunt_std` — Ring 3 Rust `std` Foundation Shim
//! Provides `alloc`-backed `TcpStream`, `Reactor`, `FutexMutex`, `VaultFile`,
//! `fill_random`, and coarse `Instant` layered cleanly atop `hunt_libc_lite`.
//! This supplies the userland OS abstraction layer required before linking `rustls` & `arti-client`.

#![no_std]
extern crate alloc;

pub use libc_lite::{
    format_u64, hunt_futex_wait, hunt_futex_wake, hunt_mmap_ext, hunt_thread_spawn, print,
    sched_yield, AF_INET, AF_INET6, POLLERR, POLLHUP, POLLIN, POLLOUT, SOCK_DGRAM, SOCK_STREAM,
};

pub mod rand {
    pub fn fill_random(out: &mut [u8]) -> Result<(), isize> {
        let mut off = 0usize;
        while off < out.len() {
            let chunk = (out.len() - off).min(4096);
            let n = libc_lite::hunt_getrandom(out[off..off + chunk].as_mut_ptr(), chunk);
            if n <= 0 {
                return Err(n);
            }
            off += n as usize;
        }
        Ok(())
    }
}

pub mod net {
    pub struct TcpStream {
        fd: i32,
        closed: bool,
    }

    impl TcpStream {
        pub fn connect_ipv4(net_cap_slot: u64, ip: [u8; 4], port: u16) -> Result<Self, isize> {
            let fd = libc_lite::hunt_socket(net_cap_slot, libc_lite::AF_INET, libc_lite::SOCK_STREAM);
            if fd < 0 {
                return Err(fd);
            }
            let ip_be = u32::from_be_bytes(ip);
            let rc = libc_lite::hunt_connect(fd as i32, ip_be, port);
            if rc < 0 {
                let _ = libc_lite::hunt_close(fd as i32);
                return Err(rc);
            }
            Ok(Self {
                fd: fd as i32,
                closed: false,
            })
        }

        pub fn fd(&self) -> i32 {
            self.fd
        }

        pub fn write_all(&mut self, data: &[u8]) -> Result<usize, isize> {
            let mut off = 0usize;
            while off < data.len() {
                let chunk = (data.len() - off).min(4096);
                let n = libc_lite::hunt_send(self.fd, data[off..off + chunk].as_ptr(), chunk);
                if n <= 0 {
                    return Err(n);
                }
                off += n as usize;
            }
            Ok(off)
        }

        pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, isize> {
            let max_chunk = buf.len().min(4096);
            let n = libc_lite::hunt_recv(self.fd, buf.as_mut_ptr(), max_chunk);
            if n < 0 {
                Err(n)
            } else {
                Ok(n as usize)
            }
        }
    }

    impl Drop for TcpStream {
        fn drop(&mut self) {
            if !self.closed {
                let _ = libc_lite::hunt_close(self.fd);
                self.closed = true;
            }
        }
    }
}

pub mod poll {
    pub fn wait_one(fd: i32, events: i16, timeout_ms: u64) -> Result<i16, isize> {
        let mut pfd = libc_lite::PollFd {
            fd,
            events,
            revents: 0,
        };
        let n = libc_lite::hunt_poll(&mut pfd as *mut libc_lite::PollFd, 1, timeout_ms);
        if n < 0 {
            Err(n)
        } else {
            Ok(pfd.revents)
        }
    }
}

pub mod sync {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU32, Ordering};

    pub struct FutexMutex<T> {
        state: AtomicU32, // 0 = unlocked, 1 = locked
        inner: UnsafeCell<T>,
    }

    unsafe impl<T: Send> Sync for FutexMutex<T> {}

    impl<T> FutexMutex<T> {
        pub const fn new(v: T) -> Self {
            Self {
                state: AtomicU32::new(0),
                inner: UnsafeCell::new(v),
            }
        }

        pub fn lock<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            while self.state.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
                let _ = libc_lite::hunt_futex_wait(self.state.as_ptr(), 1, 1);
            }
            let r = unsafe { f(&mut *self.inner.get()) };
            self.state.store(0, Ordering::Release);
            let _ = libc_lite::hunt_futex_wake(self.state.as_ptr(), 1);
            r
        }
    }
}

pub mod fs {
    pub fn write_vault_scrubbed(file_cap_slot: u64, name: &str, data: &[u8]) -> Result<usize, isize> {
        let n = libc_lite::hunt_vault_write(file_cap_slot, name.as_bytes(), data, true);
        if n < 0 {
            Err(n)
        } else {
            Ok(n as usize)
        }
    }

    pub fn read_vault(file_cap_slot: u64, name: &str, out: &mut [u8]) -> Result<usize, isize> {
        let n = libc_lite::hunt_vault_read(file_cap_slot, name.as_bytes(), out);
        if n < 0 {
            Err(n)
        } else {
            Ok(n as usize)
        }
    }
}

pub mod time {
    #[derive(Debug, Clone, Copy)]
    pub struct Instant {
        pub ms: i64,
    }

    impl Instant {
        pub fn now() -> Self {
            let mut ts = libc_lite::Timespec { tv_sec: 0, tv_nsec: 0 };
            let _ = libc_lite::clock_gettime(1, &mut ts as *mut libc_lite::Timespec);
            Self {
                ms: ts.tv_sec.saturating_mul(1000) + ts.tv_nsec / 1_000_000,
            }
        }
    }
}
