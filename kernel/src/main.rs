#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};
use sha2::{Digest, Sha256};

static COM1_OFFLINE: AtomicBool = AtomicBool::new(false);

pub mod gdt;
pub mod idt;
pub mod apic;
pub mod interrupts;
pub mod capability;
pub mod crypto;
pub mod drivers;
pub mod fs;
pub mod net;
pub mod syscall;
pub mod app_loader;
pub mod persona;
pub mod tools;
pub mod shell;
pub mod gui;
pub mod audit_log;
pub mod deadman;
#[cfg(feature = "deferred-ttd")]
pub mod ttd;
pub mod sec_regression;
pub mod no_std_tests;
pub mod stress;

/// COM1 16550 UART Ports
const COM1_DATA: u16 = 0x3F8;
const COM1_LSR: u16 = 0x3FD;

/// VGA Text Buffer Physical Base (80x25, 2 bytes per cell)
const VGA_BUFFER: *mut u8 = 0xB8000 as *mut u8;
const VGA_WIDTH: usize = 80;

/// E820 Memory Map entry
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct E820Entry {
    pub base: u64,
    pub length: u64,
    pub entry_type: u32,
    pub acpi_extended: u32,
}

/// BootInfo structure passed by Stage 2 at physical 0x5000
#[repr(C)]
#[derive(Debug)]
pub struct BootInfo {
    pub magic: u32,          // 0x48554E54 ('HUNT')
    pub version: u32,        // 1
    pub e820_count: u32,
    pub _pad: u32,
    pub e820_ptr: u64,       // Physical address 0x0600
    pub framebuffer: u64,    // Linear framebuffer (0 for now)
    pub acpi_rsdp: u64,      // ACPI RSDP (0 for now)
    pub kernel_phys: u64,    // Physical base (0x100000)
    pub kernel_size: u64,    // Size in bytes
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Verified COM1 port address (Intel SDM Vol 2B, OUT). Logged as UNSAFE-0001.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Verified COM1 port address (Intel SDM Vol 2B, IN). Logged as UNSAFE-0001.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// Serial output with bounded timeout and graceful offline fallback on serial-less hardware
pub fn serial_print(s: &str) -> Result<(), &'static str> {
    if COM1_OFFLINE.load(Ordering::Relaxed) {
        return Ok(());
    }
    for &byte in s.as_bytes() {
        let mut timeout = 100_000usize;
        loop {
            let status = unsafe { inb(COM1_LSR) };
            if status & 0x20 != 0 {
                break;
            }
            timeout = match timeout.checked_sub(1) {
                Some(t) => t,
                None => {
                    // Laptop / VM without COM1 UART (0x3FD reads 0x00): fall back to VGA/LFB silently
                    COM1_OFFLINE.store(true, Ordering::Relaxed);
                    return Ok(());
                }
            };
        }
        unsafe {
            outb(COM1_DATA, byte);
        }
    }
    Ok(())
}

fn serial_print_hex(bytes: &[u8]) -> Result<(), &'static str> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        let h = [HEX[(b >> 4) as usize], HEX[(b & 0xF) as usize]];
        let s = core::str::from_utf8(&h).map_err(|_| "UTF-8 conversion error")?;
        serial_print(s)?;
    }
    Ok(())
}

/// Write text directly to the VGA text buffer at a given row and column.
pub fn vga_write(row: usize, col: usize, text: &str, attr: u8) {
    if row >= 25 {
        return;
    }
    for (i, byte) in text.as_bytes().iter().enumerate() {
        let c = col + i;
        if c >= VGA_WIDTH {
            break;
        }
        let offset = (row * VGA_WIDTH + c) * 2;
        // SAFETY: Writing within valid bounds of VGA buffer [0..80*25*2 = 4000 bytes].
        // Logged as UNSAFE-0002 in docs/UNSAFE.md.
        unsafe {
            *VGA_BUFFER.add(offset) = *byte;
            *VGA_BUFFER.add(offset + 1) = attr;
        }
    }
}

/// Render the 4x4 tamper-evident color fingerprint on VGA text mode and serial.
fn render_fingerprint(digest: &[u8; 32]) -> Result<(), &'static str> {
    gui::display::store_boot_fingerprint(digest);
    serial_print("\n[VISUALIZER] ==================================================\n")?;
    serial_print("[VISUALIZER]          TAMPER-EVIDENT BOOT FINGERPRINT          \n")?;
    serial_print("[VISUALIZER] ==================================================\n")?;
    serial_print("[VISUALIZER] Kernel SHA-256 Digest:\n  ")?;
    serial_print_hex(digest)?;
    serial_print("\n\n[VISUALIZER] 4x4 Color-Grid Fingerprint:\n")?;

    vga_write(12, 2, "=== TAMPER-EVIDENT BOOT FINGERPRINT (SHA-256) ===", 0x0E); // Yellow on black
    vga_write(13, 2, "Kernel SHA-256:", 0x07);

    // Write hex string to VGA (first 32 chars of hash on row 13, remaining 32 on row 14)
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in digest.iter().enumerate() {
        let row = 14 + (i / 16);
        let col = 2 + (i % 16) * 2;
        let c1 = HEX[(b >> 4) as usize] as char;
        let c2 = HEX[(b & 0xF) as usize] as char;
        let mut buf = [0u8; 2];
        buf[0] = c1 as u8;
        buf[1] = c2 as u8;
        if let Ok(s) = core::str::from_utf8(&buf) {
            vga_write(row, col, s, 0x0B); // Light cyan
        }
    }

    // Derive 4x4 grid cells (16 cells from 32 bytes: each cell from 2 bytes b0, b1)
    serial_print("  +----+----+----+----+\n")?;
    for row in 0..4 {
        serial_print("  |")?;
        for col in 0..4 {
            let idx = (row * 4 + col) * 2;
            let b0 = digest[idx];
            let b1 = digest[idx + 1];
            // VGA color index: 1..15 (exclude black 0)
            let color = ((b0 ^ b1) % 14) + 1;

            // Draw on VGA at row (17 + row), col (4 + col * 4)
            // Draw double block character 0xDB with foreground color
            let offset = ((17 + row) * VGA_WIDTH + (4 + col * 3)) * 2;
            // SAFETY: Valid VGA buffer bounds [row 17..20, col 4..16].
            // Logged as UNSAFE-0002 in docs/UNSAFE.md.
            unsafe {
                *VGA_BUFFER.add(offset) = 0xDB;
                *VGA_BUFFER.add(offset + 1) = color;
                *VGA_BUFFER.add(offset + 2) = 0xDB;
                *VGA_BUFFER.add(offset + 3) = color;
            }

            // Print cell to serial as hex code
            let mut cell = [0u8; 3];
            cell[0] = b' ';
            cell[1] = HEX[(color & 0xF) as usize];
            cell[2] = b' ';
            let cell_str = core::str::from_utf8(&cell).map_err(|_| "UTF-8 error")?;
            serial_print(cell_str)?;
            serial_print("|")?;
        }
        serial_print("\n  +----+----+----+----+\n")?;
    }
    serial_print("[VISUALIZER] ==================================================\n")?;
    Ok(())
}

/// Verify SHA-256 against official NIST FIPS 180-4 test vectors (Rule 6).
fn verify_sha256_nist_vectors() -> Result<(), &'static str> {
    // Test Vector 1: Empty string ""
    // Expected: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    let expected_empty: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    ];
    let hasher = Sha256::new();
    let digest_empty = hasher.finalize();
    if digest_empty.as_slice() != expected_empty {
        return Err("NIST SHA-256 test vector 1 (empty string) failed");
    }

    // Test Vector 2: "abc"
    // Expected: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let expected_abc: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    ];
    let mut hasher = Sha256::new();
    hasher.update(b"abc");
    let digest_abc = hasher.finalize();
    if digest_abc.as_slice() != expected_abc {
        return Err("NIST SHA-256 test vector 2 ('abc') failed");
    }

    serial_print("[CRYPTO] Official NIST FIPS 180-4 SHA-256 test vectors PASSED\n")?;
    Ok(())
}

fn kernel_main(boot_info: &BootInfo) -> Result<(), &'static str> {
    serial_print("[K] 64-bit kernel started execution at 0x100000\n")?;

    if boot_info.magic != 0x48554E54 {
        return Err("BootInfo magic mismatch");
    }

    if boot_info.version != 1 {
        return Err("Unsupported BootInfo version");
    }

    if boot_info.e820_count == 0 {
        return Err("E820 memory map count is zero");
    }

    serial_print("[K] BootInfo verified: magic='HUNT', version=1\n")?;
    serial_print("[K] E820 memory map entries present\n")?;

    // 1. Verify official crypto test vectors & init HuntUI 640x480x16 staged boot screen
    let mut boot_ui = gui::boot_screen::BootScreen::init();
    boot_ui.update_stage(0, gui::boot_screen::BootStageStatus::Running);
    verify_sha256_nist_vectors()?;

    // 2. Compute kernel image SHA-256 hash
    let kernel_bytes = unsafe {
        core::slice::from_raw_parts(
            boot_info.kernel_phys as *const u8,
            boot_info.kernel_size as usize,
        )
    };
    let mut hasher = Sha256::new();
    hasher.update(kernel_bytes);
    let digest: [u8; 32] = hasher.finalize().into();

    // 3. Render Boot Visualizer & Tamper-Evident Fingerprint
    render_fingerprint(&digest)?;
    boot_ui.update_stage(0, gui::boot_screen::BootStageStatus::Done);
    boot_ui.update_stage(1, gui::boot_screen::BootStageStatus::Running);

    // 4. Initialize GDT, TSS, and IST stacks (Intel SDM Vol. 3A §7.7, §8.2.3)
    gdt::init_gdt_and_tss()?;
    serial_print("[GDT] 64-bit GDT & TSS initialized with IST stacks (TR verified)\n")?;

    // 5. Initialize IDT and Exception Handlers (Intel SDM Vol. 3A §6.14.1)
    idt::init_idt()?;
    serial_print("[IDT] 256-entry IDT loaded via LIDT (Vector 8 uses IST1)\n")?;

    // 6. Test Software Exception Handling via #BP (Breakpoint, INT 3)
    // SAFETY: Triggering INT 3 to verify IDT exception dispatch.
    unsafe {
        asm!("int3", options(nomem, nostack, preserves_flags));
    }
    if interrupts::BREAKPOINT_COUNT.load(core::sync::atomic::Ordering::SeqCst) == 0 {
        return Err("Breakpoint exception (#BP) was not caught by IDT");
    }
    serial_print("[TEST] Software exception #BP caught and verified\n")?;

    // 7. Initialize APIC, disable legacy PIC, and start Local APIC Timer
    apic::init_apic()?;
    serial_print("[APIC] 8259 PIC disabled, Local APIC & IOAPIC enabled\n")?;

    // Start periodic timer with 0x4000 initial count (10 verified periodic interrupts)
    apic::start_apic_timer(0x4000)?;
    serial_print("[APIC] Periodic Local APIC Timer started on Vector 32\n")?;

    // 8. Enable interrupts and verify timer ticks
    serial_print("[APIC] Enabling interrupts (STI) and verifying 10 timer ticks...\n")?;
    // SAFETY: Enabling interrupts to catch APIC timer ticks.
    unsafe {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }

    // Wait until at least 10 timer ticks have fired
    let mut timeout = 100_000_000usize;
    while interrupts::TIMER_TICKS.load(core::sync::atomic::Ordering::SeqCst) < 10 {
        core::hint::spin_loop();
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("Timed out waiting for Local APIC timer ticks"),
        };
    }

    // Disable interrupts after test
    // SAFETY: Disabling interrupts prior to handover/exit.
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
    }
    serial_print("[APIC] 10/10 Local APIC Timer ticks verified successfully\n")?;
    boot_ui.update_stage(1, gui::boot_screen::BootStageStatus::Done);
    boot_ui.update_stage(2, gui::boot_screen::BootStageStatus::Running);

    // 9. Run Capability Engine Adversarial Isolation Tests
    capability::run_capability_adversary_tests()?;
    boot_ui.update_stage(2, gui::boot_screen::BootStageStatus::Done);
    boot_ui.update_stage(3, gui::boot_screen::BootStageStatus::Running);

    // 10. Initialize Drivers Subsystem & Verify Driver Milestone
    drivers::init_drivers_and_run_milestone()?;
    boot_ui.update_stage(3, gui::boot_screen::BootStageStatus::Done);
    boot_ui.update_stage(4, gui::boot_screen::BootStageStatus::Running);

    // 10b. Verify Hash-Chained Audit Log before launching interactive GUI
    audit_log::run_audit_log_boot_verification()?;

    // 11. Boot to Interactive Shell (`hsh`), Persona Manager, Ring 3 libc-lite & Compositor GUI (<1s Boot-to-Shell)
    gui::run_gui_desktop_milestone()?;
    boot_ui.update_stage(4, gui::boot_screen::BootStageStatus::Done);
    boot_ui.update_stage(5, gui::boot_screen::BootStageStatus::Running);

    // 12. Run Audited Cryptography, CSPRNG/DRBG, SME/TME, Dudect & Vector Gate
    crypto::run_full_cryptographic_audit()?;

    // 13. Initialize Filesystem, Full-Disk Encryption, Shamir & Duress Boot
    fs::init_crypto_and_fs_subsystem()?;
    boot_ui.update_stage(5, gui::boot_screen::BootStageStatus::Done);
    boot_ui.update_stage(6, gui::boot_screen::BootStageStatus::Running);

    // 14. Initialize Network Stack (smoltcp), WireGuard, Tor Isolation & Kill Switch Milestone
    net::init_net_and_run_milestone()?;
    app_loader::run_external_disk_happ_if_present()?;

    // 15. Security Hardening Gate: Dead-Man's Switch, TPM Measured Boot (+ optional Deferred TTD)
    deadman::verify_deadman_switch_triggers()?;
    crypto::tpm::verify_tpm_measured_boot(&digest)?;
    #[cfg(feature = "deferred-ttd")]
    ttd::verify_time_travel_debugging()?;
    boot_ui.update_stage(6, gui::boot_screen::BootStageStatus::Done);

    // 16. F1 Adversarial Security Regression, In-Kernel `no_std` Unit Tests & Stress Tests
    sec_regression::run_f1_security_regression()?;
    no_std_tests::run_no_std_unit_tests()?;
    stress::run_kernel_stress_tests()?;

    // 17. Zeroize all RAM-pinned cryptographic keys prior to clean shutdown/exit
    crypto::locked_keys::zeroize_all_keys_on_shutdown();
    serial_print("[KEYS] Shutdown zeroization scrub completed\n")?;

    serial_print("[K] 64-bit Rust kernel milestone reached successfully\n")?;
    Ok(())
}

#[no_mangle]
pub extern "C" fn kmain(boot_info: &BootInfo) -> i32 {
    match kernel_main(boot_info) {
        Ok(()) => 0,
        Err(err) => {
            let _ = serial_print("[K] ERR: ");
            let _ = serial_print(err);
            let _ = serial_print("\n");
            1
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // SAFETY: Disable interrupts on panic to avoid nesting (Intel SDM Vol 2A, CLI).
    // Logged as UNSAFE-0003 in docs/UNSAFE.md.
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
    crypto::locked_keys::zeroize_all_keys_on_shutdown();
    let _ = serial_print("[K] Kernel Panic encountered: ");
    if let Some(loc) = info.location() {
        let _ = serial_print(loc.file());
    }
    let _ = serial_print("\n");

    // Exit QEMU with error status 35
    unsafe {
        outb(0xF4, 0x11);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Optional Limine protocol boot fallback behind cargo feature `limine`
#[cfg(feature = "limine")]
pub mod limine_boot {
    use super::*;

    #[used]
    #[link_section = ".requests"]
    static BASE_REVISION: limine::BaseRevision = limine::BaseRevision::new();

    #[used]
    #[link_section = ".requests"]
    static MEMMAP_REQUEST: limine::request::MemoryMapRequest = limine::request::MemoryMapRequest::new();

    #[used]
    #[link_section = ".requests"]
    static HHDM_REQUEST: limine::request::HhdmRequest = limine::request::HhdmRequest::new();

    #[no_mangle]
    pub extern "C" fn limine_entry() -> ! {
        let _ = serial_print("[LIMINE] Limine bootloader fallback entry reached successfully\n");
        unsafe {
            outb(0xF4, 0x10);
        }
        loop {
            core::hint::spin_loop();
        }
    }
}
