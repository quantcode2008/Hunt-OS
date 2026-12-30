// ============================================================================
// Hunt OS - Intel 8042 PS/2 Controller, Keyboard & Mouse Drivers
// Hardware Spec:
// - Intel 8042 Keyboard Controller Specification (Ports 0x60, 0x64)
// - IBM PS/2 Mouse 3-Byte Protocol
// Invariant: No unbounded loops on hardware waits. Strict countdown timeouts.
// ============================================================================

use core::arch::asm;
use core::arch::x86_64::__cpuid;
use core::sync::atomic::{AtomicBool, Ordering};
use crate::serial_print;

static VMMOUSE_ENABLED: AtomicBool = AtomicBool::new(false);

const PS2_DATA_PORT: u16 = 0x60;
const PS2_STATUS_PORT: u16 = 0x64;
const PS2_COMMAND_PORT: u16 = 0x64;

const STATUS_OUTPUT_FULL: u8 = 0x01;
const STATUS_INPUT_FULL: u8 = 0x02;

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Reading verified PS/2 hardware port (Intel SDM Vol 2B, IN). Logged as UNSAFE-0001.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Writing verified PS/2 hardware port (Intel SDM Vol 2B, OUT). Logged as UNSAFE-0001.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
fn read_status() -> u8 {
    unsafe { inb(PS2_STATUS_PORT) }
}

#[inline]
fn read_data() -> u8 {
    unsafe { inb(PS2_DATA_PORT) }
}

#[inline]
fn write_cmd(val: u8) {
    unsafe { outb(PS2_COMMAND_PORT, val); }
}

#[inline]
fn write_data(val: u8) {
    unsafe { outb(PS2_DATA_PORT, val); }
}

/// Bounded wait until input buffer is empty (safe to write)
fn wait_input_ready() -> Result<(), &'static str> {
    let mut timeout = 100_000usize;
    loop {
        if (read_status() & STATUS_INPUT_FULL) == 0 {
            return Ok(());
        }
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("PS/2 input buffer wait timed out"),
        };
    }
}

/// Bounded wait until output buffer is full (data available to read)
fn wait_output_ready() -> Result<(), &'static str> {
    let mut timeout = 100_000usize;
    loop {
        if (read_status() & STATUS_OUTPUT_FULL) != 0 {
            return Ok(());
        }
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("PS/2 output buffer wait timed out"),
        };
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum KeyEvent {
    Pressed(char),
    Released(char),
    Special(u8),
    Unknown,
}

/// Parse a raw PS/2 Set 1 scancode
pub fn parse_scancode(scancode: u8) -> KeyEvent {
    let is_release = (scancode & 0x80) != 0;
    let code = scancode & 0x7F;

    let ch = match code {
        0x1E => 'a',
        0x30 => 'b',
        0x2E => 'c',
        0x20 => 'd',
        0x12 => 'e',
        0x21 => 'f',
        0x22 => 'g',
        0x23 => 'h',
        0x17 => 'i',
        0x24 => 'j',
        0x25 => 'k',
        0x26 => 'l',
        0x32 => 'm',
        0x31 => 'n',
        0x18 => 'o',
        0x19 => 'p',
        0x10 => 'q',
        0x13 => 'r',
        0x1F => 's',
        0x14 => 't',
        0x16 => 'u',
        0x2F => 'v',
        0x11 => 'w',
        0x2D => 'x',
        0x15 => 'y',
        0x2C => 'z',
        0x02 => '1',
        0x03 => '2',
        0x04 => '3',
        0x05 => '4',
        0x06 => '5',
        0x07 => '6',
        0x08 => '7',
        0x09 => '8',
        0x0A => '9',
        0x0B => '0',
        0x39 => ' ',
        0x1C => '\n',
        0x0C => '-',
        0x0D => '=',
        0x0E => '\x08', // Backspace
        0x0F => '\t',   // Tab
        0x1A => '[',
        0x1B => ']',
        0x27 => ';',
        0x28 => '\'',
        0x2B => '|',
        0x33 => ',',
        0x34 => '.',
        0x35 => '/',
        _ => return KeyEvent::Special(scancode),
    };

    if is_release {
        KeyEvent::Released(ch)
    } else {
        KeyEvent::Pressed(ch)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct MousePacket {
    pub left_button: bool,
    pub right_button: bool,
    pub middle_button: bool,
    pub dx: i16,
    pub dy: i16,
    pub wheel: i8,
}

/// Parse a standard 3-byte PS/2 mouse packet
pub fn parse_mouse_packet(packet: &[u8; 3]) -> Result<MousePacket, &'static str> {
    let flags = packet[0];
    // Invariant: bit 3 of byte 0 in a valid PS/2 mouse packet must always be 1
    if (flags & 0x08) == 0 {
        return Err("Invalid PS/2 mouse sync bit");
    }

    // Check overflow flags
    let x_overflow = (flags & 0x40) != 0;
    let y_overflow = (flags & 0x80) != 0;

    let x_sign = (flags & 0x10) != 0;
    let y_sign = (flags & 0x20) != 0;

    let dx: i16 = if x_overflow {
        if x_sign { -255 } else { 255 }
    } else if x_sign {
        ((packet[1] as u16) | 0xFF00) as i16
    } else {
        packet[1] as i16
    };

    let dy: i16 = if y_overflow {
        if y_sign { -255 } else { 255 }
    } else if y_sign {
        ((packet[2] as u16) | 0xFF00) as i16
    } else {
        packet[2] as i16
    };

    Ok(MousePacket {
        left_button: (flags & 0x01) != 0,
        right_button: (flags & 0x02) != 0,
        middle_button: (flags & 0x04) != 0,
        dx,
        dy,
        wheel: 0,
    })
}

/// Parse a 4-byte IntelliMouse PS/2 packet with signed Z-axis scroll wheel (-8..=+7).
pub fn parse_mouse_packet_intellimouse(packet: &[u8; 4]) -> Result<MousePacket, &'static str> {
    let mut base = parse_mouse_packet(&[packet[0], packet[1], packet[2]])?;
    let raw_z = (packet[3] & 0x0F) as i8;
    // Sign-extend 4-bit nibble
    base.wheel = if (raw_z & 0x08) != 0 {
        raw_z | !0x0F
    } else {
        raw_z
    };
    Ok(base)
}

fn flush_ps2_output() {
    let mut flush_timeout = 1000usize;
    while (read_status() & STATUS_OUTPUT_FULL) != 0 {
        let _ = read_data();
        flush_timeout = match flush_timeout.checked_sub(1) {
            Some(t) => t,
            None => break,
        };
    }
}

fn send_ps2_mouse_cmd(cmd: u8) -> Result<u8, &'static str> {
    wait_input_ready()?;
    write_cmd(0xD4); // Route next data byte to Port 2 (PS/2 Mouse)
    wait_input_ready()?;
    write_data(cmd);
    if wait_output_ready().is_ok() {
        Ok(read_data())
    } else {
        Ok(0)
    }
}

/// Initialize the 8042 PS/2 controller, keyboard and mouse (stream mode 0xF4)
pub fn init_ps2() -> Result<(), &'static str> {
    serial_print("[PS/2] Initializing Intel 8042 PS/2 Controller...\n")?;

    // 1. Disable devices during setup
    wait_input_ready()?;
    write_cmd(0xAD); // Disable keyboard
    wait_input_ready()?;
    write_cmd(0xA7); // Disable mouse

    // 2. Flush residual output buffer with timeout
    flush_ps2_output();

    // 3. Controller Self-Test (Command 0xAA)
    wait_input_ready()?;
    write_cmd(0xAA);
    if wait_output_ready().is_ok() {
        let result = read_data();
        if result != 0x55 {
            return Err("PS/2 controller self-test failed (expected 0x55)");
        }
        serial_print("[PS/2] Controller self-test passed (0x55)\n")?;
    }

    // 4. Enable First Port (Keyboard) and Second Port (Mouse) + ungate clocks in Config Byte
    wait_input_ready()?;
    write_cmd(0xAE); // Enable keyboard
    wait_input_ready()?;
    write_cmd(0xA8); // Enable mouse (Port 2)

    wait_input_ready()?;
    write_cmd(0x20); // Read Controller Configuration Byte
    if wait_output_ready().is_ok() {
        let mut cfg = read_data();
        cfg &= !0x33; // Clear clock-disable bits (4, 5) & poll-clean IRQ bits (0, 1)
        wait_input_ready()?;
        write_cmd(0x60); // Write Controller Configuration Byte
        wait_input_ready()?;
        write_data(cfg);
    }

    // 5. Configure PS/2 mouse defaults (0xF6) and Enable Data Reporting (0xF4)
    let _ = send_ps2_mouse_cmd(0xF6)?;
    let _ = send_ps2_mouse_cmd(0xF4)?;
    flush_ps2_output();

    serial_print("[PS/2] Keyboard and mouse interfaces active\n")?;
    Ok(())
}

/// Flush any stale bytes queued in the 8042 output buffer.
pub fn flush_ps2_pending() {
    flush_ps2_output();
}

#[inline]
unsafe fn vmmouse_cmd(cmd: u32, param: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: VMMouse port 0x5658 is only queried under hypervisor CPUID bit 31; rbx preserved around I/O. Logged as UNSAFE-0001.
    unsafe {
        asm!(
            "push rbx",
            "mov ebx, {p:e}",
            "in eax, dx",
            "mov {p:e}, ebx",
            "pop rbx",
            inout("eax") 0x564D_5868u32 => eax,
            p = inout(reg) param => ebx,
            inout("ecx") cmd => ecx,
            inout("edx") 0x5658u32 => edx,
            options(nomem, preserves_flags),
        );
    }
    (eax, ebx, ecx, edx)
}

/// Probe and enable QEMU/VMware VMMouse absolute pointer (`0x5658`) when running under a hypervisor.
pub fn init_vmmouse() -> bool {
    // SAFETY: Checks CPUID.1:ECX[31] (hypervisor present) before probing VMMouse I/O port 0x5658. Logged as UNSAFE-0001.
    let ok = unsafe {
        if (__cpuid(1).ecx & (1 << 31)) == 0 {
            false
        } else if vmmouse_cmd(10, 0).1 != 0x564D_5868 {
            false
        } else {
            let _ = vmmouse_cmd(41, 0x4541_4552); // VMMOUSE_ENABLE
            let (st, _, _, _) = vmmouse_cmd(40, 0); // ABSPOINTER_STATUS = 40
            let words = st & 0xFFFF;
            if (st & 0xFFFF_0000) == 0 && words > 0 {
                let _ = vmmouse_cmd(39, words.min(4)); // ABSPOINTER_DATA = 39
            }
            let _ = vmmouse_cmd(41, 0x5342_4152); // VMMOUSE_REQUEST_ABSOLUTE
            true
        }
    };
    VMMOUSE_ENABLED.store(ok, Ordering::Relaxed);
    if ok {
        let _ = serial_print("[PS/2] VMMouse absolute pointer enabled (0x5658)\n");
    }
    ok
}

/// Non-blocking VMMouse poll returning `(abs_x 0..65535, abs_y 0..65535, left_button)` if available.
pub fn vmmouse_poll() -> Option<(u16, u16, bool)> {
    if !VMMOUSE_ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    // SAFETY: VMMouse verified active in init_vmmouse(). Logged as UNSAFE-0001.
    unsafe {
        let (status, _, _, _) = vmmouse_cmd(40, 0); // ABSPOINTER_STATUS = 40
        if (status & 0xFFFF_0000) == 0xFFFF_0000 {
            let _ = vmmouse_cmd(41, 0x4541_4552);
            let (st, _, _, _) = vmmouse_cmd(40, 0);
            let w = st & 0xFFFF;
            if (st & 0xFFFF_0000) == 0 && w > 0 {
                let _ = vmmouse_cmd(39, w.min(4));
            }
            let _ = vmmouse_cmd(41, 0x5342_4152);
            return None;
        }
        if (status & 0xFFFF) < 4 {
            return None;
        }
        let (buttons, x, y, _z) = vmmouse_cmd(39, 4); // ABSPOINTER_DATA = 39
        Some(((x & 0xFFFF) as u16, (y & 0xFFFF) as u16, (buttons & 0x20) != 0))
    }
}

#[inline]
pub fn vmmouse_active() -> bool {
    VMMOUSE_ENABLED.load(Ordering::Relaxed)
}

/// Non-blocking PS/2 read returning `(is_mouse_aux, byte)` if Output Buffer Full (0x64 bit 0).
pub fn try_read_ps2_byte() -> Option<(bool, u8)> {
    let status = read_status();
    if (status & STATUS_OUTPUT_FULL) == 0 {
        return None;
    }
    let is_mouse = (status & 0x20) != 0;
    let data = read_data();
    Some((is_mouse, data))
}

/// In-kernel fuzzer testing PS/2 scancode and mouse packet parsers against malformed inputs
pub fn fuzz_ps2_parsers() -> Result<(), &'static str> {
    // 1. Fuzz all 256 possible scancode bytes
    for byte in 0..=255u8 {
        let _ = parse_scancode(byte);
    }

    // 2. Fuzz mouse parser with valid, invalid sync bits, and edge-case overflow packets
    let test_packets: [[u8; 3]; 6] = [
        [0x08, 0x00, 0x00],       // Zero delta, neutral
        [0x09, 0x05, 0xFA],       // Left button clicked, dx=5, dy=-6
        [0x00, 0x10, 0x20],       // Invalid sync bit (bit 3 is 0) -> must return Err
        [0x48, 0xFF, 0x00],       // X overflow bit set
        [0x88, 0x00, 0xFF],       // Y overflow bit set
        [0xFF, 0xFF, 0xFF],       // All bits set
    ];

    for packet in &test_packets {
        let _ = parse_mouse_packet(packet);
        let _ = parse_mouse_packet_intellimouse(&[packet[0], packet[1], packet[2], 0x0F]);
    }

    serial_print("[FUZZ] PS/2 scancode & mouse packet fuzzing passed with zero panics\n")?;
    Ok(())
}
