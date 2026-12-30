// ============================================================================
// Hunt OS - CMOS Real-Time Clock (RTC) Driver
// Specs:
// - Motorola MC146818A Real-Time Clock
// - Ports 0x70 (Index / NMI Disable) and 0x71 (Data)
// Invariant: Bounded timeouts on UIP (Update In Progress) flag checks.
// ============================================================================

use core::arch::asm;
use crate::serial_print;

const CMOS_ADDR_PORT: u16 = 0x70;
const CMOS_DATA_PORT: u16 = 0x71;

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Reading verified CMOS port (Intel SDM Vol 2B, IN). Logged as UNSAFE-0001.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Writing verified CMOS port (Intel SDM Vol 2B, OUT). Logged as UNSAFE-0001.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

fn read_cmos_register(reg: u8) -> u8 {
    unsafe {
        // Bit 7 is NMI disable (keep 0)
        outb(CMOS_ADDR_PORT, reg & 0x7F);
        inb(CMOS_DATA_PORT)
    }
}

/// Bounded wait while RTC is updating (Status Register A bit 7 = UIP)
fn wait_rtc_update() -> Result<(), &'static str> {
    let mut timeout = 100_000usize;
    loop {
        let status_a = read_cmos_register(0x0A);
        if (status_a & 0x80) == 0 {
            return Ok(());
        }
        timeout = match timeout.checked_sub(1) {
            Some(t) => t,
            None => return Err("CMOS RTC update wait timed out"),
        };
    }
}

fn bcd_to_binary(bcd: u8) -> u8 {
    ((bcd >> 4) * 10) + (bcd & 0x0F)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl RtcTime {
    /// Tomohiko Sakamoto weekday index (`0 = Sun .. 6 = Sat`).
    pub const fn weekday_index(&self) -> usize {
        const T: [u16; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
        let m = if self.month >= 1 && self.month <= 12 {
            self.month as usize
        } else {
            1
        };
        let y = if m < 3 { self.year.saturating_sub(1) } else { self.year };
        let d = if self.day > 1 { self.day as u16 } else { 1 };
        ((y + y / 4 - y / 100 + y / 400 + T[m - 1] + d) % 7) as usize
    }

    pub const fn weekday_abbr(&self) -> &'static str {
        const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        DAYS[self.weekday_index() % 7]
    }

    pub const fn month_abbr(&self) -> &'static str {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let idx = (self.month.saturating_sub(1) as usize) % 12;
        MONTHS[idx]
    }

    /// Format `"Tue, Dec 29 21:53"` into a fixed 24-byte stack buffer (zero heap).
    pub fn format_topbar<'a>(&self, buf: &'a mut [u8; 24]) -> &'a str {
        let wd = self.weekday_abbr().as_bytes();
        let mo = self.month_abbr().as_bytes();
        let day = self.day.clamp(1, 31);
        let hr = self.hour % 24;
        let min = self.minute % 60;
        buf[0..3].copy_from_slice(&wd[..3]);
        buf[3] = b',';
        buf[4] = b' ';
        buf[5..8].copy_from_slice(&mo[..3]);
        buf[8] = b' ';
        buf[9] = b'0' + (day / 10);
        buf[10] = b'0' + (day % 10);
        buf[11] = b' ';
        buf[12] = b'0' + (hr / 10);
        buf[13] = b'0' + (hr % 10);
        buf[14] = b':';
        buf[15] = b'0' + (min / 10);
        buf[16] = b'0' + (min % 10);
        core::str::from_utf8(&buf[..17]).unwrap_or("Thu, Jan 01 00:00")
    }

    /// Format `"21:53, Tue, Dec 29"` into a fixed 24-byte stack buffer (zero heap).
    pub fn format_footer<'a>(&self, buf: &'a mut [u8; 24]) -> &'a str {
        let wd = self.weekday_abbr().as_bytes();
        let mo = self.month_abbr().as_bytes();
        let day = self.day.clamp(1, 31);
        let hr = self.hour % 24;
        let min = self.minute % 60;
        buf[0] = b'0' + (hr / 10);
        buf[1] = b'0' + (hr % 10);
        buf[2] = b':';
        buf[3] = b'0' + (min / 10);
        buf[4] = b'0' + (min % 10);
        buf[5] = b',';
        buf[6] = b' ';
        buf[7..10].copy_from_slice(&wd[..3]);
        buf[10] = b',';
        buf[11] = b' ';
        buf[12..15].copy_from_slice(&mo[..3]);
        buf[15] = b' ';
        buf[16] = b'0' + (day / 10);
        buf[17] = b'0' + (day % 10);
        core::str::from_utf8(&buf[..18]).unwrap_or("00:00, Thu, Jan 01")
    }
}

pub fn read_rtc_time() -> Result<RtcTime, &'static str> {
    wait_rtc_update()?;

    let mut second = read_cmos_register(0x00);
    let mut minute = read_cmos_register(0x02);
    let mut hour = read_cmos_register(0x04);
    let mut day = read_cmos_register(0x07);
    let mut month = read_cmos_register(0x08);
    let mut year = read_cmos_register(0x09) as u16;

    let register_b = read_cmos_register(0x0B);

    // If Bit 2 of Register B is 0, values are in BCD format
    if (register_b & 0x04) == 0 {
        second = bcd_to_binary(second);
        minute = bcd_to_binary(minute);
        hour = bcd_to_binary(hour);
        day = bcd_to_binary(day);
        month = bcd_to_binary(month);
        year = bcd_to_binary(year as u8) as u16;
    }

    // Convert 12-hour to 24-hour if bit 1 of Register B is clear
    if (register_b & 0x02) == 0 && (hour & 0x80) != 0 {
        hour = ((hour & 0x7F) + 12) % 24;
    }

    // Approximate 21st century offset
    year += 2000;

    Ok(RtcTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

pub fn init_rtc() -> Result<(), &'static str> {
    serial_print("[RTC] Initializing CMOS Real-Time Clock...\n")?;
    let _time = read_rtc_time()?;
    serial_print("[RTC] Hardware RTC time successfully read (bounded timeouts verified)\n")?;
    Ok(())
}
