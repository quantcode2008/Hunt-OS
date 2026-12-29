// ============================================================================
// Hunt OS - Kernel Trusted Bar, Text Console Fallback & Classic UI (`ui-classic`)
// Security Invariants:
//   - Kernel exclusively owns scanlines [0..KERNEL_BAR_H) (U=0 Supervisor-Only).
//   - Zero heap allocations anywhere inside render paths.
//   - Classic full-desktop in-kernel compositor retained behind `ui-classic`.
// ============================================================================

use crate::drivers::framebuffer::Framebuffer;
use crate::gui::font::{ansi_code_to_rgb, glyph8};
use crate::gui::trusted_input::TrustedInputState;
use crate::gui::wm::{KERNEL_BAR_H, SCREEN_W};
use crate::persona::PersonaManager;
use crate::serial_print;

#[cfg(feature = "ui-classic")]
use crate::gui::wm::{QuickToggleId, Rect, TileLayout, SCREEN_H};

const BG_BAR: u32 = 0x0007_0A10;
const TEXT_MUTED: u32 = 0x008A_99B0;
const COL_AMBER: u32 = 0x00D9_7706;

fn draw_bar_char(fb: &Framebuffer, x: usize, y: usize, ch: u8, color: u32) {
    let g = glyph8(ch);
    for (row, &bits) in g.iter().enumerate() {
        for col in 0..8usize {
            if (bits & (0x80 >> col)) != 0 {
                fb.put_pixel(x + col, y + row, color);
            }
        }
    }
}

fn draw_bar_text(fb: &Framebuffer, mut x: usize, y: usize, s: &str, color: u32, max_x: usize) {
    for &b in s.as_bytes() {
        if x + 8 > max_x {
            break;
        }
        draw_bar_char(fb, x, y, b, color);
        x += 8;
    }
}

/// Draw the Kernel-Owned non-overlayable top Trusted Bar in scanlines `[0..KERNEL_BAR_H)`.
/// Zero heap allocation; mapped `U=0` in hardware page tables so Ring 3 cannot touch it.
pub fn render_trusted_bar(fb: &Framebuffer, persona: &PersonaManager, input: &TrustedInputState) {
    let p = persona.current();
    let s = p.settings;
    fb.draw_rect(0, 0, SCREEN_W, KERNEL_BAR_H, BG_BAR);
    fb.draw_rect(0, KERNEL_BAR_H - 2, SCREEN_W, 2, p.accent_color);

    draw_bar_text(fb, 14, 11, "HUNT OS v0.1", 0x00FF_FFFF, 130);
    let sas_col = if input.sas_armed { COL_AMBER } else { TEXT_MUTED };
    let sas_txt = if input.sas_armed {
        "[TRUSTED BAR: SAS ACTIVE]"
    } else {
        "[UNTRUSTED FOCUS]"
    };
    draw_bar_text(fb, 130, 11, sas_txt, sas_col, 370);
    draw_bar_text(fb, 376, 11, "Persona:", TEXT_MUTED, 450);
    draw_bar_text(fb, 444, 11, p.name, p.accent_color, 560);
    draw_bar_text(
        fb,
        560,
        11,
        if s.tor_on { "TOR:ON" } else { "TOR:OFF" },
        if s.tor_on { 0x005A_F78E } else { 0x00FF_5C57 },
        635,
    );
    draw_bar_text(
        fb,
        638,
        11,
        if s.vpn_on { "VPN:ON" } else { "VPN:OFF" },
        if s.vpn_on { 0x005A_F78E } else { 0x00FF_5C57 },
        720,
    );
    draw_bar_text(fb, 730, 11, "CAM=OFF MIC=OFF", 0x005A_F78E, 976);
    fb.draw_privacy_indicator(s.camera_on, s.mic_on);
}

/// Kernel Text Console Fallback (VGA 80x25 + Serial) guaranteed available if display init fails
/// or Ring 3 compositor exhausts watchdog restarts. Restores VGA text mode if VBE was active.
pub fn render_text_console_fallback(
    fb: &Framebuffer,
    persona: &PersonaManager,
    input: &TrustedInputState,
    active_cmd: &str,
) {
    fb.disable_vbe_to_text_mode();
    let p = persona.current();
    crate::vga_write(0, 0, "HUNT OS TEXT CONSOLE FALLBACK (VGA 80x25)                    CAM=OFF MIC=OFF", 0x1F);
    crate::vga_write(1, 0, "Trusted Bar: Persona=         | SAS=        | Display fallback active", 0x07);
    crate::vga_write(1, 21, p.name, 0x0B);
    crate::vga_write(1, 36, if input.sas_armed { "ACTIVE" } else { "LOCKED" }, 0x0E);
    if !active_cmd.is_empty() {
        crate::vga_write(3, 0, "hunt> ", 0x0A);
        crate::vga_write(3, 6, active_cmd, 0x0F);
    }
    let fb_vga = Framebuffer::new(0, 80, 25, 160, 0);
    fb_vga.draw_privacy_indicator(p.settings.camera_on, p.settings.mic_on);
    let _ = serial_print("[CONSOLE-FALLBACK] Kernel VGA 80x25 + Serial text console active | Persona=");
    let _ = serial_print(p.name);
    let _ = serial_print(if input.sas_armed { " | SAS=ACTIVE" } else { " | SAS=LOCKED" });
    if !active_cmd.is_empty() {
        let _ = serial_print(" | cmd=");
        let _ = serial_print(active_cmd);
    }
    let _ = serial_print("\n");
}

#[cfg(feature = "ui-classic")]
const BG_DESKTOP: u32 = 0x000B_1018;
#[cfg(feature = "ui-classic")]
const BG_SURFACE: u32 = 0x0013_1A26;
#[cfg(feature = "ui-classic")]
const BORDER_SUBTLE: u32 = 0x0026_3348;
#[cfg(feature = "ui-classic")]
const TEXT_MAIN: u32 = 0x00E2_E8F0;
#[cfg(feature = "ui-classic")]
const COL_GREEN: u32 = 0x0016_A34A;
#[cfg(feature = "ui-classic")]
const COL_RED: u32 = 0x00DC_2626;

#[cfg(feature = "ui-classic")]
#[rustfmt::skip]
static CLASSIC_CURSOR: [[u8; 12]; 16] = [
    [1,0,0,0,0,0,0,0,0,0,0,0],
    [1,1,0,0,0,0,0,0,0,0,0,0],
    [1,2,1,0,0,0,0,0,0,0,0,0],
    [1,2,2,1,0,0,0,0,0,0,0,0],
    [1,2,2,2,1,0,0,0,0,0,0,0],
    [1,2,2,2,2,1,0,0,0,0,0,0],
    [1,2,2,2,2,2,1,0,0,0,0,0],
    [1,2,2,2,2,2,2,1,0,0,0,0],
    [1,2,2,2,2,2,2,2,1,0,0,0],
    [1,2,2,2,2,2,2,2,2,1,0,0],
    [1,2,2,2,2,2,1,1,1,1,1,0],
    [1,2,2,1,2,2,1,0,0,0,0,0],
    [1,2,1,0,1,2,2,1,0,0,0,0],
    [1,1,0,0,1,2,2,1,0,0,0,0],
    [1,0,0,0,0,1,2,2,1,0,0,0],
    [0,0,0,0,0,1,1,1,0,0,0,0],
];

#[cfg(feature = "ui-classic")]
pub struct Compositor<'a> {
    pub fb: &'a Framebuffer,
    pub frame_hash: u64,
    pub frame_count: u64,
}

#[cfg(feature = "ui-classic")]
impl<'a> Compositor<'a> {
    pub fn new(fb: &'a Framebuffer) -> Self {
        Self {
            fb,
            frame_hash: 0xCBF2_9CE4_8422_2325,
            frame_count: 0,
        }
    }

    #[inline]
    fn fold_hash(&mut self, v: u64) {
        self.frame_hash ^= v;
        self.frame_hash = self.frame_hash.wrapping_mul(0x0100_0000_01B3);
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        self.fb.draw_rect(x, y, w, h, color);
        self.fold_hash(((x as u64) << 32) ^ ((y as u64) << 16) ^ (color as u64));
    }

    fn draw_border(&mut self, r: Rect, color: u32) {
        self.fill_rect(r.x, r.y, r.w, 2, color);
        self.fill_rect(r.x, r.y + r.h.saturating_sub(2), r.w, 2, color);
        self.fill_rect(r.x, r.y, 2, r.h, color);
        self.fill_rect(r.x + r.w.saturating_sub(2), r.y, 2, r.h, color);
    }

    fn draw_char(&mut self, x: usize, y: usize, ch: u8, color: u32, scale: usize) {
        let g = glyph8(ch);
        for (row, &bits) in g.iter().enumerate() {
            for col in 0..8usize {
                if (bits & (0x80 >> col)) != 0 {
                    if scale == 1 {
                        self.fb.put_pixel(x + col, y + row, color);
                    } else {
                        self.fb.draw_rect(x + col * scale, y + row * scale, scale, scale, color);
                    }
                }
            }
        }
        self.fold_hash(((ch as u64) << 16) ^ (color as u64));
    }

    fn draw_text(&mut self, mut x: usize, y: usize, s: &str, color: u32, scale: usize, max_x: usize) {
        let step = 8 * scale;
        for &b in s.as_bytes() {
            if x + step > max_x {
                break;
            }
            self.draw_char(x, y, b, color, scale);
            x += step;
        }
    }

    fn draw_ansi_block(&mut self, r: Rect, text: &str, max_lines: usize) -> (usize, usize) {
        let mut x = r.x + 12;
        let mut y = r.y + 32;
        let max_x = r.x + r.w - 10;
        let max_y = r.y + r.h - 24;
        let mut color = TEXT_MAIN;
        let bytes = text.as_bytes();
        let total_lines = text.bytes().filter(|&b| b == b'\n').count();
        let skip_lines = total_lines.saturating_sub(max_lines.saturating_sub(2));
        let mut cur_line = 0usize;
        let mut i = 0usize;
        let mut line_count = 0usize;

        while i < bytes.len() && y < max_y && line_count < max_lines {
            if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                let mut code = 0u32;
                while i < bytes.len() && bytes[i] != b'm' {
                    if bytes[i].is_ascii_digit() {
                        code = code * 10 + (bytes[i] - b'0') as u32;
                    } else if bytes[i] == b';' {
                        code = 0;
                    }
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'm' {
                    i += 1;
                }
                color = ansi_code_to_rgb(code);
                continue;
            }

            let b = bytes[i];
            i += 1;
            if cur_line < skip_lines {
                if b == b'\n' {
                    cur_line += 1;
                }
                continue;
            }
            if b == b'\n' {
                x = r.x + 12;
                y += 12;
                line_count += 1;
                continue;
            }
            if x + 8 > max_x {
                x = r.x + 12;
                y += 12;
                line_count += 1;
                if y >= max_y || line_count >= max_lines {
                    break;
                }
            }
            self.draw_char(x, y, b, color, 1);
            x += 8;
        }
        (x, y)
    }

    fn draw_tile_chrome(&mut self, r: Rect, title: &str, focused: bool, accent: u32) {
        self.fill_rect(r.x, r.y, r.w, r.h, BG_SURFACE);
        self.fill_rect(r.x, r.y, r.w, 24, 0x001B_2434);
        self.draw_border(r, if focused { accent } else { BORDER_SUBTLE });
        self.draw_text(r.x + 10, r.y + 8, title, 0x00FF_FFFF, 1, r.x + r.w - 8);
    }

    fn draw_cursor(&mut self, cx: usize, cy: usize) {
        for (ry, row) in CLASSIC_CURSOR.iter().enumerate() {
            for (rx, &px) in row.iter().enumerate() {
                if px == 1 {
                    self.fb.put_pixel(cx + rx, cy + ry, 0x0000_0000);
                } else if px == 2 {
                    self.fb.put_pixel(cx + rx, cy + ry, 0x00FF_FFFF);
                }
            }
        }
        self.fold_hash(((cx as u64) << 16) ^ (cy as u64));
    }

    pub fn render_desktop(
        &mut self,
        layout: &TileLayout,
        persona: &PersonaManager,
        input: &TrustedInputState,
        terminal_text: &str,
        active_cmd: &str,
        app_text: &str,
    ) {
        let p = persona.current();
        self.fill_rect(0, 0, SCREEN_W, SCREEN_H, BG_DESKTOP);
        self.draw_tile_chrome(
            layout.terminal,
            "TERMINAL - hsh (Classic UI)",
            true,
            p.accent_color,
        );
        let (_end_x, end_y) = self.draw_ansi_block(layout.terminal, terminal_text, 54);
        let prompt_y = end_y.min(layout.terminal.y + layout.terminal.h - 18);
        let px0 = layout.terminal.x + 12;
        self.draw_text(px0, prompt_y, "hunt@", 0x005A_F78E, 1, px0 + 48);
        let px1 = px0 + 40;
        self.draw_text(px1, prompt_y, p.name, p.accent_color, 1, px1 + 128);
        let px2 = px1 + p.name.len() * 8;
        self.draw_text(px2, prompt_y, "$ ", TEXT_MAIN, 1, px2 + 20);
        let px3 = px2 + 16;
        self.draw_text(px3, prompt_y, active_cmd, 0x00FF_FFFF, 1, layout.terminal.x + layout.terminal.w - 18);

        self.draw_tile_chrome(layout.quick_settings, "QUICK SETTINGS", false, p.accent_color);
        let s = p.settings;
        for &(id, rect) in &layout.toggle_boxes {
            let (label, state_label, badge_col) = match id {
                QuickToggleId::Wifi => (
                    "Wi-Fi Radio",
                    if cfg!(feature = "deferred-wifi") {
                        if s.wifi_on { "FW:ON" } else { "OFF" }
                    } else {
                        "Not available"
                    },
                    if cfg!(feature = "deferred-wifi") && s.wifi_on { COL_GREEN } else { TEXT_MUTED },
                ),
                QuickToggleId::Bluetooth => ("Bluetooth", "Not available", TEXT_MUTED),
                QuickToggleId::Vpn => ("WireGuard Gate", if persona.killswitch.wireguard_up { "GATE:UP" } else { "DROP" }, if persona.killswitch.wireguard_up { COL_GREEN } else { COL_RED }),
                QuickToggleId::Tor => ("Tor Gate", if persona.killswitch.tor_up { "GATE:UP" } else { "DROP" }, if persona.killswitch.tor_up { COL_GREEN } else { COL_RED }),
                QuickToggleId::Persona => ("Persona", p.name, p.accent_color),
                QuickToggleId::Camera => ("Camera Sensor", "LOCKED", COL_RED),
                QuickToggleId::Mic => ("Microphone", "LOCKED", COL_RED),
            };
            self.fill_rect(rect.x, rect.y, rect.w, rect.h, 0x001D_2638);
            self.draw_border(rect, BORDER_SUBTLE);
            self.draw_text(rect.x + 12, rect.y + 13, label, TEXT_MAIN, 1, rect.x + 220);
            self.fill_rect(rect.x + rect.w - 110, rect.y + 6, 98, 22, badge_col);
            self.draw_text(rect.x + rect.w - 102, rect.y + 13, state_label, 0x00FF_FFFF, 1, rect.x + rect.w - 6);
        }

        self.draw_tile_chrome(layout.limited_app, "APP TILE: hello_limited_app.happ", false, p.accent_color);
        let _ = self.draw_ansi_block(layout.limited_app, app_text, 24);
        render_trusted_bar(self.fb, persona, input);
        self.draw_cursor(input.cursor_x, input.cursor_y);
        self.frame_count += 1;
    }
}

#[allow(dead_code)]
pub fn unused_ansi_helper(code: u32) -> u32 {
    ansi_code_to_rgb(code)
}
