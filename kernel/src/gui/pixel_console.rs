// ============================================================================
// Hunt OS - Pixel Console (`640x480` Logical, 16-Color, Purple Double-Line)
// Terminal app's ONLY skin (fixed; no theme option) AND direct-framebuffer
// fallback console (`Ctrl+Alt+F1` / 2x-in-60s crash recovery) with NO compositor.
// Pure `#![no_std]`, ZERO `unsafe`, ZERO heap allocations.
// ============================================================================

use super::display::{
    draw_fingerprint_grid_4bpp, draw_text_4bpp, fill_rect_4bpp, LOGICAL_H, LOGICAL_STRIDE,
    LOGICAL_W, TRUSTED_BAR_PX,
};
use super::font::box_idx;
use super::sprites::{
    draw_sprite_16x16_4bpp, SPRITE_DOC_16X16, SPRITE_LOCK_16X16, SPRITE_ONION_16X16,
    SPRITE_SHIELD_16X16, SPRITE_TERMINAL_16X16,
};
use super::text_cell::{TextCellSurface, TEXT_COLS};

pub const TERMINAL_SKIN_ONLY_PIXEL_CONSOLE: bool = true;

/// Terminal enforces Pixel Console as its sole skin and rejects any theme switch.
pub fn set_terminal_theme_requested(_theme: &str) -> Result<(), &'static str> {
    Err("Terminal enforces Pixel Console skin only (no theme option)")
}

pub const COL_OBSIDIAN: u8 = 0;
pub const COL_MIDNIGHT: u8 = 1;
pub const COL_SLATE: u8 = 2;
pub const COL_STEEL: u8 = 3;
pub const COL_ASH: u8 = 4;
pub const COL_CLOUD: u8 = 5;
pub const COL_SNOW: u8 = 6;
pub const COL_CRIMSON: u8 = 7;
pub const COL_RED: u8 = 8;
pub const COL_GREEN: u8 = 9;
pub const COL_MINT: u8 = 10;
pub const COL_AMBER: u8 = 11;
pub const COL_BRIGHT_AMBER: u8 = 12;
pub const COL_INDIGO: u8 = 13;
pub const COL_CYAN: u8 = 14;
pub const COL_PURPLE: u8 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelPaneRect {
    pub name: &'static str,
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

/// Exact non-overlapping 6-pane layout matching `docs/design/pixel.png` at 640x480 logical.
pub const PANE_TOP_STATUS: PixelPaneRect = PixelPaneRect { name: "top_status", x: 0, y: 0, w: 640, h: 24 };
pub const PANE_TERMINAL: PixelPaneRect = PixelPaneRect { name: "terminal", x: 0, y: 24, w: 376, h: 432 };
pub const PANE_QUICK_SETTINGS: PixelPaneRect = PixelPaneRect { name: "quick_settings", x: 376, y: 24, w: 264, h: 144 };
pub const PANE_APPS: PixelPaneRect = PixelPaneRect { name: "apps", x: 376, y: 168, w: 264, h: 160 };
pub const PANE_CAP_CARD: PixelPaneRect = PixelPaneRect { name: "capability_card", x: 376, y: 328, w: 264, h: 128 };
pub const PANE_FKEY_BAR: PixelPaneRect = PixelPaneRect { name: "fkey_bar", x: 0, y: 456, w: 640, h: 24 };

pub const PIXEL_PANES: [PixelPaneRect; 6] = [
    PANE_TOP_STATUS,
    PANE_TERMINAL,
    PANE_QUICK_SETTINGS,
    PANE_APPS,
    PANE_CAP_CARD,
    PANE_FKEY_BAR,
];

#[derive(Debug, Clone, Copy)]
pub struct PixelAppItem<'a> {
    pub name: &'a str,
    pub icon: &'a str,
    pub backed: bool,
}

pub const DEFAULT_PIXEL_APPS: [PixelAppItem<'static>; 6] = [
    PixelAppItem { name: "TERMINAL", icon: "terminal", backed: true },
    PixelAppItem { name: "HELLO", icon: "shield", backed: true },
    PixelAppItem { name: "FILES", icon: "files", backed: true },
    PixelAppItem { name: "HEX", icon: "hex_editor", backed: true },
    PixelAppItem { name: "DISASM", icon: "disassembler", backed: true },
    PixelAppItem { name: "PACKETS", icon: "onion", backed: true },
];

pub struct PixelConsoleView<'a> {
    pub persona_name: &'a str,
    pub tor_on: bool,
    pub vpn_up: bool,
    pub wifi_present: bool,
    pub bt_present: bool,
    pub cam_on: bool,
    pub mic_on: bool,
    pub trusted_active: bool,
    pub audit_ok: bool,
    pub killswitch_armed: bool,
    pub fingerprint_grid: [u8; 16],
    pub transcript: &'a str,
    pub active_cmd: &'a str,
    pub reason: &'a str,
    pub apps: &'a [PixelAppItem<'a>],
    pub selected_app: usize,
    pub cap_target: &'a str,
    pub cap_origin: &'a str,
    pub cap_list: &'a str,
    pub cap_denied: &'a str,
    pub cap_count: usize,
    pub active_jobs: usize,
    pub cursor_blink_on: bool,
}

impl<'a> PixelConsoleView<'a> {
    pub const fn default_demo() -> Self {
        Self {
            persona_name: "Anon-Tor",
            tor_on: true,
            vpn_up: true,
            wifi_present: false,
            bt_present: false,
            cam_on: false,
            mic_on: false,
            trusted_active: true,
            audit_ok: true,
            killswitch_armed: true,
            fingerprint_grid: [14, 10, 15, 13, 10, 14, 8, 12, 15, 12, 9, 14, 13, 8, 14, 10],
            transcript: "Hunt Shell (hsh) | Pixel Console (locked)\nRun: help | why | kmem | hex | disasm | jobs\n",
            active_cmd: "",
            reason: "Terminal (Pixel Console)",
            apps: &DEFAULT_PIXEL_APPS,
            selected_app: 0,
            cap_target: "hello",
            cap_origin: "Signed .happ (Ed25519)",
            cap_list: "File+Endp+SHM",
            cap_denied: "CAM MIC HW",
            cap_count: 3,
            active_jobs: 0,
            cursor_blink_on: true,
        }
    }
}

/// Draw kernel-owned Top Status Line `[0..24)` matching `docs/design/pixel.png`:
/// `HUNT OS`, `4x4` fingerprint, `TRUSTED`, `PERSONA`, `TOR`, `VPN`, `CAM`, `MIC`, status light.
pub fn draw_pixel_console_top_bar(back: &mut [u8], view: &PixelConsoleView<'_>) {
    fill_rect_4bpp(back, 0, 0, LOGICAL_W, TRUSTED_BAR_PX - 2, COL_OBSIDIAN);
    fill_rect_4bpp(back, 0, TRUSTED_BAR_PX - 2, LOGICAL_W, 2, COL_PURPLE);

    draw_text_4bpp(back, 8, 7, "HUNT OS", COL_SNOW, Some(COL_OBSIDIAN), 66);
    draw_fingerprint_grid_4bpp(back, 68, 3, 4, &view.fingerprint_grid);

    draw_text_4bpp(back, 90, 7, "|", COL_ASH, Some(COL_OBSIDIAN), 98);
    let (tr_s, tr_c) = if view.trusted_active {
        ("TRUSTED", COL_MINT)
    } else {
        ("LOCKED ", COL_BRIGHT_AMBER)
    };
    draw_text_4bpp(back, 102, 7, tr_s, tr_c, Some(COL_OBSIDIAN), 162);

    draw_text_4bpp(back, 162, 7, "|", COL_ASH, Some(COL_OBSIDIAN), 170);
    draw_text_4bpp(back, 174, 7, "PERSONA:", COL_PURPLE, Some(COL_OBSIDIAN), 240);
    draw_text_4bpp(back, 240, 7, view.persona_name, COL_PURPLE, Some(COL_OBSIDIAN), 316);

    draw_text_4bpp(back, 318, 7, "|", COL_ASH, Some(COL_OBSIDIAN), 326);
    draw_text_4bpp(back, 328, 7, "TOR:", COL_ASH, Some(COL_OBSIDIAN), 360);
    draw_text_4bpp(
        back,
        360,
        7,
        if view.tor_on { "ON " } else { "OFF" },
        if view.tor_on { COL_MINT } else { COL_RED },
        Some(COL_OBSIDIAN),
        388,
    );

    draw_text_4bpp(back, 388, 7, "|", COL_ASH, Some(COL_OBSIDIAN), 396);
    draw_text_4bpp(back, 398, 7, "VPN:", COL_ASH, Some(COL_OBSIDIAN), 430);
    draw_text_4bpp(
        back,
        430,
        7,
        if view.vpn_up { "ON " } else { "OFF" },
        if view.vpn_up { COL_MINT } else { COL_RED },
        Some(COL_OBSIDIAN),
        458,
    );

    draw_text_4bpp(back, 458, 7, "|", COL_ASH, Some(COL_OBSIDIAN), 466);
    draw_text_4bpp(back, 468, 7, "CAM:", COL_ASH, Some(COL_OBSIDIAN), 500);
    draw_text_4bpp(
        back,
        500,
        7,
        if view.cam_on { "LIV" } else { "OFF" },
        if view.cam_on { COL_MINT } else { COL_RED },
        Some(COL_OBSIDIAN),
        528,
    );

    draw_text_4bpp(back, 528, 7, "|", COL_ASH, Some(COL_OBSIDIAN), 536);
    draw_text_4bpp(back, 538, 7, "MIC:", COL_ASH, Some(COL_OBSIDIAN), 570);
    draw_text_4bpp(
        back,
        570,
        7,
        if view.mic_on { "LIV" } else { "OFF" },
        if view.mic_on { COL_MINT } else { COL_RED },
        Some(COL_OBSIDIAN),
        598,
    );

    draw_text_4bpp(back, 600, 7, "|", COL_ASH, Some(COL_OBSIDIAN), 610);
    let light_col = if view.audit_ok && (view.tor_on || view.vpn_up) {
        COL_MINT
    } else {
        COL_RED
    };
    fill_rect_4bpp(back, 616, 4, 14, 14, light_col);
}

fn draw_hdiv(cells: &mut TextCellSurface, col0: usize, row: usize, w: usize, double: bool, fg: u8, bg: u8) {
    let ch_idx = if double { box_idx::H_DOUBLE } else { box_idx::H_SINGLE };
    for c in (col0 + 1)..(col0 + w - 1) {
        cells.set_cell_idx(c, row, ch_idx, fg, bg);
    }
}

fn draw_status_pip_4bpp(back: &mut [u8], col: usize, row: usize, color: u8) {
    fill_rect_4bpp(back, col * 8, row * 8, 8, 8, color);
}

fn draw_wrapped_transcript(cells: &mut TextCellSurface, transcript: &str, max_cols: usize, top_row: usize, bot_row: usize) {
    const MAX_DISP_LINES: usize = 44;
    let visible_rows = bot_row.saturating_sub(top_row).min(MAX_DISP_LINES);
    if visible_rows == 0 || max_cols == 0 {
        return;
    }

    // Ring buffer of last `visible_rows` clean lines + per-character palette color (strips/maps ANSI CSI `\x1b[...m`)
    let mut ring_ch = [[b' '; 44]; MAX_DISP_LINES];
    let mut ring_fg = [[COL_CLOUD; 44]; MAX_DISP_LINES];
    let mut lens = [0usize; MAX_DISP_LINES];
    let mut total = 0usize;

    let mut cur_len = 0usize;
    let mut cur_fg = COL_CLOUD;
    let cap = max_cols.min(44);
    let raw = transcript.as_bytes();
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == 0x1B && i + 1 < raw.len() && raw[i + 1] == b'[' {
            let mut j = i + 2;
            let mut code = 0u8;
            while j < raw.len() && raw[j] != b'm' && j < i + 16 {
                if raw[j] >= b'0' && raw[j] <= b'9' {
                    code = code.saturating_mul(10).saturating_add(raw[j] - b'0');
                } else if raw[j] == b';' {
                    code = 0;
                }
                j += 1;
            }
            cur_fg = match code {
                0 => COL_CLOUD,
                31 => COL_RED,
                32 => COL_MINT,
                33 => COL_BRIGHT_AMBER,
                35 => COL_PURPLE,
                36 => COL_CYAN,
                37 => COL_SNOW,
                _ => cur_fg,
            };
            i = if j < raw.len() && raw[j] == b'm' { j + 1 } else { i + 2 };
            continue;
        }
        if b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' || cur_len >= cap {
            let slot = total % visible_rows;
            lens[slot] = cur_len;
            total += 1;
            cur_len = 0;
            if b == b'\n' {
                cur_fg = COL_CLOUD;
                i += 1;
                continue;
            }
        }
        let slot = total % visible_rows;
        if b >= 0x20 && b <= 0x7E {
            ring_ch[slot][cur_len] = b;
            ring_fg[slot][cur_len] = cur_fg;
            cur_len += 1;
        }
        i += 1;
    }
    if cur_len > 0 {
        let slot = total % visible_rows;
        lens[slot] = cur_len;
        total += 1;
    }

    let shown = total.min(visible_rows);
    let start = total - shown;
    for r_off in 0..shown {
        let slot = (start + r_off) % visible_rows;
        let row_y = top_row + r_off;
        for c in 0..lens[slot] {
            cells.set_cell(2 + c, row_y, ring_ch[slot][c] as char, ring_fg[slot][c], COL_OBSIDIAN);
        }
    }
}

/// Render complete 4-pane 640x480x16 Pixel Console + Top Status Line + F-key bar into `back` (`SURFACE_BYTES`),
/// returning count of rendered purple frame pixels inside client region `[TRUSTED_BAR_PX..LOGICAL_H)`.
pub fn render_pixel_console_surface(back: &mut [u8], view: &PixelConsoleView<'_>) -> usize {
    let mut cells = TextCellSurface::new();
    cells.clear_client(COL_CLOUD, COL_OBSIDIAN);

    // 1. TERMINAL pane (cols 0..47, rows 3..57 -> 376x432 px), locked Pixel Console skin
    cells.draw_box(0, 3, 47, 54, true, COL_PURPLE, COL_OBSIDIAN);
    cells.put_str(2, 4, "HUNT TERMINAL (hsh)", COL_SNOW, COL_OBSIDIAN);
    cells.put_str(29, 4, "[FIXED PIXEL]", COL_PURPLE, COL_OBSIDIAN);
    draw_hdiv(&mut cells, 0, 5, 47, true, COL_PURPLE, COL_OBSIDIAN);
    cells.put_str(2, 6, "Mode:", COL_ASH, COL_OBSIDIAN);
    cells.put_str(8, 6, view.reason, COL_CYAN, COL_OBSIDIAN);
    draw_hdiv(&mut cells, 0, 7, 47, false, COL_PURPLE, COL_OBSIDIAN);

    draw_wrapped_transcript(&mut cells, view.transcript, 43, 8, 52);

    draw_hdiv(&mut cells, 0, 52, 47, false, COL_PURPLE, COL_OBSIDIAN);
    cells.put_str(2, 53, "hunt> ", COL_MINT, COL_OBSIDIAN);
    let max_cmd = 36usize;
    let cmd_bytes = view.active_cmd.as_bytes();
    let tail_start = cmd_bytes.len().saturating_sub(max_cmd);
    let cmd_vis = core::str::from_utf8(&cmd_bytes[tail_start..]).unwrap_or("");
    cells.put_str(8, 53, cmd_vis, COL_SNOW, COL_OBSIDIAN);
    cells.cursor.move_to((8 + cmd_vis.len()).min(45), 53);
    cells.cursor.set_blink(true, view.cursor_blink_on);

    cells.put_str(2, 55, "Pipes|Jobs:", COL_ASH, COL_OBSIDIAN);
    let jb = [b'0' + (view.active_jobs.min(9) as u8)];
    let jstr = core::str::from_utf8(&jb).unwrap_or("0");
    cells.put_str(14, 55, jstr, COL_MINT, COL_OBSIDIAN);
    cells.put_str(17, 55, "why|kmem|hex|disasm [C-A-F1]", COL_ASH, COL_OBSIDIAN);

    // 2. QUICK SETTINGS pane (cols 47..80, rows 3..21 -> 264x144 px)
    cells.draw_box(47, 3, 33, 18, true, COL_PURPLE, COL_OBSIDIAN);
    cells.put_str(49, 4, "QUICK SETTINGS", COL_SNOW, COL_OBSIDIAN);
    draw_hdiv(&mut cells, 47, 5, 33, true, COL_PURPLE, COL_OBSIDIAN);

    cells.put_str(49, 7, "Tor / Arti", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(67, 7, if view.tor_on { "ON" } else { "OFF" }, if view.tor_on { COL_MINT } else { COL_RED }, COL_OBSIDIAN);
    cells.put_str(49, 9, "WireGuard", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(67, 9, if view.vpn_up { "UP" } else { "OFF" }, if view.vpn_up { COL_MINT } else { COL_RED }, COL_OBSIDIAN);
    cells.put_str(49, 11, "Wi-Fi", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(67, 11, if view.wifi_present { "ON" } else { "N/A" }, if view.wifi_present { COL_MINT } else { COL_ASH }, COL_OBSIDIAN);
    cells.put_str(49, 13, "Bluetooth", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(67, 13, if view.bt_present { "ON" } else { "N/A" }, if view.bt_present { COL_MINT } else { COL_ASH }, COL_OBSIDIAN);
    cells.put_str(49, 15, "Camera", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(67, 15, if view.cam_on { "LIVE" } else { "LOCKED" }, COL_RED, COL_OBSIDIAN);
    cells.put_str(49, 17, "Microphone", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(67, 17, if view.mic_on { "LIVE" } else { "LOCKED" }, COL_RED, COL_OBSIDIAN);
    cells.put_str(49, 19, "Persona", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(67, 19, view.persona_name, COL_PURPLE, COL_OBSIDIAN);

    // 3. APPS pane (cols 47..80, rows 21..41 -> 264x160 px, manifest-driven grid + 16x16 sprites)
    cells.draw_box(47, 21, 33, 20, true, COL_PURPLE, COL_OBSIDIAN);
    cells.put_str(49, 22, "APPS", COL_SNOW, COL_OBSIDIAN);
    cells.put_str(55, 22, "(Signed Manifests)", COL_ASH, COL_OBSIDIAN);
    draw_hdiv(&mut cells, 47, 23, 33, true, COL_PURPLE, COL_OBSIDIAN);

    let apps_src = if view.apps.is_empty() { &DEFAULT_PIXEL_APPS[..] } else { view.apps };
    let app_cols = [50usize, 60usize, 70usize];
    let app_label_rows = [29usize, 37usize];
    for (i, app) in apps_src.iter().take(6).enumerate() {
        let ac = app_cols[i % 3];
        let ar = app_label_rows[i / 3];
        if i == view.selected_app {
            cells.draw_box(ac - 1, ar - 4, 9, 4, false, COL_BRIGHT_AMBER, COL_OBSIDIAN);
        }
        let lbl = if app.name.len() > 8 { &app.name[..8] } else { app.name };
        let fg = if i == view.selected_app {
            COL_BRIGHT_AMBER
        } else if app.backed {
            COL_SNOW
        } else {
            COL_ASH
        };
        cells.put_str(ac - 1, ar, lbl, fg, COL_OBSIDIAN);
    }

    // 4. CAPABILITY CARD pane (cols 47..80, rows 41..57 -> 264x128 px)
    cells.draw_box(47, 41, 33, 16, true, COL_PURPLE, COL_OBSIDIAN);
    cells.put_str(49, 42, "CAPABILITY CARD:", COL_SNOW, COL_OBSIDIAN);
    let ct_trim = if view.cap_target.len() > 13 { &view.cap_target[..13] } else { view.cap_target };
    cells.put_str(66, 42, ct_trim, COL_CYAN, COL_OBSIDIAN);
    draw_hdiv(&mut cells, 47, 43, 33, true, COL_PURPLE, COL_OBSIDIAN);

    cells.put_str(49, 45, "Origin:", COL_ASH, COL_OBSIDIAN);
    cells.put_str(57, 45, view.cap_origin, COL_MINT, COL_OBSIDIAN);
    cells.put_str(49, 47, "Caps:", COL_ASH, COL_OBSIDIAN);
    cells.put_str(57, 47, view.cap_list, COL_PURPLE, COL_OBSIDIAN);
    cells.put_str(49, 49, "Denied:", COL_ASH, COL_OBSIDIAN);
    cells.put_str(57, 49, view.cap_denied, COL_RED, COL_OBSIDIAN);
    cells.put_str(49, 51, "Kill switch:", COL_ASH, COL_OBSIDIAN);
    cells.put_str(
        62,
        51,
        if view.killswitch_armed { "ACTIVE" } else { "OFF" },
        if view.killswitch_armed { COL_MINT } else { COL_RED },
        COL_OBSIDIAN,
    );
    cells.put_str(49, 53, "revoke   inspect   close", COL_CYAN, COL_OBSIDIAN);

    // 5. F-KEY BAR (cols 0..80, rows 57..60 -> 640x24 px)
    for c in 0..TEXT_COLS {
        cells.set_cell_idx(c, 57, box_idx::H_SINGLE, COL_PURPLE, COL_OBSIDIAN);
    }
    cells.put_str(1, 58, "F1 Help  F2 Settings  F3 Persona  F4 Why  F5 Run", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(1, 58, "F1", COL_SNOW, COL_OBSIDIAN);
    cells.put_str(10, 58, "F2", COL_SNOW, COL_OBSIDIAN);
    cells.put_str(23, 58, "F3", COL_SNOW, COL_OBSIDIAN);
    cells.put_str(35, 58, "F4", COL_SNOW, COL_OBSIDIAN);
    cells.put_str(43, 58, "F5", COL_SNOW, COL_OBSIDIAN);
    cells.put_str(64, 58, "Audit log:", COL_CLOUD, COL_OBSIDIAN);
    cells.put_str(
        75,
        58,
        if view.audit_ok { "OK " } else { "ERR" },
        if view.audit_ok { COL_MINT } else { COL_RED },
        COL_OBSIDIAN,
    );

    let _ = cells.flush_to_4bpp(
        |x, y, c| {
            if y >= TRUSTED_BAR_PX && y < LOGICAL_H && x < LOGICAL_W {
                let off = y * LOGICAL_STRIDE + (x >> 1);
                if off < back.len() {
                    let cur = back[off];
                    back[off] = if (x & 1) == 0 {
                        (cur & 0xF0) | (c & 0x0F)
                    } else {
                        (cur & 0x0F) | ((c & 0x0F) << 4)
                    };
                }
            }
        },
        TRUSTED_BAR_PX,
    );

    // Stamp colored status pips in QUICK SETTINGS
    draw_status_pip_4bpp(back, 64, 7, if view.tor_on { COL_MINT } else { COL_RED });
    draw_status_pip_4bpp(back, 64, 9, if view.vpn_up { COL_MINT } else { COL_RED });
    draw_status_pip_4bpp(back, 64, 11, if view.wifi_present { COL_MINT } else { COL_ASH });
    draw_status_pip_4bpp(back, 64, 13, if view.bt_present { COL_MINT } else { COL_ASH });
    draw_status_pip_4bpp(back, 64, 15, COL_CRIMSON);
    draw_status_pip_4bpp(back, 64, 17, COL_CRIMSON);
    draw_status_pip_4bpp(back, 64, 19, COL_PURPLE);

    // Stamp original 16x16 4-bit sprites centered inside APPS tiles
    let sprite_rows_y = [25 * 8 + 4, 33 * 8 + 4];
    for (i, app) in apps_src.iter().take(6).enumerate() {
        let sx = (app_cols[i % 3] - 1) * 8 + 28;
        let sy = sprite_rows_y[i / 3];
        let sp = match app.icon {
            "terminal" => &SPRITE_TERMINAL_16X16,
            "shield" | "fox_emblem" => &SPRITE_SHIELD_16X16,
            "onion" | "tor_browser" => &SPRITE_ONION_16X16,
            "lock" => &SPRITE_LOCK_16X16,
            _ => &SPRITE_DOC_16X16,
        };
        draw_sprite_16x16_4bpp(
            |px, py, c| {
                if py >= TRUSTED_BAR_PX && py < LOGICAL_H && px < LOGICAL_W {
                    super::display::put_pixel_4bpp(back, px, py, c);
                }
            },
            sp,
            sx,
            sy,
        );
    }

    // Stamp Kernel-Owned Top Status Line `[0..24)`
    draw_pixel_console_top_bar(back, view);

    // Count purple pixels across client surface for structural verification
    let mut cnt = 0usize;
    let end = (LOGICAL_H * LOGICAL_STRIDE).min(back.len());
    for &b in &back[TRUSTED_BAR_PX * LOGICAL_STRIDE..end] {
        if (b & 0x0F) == COL_PURPLE {
            cnt += 1;
        }
        if ((b >> 4) & 0x0F) == COL_PURPLE {
            cnt += 1;
        }
    }
    cnt
}

/// Deterministic FNV-1a 64-bit hash of any `640x480` 4-bpp pane rectangle (optionally masking a dynamic box).
pub fn hash_pane_4bpp(back: &[u8], pane: PixelPaneRect, mask_rect: Option<(usize, usize, usize, usize)>) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    let x1 = (pane.x + pane.w).min(LOGICAL_W);
    let y1 = (pane.y + pane.h).min(LOGICAL_H);
    for y in pane.y..y1 {
        for x in pane.x..x1 {
            let masked = if let Some((mx, my, mw, mh)) = mask_rect {
                x >= mx && x < mx + mw && y >= my && y < my + mh
            } else {
                false
            };
            let nib = if masked {
                0x00u8
            } else {
                let off = y * LOGICAL_STRIDE + (x >> 1);
                if off < back.len() {
                    if (x & 1) == 0 {
                        back[off] & 0x0F
                    } else {
                        (back[off] >> 4) & 0x0F
                    }
                } else {
                    0
                }
            };
            h ^= nib as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    h
}
