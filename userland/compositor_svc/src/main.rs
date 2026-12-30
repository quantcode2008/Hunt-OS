// ============================================================================
// Hunt OS - Ring 3 80x60 Text-Cell & 640x480x16 Compositor Service
// Security & Display Properties:
//   - Executes in CPL=3 holding ONLY `CapabilityType::PhysicalFrame(R|W)`.
//   - Zero heap allocations (`alloc` / `malloc` completely absent).
//   - Shares single `const` original 8x8 font (`ASCII + box drawing`) &
//     16-color `TextCellSurface` (cursor blink + scroll + dirty cells).
//   - Pages `0..3` (`0x00A0_0000`, rows 0..23) stay `U=0` Supervisor-Only.
// ============================================================================

#![no_std]
#![no_main]

mod assets;
#[path = "../../../kernel/src/gui/font.rs"]
pub mod font;
#[path = "../../../kernel/src/gui/huntdoc.rs"]
pub mod huntdoc;
#[path = "../../../kernel/src/gui/sprites.rs"]
pub mod sprites;
#[path = "../../../kernel/src/gui/text_cell.rs"]
pub mod text_cell;
#[path = "../../../kernel/src/gui/wm.rs"]
pub mod wm;

use core::arch::asm;
use core::panic::PanicInfo;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use libc_lite::{cap_identify, exit, hunt_read_key, print, syscall3, AppShmSurfaceHeader, APP_SHM_HDR_MAGIC, APP_SHM_HDR_SIZE};

use assets::{CURSOR_ARROW_16X16};
use text_cell::TextCellSurface;

const SYS_FB_STATE: u64 = 0x65;
const SYS_FB_PRESENT: u64 = 0x66;

#[repr(C)]
#[derive(Clone, Copy)]
struct DamageRect {
    x: u16,
    y: u16,
    w: u16,
    h: u16,
}

#[repr(C)]
struct GuiRenderSnapshot {
    surface_base: u64,
    fb_base: u64,
    surface_stride: u32,
    logical_w: u32,
    logical_h: u32,
    trusted_bar_px: u32,
    mode: u32,
    accent_color: u32,
    cursor_x: u32,
    cursor_y: u32,
    flags: u32,
    persona_idx: u8,
    persona_name: [u8; 16],
    persona_name_len: u8,
    active_cmd: [u8; 80],
    active_cmd_len: u16,
    terminal_len: u16,
    terminal_text: [u8; 1536],
    app_len: u16,
    app_text: [u8; 512],
    frame_hash_out: u64,
    focused_pane: u8,
    wm_layout_mode: u8,
    persona_frame_fg: u8,
    _wm_pad: u8,
    supervisor_restarts: u32,
    floating_mode: u8,
    floating_count: u8,
    _float_pad: [u8; 2],
    z_order: [u8; wm::MAX_FLOAT_WINS],
    floating_wins: [wm::FloatingWinSnapshot; wm::MAX_FLOAT_WINS],
}

impl GuiRenderSnapshot {
    const fn empty() -> Self {
        Self {
            surface_base: 0,
            fb_base: 0,
            surface_stride: 512,
            logical_w: 640,
            logical_h: 480,
            trusted_bar_px: 24,
            mode: 0,
            accent_color: 14,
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
            floating_wins: [wm::FloatingWinSnapshot::empty(); wm::MAX_FLOAT_WINS],
        }
    }
}

static mut CELL_SURFACE: TextCellSurface = TextCellSurface::new();
static mut DOC_SCRATCH: huntdoc::HuntDocument = huntdoc::HuntDocument::new();

#[inline]
fn put_4bpp_px(base: *mut u8, stride: usize, min_y: usize, w: usize, h: usize, x: usize, y: usize, color_idx: u8) {
    if base.is_null() || y < min_y || y >= h || x >= w {
        return;
    }
    let off = y * stride + (x >> 1);
    let c = color_idx & 0x0F;
    unsafe {
        let p = base.add(off);
        let cur = core::ptr::read_volatile(p);
        let next = if (x & 1) == 0 {
            (cur & 0xF0) | c
        } else {
            (cur & 0x0F) | (c << 4)
        };
        write_volatile(p, next);
    }
}

fn fill_4bpp_rect(base: *mut u8, stride: usize, min_y: usize, w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, c: u8) {
    let x1 = (x0 + rw).min(w);
    let y1 = (y0 + rh).min(h);
    for y in y0.max(min_y)..y1 {
        for x in x0..x1 {
            put_4bpp_px(base, stride, min_y, w, h, x, y, c);
        }
    }
}

fn draw_shield(base: *mut u8, stride: usize, min_y: usize, w: usize, h: usize, x: usize, y: usize, _accent_idx: u8) {
    sprites::draw_sprite_16x16_4bpp(
        |px, py, c| put_4bpp_px(base, stride, min_y, w, h, px, py, c),
        &sprites::SPRITE_SHIELD_16X16,
        x,
        y,
    );
}

fn draw_cursor(base: *mut u8, stride: usize, min_y: usize, w: usize, h: usize, cx: usize, cy: usize) {
    for (ry, row) in CURSOR_ARROW_16X16.iter().enumerate() {
        for (rx, &px) in row.iter().enumerate() {
            let col = match px {
                1 => 0,  // Obsidian border
                2 => 6,  // PureSnow body
                3 => 14, // SkyCyan inner highlight
                _ => continue,
            };
            put_4bpp_px(base, stride, min_y, w, h, cx + rx, cy + ry, col);
        }
    }
}

/// Write ANSI-escaped multiline text into a boxed TextCellSurface viewport with real scroll_up.
fn write_ansi_to_cells(
    cells: &mut TextCellSurface,
    col0: usize,
    row0: usize,
    col1: usize,
    row1: usize,
    text: &[u8],
    default_fg: u8,
    bg: u8,
) -> usize {
    let mut c = col0;
    let mut r = row0;
    let mut fg = default_fg;
    let mut i = 0usize;

    while i < text.len() {
        if text[i] == 0x1B && i + 1 < text.len() && text[i + 1] == b'[' {
            i += 2;
            let mut code = 0u32;
            while i < text.len() && text[i] != b'm' {
                if text[i].is_ascii_digit() {
                    code = code * 10 + (text[i] - b'0') as u32;
                } else if text[i] == b';' {
                    code = 0;
                }
                i += 1;
            }
            if i < text.len() && text[i] == b'm' {
                i += 1;
            }
            fg = match code {
                31 => 8,
                32 => 10,
                33 => 12,
                34 | 36 => 14,
                35 => 15,
                37 => 6,
                _ => default_fg,
            };
            continue;
        }
        let b = text[i];
        i += 1;
        if b == b'\n' {
            c = col0;
            r += 1;
            if r >= row1 {
                cells.scroll_up(row0, row1, col0, col1, 1, default_fg, bg);
                r = row1 - 1;
            }
            continue;
        }
        if c >= col1 {
            c = col0;
            r += 1;
            if r >= row1 {
                cells.scroll_up(row0, row1, col0, col1, 1, default_fg, bg);
                r = row1 - 1;
            }
        }
        if (0x20..=0x7E).contains(&b) {
            cells.set_cell(c, r, b as char, fg, bg);
        }
        c += 1;
    }
    r
}

fn render_desktop_cells(snap: &GuiRenderSnapshot, cells: &mut TextCellSurface) -> usize {
    cells.clear_client(5, 1);

    let accent_idx: u8 = wm::persona_palette_color(snap.persona_idx);
    let frame_fg: u8 = if snap.persona_frame_fg != 0 {
        snap.persona_frame_fg & 0x0F
    } else {
        accent_idx
    };
    let panes = wm::GridWmState::compute_panes_const(wm::WmLayoutMode::from_u8(snap.wm_layout_mode));
    let term_rect = panes[0];
    let qs_rect = panes[1];
    let app_rect = panes[2];

    let term_focused = snap.focused_pane == (wm::PaneId::Terminal as u8);
    let qs_focused = snap.focused_pane == (wm::PaneId::QuickSettings as u8);
    let app_focused = snap.focused_pane == (wm::PaneId::AppTile as u8);

    // 1. Master Terminal tile on 80x60 grid: double-line when focused, single-line otherwise; frame color = persona
    let tx0 = term_rect.col as usize;
    let ty0 = term_rect.row as usize;
    let tw = term_rect.w as usize;
    let th = term_rect.h as usize;
    cells.draw_box(tx0, ty0, tw, th, term_focused, frame_fg, 1);
    cells.put_str(
        tx0 + 2,
        ty0,
        if term_focused { " * TERMINAL ─ hsh [F6] " } else { " TERMINAL ─ hsh [F6] " },
        if term_focused { 6 } else { frame_fg },
        2,
    );
    let tlen = (snap.terminal_len as usize).min(snap.terminal_text.len());
    let prompt_row = write_ansi_to_cells(
        cells,
        tx0 + 2,
        ty0 + 2,
        tx0 + tw - 1,
        ty0 + th - 3,
        &snap.terminal_text[..tlen],
        5,
        1,
    );
    let prow = prompt_row.clamp(ty0 + 2, ty0 + th - 2);
    let plen = (snap.persona_name_len as usize).min(snap.persona_name.len());
    let pname = core::str::from_utf8(&snap.persona_name[..plen]).unwrap_or("Anon");
    cells.put_str(tx0 + 2, prow, "hunt@", 10, 1);
    cells.put_str(tx0 + 7, prow, pname, frame_fg, 1);
    cells.put_str(tx0 + 7 + plen, prow, "$ ", 5, 1);
    let clen = (snap.active_cmd_len as usize).min(snap.active_cmd.len());
    let cmd_str = core::str::from_utf8(&snap.active_cmd[..clen]).unwrap_or("");
    let cmd_col = (tx0 + 9 + plen).min(tx0 + tw - 3);
    cells.put_str(cmd_col, prow, cmd_str, 6, 1);
    cells.cursor.move_to((cmd_col + clen).min(tx0 + tw - 2), prow);
    cells.cursor.set_blink(term_focused, true);

    // 2. Quick-Settings tile on 80x60 grid
    let qx0 = qs_rect.col as usize;
    let qy0 = qs_rect.row as usize;
    let qw = qs_rect.w as usize;
    let qh = qs_rect.h as usize;
    cells.draw_box(qx0, qy0, qw, qh, qs_focused, frame_fg, 2);
    cells.put_str(
        qx0 + 2,
        qy0,
        if qs_focused { " * [F2] QUICK SETTINGS " } else { " [F2] QUICK SETTINGS " },
        if qs_focused { 6 } else { frame_fg },
        2,
    );
    let wifi_avail = (snap.flags & 0x80) != 0;
    let wifi_on = (snap.flags & 0x01) != 0;
    let vpn_on = (snap.flags & 0x04) != 0;
    let tor_on = (snap.flags & 0x08) != 0;
    let sas_on = (snap.flags & 0x10) != 0;
    let flat_fills = (snap.flags & 0x40) != 0;

    let qs_items: [(&str, &str, u8); 7] = [
        (
            "● Wi-Fi",
            if !wifi_avail {
                "Not available"
            } else if wifi_on {
                "FW:ON"
            } else {
                "OFF  "
            },
            if !wifi_avail { 3 } else if wifi_on { 9 } else { 3 },
        ),
        ("● BT   ", "Not available", 3),
        ("● WG   ", if vpn_on { "GATE " } else { "DROP " }, if vpn_on { 9 } else { 7 }),
        ("● Tor  ", if tor_on { "GATE " } else { "DROP " }, if tor_on { 9 } else { 7 }),
        ("▶ Pers ", pname, 13),
        ("● Cam  ", "LOCK ", 7),
        ("● Mic  ", "LOCK ", 7),
    ];
    for (i, &(lbl, st, bg)) in qs_items.iter().enumerate() {
        let r = qy0 + 3 + i * 3;
        if r < qy0 + qh - 2 {
            cells.put_str(qx0 + 2, r, lbl, 5, 2);
            let st_col = qx0 + qw.saturating_sub(st.len() + 2);
            cells.put_str(st_col.max(qx0 + 11), r, st, 6, bg);
        }
    }
    cells.put_str(
        qx0 + 2,
        qy0 + qh - 3,
        if sas_on { "SAS: ARMED [CtrlAltHome]" } else { "Ctrl+Alt+Home to arm SAS" },
        if sas_on { 12 } else { 4 },
        2,
    );

    // 3. Ring 3 App Tile on 80x60 grid
    let ax0 = app_rect.col as usize;
    let ay0 = app_rect.row as usize;
    let aw = app_rect.w as usize;
    let ah = app_rect.h as usize;
    cells.draw_box(ax0, ay0, aw, ah, app_focused, frame_fg, 1);
    cells.put_str(
        ax0 + 2,
        ay0,
        if app_focused { " * APP TILE [F4] " } else { " APP TILE (CPL=3) [F4] " },
        if app_focused { 6 } else { frame_fg },
        2,
    );
    let alen = (snap.app_len as usize).min(snap.app_text.len());
    let _ = write_ansi_to_cells(
        cells,
        ax0 + 2,
        ay0 + 3,
        ax0 + aw - 1,
        ay0 + ah - 2,
        &snap.app_text[..alen],
        5,
        1,
    );

    // Adaptive Quality: blur/glow halo around focused pane when <= 16ms; dropped to flat fills when > 16ms
    let foc_rect = panes[(snap.focused_pane as usize).min(2)];
    if !flat_fills {
        let gx1 = (foc_rect.col as usize + foc_rect.w as usize).min(79);
        let gy_start = foc_rect.row as usize + 1;
        let gy_end = (foc_rect.row as usize + foc_rect.h as usize).min(58);
        for gr in gy_start..gy_end {
            cells.set_cell(gx1, gr, '▒', frame_fg, 0);
        }
        cells.set_cell(foc_rect.col as usize + 1, foc_rect.row as usize, '░', 14, 2);
    }

    // Bottom F-Key Strip (row 59)
    cells.put_str(
        1,
        59,
        if flat_fills {
            "[F1]Help [F2]QS [F3]Pers [F4]Why [F5]Run [F6]Win [C-A-F1]Con [FLAT]"
        } else {
            "[F1]Help [F2]QS [F3]Pers [F4]Why [F5]Run [F6]Win [C-A-F1]Con [GLOW]"
        },
        frame_fg,
        0,
    );

    let min_y = snap.trusted_bar_px as usize;
    let w = snap.logical_w as usize;
    let h = snap.logical_h as usize;
    let stride = snap.surface_stride as usize;
    let base = snap.surface_base as *mut u8;

    let _ = cells.flush_to_4bpp(|x, y, c| put_4bpp_px(base, stride, min_y, w, h, x, y, c), min_y);
    if !flat_fills {
        // Soft pixel glow border pass over focused header bar (dropped cleanly when >16ms triggers flat_fills)
        let hx = (foc_rect.col as usize) * 8 + 8;
        let hy = (foc_rect.row as usize) * 8;
        for px in (hx..hx.saturating_add(48)).step_by(2) {
            put_4bpp_px(base, stride, min_y, w, h, px, hy.saturating_sub(1), 14);
        }
    }
    draw_shield(
        base,
        stride,
        min_y,
        w,
        h,
        (ax0 + aw.saturating_sub(4)) * 8,
        (ay0 + 1) * 8,
        frame_fg,
    );
    let cy = (snap.cursor_y as usize).clamp(min_y, h.saturating_sub(16));
    let cx = (snap.cursor_x as usize).min(w.saturating_sub(16));
    draw_cursor(base, stride, min_y, w, h, cx, cy);
    1
}

/// Render live HuntDoc panes inside the `80x60` Grid WM strictly inside Ring 3 (`mode=7`).
fn render_huntdoc_panes(snap: &GuiRenderSnapshot, cells: &mut TextCellSurface) -> usize {
    cells.clear_client(5, 1);

    let frame_fg: u8 = if snap.persona_frame_fg != 0 {
        snap.persona_frame_fg & 0x0F
    } else {
        wm::persona_palette_color(snap.persona_idx)
    };
    let panes = wm::GridWmState::compute_panes_const(wm::WmLayoutMode::from_u8(snap.wm_layout_mode));

    let t_rect = panes[0];
    let q_rect = panes[1];
    let a_rect = panes[2];

    cells.draw_box(
        t_rect.col as usize,
        t_rect.row as usize,
        t_rect.w as usize,
        t_rect.h as usize,
        snap.focused_pane == 0,
        frame_fg,
        1,
    );
    cells.put_str(t_rect.col as usize + 2, t_rect.row as usize, " TERMINAL (HuntDoc) ", 6, 2);

    cells.draw_box(
        q_rect.col as usize,
        q_rect.row as usize,
        q_rect.w as usize,
        q_rect.h as usize,
        snap.focused_pane == 1,
        frame_fg,
        2,
    );
    cells.put_str(q_rect.col as usize + 2, q_rect.row as usize, " QUICK SETTINGS / PERSONA ", 6, 2);

    cells.draw_box(
        a_rect.col as usize,
        a_rect.row as usize,
        a_rect.w as usize,
        a_rect.h as usize,
        snap.focused_pane == 2,
        frame_fg,
        1,
    );
    cells.put_str(a_rect.col as usize + 2, a_rect.row as usize, " INSPECTOR (CAP CARD / WHY) ", 6, 2);

    let tlen = (snap.terminal_len as usize).min(snap.terminal_text.len());
    let alen = (snap.app_len as usize).min(snap.app_text.len());

    unsafe {
        let doc = &mut *addr_of_mut!(DOC_SCRATCH);
        if huntdoc::HuntDocument::parse_bytes_into(&snap.terminal_text[..tlen], doc).is_ok() {
            let vp = huntdoc::HuntDocViewport::new(
                t_rect.col as usize + 2,
                t_rect.row as usize + 2,
                (t_rect.w as usize).saturating_sub(4),
                (t_rect.h as usize).saturating_sub(4),
                0,
                true,
            );
            let _ = doc.render_to_cells(cells, &vp);
        }
        if huntdoc::HuntDocument::parse_bytes_into(&snap.app_text[..alen], doc).is_ok() {
            let vp = huntdoc::HuntDocViewport::new(
                a_rect.col as usize + 2,
                a_rect.row as usize + 2,
                (a_rect.w as usize).saturating_sub(4),
                (a_rect.h as usize).saturating_sub(3),
                0,
                true,
            );
            let _ = doc.render_to_cells(cells, &vp);
        }
    }

    let min_y = snap.trusted_bar_px as usize;
    let w = snap.logical_w as usize;
    let h = snap.logical_h as usize;
    let stride = snap.surface_stride as usize;
    let base = snap.surface_base as *mut u8;
    let _ = cells.flush_to_4bpp(|x, y, c| put_4bpp_px(base, stride, min_y, w, h, x, y, c), min_y);
    // Draw small original 16x16 4-bit sprite icon bar along bottom of Inspector tile in Ring 3
    let ix = (a_rect.col as usize + 2) * 8;
    let iy = (a_rect.row as usize + a_rect.h as usize).saturating_sub(3) * 8;
    for (idx, spr) in sprites::HUNT_SPRITE_SET.iter().take(4).enumerate() {
        sprites::draw_sprite_16x16_4bpp(
            |px, py, c| put_4bpp_px(base, stride, min_y, w, h, px, py, c),
            spr,
            ix + idx * 24,
            iy,
        );
    }
    1
}

/// Render Golden Test Pattern (`mode=4`: Frame 1 with Cursor Blink ON, `mode=5`: Scrolled +1 & Cursor Blink OFF).
fn render_golden_text_scene(snap: &GuiRenderSnapshot, cells: &mut TextCellSurface, scrolled_step2: bool) -> usize {
    cells.clear_client(5, 1);

    // Outer double box frame + Inner single scroll window
    cells.draw_box(1, 4, 78, 54, true, 14, 1);
    cells.put_str(3, 4, " HUNTUI GOLDEN 8x8 FONT + 16-COLOR CELLS + BOX + SCROLL + BLINK ", 6, 13);

    // All 16 accessible colors showcase (rows 7..12)
    cells.put_str(4, 7, "16-Color Accessible Hunt Palette:", 6, 1);
    for idx in 0..8usize {
        let fg_cell = if idx == 0 { 6 } else if idx == 6 { 0 } else { 6 };
        cells.put_str(4 + idx * 9, 9, "C0", fg_cell, idx as u8);
        cells.set_cell(6 + idx * 9, 9, (b'0' + idx as u8) as char, fg_cell, idx as u8);
        let hi = idx + 8;
        let lbl = [(b'C'), if hi >= 10 { b'1' } else { b'0' }, b'0' + ((hi % 10) as u8)];
        let ls = core::str::from_utf8(&lbl).unwrap_or("C");
        cells.put_str(4 + idx * 9, 11, ls, if hi == 8 || hi == 13 { 6 } else { 0 }, hi as u8);
    }

    // Box drawing & shades gallery (rows 14..18)
    cells.draw_box(4, 14, 34, 6, false, 10, 2);
    cells.put_str(6, 15, "Single Box: ┌─┬─┐ │ ├┼┤ └─┴─┘", 5, 2);
    cells.put_str(6, 16, "Double Box: ╔═╦═╗ ║ ╠╬╣ ╚═╩═╝", 14, 2);
    cells.put_str(6, 17, "Shades/Ind: ░▒▓█ ● ▶ OK", 12, 2);

    // Scrollable region (cols 4..74, rows 21..33)
    cells.draw_box(4, 21, 70, 12, false, 4, 1);
    cells.put_str(6, 21, " SCROLL BUFFER + BLINKING CURSOR ", 12, 2);

    cells.put_str(6, 23, "SCROLL-LINE-01 (oldest -> scrolls off)", 4, 1);
    cells.put_str(6, 24, "SCROLL-LINE-02 (second -> scrolls off)", 4, 1);
    cells.put_str(6, 25, "SCROLL-LINE-03 [VERIFIED] Ring 3 PhysicalFrame only", 5, 1);
    cells.put_str(6, 26, "SCROLL-LINE-04 [VERIFIED] Trusted Bar U=0 protected", 10, 1);
    cells.put_str(6, 27, "SCROLL-LINE-05 [VERIFIED] Double-buffered damage", 14, 1);
    cells.put_str(6, 28, "SCROLL-LINE-06 [VERIFIED] 30 fps frame cap active", 15, 1);
    cells.put_str(6, 29, "SCROLL-LINE-07 [PROMPT] hunt@Anon-Tor$ ready", 6, 1);

    // Initial scroll up by 2 lines (SCROLL-LINE-01 & 02 disappear!)
    cells.scroll_up(23, 32, 6, 72, 2, 5, 1);

    // Position blinking cursor
    cells.cursor.move_to(50, 27);
    if !scrolled_step2 {
        // Golden Frame 1: Cursor ON
        cells.cursor.set_blink(true, true);
    } else {
        // Golden Frame 2: Tick blink until toggled OFF (`15` frames @ 30fps) & scroll +1 line!
        for _ in 0..15 {
            let _ = cells.cursor.tick_blink();
        }
        cells.scroll_up(23, 32, 6, 72, 1, 5, 1);
        cells.put_str(6, 30, "SCROLL-LINE-08 [GOLDEN-2] Scrolled+1 & Cursor Blink OFF!", 12, 1);
    }

    cells.put_str(3, 59, "[F1]Help [F2]Quick [F3]Persona [F4]Why [F5]Run [F6]Cycle", 14, 0);

    let min_y = snap.trusted_bar_px as usize;
    let w = snap.logical_w as usize;
    let h = snap.logical_h as usize;
    let stride = snap.surface_stride as usize;
    let base = snap.surface_base as *mut u8;

    let _ = cells.flush_to_4bpp(|x, y, c| put_4bpp_px(base, stride, min_y, w, h, x, y, c), min_y);

    // Also render continuous 16-color pixel swatch strip + shield below text window (rows 35..54 => y=280..432)
    for idx in 0..16usize {
        fill_4bpp_rect(base, stride, min_y, w, h, 32 + idx * 36, 288, 36, 96, idx as u8);
    }
    draw_shield(base, stride, min_y, w, h, 32, 400, 14);
    1
}

fn draw_glyph_px(
    base: *mut u8,
    stride: usize,
    min_y: usize,
    w: usize,
    h: usize,
    x0: usize,
    y0: usize,
    ch: char,
    fg: u8,
    clip_x1: usize,
) {
    let glyph = font::glyph8(ch as u8);
    for (row_i, &bits) in glyph.iter().enumerate() {
        for col_i in 0..8usize {
            let px = x0 + col_i;
            if px >= clip_x1 {
                continue;
            }
            if ((bits >> (7 - col_i)) & 1) != 0 {
                put_4bpp_px(base, stride, min_y, w, h, px, y0 + row_i, fg);
            }
        }
    }
}

fn draw_text_px(
    base: *mut u8,
    stride: usize,
    min_y: usize,
    w: usize,
    h: usize,
    x0: usize,
    y0: usize,
    s: &str,
    fg: u8,
    clip_x1: usize,
) {
    let mut cx = x0;
    for ch in s.chars() {
        if cx + 8 > clip_x1 {
            break;
        }
        draw_glyph_px(base, stride, min_y, w, h, cx, y0, ch, fg, clip_x1);
        cx += 8;
    }
}

fn composite_shm_surface(
    base: *mut u8,
    stride: usize,
    min_y: usize,
    w: usize,
    h: usize,
    shm_slot: u8,
    dst_x: usize,
    dst_y: usize,
    clip_x1: usize,
    clip_y1: usize,
) {
    if shm_slot >= 4 {
        return;
    }
    let shm_addr = (0x00A8_0000u64 + (shm_slot as u64) * 0x2_0000u64) as *const u8;
    // SAFETY: Mapped U=1 Read-Only (0x05) into compositor PD1[5] pages 128..256.
    unsafe {
        let hdr = read_volatile(shm_addr as *const AppShmSurfaceHeader);
        if hdr.magic != APP_SHM_HDR_MAGIC || hdr.width == 0 || hdr.height == 0 || hdr.stride == 0 {
            return;
        }
        let sw = (hdr.width as usize).min(320);
        let sh = (hdr.height as usize).min(240);
        let sstride = (hdr.stride as usize).min(160);
        if sstride == 0 || (sstride * sh + APP_SHM_HDR_SIZE) > 0x2_0000 {
            return;
        }
        for sy in 0..sh {
            let py = dst_y + sy;
            if py < min_y || py >= clip_y1 {
                continue;
            }
            for sx in 0..sw {
                let px = dst_x + sx;
                if px >= clip_x1 {
                    break;
                }
                let byte = read_volatile(shm_addr.add(APP_SHM_HDR_SIZE + sy * sstride + (sx >> 1)));
                let col = if (sx & 1) == 0 { byte & 0x0F } else { (byte >> 4) & 0x0F };
                put_4bpp_px(base, stride, min_y, w, h, px, py, col);
            }
        }
    }
}

fn render_floating_windows(snap: &GuiRenderSnapshot, _cells: &mut TextCellSurface) -> usize {
    let min_y = snap.trusted_bar_px as usize;
    let w = snap.logical_w as usize;
    let h = snap.logical_h as usize;
    let stride = snap.surface_stride as usize;
    let base = snap.surface_base as *mut u8;

    fill_4bpp_rect(base, stride, min_y, w, h, 0, min_y, w, h.saturating_sub(min_y + 8), 1);

    let count = (snap.floating_count as usize).min(wm::MAX_FLOAT_WINS);
    for zi in 0..count {
        let idx = snap.z_order[zi] as usize;
        if idx >= count {
            continue;
        }
        let win = &snap.floating_wins[idx];
        if (win.flags & 0x01) == 0 || (win.flags & 0x02) != 0 {
            continue;
        }
        let wx = win.x.max(0) as usize;
        let wy = win.y.max(min_y as i16) as usize;
        let ww = (win.w as usize).min(w.saturating_sub(wx));
        let wh = (win.h as usize).min((h - 8).saturating_sub(wy));
        if ww < 20 || wh < 24 {
            continue;
        }
        let focused = (win.flags & 0x08) != 0;
        let border_col = if focused { win.accent & 0x0F } else { 3 };
        let title_col = if focused { win.accent & 0x0F } else { 2 };

        // Drop shadow + window frame + inner client background
        fill_4bpp_rect(base, stride, min_y, w, h, wx + 2, wy + 2, ww, wh, 0);
        fill_4bpp_rect(base, stride, min_y, w, h, wx, wy, ww, wh, border_col);
        fill_4bpp_rect(base, stride, min_y, w, h, wx + 1, wy + 1, ww.saturating_sub(2), wh.saturating_sub(2), 1);

        // Title bar + title string + [-][+][X] window controls
        fill_4bpp_rect(base, stride, min_y, w, h, wx + 1, wy + 1, ww.saturating_sub(2), wm::FLOAT_TITLE_H - 1, title_col);
        let tlen = (win.title_len as usize).min(win.title.len());
        let title_str = core::str::from_utf8(&win.title[..tlen]).unwrap_or("Window");
        draw_text_px(
            base,
            stride,
            min_y,
            w,
            h,
            wx + 6,
            wy + 4,
            title_str,
            6,
            wx + ww.saturating_sub(44),
        );

        let min_bx = wx + ww.saturating_sub(40);
        let max_bx = wx + ww.saturating_sub(27);
        let cls_bx = wx + ww.saturating_sub(14);
        fill_4bpp_rect(base, stride, min_y, w, h, min_bx, wy + 2, wm::FLOAT_BTN_SIZE, wm::FLOAT_BTN_SIZE, 3);
        fill_4bpp_rect(base, stride, min_y, w, h, max_bx, wy + 2, wm::FLOAT_BTN_SIZE, wm::FLOAT_BTN_SIZE, 10);
        fill_4bpp_rect(base, stride, min_y, w, h, cls_bx, wy + 2, wm::FLOAT_BTN_SIZE, wm::FLOAT_BTN_SIZE, 8);
        draw_glyph_px(base, stride, min_y, w, h, min_bx + 2, wy + 4, '-', 6, w);
        draw_glyph_px(base, stride, min_y, w, h, max_bx + 2, wy + 4, '+', 0, w);
        draw_glyph_px(base, stride, min_y, w, h, cls_bx + 2, wy + 4, 'X', 6, w);

        // Composite app's Shared-Memory Surface strictly inside floating client rect
        let client_x0 = wx + 2;
        let client_y0 = wy + wm::FLOAT_TITLE_H + 1;
        let client_x1 = wx + ww.saturating_sub(2);
        let client_y1 = wy + wh.saturating_sub(2);
        composite_shm_surface(base, stride, min_y, w, h, win.shm_slot, client_x0, client_y0, client_x1, client_y1);

        // Resize grip diagonal notches (bottom-right corner)
        for d in 0..6usize {
            put_4bpp_px(base, stride, min_y, w, h, wx + ww - 8 + d, wy + wh - 2 - d, border_col);
            put_4bpp_px(base, stride, min_y, w, h, wx + ww - 5 + (d / 2), wy + wh - 2 - (d / 2), 6);
        }
    }

    // Bottom taskbar + shortcuts strip (`y=472..480`)
    fill_4bpp_rect(base, stride, min_y, w, h, 0, h - 8, w, 8, 0);
    draw_text_px(
        base,
        stride,
        min_y,
        w,
        h,
        4,
        h - 8,
        "[F1]Help [F2]Quick [F3]Persona [F4]Why [F6]Tile/Float [Drag/Min/Max/X]",
        14,
        w,
    );
    draw_cursor(base, stride, min_y, w, h, snap.cursor_x as usize, snap.cursor_y as usize);
    1
}

#[link_section = ".text._start"]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    if cap_identify(0) != 0x03 || cap_identify(1) >= 0 {
        print("[COMP-RING3] Capability violation: unexpected CNode rights\n");
        exit(10);
    }

    let mut snap = GuiRenderSnapshot::empty();
    let sz = core::mem::size_of::<GuiRenderSnapshot>() as u64;
    if unsafe { syscall3(SYS_FB_STATE, 0, (&mut snap as *mut GuiRenderSnapshot) as u64, sz) } != 0 {
        print("[COMP-RING3] SYS_FB_STATE refused without PhysicalFrame capability\n");
        exit(11);
    }

    // Probe mode=1: Attempt write into U=0 Kernel Trusted Bar page (`0x00A0_0000`) -> CPU #PF
    if snap.mode == 1 {
        unsafe {
            write_volatile(snap.surface_base as *mut u32, 0xDEAD_BEEF);
        }
        exit(99);
    }

    // Probe mode=2: Simulate compositor crash (#UD) for supervisor restart
    if snap.mode == 2 {
        if (snap.flags & 0x20) == 0 {
            print("[COMP-RING3] Simulating compositor crash (#UD) for supervisor recovery\n");
        }
        unsafe {
            asm!("ud2", options(noreturn));
        }
    }

    // Probe mode=3: Simulate compositor fatal #PF kill (attempt access to supervisor page)
    if snap.mode == 3 {
        unsafe {
            write_volatile(0x0010_0000usize as *mut u32, 0xBAD0_0003);
        }
        exit(98);
    }

    // Probe mode=6: Simulate forced external process kill (SIGKILL -> exit(-9))
    if snap.mode == 6 {
        exit(-9);
    }

    // Probe mode=8: Overlay keystroke interception attempt MUST be denied cleanly
    if snap.mode == 8 {
        let mut trap = [0u8; 4];
        let rc = hunt_read_key(trap.as_mut_ptr(), trap.len());
        if rc >= 0 || trap != [0u8; 4] {
            print("[SECURITY BREACH] Overlay intercepted keystrokes!\n");
            exit(99);
        }
        print("[COMP-RING3] Overlay keystroke intercept DENIED cleanly (EPERM)\n");
        exit(0);
    }

    let min_y = snap.trusted_bar_px as usize;
    let w = snap.logical_w as usize;
    let h = snap.logical_h as usize;

    // SAFETY: Single-threaded Ring 3 access to static `CELL_SURFACE` in user .bss (zero heap allocation).
    let dmg = [DamageRect {
        x: 0,
        y: min_y as u16,
        w: w as u16,
        h: (h - min_y) as u16,
    }];
    let _cnt = unsafe {
        let cells = &mut *addr_of_mut!(CELL_SURFACE);
        cells.mark_all_client_dirty();
        match snap.mode {
            4 => render_golden_text_scene(&snap, cells, false),
            5 => render_golden_text_scene(&snap, cells, true),
            7 => render_huntdoc_panes(&snap, cells),
            _ if snap.floating_mode != 0 => render_floating_windows(&snap, cells),
            _ => render_desktop_cells(&snap, cells),
        }
    };

    if unsafe { syscall3(SYS_FB_PRESENT, 0, dmg.as_ptr() as u64, 1) } != 0 {
        print("[COMP-RING3] SYS_FB_PRESENT rejected cleanly\n");
        exit(12);
    }

    if (snap.flags & 0x20) == 0 {
        print("[COMP-RING3] Frame rendered in CPL=3 holding only PhysicalFrame cap (0 heap allocs)\n");
    }
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(99);
}
