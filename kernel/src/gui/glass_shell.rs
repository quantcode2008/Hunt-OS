// ============================================================================
// Hunt OS - Glass UI2 Desktop Shell, Kernel ARGB Trusted Bar, Docks & Launcher
// Matches `docs/design/glass.png` at 1920x1080 (1.2x of 1600x900) and adapts
// responsively at 1280x720 (0.8x) and other native GOP modes.
// Pure `no_std`, ZERO heap allocations, ZERO `unsafe` tokens.
// Every dock item, category, and 3x4 launcher tile is driven by app manifests.
// ============================================================================

use crate::gui::argb::{
    render_wallpaper_clipped, ArgbBlitter, ArgbRect, ArgbSurface, GlassBackdropCache,
    GlowSpriteAtlas, QualityTier,
};
use crate::gui::assets::{draw_fox_vector_emblem, render_font_text, HuntAssetStore};
use crate::gui::assets_manifest::{
    BOTTOM_DOCK_MANIFEST, LAUNCHER_APPS, LAUNCHER_CATEGORIES, LEFT_DOCK_MANIFEST,
};
use crate::gui::ttf_font::{FontRole, GlyphCache, TtfFont};

const PALETTE_RGB_U32: [u32; 16] = [
    0xFF07_0A10, 0xFF0E_141F, 0xFF18_2234, 0xFF33_4155,
    0xFF94_A3B8, 0xFFE2_E8F0, 0xFFF8_FAFC, 0xFFB9_1C1C,
    0xFFFF_6B6B, 0xFF15_803D, 0xFF4A_DE80, 0xFFB4_5309,
    0xFFFB_BF24, 0xFF43_38CA, 0xFF38_BDF8, 0xFFC0_84FC,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedHwIcons {
    pub display: bool,
    pub wifi: bool,
    pub bluetooth: bool,
    pub audio: bool,
    pub battery: bool,
}

impl TrustedHwIcons {
    pub const fn default_honest(fb_active: bool) -> Self {
        Self {
            display: fb_active,
            wifi: false,
            bluetooth: false,
            audio: false,
            battery: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct KernelTrustedBarState<'a> {
    pub rtc_topbar: &'a str,
    pub rtc_footer: &'a str,
    pub fingerprint_grid: [u8; 16],
    pub trusted_path_active: bool,
    pub tor_on: bool,
    pub vpn_up: bool,
    pub cam_on: bool,
    pub mic_on: bool,
    pub persona_idx: u8,
    pub persona_name: &'a str,
    pub hw: TrustedHwIcons,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserPowerAction {
    Online,
    Locked,
    RestartRequested,
    PowerNotAvailable,
}

#[derive(Debug, Clone, Copy)]
pub struct GlassLayout {
    pub width: usize,
    pub height: usize,
    pub topbar: ArgbRect,
    pub left_dock: ArgbRect,
    pub browser_win: ArgbRect,
    pub launcher: ArgbRect,
    pub right_terminal: ArgbRect,
    pub right_sysmon: ArgbRect,
    pub right_capcard: ArgbRect,
    pub right_nowplaying: ArgbRect,
    pub footer: ArgbRect,
    pub bottom_dock: ArgbRect,
}

impl GlassLayout {
    #[inline]
    pub fn sx(v: i32, w: usize) -> i32 {
        (v * (w as i32) + 800) / 1600
    }

    #[inline]
    pub fn sy(v: i32, h: usize) -> i32 {
        (v * (h as i32) + 450) / 900
    }

    #[inline]
    fn rect(x: i32, y: i32, rw: i32, rh: i32, w: usize, h: usize) -> ArgbRect {
        ArgbRect::new(Self::sx(x, w), Self::sy(y, h), Self::sx(rw, w), Self::sy(rh, h))
    }

    /// Compute responsive layout rectangles matching `docs/HUNTUI2_SPEC.md` Section 2.1:
    /// exact `1.2x` at `1920x1080` and `0.8x` at `1280x720`.
    pub fn for_resolution(w: usize, h: usize) -> Self {
        let topbar = ArgbRect::new(0, 0, w as i32, Self::sy(48, h));
        let footer_y = Self::sy(852, h);
        let left_dock = ArgbRect::new(0, topbar.h, Self::sx(94, w), footer_y - topbar.h);
        let mut browser_win = Self::rect(120, 74, 704, 466, w, h);
        let mut launcher = Self::rect(120, 558, 589, 269, w, h);
        let right_terminal = Self::rect(1308, 75, 279, 176, w, h);
        let right_sysmon = Self::rect(1308, 267, 279, 196, w, h);
        let right_capcard = Self::rect(1308, 476, 280, 162, w, h);
        let right_nowplaying = Self::rect(1308, 653, 278, 132, w, h);
        let footer = ArgbRect::new(0, footer_y, w as i32, (h as i32) - footer_y);
        let bottom_dock = Self::rect(483, 838, 632, 60, w, h);

        // Keep center column cleanly non-overlapping with right stack on non-16:9 modes
        let max_center_x = (right_terminal.x - 16).max(browser_win.x + 220);
        if browser_win.x + browser_win.w > max_center_x {
            browser_win.w = max_center_x - browser_win.x;
        }
        if launcher.x + launcher.w > max_center_x {
            launcher.w = max_center_x - launcher.x;
        }

        Self {
            width: w,
            height: h,
            topbar,
            left_dock,
            browser_win,
            launcher,
            right_terminal,
            right_sysmon,
            right_capcard,
            right_nowplaying,
            footer,
            bottom_dock,
        }
    }

    pub fn panel_glass_rects(&self, launcher_open: bool) -> [ArgbRect; 7] {
        [
            self.left_dock,
            self.browser_win,
            self.right_terminal,
            self.right_sysmon,
            self.right_capcard,
            self.right_nowplaying,
            if launcher_open { self.launcher } else { self.bottom_dock },
        ]
    }
}

pub const MAX_LAUNCHER_APPS: usize = 16;

#[derive(Debug, Clone, Copy)]
pub struct InstalledLauncherApp {
    pub id: [u8; 32],
    pub id_len: usize,
    pub name: [u8; 32],
    pub name_len: usize,
    pub category: [u8; 16],
    pub category_len: usize,
    pub icon: [u8; 24],
    pub icon_len: usize,
    pub caps: [u8; 24],
    pub caps_len: usize,
    pub entry: [u8; 24],
    pub entry_len: usize,
    pub keywords: [u8; 48],
    pub keywords_len: usize,
    pub backed: bool,
}

const fn pack_fixed<const N: usize>(s: &str) -> ([u8; N], usize) {
    let mut buf = [0u8; N];
    let bytes = s.as_bytes();
    let len = if bytes.len() < N { bytes.len() } else { N };
    let mut i = 0;
    while i < len {
        buf[i] = bytes[i];
        i += 1;
    }
    (buf, len)
}

impl InstalledLauncherApp {
    pub const fn empty() -> Self {
        Self {
            id: [0; 32],
            id_len: 0,
            name: [0; 32],
            name_len: 0,
            category: [0; 16],
            category_len: 0,
            icon: [0; 24],
            icon_len: 0,
            caps: [0; 24],
            caps_len: 0,
            entry: [0; 24],
            entry_len: 0,
            keywords: [0; 48],
            keywords_len: 0,
            backed: false,
        }
    }

    pub const fn from_strs(
        id: &str,
        name: &str,
        category: &str,
        icon: &str,
        caps: &str,
        entry: &str,
        keywords: &str,
        backed: bool,
    ) -> Self {
        let (id_b, id_len) = pack_fixed::<32>(id);
        let (name_b, name_len) = pack_fixed::<32>(name);
        let (cat_b, category_len) = pack_fixed::<16>(category);
        let (icon_b, icon_len) = pack_fixed::<24>(icon);
        let (caps_b, caps_len) = pack_fixed::<24>(caps);
        let (entry_b, entry_len) = pack_fixed::<24>(entry);
        let (kw_b, keywords_len) = pack_fixed::<48>(keywords);
        Self {
            id: id_b,
            id_len,
            name: name_b,
            name_len,
            category: cat_b,
            category_len,
            icon: icon_b,
            icon_len,
            caps: caps_b,
            caps_len,
            entry: entry_b,
            entry_len,
            keywords: kw_b,
            keywords_len,
            backed,
        }
    }

    pub fn id_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len]).unwrap_or("")
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }

    pub fn category_str(&self) -> &str {
        core::str::from_utf8(&self.category[..self.category_len]).unwrap_or("")
    }

    pub fn icon_str(&self) -> &str {
        core::str::from_utf8(&self.icon[..self.icon_len]).unwrap_or("terminal")
    }

    pub fn caps_str(&self) -> &str {
        core::str::from_utf8(&self.caps[..self.caps_len]).unwrap_or("None")
    }

    pub fn entry_str(&self) -> &str {
        core::str::from_utf8(&self.entry[..self.entry_len]).unwrap_or("_start")
    }

    pub fn keywords_str(&self) -> &str {
        core::str::from_utf8(&self.keywords[..self.keywords_len]).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy)]
pub struct GlassShellState {
    pub launcher_open: bool,
    pub selected_cat_idx: usize,
    pub selected_app_idx: usize,
    pub active_left_idx: usize,
    pub active_bottom_idx: usize,
    pub search_query: [u8; 32],
    pub search_len: usize,
    pub power_state: UserPowerAction,
    pub last_launch_msg: [u8; 48],
    pub last_launch_len: usize,
    pub installed: [InstalledLauncherApp; MAX_LAUNCHER_APPS],
    pub installed_count: usize,
}

impl GlassShellState {
    pub const fn new() -> Self {
        let mut msg = [0u8; 48];
        let s = b"Home workspace active";
        let mut i = 0;
        while i < s.len() {
            msg[i] = s[i];
            i += 1;
        }
        let mut installed = [InstalledLauncherApp::empty(); MAX_LAUNCHER_APPS];
        let mut j = 0;
        while j < LAUNCHER_APPS.len() && j < MAX_LAUNCHER_APPS {
            let a = &LAUNCHER_APPS[j];
            installed[j] = InstalledLauncherApp::from_strs(
                a.id,
                a.name,
                a.category,
                a.icon,
                a.caps,
                "_start",
                a.keywords,
                a.backed,
            );
            j += 1;
        }
        Self {
            launcher_open: true,
            selected_cat_idx: 0,
            selected_app_idx: 0,
            active_left_idx: 0,
            active_bottom_idx: 0,
            search_query: [0; 32],
            search_len: 0,
            power_state: UserPowerAction::Online,
            last_launch_msg: msg,
            last_launch_len: s.len(),
            installed,
            installed_count: j,
        }
    }

    /// Build Launcher state strictly from verified installed `.happ` / system manifests.
    pub fn from_installed_manifests(apps: &[InstalledLauncherApp]) -> Self {
        let mut st = Self::new();
        st.rebuild_from_installed(apps);
        st
    }

    pub fn rebuild_from_installed(&mut self, apps: &[InstalledLauncherApp]) {
        self.installed = [InstalledLauncherApp::empty(); MAX_LAUNCHER_APPS];
        self.installed_count = 0;
        self.selected_app_idx = 0;
        for app in apps {
            let _ = self.install_app(*app);
        }
    }

    pub fn install_app(&mut self, app: InstalledLauncherApp) -> bool {
        let id = app.id_str();
        for slot in &mut self.installed[..self.installed_count] {
            if slot.id_str() == id {
                *slot = app;
                return true;
            }
        }
        if self.installed_count >= MAX_LAUNCHER_APPS {
            return false;
        }
        self.installed[self.installed_count] = app;
        self.installed_count += 1;
        true
    }

    pub fn installed_slice(&self) -> &[InstalledLauncherApp] {
        &self.installed[..self.installed_count]
    }

    pub fn search_str(&self) -> &str {
        core::str::from_utf8(&self.search_query[..self.search_len]).unwrap_or("")
    }

    pub fn push_search_char(&mut self, ch: char) {
        if !self.launcher_open {
            return;
        }
        let b = ch as u8;
        if b == b'\x08' {
            if self.search_len > 0 {
                self.search_len -= 1;
            }
            return;
        }
        if (0x20..=0x7E).contains(&b) && self.search_len < self.search_query.len() {
            self.search_query[self.search_len] = b;
            self.search_len += 1;
            self.selected_app_idx = 0;
        }
    }

    pub fn toggle_launcher(&mut self) {
        self.launcher_open = !self.launcher_open;
    }

    pub fn set_status_msg(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(self.last_launch_msg.len());
        self.last_launch_msg[..n].copy_from_slice(&bytes[..n]);
        self.last_launch_len = n;
    }

    pub fn filtered_apps(&self, out: &mut [usize; 12]) -> usize {
        let cat_id = LAUNCHER_CATEGORIES
            .get(self.selected_cat_idx)
            .map(|c| c.id)
            .unwrap_or("all");
        let q = self.search_str();
        let mut cnt = 0usize;
        for (i, app) in self.installed[..self.installed_count].iter().enumerate() {
            let cat_ok = cat_id == "all" || app.category_str() == cat_id;
            let query_ok = q.is_empty()
                || contains_ascii_ci(app.name_str(), q)
                || contains_ascii_ci(app.keywords_str(), q)
                || contains_ascii_ci(app.category_str(), q)
                || contains_ascii_ci(app.entry_str(), q);
            if cat_ok && query_ok {
                if cnt < out.len() {
                    out[cnt] = i;
                    cnt += 1;
                }
            }
        }
        cnt
    }

    /// Click handling inside Glass desktop (`launcher` grid/categories/power row, `left_dock`, `bottom_dock`).
    pub fn handle_click<'a>(&'a mut self, layout: &GlassLayout, px: i32, py: i32) -> &'a str {
        let rect_has = |r: ArgbRect| px >= r.x && px < r.x + r.w && py >= r.y && py < r.y + r.h;
        let r_left = layout.left_dock;
        if rect_has(r_left) {
            let pill_h = (r_left.h - 24) / (LEFT_DOCK_MANIFEST.len() as i32).max(1);
            let idx = ((py - (r_left.y + 12)) / pill_h.max(1)).clamp(0, (LEFT_DOCK_MANIFEST.len() - 1) as i32) as usize;
            self.active_left_idx = idx;
            let entry = &LEFT_DOCK_MANIFEST[idx];
            if entry.backed {
                self.set_status_msg(entry.label);
            } else {
                self.set_status_msg("Not available");
            }
            return entry.action;
        }

        let r_bd = layout.bottom_dock;
        if rect_has(r_bd) {
            let slot_w = (r_bd.w - 40) / (BOTTOM_DOCK_MANIFEST.len() as i32).max(1);
            let idx = ((px - (r_bd.x + 20)) / slot_w.max(1)).clamp(0, (BOTTOM_DOCK_MANIFEST.len() - 1) as i32) as usize;
            self.active_bottom_idx = idx;
            let entry = &BOTTOM_DOCK_MANIFEST[idx];
            if entry.action == "launcher" {
                self.toggle_launcher();
            } else if entry.backed {
                self.set_status_msg(entry.label);
            } else {
                self.set_status_msg("Not available");
            }
            return entry.action;
        }

        if self.launcher_open && rect_has(layout.launcher) {
            let lr = layout.launcher;
            let user_h = GlassLayout::sy(41, layout.height).max(26);
            let user_y = lr.y + lr.h - user_h;
            if py >= user_y {
                let p_ico = if user_h >= 34 { 24 } else { 16 };
                let step = p_ico + 12;
                let rx_end = lr.x + lr.w - 14;
                if px >= rx_end - step {
                    self.power_state = UserPowerAction::PowerNotAvailable;
                    self.set_status_msg("Poweroff: Not available (no ACPI S5)");
                    return "power";
                } else if px >= rx_end - 2 * step {
                    self.power_state = UserPowerAction::RestartRequested;
                    self.set_status_msg("Restart requested");
                    return "restart";
                } else if px >= rx_end - 3 * step {
                    self.power_state = UserPowerAction::Locked;
                    self.set_status_msg("Session locked (Dead-Man wipe ready)");
                    return "lock";
                }
                return "user";
            }

            let sidebar_w = (lr.w * 182) / 589;
            let search_h = GlassLayout::sy(36, layout.height).max(24);
            if py >= lr.y + search_h && px < lr.x + sidebar_w {
                let cat_h = (user_y - (lr.y + search_h + 6)) / (LAUNCHER_CATEGORIES.len() as i32).max(1);
                let ci = ((py - (lr.y + search_h + 6)) / cat_h.max(1)).clamp(0, (LAUNCHER_CATEGORIES.len() - 1) as i32) as usize;
                self.selected_cat_idx = ci;
                self.selected_app_idx = 0;
                return "category";
            }

            if px >= lr.x + sidebar_w && py >= lr.y + search_h {
                let gx0 = lr.x + sidebar_w + 8;
                let gw = (lr.x + lr.w - 8) - gx0;
                let gy0 = lr.y + search_h + 6;
                let gh = user_y - gy0;
                let col = (((px - gx0) * 4) / gw.max(1)).clamp(0, 3) as usize;
                let row = (((py - gy0) * 3) / gh.max(1)).clamp(0, 2) as usize;
                let mut indices = [0usize; 12];
                let count = self.filtered_apps(&mut indices);
                let cell = row * 4 + col;
                if cell < count {
                    self.selected_app_idx = cell;
                    let app = self.installed[indices[cell]];
                    if app.backed {
                        self.set_status_msg(app.name_str());
                    } else {
                        self.set_status_msg("Not available");
                    }
                    return self.installed[indices[cell]].id_str();
                }
            }
        }
        if rect_has(layout.right_terminal) {
            self.set_status_msg("Terminal (Pixel Console)");
            return "terminal";
        }
        let bw = layout.browser_win;
        let b_foot_y = bw.y + bw.h - 34;
        let new_id_r = ArgbRect::new(bw.x + bw.w - 134, b_foot_y - 2, 118, 24);
        if rect_has(new_id_r) {
            self.set_status_msg("Tor Circuit: New Identity");
            return "new_identity";
        }
        "none"
    }
}

fn contains_ascii_ci(hay: &str, needle: &str) -> bool {
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    for i in 0..=(hb.len() - nb.len()) {
        let mut ok = true;
        for j in 0..nb.len() {
            if hb[i + j].to_ascii_lowercase() != nb[j].to_ascii_lowercase() {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    false
}

fn draw_ui_text(
    surf: &mut ArgbSurface<'_>,
    font: Option<&TtfFont<'_>>,
    role: FontRole,
    gcache: &mut GlyphCache,
    glyph_pool: &mut [u8],
    x: i32,
    y_top: i32,
    px: u16,
    text: &str,
    clip: ArgbRect,
    fg: u32,
) {
    if font.is_some() {
        let base_y = y_top + ((px as i32 * 4) / 5);
        render_font_text(surf, role, font, font, gcache, glyph_pool, x, base_y, px, text, clip, fg);
    } else {
        surf.draw_text_8x8(x, y_top, text, clip, fg);
    }
}

fn draw_dock_icon(
    store: &mut HuntAssetStore,
    surf: &mut ArgbSurface<'_>,
    atlas_argb: &[u32],
    icon: &str,
    sz: usize,
    x: i32,
    y: i32,
    clip: ArgbRect,
) {
    if !atlas_argb.is_empty() && store.atlas_ready {
        let _ = store.draw_icon_by_name(surf, atlas_argb, icon, sz, x, y, clip);
    } else if icon == "fox_emblem" {
        draw_fox_vector_emblem(surf, x, y, sz as i32, clip);
    }
}

/// Fill chamfered / hex-edged dock polygon cleanly without floats.
fn fill_hex_dock(surf: &mut ArgbSurface<'_>, r: ArgbRect, clip: ArgbRect, fill_argb: u32, border_argb: u32) {
    let vis = r.intersect(&clip);
    if vis.is_empty() {
        return;
    }
    let chamfer = (r.h / 2).clamp(10, 26);
    for py in vis.y..(vis.y + vis.h) {
        let dy = py - r.y;
        let dist_edge = dy.min((r.h - 1) - dy);
        // Chamfer top-left/bottom-left & top-right/bottom-right cleanly into a 6-sided hex silhouette
        let inset = ((chamfer - dist_edge * 2).max(0) * chamfer) / (chamfer.max(1));
        let row_x0 = (r.x + inset).max(vis.x);
        let row_x1 = (r.x + r.w - inset).min(vis.x + vis.w);
        if row_x1 <= row_x0 {
            continue;
        }
        surf.fill_rect_clipped(ArgbRect::new(row_x0, py, row_x1 - row_x0, 1), vis, fill_argb);
        if dy == 0 || dy == r.h - 1 {
            surf.fill_rect_clipped(ArgbRect::new(row_x0, py, row_x1 - row_x0, 1), vis, border_argb);
        } else {
            if row_x0 >= vis.x && row_x0 < vis.x + vis.w {
                surf.blend_pixel(row_x0, py, border_argb);
                if row_x0 + 1 < row_x1 {
                    surf.blend_pixel(row_x0 + 1, py, border_argb);
                }
            }
            let rx = row_x1 - 1;
            if rx >= vis.x && rx < vis.x + vis.w {
                surf.blend_pixel(rx, py, border_argb);
                if rx > row_x0 {
                    surf.blend_pixel(rx - 1, py, border_argb);
                }
            }
        }
    }
}

/// Draw rounded pill badge cleanly with crisp border + text.
fn draw_status_pill(
    surf: &mut ArgbSurface<'_>,
    r: ArgbRect,
    bg: u32,
    border: u32,
    fg: u32,
    label: &str,
    font_size: u16,
    sans: Option<&TtfFont<'_>>,
    gcache: &mut GlyphCache,
    glyph_pool: &mut [u8],
    clip: ArgbRect,
) {
    let rad = (r.h / 5).clamp(3, 6);
    surf.fill_rounded_rect_aa(r, rad, clip, bg);
    surf.draw_rounded_border_1px(r, rad, clip, border);
    let ty = r.y + ((r.h - font_size as i32) / 2).max(2);
    draw_ui_text(surf, sans, FontRole::UiSans, gcache, glyph_pool, r.x + 8, ty, font_size, label, clip, fg);
}

/// Render Kernel-Owned Trusted Bar strictly inside `[0 .. layout.topbar.h)`.
/// Binds directly to real RTC clock, 4x4 kernel boot fingerprint, SAS armed state,
/// real driver-presence icons (Wi-Fi/Volume/Battery ONLY when drivers exist!), and Tor/VPN/Cam/Mic/Persona state.
pub fn render_kernel_trusted_bar_argb(
    back: &mut [u32],
    layout: &GlassLayout,
    blitter: ArgbBlitter,
    store: &mut HuntAssetStore,
    atlas_argb: &[u32],
    sans: Option<&TtfFont<'_>>,
    gcache: &mut GlyphCache,
    glyph_pool: &mut [u8],
    tb: &KernelTrustedBarState<'_>,
) {
    let r = layout.topbar;
    let mut surf = ArgbSurface::new(back, layout.width, layout.height, layout.width, 0, blitter);
    surf.fill_rect_clipped(r, r, 0xFF06_0608);
    surf.fill_rect_clipped(ArgbRect::new(0, r.h - 1, r.w, 1), r, 0xFF55_1A20);

    let fox_sz = if r.h >= 50 { 32 } else { 24 };
    let fy = (r.h - fox_sz) / 2;
    draw_fox_vector_emblem(&mut surf, 14, fy, fox_sz, r);

    let f_top = if r.h >= 50 { 15u16 } else { 11u16 };
    let f_pill = if r.h >= 50 { 13u16 } else { 10u16 };
    let ty = (r.h - (f_top as i32)) / 2;

    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, 20 + fox_sz, ty, f_top, "Hunt-OS", r, 0xFFF4_F4F5);
    let sep_x = GlassLayout::sx(144, layout.width);
    surf.fill_rect_clipped(ArgbRect::new(sep_x, 10, 1, r.h - 20), r, 0xFF55_1A20);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, sep_x + 12, ty, f_top, tb.rtc_topbar, r, 0xFFE2_E8F0);

    // 4x4 Kernel Boot Fingerprint Grid (`grid_x`)
    let grid_cell = if r.h >= 50 { 6 } else { 4 };
    let gx0 = GlassLayout::sx(455, layout.width);
    let gy0 = (r.h - grid_cell * 4) / 2;
    for row in 0..4usize {
        for col in 0..4usize {
            let cidx = (tb.fingerprint_grid[row * 4 + col] & 0x0F) as usize;
            let swatch = PALETTE_RGB_U32[cidx];
            surf.fill_rect_clipped(
                ArgbRect::new(
                    gx0 + (col as i32) * grid_cell,
                    gy0 + (row as i32) * grid_cell,
                    grid_cell - 1,
                    grid_cell - 1,
                ),
                r,
                swatch,
            );
        }
    }

    // TRUSTED PATH ACTIVE / LOCKED chip
    let pill_h = (r.h - 14).clamp(22, 34);
    let pill_y = (r.h - pill_h) / 2;
    let sas_rect = ArgbRect::new(gx0 + grid_cell * 4 + 14, pill_y, GlassLayout::sx(192, layout.width).max(132), pill_h);
    if tb.trusted_path_active {
        draw_status_pill(&mut surf, sas_rect, 0xFF09_280B, 0xFF4A_DE80, 0xFF4A_DE80, "TRUSTED PATH ACTIVE", f_pill, sans, gcache, glyph_pool, r);
    } else {
        draw_status_pill(&mut surf, sas_rect, 0xFF3A_0808, 0xFFFF_6B6B, 0xFFFF_6B6B, "TRUSTED PATH LOCKED", f_pill, sans, gcache, glyph_pool, r);
    }

    // Right status cluster: Persona, MIC, CAM, VPN, TOR, then Driver-Gated HW Icons
    let right_end = (layout.width as i32) - 14;
    let pw = GlassLayout::sx(108, layout.width).max(78);
    let cw = GlassLayout::sx(78, layout.width).max(58);
    let gap = 8;

    let mut cur_x = right_end - pw;
    let (pbg, pbd, pfg) = match tb.persona_idx {
        0 => (0xFF3B_0D49, 0xFFE3_29EF, 0xFFF4_F4F5),
        1 => (0xFF0A_2E42, 0xFF38_BDF8, 0xFFF4_F4F5),
        _ => (0xFF3E_2606, 0xFFFB_BF24, 0xFFF4_F4F5),
    };
    draw_status_pill(&mut surf, ArgbRect::new(cur_x, pill_y, pw, pill_h), pbg, pbd, pfg, tb.persona_name, f_pill, sans, gcache, glyph_pool, r);

    cur_x -= cw + gap;
    let (mic_bg, mic_bd, mic_fg, mic_s) = if tb.mic_on {
        (0xFF3A_0808, 0xFFFF_6B6B, 0xFFFF_6B6B, "MIC LIVE")
    } else {
        (0xFF28_0909, 0xFF99_1B1B, 0xFFFF_6B6B, "MIC OFF")
    };
    draw_status_pill(&mut surf, ArgbRect::new(cur_x, pill_y, cw, pill_h), mic_bg, mic_bd, mic_fg, mic_s, f_pill, sans, gcache, glyph_pool, r);

    cur_x -= cw + gap;
    let (cam_bg, cam_bd, cam_fg, cam_s) = if tb.cam_on {
        (0xFF3A_0808, 0xFFFF_6B6B, 0xFFFF_6B6B, "CAM LIVE")
    } else {
        (0xFF28_0909, 0xFF99_1B1B, 0xFFFF_6B6B, "CAM OFF")
    };
    draw_status_pill(&mut surf, ArgbRect::new(cur_x, pill_y, cw, pill_h), cam_bg, cam_bd, cam_fg, cam_s, f_pill, sans, gcache, glyph_pool, r);

    cur_x -= cw + gap;
    let (vbg, vbd, vfg, vs) = if tb.vpn_up {
        (0xFF09_280B, 0xFF22_C55E, 0xFF4A_DE80, "VPN UP")
    } else {
        (0xFF22_1414, 0xFF7F_1D1D, 0xFFA1_A1AA, "VPN OFF")
    };
    draw_status_pill(&mut surf, ArgbRect::new(cur_x, pill_y, cw, pill_h), vbg, vbd, vfg, vs, f_pill, sans, gcache, glyph_pool, r);

    cur_x -= cw + gap;
    let (tbg, tbd, tfg, ts) = if tb.tor_on {
        (0xFF09_280B, 0xFF22_C55E, 0xFF4A_DE80, "TOR ON")
    } else {
        (0xFF22_1414, 0xFF7F_1D1D, 0xFFA1_A1AA, "TOR OFF")
    };
    draw_status_pill(&mut surf, ArgbRect::new(cur_x, pill_y, cw, pill_h), tbg, tbd, tfg, ts, f_pill, sans, gcache, glyph_pool, r);

    // Driver-gated hardware icons: ONLY render icons whose driver ACTUALLY exists!
    let ico_sz = if r.h >= 50 { 24 } else { 16 };
    let iy = (r.h - (ico_sz as i32)) / 2;
    cur_x -= gap + 2;
    surf.fill_rect_clipped(ArgbRect::new(cur_x, 10, 1, r.h - 20), r, 0xFF55_1A20);

    let hw_flags = [
        (tb.hw.battery, "battery"),
        (tb.hw.audio, "volume"),
        (tb.hw.bluetooth, "bluetooth"),
        (tb.hw.wifi, "wifi"),
        (tb.hw.display, "monitor"),
    ];
    for &(present, icon_name) in &hw_flags {
        if present {
            cur_x -= (ico_sz as i32) + 8;
            draw_dock_icon(store, &mut surf, atlas_argb, icon_name, ico_sz, cur_x, iy, r);
        }
    }
}

/// Draw glass panel frame (cached backdrop slice + glow in `GlassFull`, or clean flat fill in `FlatFallback`).
fn draw_glass_card(
    surf: &mut ArgbSurface<'_>,
    r: ArgbRect,
    rad: i32,
    border: u32,
    glow: &GlowSpriteAtlas,
    bd_cache: &GlassBackdropCache,
    cache_slot: Option<usize>,
    cache_buf: &[u32],
    tier: QualityTier,
    clip: ArgbRect,
) {
    if tier == QualityTier::GlassFull {
        surf.draw_precomputed_glow(r, clip, glow);
        if let Some(slot) = cache_slot {
            if let Some((pr, ps)) = bd_cache.get_panel_slice(slot, cache_buf) {
                surf.blit_backdrop_slice(pr, ps, clip);
            }
        }
        surf.fill_rounded_rect_aa(r, rad, clip, 0xC60B_0B0D);
    } else {
        surf.fill_rounded_rect_aa(r, rad, clip, 0xFF0B_0B0D);
    }
    surf.draw_rounded_border_1px(r, rad, clip, border);
}

/// Render complete Glass Desktop (`Wallpaper Layer` + `Left Dock` + `Bottom Hex-Edged Dock` +
/// `Launcher` + `Browser/Terminal/CapCard` cards + `Footer`), clipping strictly below Kernel Trusted Bar!
pub fn render_glass_desktop_shell(
    back: &mut [u32],
    layout: &GlassLayout,
    blitter: ArgbBlitter,
    bd_cache: &mut GlassBackdropCache,
    wallpaper_buf: &mut [u32],
    cache_buf: &mut [u32],
    glow: &GlowSpriteAtlas,
    store: &mut HuntAssetStore,
    atlas_argb: &[u32],
    sans: Option<&TtfFont<'_>>,
    mono: Option<&TtfFont<'_>>,
    gcache: &mut GlyphCache,
    glyph_pool: &mut [u8],
    tb: &KernelTrustedBarState<'_>,
    shell_st: &GlassShellState,
    tier: QualityTier,
    wallpaper_gen: u64,
    layout_gen: u64,
    tor_epoch: u64,
    app_caps_label: &str,
) {
    // 1. Kernel stamps U=0 Trusted Bar `[0..topbar.h)` directly first
    render_kernel_trusted_bar_argb(
        back,
        layout,
        blitter,
        store,
        atlas_argb,
        sans,
        gcache,
        glyph_pool,
        tb,
    );

    let min_y = layout.topbar.h as usize;
    let client_clip = ArgbRect::new(0, layout.topbar.h, layout.width as i32, (layout.height as i32) - layout.topbar.h);
    let panels = layout.panel_glass_rects(shell_st.launcher_open);
    if tier == QualityTier::GlassFull {
        let _ = bd_cache.ensure_cached(
            wallpaper_buf,
            cache_buf,
            layout.width,
            layout.height,
            wallpaper_gen,
            layout_gen,
            &panels,
        );
    }

    let mut surf = ArgbSurface::new(back, layout.width, layout.height, layout.width, min_y, blitter);
    let rad_win = if layout.width >= 1600 { 12 } else { 8 };
    let rad_sm = if layout.width >= 1600 { 7 } else { 5 };
    let f_title = if layout.width >= 1600 { 16u16 } else { 12u16 };
    let f_body = if layout.width >= 1600 { 14u16 } else { 11u16 };
    let f_cap = if layout.width >= 1600 { 12u16 } else { 10u16 };

    // 2. Wallpaper background layer (`WALLPAPER_TOKYO_PNG` scaled into wallpaper_buf)
    render_wallpaper_clipped(&mut surf, wallpaper_buf, client_clip, wallpaper_gen, tier);

    // 3. Left Navigation Rail (driven by `LEFT_DOCK_MANIFEST`)
    let lr = layout.left_dock;
    surf.fill_rounded_rect_aa(lr, 0, client_clip, 0xE009_090B);
    surf.fill_rect_clipped(ArgbRect::new(lr.x + lr.w - 1, lr.y, 1, lr.h), client_clip, 0xFF8A_0700);
    let l_ico = if layout.width >= 1600 { 32 } else { 24 };
    let l_slot_h = (lr.h - 24) / (LEFT_DOCK_MANIFEST.len() as i32).max(1);
    for (idx, item) in LEFT_DOCK_MANIFEST.iter().enumerate() {
        let box_r = ArgbRect::new(lr.x + 6, lr.y + 12 + (idx as i32) * l_slot_h, lr.w - 12, (l_slot_h - 8).min(86));
        if idx == shell_st.active_left_idx {
            surf.fill_rounded_rect_aa(box_r, rad_sm, client_clip, 0xFF39_0303);
            surf.draw_rounded_border_1px(box_r, rad_sm, client_clip, 0xFFC5_191B);
        }
        let ix = box_r.x + (box_r.w - (l_ico as i32)) / 2;
        let iy = box_r.y + 8;
        draw_dock_icon(store, &mut surf, atlas_argb, item.icon, l_ico, ix, iy, client_clip);
        draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, box_r.x + 8, iy + (l_ico as i32) + 4, f_cap, item.label, box_r, 0xFFE2_E8F0);
    }

    // 4. Main Workspace Card: Hunt Tor Browser (Arti) matching `glass.png`
    let bw = layout.browser_win;
    draw_glass_card(&mut surf, bw, rad_win, 0xFFC5_191B, glow, bd_cache, Some(1), cache_buf, tier, client_clip);
    let tb_h = GlassLayout::sy(38, layout.height).max(26);
    draw_dock_icon(store, &mut surf, atlas_argb, "tor_browser", if tb_h >= 34 { 24 } else { 16 }, bw.x + 12, bw.y + 7, bw);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, bw.x + 42, bw.y + 9, f_title, "Hunt Tor Browser (Arti)", bw, 0xFFF4_F4F5);
    surf.fill_rect_clipped(ArgbRect::new(bw.x + 1, bw.y + tb_h, bw.w - 2, 1), bw, 0xFF55_1A20);

    let url_y = bw.y + tb_h + GlassLayout::sy(34, layout.height);
    let url_r = ArgbRect::new(bw.x + 92, url_y, (bw.w - 260).max(120), 26);
    surf.fill_rounded_rect_aa(url_r, 5, bw, 0xFF16_161A);
    surf.draw_rounded_border_1px(url_r, 5, bw, 0xFF2E_1618);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, url_r.x + 12, url_r.y + 5, f_body, "hunt-news.onion (Local HuntDoc / Tor Ready)", url_r, 0xFFF4_F4F5);

    let circ_r = ArgbRect::new(url_r.x + url_r.w + 10, url_y, 136, 26);
    let circ_s = if tb.tor_on { "Circuit: Isol" } else { "Tor: OFF" };
    let (cbg, cbd, cfg) = if tb.tor_on { (0xFF09_280B, 0xFF22_C55E, 0xFF4A_DE80) } else { (0xFF3A_0808, 0xFFFF_6B6B, 0xFFFF_6B6B) };
    draw_status_pill(&mut surf, circ_r, cbg, cbd, cfg, circ_s, f_cap, sans, gcache, glyph_pool, bw);

    let hero_y = url_y + 38;
    let hero_fox = if layout.width >= 1600 { 72 } else { 48 };
    draw_fox_vector_emblem(&mut surf, bw.x + 34, hero_y + 4, hero_fox, bw);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, bw.x + 48 + hero_fox, hero_y + 12, f_title + 8, "HUNT NEWS", bw, 0xFFF4_F4F5);
    surf.fill_rect_clipped(ArgbRect::new(bw.x + 28, hero_y + hero_fox + 10, bw.w - 56, 1), bw, 0xFFC5_191B);
    draw_ui_text(&mut surf, mono, FontRole::TerminalMono, gcache, glyph_pool, bw.x + 28, hero_y + hero_fox + 22, f_body, "Privacy first. Security always. Freedom forever.", bw, 0xFFE2_E8F0);

    let b_foot_y = bw.y + bw.h - 34;
    surf.fill_rect_clipped(ArgbRect::new(bw.x + 1, b_foot_y - 6, bw.w - 2, 1), bw, 0xFF2E_1618);
    draw_ui_text(
        &mut surf,
        sans,
        FontRole::UiSans,
        gcache,
        glyph_pool,
        bw.x + 24,
        b_foot_y,
        f_cap,
        if tb.tor_on { "Kill switch: ACTIVE  |  Stream isolated" } else { "Kill switch: BLOCKED (Tor OFF)" },
        bw,
        if tb.tor_on { 0xFF4A_DE80 } else { 0xFFFF_6B6B },
    );
    draw_status_pill(&mut surf, ArgbRect::new(bw.x + bw.w - 134, b_foot_y - 2, 118, 24), 0xFF8A_0700, 0xFFD1_5659, 0xFFF8_FAFC, "New Identity", f_cap, sans, gcache, glyph_pool, bw);

    // 5. Right Stack Cards matching `glass.png` (honestly backed!)
    // Terminal uses ONLY its fixed Pixel Console skin (purple double-line frame, 8x8 original font, no theme option)
    draw_terminal_pixel_skin_card(&mut surf, layout.right_terminal, client_clip, "", "Pixel Console (Fixed Skin)");

    let rs = layout.right_sysmon;
    draw_glass_card(&mut surf, rs, rad_win, 0xFFC5_191B, glow, bd_cache, Some(3), cache_buf, tier, client_clip);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, rs.x + 14, rs.y + 10, f_body, "System Monitor", rs, 0xFFF4_F4F5);
    draw_ui_text(&mut surf, mono, FontRole::TerminalMono, gcache, glyph_pool, rs.x + 14, rs.y + 38, f_cap, "Live telemetry: Not available", rs, 0xFFA1_A1AA);
    draw_ui_text(&mut surf, mono, FontRole::TerminalMono, gcache, glyph_pool, rs.x + 14, rs.y + 58, f_cap, "Tor Epoch: active", rs, 0xFF4A_DE80);

    let rc = layout.right_capcard;
    draw_glass_card(&mut surf, rc, rad_win, 0xFFC5_191B, glow, bd_cache, Some(4), cache_buf, tier, client_clip);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, rc.x + 14, rc.y + 10, f_body, "Capability Card: tor-browser", rc, 0xFFF4_F4F5);
    draw_ui_text(&mut surf, mono, FontRole::TerminalMono, gcache, glyph_pool, rc.x + 14, rc.y + 38, f_cap, "Origin: Signed (Ed25519)", rc, 0xFF4A_DE80);
    draw_ui_text(&mut surf, mono, FontRole::TerminalMono, gcache, glyph_pool, rc.x + 14, rc.y + 58, f_cap, app_caps_label, rc, 0xFFF4_F4F5);
    draw_ui_text(&mut surf, mono, FontRole::TerminalMono, gcache, glyph_pool, rc.x + 14, rc.y + 78, f_cap, "Denied: CAM, MIC, HW", rc, 0xFFFF_6B6B);

    let rn = layout.right_nowplaying;
    draw_glass_card(&mut surf, rn, rad_win, 0xFFC5_191B, glow, bd_cache, Some(5), cache_buf, tier, client_clip);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, rn.x + 14, rn.y + 10, f_body, "Now Playing", rn, 0xFFF4_F4F5);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, rn.x + 14, rn.y + 42, f_cap, "Not available (no audio driver)", rn, 0xFFA1_A1AA);

    // 6. Launcher Drawer (`Ctrl+Space`, search, categories, 3x4 app grid from installed manifests, Lock/Restart/Power)
    if shell_st.launcher_open {
        draw_launcher_drawer_body(&mut surf, layout, bd_cache, cache_buf, glow, store, atlas_argb, sans, gcache, glyph_pool, shell_st, tier, client_clip);
    }

    // 7. Bottom Footer Bar + Hex-Edged Dock (driven by `BOTTOM_DOCK_MANIFEST`)
    let fr = layout.footer;
    surf.fill_rect_clipped(fr, client_clip, 0xE606_0608);
    surf.fill_rect_clipped(ArgbRect::new(0, fr.y, fr.w, 1), client_clip, 0xFF55_1A20);
    let fy_txt = fr.y + (fr.h - (f_cap as i32)) / 2;
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, 18, fy_txt, f_cap, "Hunt-OS v2.0  |  The Next Era of Freedom", fr, 0xFFA1_A1AA);
    let rtc_x = (fr.w - GlassLayout::sx(180, layout.width)).max(fr.w - 220);
    draw_ui_text(&mut surf, sans, FontRole::UiSans, gcache, glyph_pool, rtc_x, fy_txt, f_cap, tb.rtc_footer, fr, 0xFFE2_E8F0);

    let bd = layout.bottom_dock;
    fill_hex_dock(&mut surf, bd, client_clip, 0xEB09_090C, 0xFFC5_191B);
    let b_ico = if bd.h >= 60 { 32 } else { 24 };
    let b_slot_w = (bd.w - 40) / (BOTTOM_DOCK_MANIFEST.len() as i32).max(1);
    for (idx, item) in BOTTOM_DOCK_MANIFEST.iter().enumerate() {
        let bx = bd.x + 20 + (idx as i32) * b_slot_w + (b_slot_w - (b_ico as i32)) / 2;
        let by = bd.y + (bd.h - (b_ico as i32)) / 2;
        draw_dock_icon(store, &mut surf, atlas_argb, item.icon, b_ico, bx, by, client_clip);
        if idx == shell_st.active_bottom_idx {
            surf.fill_rect_clipped(ArgbRect::new(bx, bd.y + bd.h - 4, b_ico as i32, 2), client_clip, 0xFFE1_1D24);
        }
    }

    let _ = tor_epoch;
}

const GLASS_CURSOR_16X16: [[u8; 16]; 16] = [
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 1, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
];

/// Save `16x16` pixels under `(cx, cy)` and paint crisp ARGB cursor arrow (crimson/emerald outline).
pub fn draw_glass_cursor_overlay(
    back: &mut [u32],
    width: usize,
    height: usize,
    cx: usize,
    cy: usize,
    sas_armed: bool,
    saved_under: &mut [u32; 16 * 16],
) {
    let outline = if sas_armed { 0xFF22_C55E } else { 0xFFE1_1D24 };
    let fill = 0xFFF8_FAFC;
    for dy in 0..16usize {
        let py = cy + dy;
        for dx in 0..16usize {
            let px = cx + dx;
            let slot = dy * 16 + dx;
            if py < height && px < width {
                let idx = py * width + px;
                if idx < back.len() {
                    saved_under[slot] = back[idx];
                    match GLASS_CURSOR_16X16[dy][dx] {
                        1 => back[idx] = outline,
                        2 => back[idx] = fill,
                        _ => {}
                    }
                }
            }
        }
    }
}

/// Restore saved `16x16` pixels from under the previous cursor coordinates.
pub fn restore_glass_cursor_under(
    back: &mut [u32],
    width: usize,
    height: usize,
    prev_cx: usize,
    prev_cy: usize,
    saved_under: &[u32; 16 * 16],
) {
    for dy in 0..16usize {
        let py = prev_cy + dy;
        if py >= height {
            break;
        }
        for dx in 0..16usize {
            let px = prev_cx + dx;
            if px >= width {
                break;
            }
            let idx = py * width + px;
            if idx < back.len() {
                back[idx] = saved_under[dy * 16 + dx];
            }
        }
    }
}

fn restore_wallpaper_rect(
    back: &mut [u32],
    wallpaper_buf: &[u32],
    width: usize,
    height: usize,
    rect: ArgbRect,
) {
    let x0 = rect.x.max(0) as usize;
    let y0 = rect.y.max(0) as usize;
    let x1 = ((rect.x + rect.w).max(0) as usize).min(width);
    let y1 = ((rect.y + rect.h).max(0) as usize).min(height);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let span = x1 - x0;
    for y in y0..y1 {
        let off = y * width + x0;
        if off + span <= back.len() && off + span <= wallpaper_buf.len() {
            back[off..off + span].copy_from_slice(&wallpaper_buf[off..off + span]);
        }
    }
}

fn draw_launcher_drawer_body(
    surf: &mut ArgbSurface<'_>,
    layout: &GlassLayout,
    bd_cache: &GlassBackdropCache,
    cache_buf: &[u32],
    glow: &GlowSpriteAtlas,
    store: &mut HuntAssetStore,
    atlas_argb: &[u32],
    sans: Option<&TtfFont<'_>>,
    gcache: &mut GlyphCache,
    glyph_pool: &mut [u8],
    shell_st: &GlassShellState,
    tier: QualityTier,
    client_clip: ArgbRect,
) {
    let rad_win = if layout.width >= 1600 { 12 } else { 8 };
    let f_cap = if layout.width >= 1600 { 12u16 } else { 10u16 };
    let al = layout.launcher;
    draw_glass_card(surf, al, rad_win, 0xFFC5_191B, glow, bd_cache, Some(6), cache_buf, tier, client_clip);
    let search_h = GlassLayout::sy(36, layout.height).max(24);
    let search_r = ArgbRect::new(al.x + 12, al.y + 8, al.w - 24, search_h - 12);
    surf.fill_rounded_rect_aa(search_r, 5, al, 0xFF16_161A);
    surf.draw_rounded_border_1px(search_r, 5, al, 0xFF2E_1618);
    let sq = shell_st.search_str();
    let search_txt = if sq.is_empty() { "Search anything... (Ctrl + Space)" } else { sq };
    draw_ui_text(surf, sans, FontRole::UiSans, gcache, glyph_pool, search_r.x + 10, search_r.y + 4, f_cap, search_txt, search_r, 0xFFA1_A1AA);

    let user_h = GlassLayout::sy(41, layout.height).max(26);
    let user_y = al.y + al.h - user_h;
    let sidebar_w = (al.w * 182) / 589;
    surf.fill_rect_clipped(ArgbRect::new(al.x + sidebar_w, al.y + search_h, 1, user_y - (al.y + search_h)), al, 0xFF2E_1618);
    surf.fill_rect_clipped(ArgbRect::new(al.x + 1, user_y, al.w - 2, 1), al, 0xFF55_1A20);

    let cat_h = ((user_y - (al.y + search_h + 6)) / (LAUNCHER_CATEGORIES.len() as i32).max(1)).max(16);
    for (ci, cat) in LAUNCHER_CATEGORIES.iter().enumerate() {
        let cy = al.y + search_h + 6 + (ci as i32) * cat_h;
        let cr = ArgbRect::new(al.x + 8, cy, sidebar_w - 14, cat_h - 2);
        if ci == shell_st.selected_cat_idx {
            surf.fill_rounded_rect_aa(cr, 4, al, 0xFF8A_0700);
        }
        draw_dock_icon(store, surf, atlas_argb, cat.icon, 16, cr.x + 6, cr.y + 2, cr);
        draw_ui_text(surf, sans, FontRole::UiSans, gcache, glyph_pool, cr.x + 26, cr.y + 3, f_cap, cat.label, cr, 0xFFF4_F4F5);
    }

    let mut matches = [0usize; 12];
    let match_cnt = shell_st.filtered_apps(&mut matches);
    let gx0 = al.x + sidebar_w + 8;
    let gw = (al.x + al.w - 8) - gx0;
    let gy0 = al.y + search_h + 6;
    let gh = user_y - gy0;
    let tile_w = gw / 4;
    let tile_h = gh / 3;
    let app_ico = if layout.width >= 1600 { 32 } else { 24 };
    for cell in 0..match_cnt.min(12) {
        let row = (cell / 4) as i32;
        let col = (cell % 4) as i32;
        let tx = gx0 + col * tile_w;
        let ty = gy0 + row * tile_h;
        let tile_r = ArgbRect::new(tx + 2, ty + 2, tile_w - 4, tile_h - 4);
        if cell == shell_st.selected_app_idx {
            surf.fill_rounded_rect_aa(tile_r, 5, al, 0xFF28_0909);
            surf.draw_rounded_border_1px(tile_r, 5, al, 0xFFC5_191B);
        }
        let app = &shell_st.installed[matches[cell]];
        let ix = tile_r.x + (tile_r.w - (app_ico as i32)) / 2;
        let iy = tile_r.y + 4;
        draw_dock_icon(store, surf, atlas_argb, app.icon_str(), app_ico, ix, iy, tile_r);
        draw_ui_text(surf, sans, FontRole::UiSans, gcache, glyph_pool, tile_r.x + 6, iy + (app_ico as i32) + 2, f_cap, app.name_str(), tile_r, 0xFFF4_F4F5);
    }

    let u_label = match shell_st.power_state {
        UserPowerAction::Online => "Hunt User - Online",
        UserPowerAction::Locked => "Hunt User - Locked",
        UserPowerAction::RestartRequested => "Restarting...",
        UserPowerAction::PowerNotAvailable => "Poweroff: Not available",
    };
    let u_col = match shell_st.power_state {
        UserPowerAction::Online => 0xFF4A_DE80,
        _ => 0xFFFF_6B6B,
    };
    draw_dock_icon(store, surf, atlas_argb, "persona", 16, al.x + 14, user_y + 10, al);
    draw_ui_text(surf, sans, FontRole::UiSans, gcache, glyph_pool, al.x + 36, user_y + 10, f_cap, u_label, al, u_col);

    let p_ico = if user_h >= 34 { 24 } else { 16 };
    let step = (p_ico as i32) + 12;
    let rx_end = al.x + al.w - 14;
    let py_ico = user_y + (user_h - (p_ico as i32)) / 2;
    draw_dock_icon(store, surf, atlas_argb, "lock", p_ico, rx_end - 3 * step, py_ico, al);
    draw_dock_icon(store, surf, atlas_argb, "restart", p_ico, rx_end - 2 * step, py_ico, al);
    draw_dock_icon(store, surf, atlas_argb, "power", p_ico, rx_end - step, py_ico, al);
}

/// Draw Terminal card strictly in its fixed Pixel Console skin (`#070A10` Obsidian, `#C084FC` purple double-line frame, `8x8` bitmap font ONLY; no theme option).
fn draw_terminal_pixel_skin_card(
    surf: &mut ArgbSurface<'_>,
    rt: ArgbRect,
    clip: ArgbRect,
    prompt_cmd: &str,
    status_line: &str,
) {
    let vis = rt.intersect(&clip);
    if vis.is_empty() {
        return;
    }
    const PURPLE_OUTER: u32 = 0xFFC0_84FC;
    const PURPLE_INNER: u32 = 0xFF93_33EA;
    surf.fill_rect_clipped(rt, vis, 0xFF07_0A10);
    // Purple double-line outer + 3px inset inner frame + header divider
    surf.draw_rounded_border_1px(rt, 0, vis, PURPLE_OUTER);
    if rt.w > 8 && rt.h > 8 {
        surf.draw_rounded_border_1px(ArgbRect::new(rt.x + 3, rt.y + 3, rt.w - 6, rt.h - 6), 0, vis, PURPLE_INNER);
    }
    let hdr_y = rt.y + 22;
    surf.fill_rect_clipped(ArgbRect::new(rt.x + 3, hdr_y, (rt.w - 6).max(0), 1), vis, PURPLE_OUTER);
    surf.fill_rect_clipped(ArgbRect::new(rt.x + 3, hdr_y + 3, (rt.w - 6).max(0), 1), vis, PURPLE_INNER);

    surf.draw_text_8x8(rt.x + 10, rt.y + 10, "HUNT TERMINAL [PIXEL]", vis, 0xFFF8_FAFC);
    let msg = if status_line.is_empty() { "Fixed Pixel Console Skin" } else { status_line };
    surf.draw_text_8x8(rt.x + 10, rt.y + 36, msg, vis, 0xFFE2_E8F0);
    surf.draw_text_8x8(rt.x + 10, rt.y + 52, "No Theme Option | C-A-F1", vis, 0xFFA1_A1AA);

    let mut line = [0u8; 40];
    let pfx = b"hunt> ";
    let pn = pfx.len();
    line[..pn].copy_from_slice(pfx);
    let cb = prompt_cmd.as_bytes();
    let avail = line.len().saturating_sub(pn + 1);
    let tail_start = cb.len().saturating_sub(avail);
    let take = cb.len() - tail_start;
    line[pn..pn + take].copy_from_slice(&cb[tail_start..]);
    line[pn + take] = b'_';
    let prompt_s = core::str::from_utf8(&line[..pn + take + 1]).unwrap_or("hunt> _");
    surf.draw_text_8x8(rt.x + 10, rt.y + rt.h - 22, prompt_s, vis, 0xFF4A_DE80);
}

/// Fast damaged redraw for interactive Terminal (`Pixel Console` fixed skin) without repainting wallpaper.
pub fn render_glass_terminal_live(
    back: &mut [u32],
    layout: &GlassLayout,
    blitter: ArgbBlitter,
    bd_cache: &GlassBackdropCache,
    wallpaper_buf: &[u32],
    cache_buf: &[u32],
    glow: &GlowSpriteAtlas,
    sans: Option<&TtfFont<'_>>,
    mono: Option<&TtfFont<'_>>,
    gcache: &mut GlyphCache,
    glyph_pool: &mut [u8],
    tier: QualityTier,
    prompt_cmd: &str,
    status_line: &str,
) {
    let rt = layout.right_terminal;
    restore_wallpaper_rect(back, wallpaper_buf, layout.width, layout.height, rt);
    let min_y = layout.topbar.h as usize;
    let mut surf = ArgbSurface::new(back, layout.width, layout.height, layout.width, min_y, blitter);
    draw_terminal_pixel_skin_card(&mut surf, rt, rt, prompt_cmd, status_line);
    let _ = (bd_cache, cache_buf, glow, sans, mono, gcache, glyph_pool, tier);
}

/// Fast damaged redraw for Launcher toggle / search query updates without repainting full background.
pub fn render_glass_launcher_live(
    back: &mut [u32],
    layout: &GlassLayout,
    blitter: ArgbBlitter,
    bd_cache: &GlassBackdropCache,
    wallpaper_buf: &[u32],
    cache_buf: &[u32],
    glow: &GlowSpriteAtlas,
    store: &mut HuntAssetStore,
    atlas_argb: &[u32],
    sans: Option<&TtfFont<'_>>,
    mono: Option<&TtfFont<'_>>,
    gcache: &mut GlyphCache,
    glyph_pool: &mut [u8],
    tb: &KernelTrustedBarState<'_>,
    shell_st: &GlassShellState,
    tier: QualityTier,
) {
    let al = layout.launcher;
    let client_clip = ArgbRect::new(0, layout.topbar.h, layout.width as i32, (layout.height as i32) - layout.topbar.h);
    restore_wallpaper_rect(back, wallpaper_buf, layout.width, layout.height, al);
    if !shell_st.launcher_open {
        // Restore overlapping bottom strip of Browser window cleanly when launcher closes
        let overlap = al.intersect(&layout.browser_win);
        if !overlap.is_empty() {
            let mut surf = ArgbSurface::new(back, layout.width, layout.height, layout.width, layout.topbar.h as usize, blitter);
            let rad_win = if layout.width >= 1600 { 12 } else { 8 };
            let f_cap = if layout.width >= 1600 { 12u16 } else { 10u16 };
            let bw = layout.browser_win;
            draw_glass_card(&mut surf, bw, rad_win, 0xFFC5_191B, glow, bd_cache, Some(1), cache_buf, tier, overlap);
            let b_foot_y = bw.y + bw.h - 34;
            surf.fill_rect_clipped(ArgbRect::new(bw.x + 1, b_foot_y - 6, bw.w - 2, 1), overlap, 0xFF2E_1618);
            draw_ui_text(
                &mut surf,
                sans,
                FontRole::UiSans,
                gcache,
                glyph_pool,
                bw.x + 24,
                b_foot_y,
                f_cap,
                if tb.tor_on { "Kill switch: ACTIVE  |  Stream isolated" } else { "Kill switch: BLOCKED (Tor OFF)" },
                overlap,
                if tb.tor_on { 0xFF4A_DE80 } else { 0xFFFF_6B6B },
            );
            let _ = mono;
        }
        return;
    }
    let min_y = layout.topbar.h as usize;
    let mut surf = ArgbSurface::new(back, layout.width, layout.height, layout.width, min_y, blitter);
    draw_launcher_drawer_body(&mut surf, layout, bd_cache, cache_buf, glow, store, atlas_argb, sans, gcache, glyph_pool, shell_st, tier, client_clip);
}
