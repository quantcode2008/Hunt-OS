// ============================================================================
// Hunt OS - UI2 Bundled Asset Store, SVG Pre-Rasterized Atlas, Wallpaper & Fox Vector
// Pure `no_std`, ZERO heap allocations, ZERO `unsafe` tokens.
// Assets embedded within compact ~53 KiB footprint (well below 8 MiB budget):
//   - LiberationSans-Regular (SIL OFL 1.1 UI sans-serif)
//   - LiberationMono-Regular (SIL OFL 1.1 terminal monospace)
//   - hunt_tokyo.png (960x540 compressed wallpaper PNG)
//   - icon_atlas.png (42 red/white spec SVGs pre-rasterized at 16/24/32/48)
//   - Original Hunt Fox vector crest (`FOX_VECTOR_SEGMENTS`) + bitmaps
//   - Deterministic missing-asset placeholder (`never crashes`)
// ============================================================================

use crate::gui::argb::{blend_pixel_exact, ArgbRect, ArgbSurface};
use crate::gui::assets_manifest::{
    ATLAS_HEIGHT, ATLAS_RAW_PIXELS, ATLAS_SIZES, ATLAS_WIDTH, FONT_TERM_MONO_TTF, FONT_UI_SANS_TTF,
    FOX_VECTOR_SEGMENTS, ICON_ATLAS_ENTRIES, ICON_ATLAS_PNG, SPEC_ICON_COUNT, SPEC_ICON_NAMES,
    SpecIconId, WALLPAPER_TOKYO_PNG,
};
use crate::gui::png_dec::decode_png;
use crate::gui::ttf_font::{draw_ttf_text, FontRole, GlyphCache, TtfFont};

pub fn lookup_icon(name: &str, size_px: usize) -> Option<(SpecIconId, usize)> {
    let sz_idx = ATLAS_SIZES.iter().position(|&s| s == size_px)?;
    for (idx, &candidate) in SPEC_ICON_NAMES.iter().enumerate() {
        if candidate == name {
            // Match SpecIconId discriminant cleanly by index
            let id = icon_id_from_index(idx)?;
            return Some((id, sz_idx));
        }
    }
    None
}

pub fn icon_id_from_index(idx: usize) -> Option<SpecIconId> {
    if idx >= SPEC_ICON_COUNT {
        return None;
    }
    Some(match idx {
        0 => SpecIconId::FoxEmblem,
        1 => SpecIconId::AppGrid,
        2 => SpecIconId::Monitor,
        3 => SpecIconId::Wifi,
        4 => SpecIconId::Bluetooth,
        5 => SpecIconId::Volume,
        6 => SpecIconId::Battery,
        7 => SpecIconId::Shield,
        8 => SpecIconId::Lock,
        9 => SpecIconId::CameraOff,
        10 => SpecIconId::MicOff,
        11 => SpecIconId::Persona,
        12 => SpecIconId::Home,
        13 => SpecIconId::Trash,
        14 => SpecIconId::Terminal,
        15 => SpecIconId::Browser,
        16 => SpecIconId::Files,
        17 => SpecIconId::Settings,
        18 => SpecIconId::TorBrowser,
        19 => SpecIconId::HuntVpn,
        20 => SpecIconId::PacketViewer,
        21 => SpecIconId::HexEditor,
        22 => SpecIconId::Disassembler,
        23 => SpecIconId::Notes,
        24 => SpecIconId::PersonaSwitcher,
        25 => SpecIconId::MediaPlayer,
        26 => SpecIconId::Chat,
        27 => SpecIconId::Power,
        28 => SpecIconId::Restart,
        29 => SpecIconId::Back,
        30 => SpecIconId::Forward,
        31 => SpecIconId::Reload,
        32 => SpecIconId::Plus,
        33 => SpecIconId::Close,
        34 => SpecIconId::Search,
        35 => SpecIconId::Play,
        36 => SpecIconId::Pause,
        37 => SpecIconId::PrevTrack,
        38 => SpecIconId::NextTrack,
        39 => SpecIconId::Privacy,
        40 => SpecIconId::Security,
        41 => SpecIconId::Docs,
        _ => return None,
    })
}

/// Safe placeholder drawn whenever an icon name, size, or atlas slot is missing or corrupt.
pub fn draw_missing_asset_placeholder(surface: &mut ArgbSurface<'_>, x: i32, y: i32, size: i32, clip: ArgbRect) {
    let sz = size.clamp(8, 64);
    let r = ArgbRect::new(x, y, sz, sz);
    surface.fill_rect_clipped(r, clip, 0xFF1A_0A0C);
    surface.draw_rounded_border_1px(r, 2, clip, 0xFFE1_1D24);
    for i in 2..(sz - 2) {
        if clip.intersect(&ArgbRect::new(x + i, y + i, 1, 1)).w > 0 {
            surface.blend_pixel(x + i, y + i, 0xFFF4_F4F5);
        }
        if clip.intersect(&ArgbRect::new(x + sz - 1 - i, y + i, 1, 1)).w > 0 {
            surface.blend_pixel(x + sz - 1 - i, y + i, 0xFFE1_1D24);
        }
    }
}

/// Draw crisp thick line segment inside clip without floats or unsafe.
fn draw_segment(surface: &mut ArgbSurface<'_>, x0: i32, y0: i32, x1: i32, y1: i32, clip: ArgbRect, argb: u32) {
    let mut cx = x0;
    let mut cy = y0;
    let dx = (x1 - x0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let dy = -(y1 - y0).abs();
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    loop {
        for oy in 0..=1 {
            for ox in 0..=1 {
                let px = cx + ox;
                let py = cy + oy;
                if px >= clip.x && px < clip.x + clip.w && py >= clip.y && py < clip.y + clip.h {
                    surface.blend_pixel(px, py, argb);
                }
            }
        }
        if cx == x1 && cy == y1 {
            break;
        }
        let e2 = 2 * err;
        if e2 >= dy {
            err += dy;
            cx += sx;
        }
        if e2 <= dx {
            err += dx;
            cy += sy;
        }
    }
}

/// Draw the original Hunt Fox vector emblem directly from `FOX_VECTOR_SEGMENTS` scaled to `size_px`.
pub fn draw_fox_vector_emblem(surface: &mut ArgbSurface<'_>, x: i32, y: i32, size_px: i32, clip: ArgbRect) {
    let s = size_px.max(12);
    for &(ax, ay, bx, by, col) in &FOX_VECTOR_SEGMENTS {
        let sx0 = x + ((ax as i32) * s + 24) / 48;
        let sy0 = y + ((ay as i32) * s + 24) / 48;
        let sx1 = x + ((bx as i32) * s + 24) / 48;
        let sy1 = y + ((by as i32) * s + 24) / 48;
        draw_segment(surface, sx0, sy0, sx1, sy1, clip, col);
    }
}

pub struct HuntAssetStore {
    pub atlas_ready: bool,
    pub wallpaper_ready: bool,
    pub wallpaper_w: usize,
    pub wallpaper_h: usize,
    pub missing_fallbacks: u64,
}

impl HuntAssetStore {
    pub const fn new() -> Self {
        Self {
            atlas_ready: false,
            wallpaper_ready: false,
            wallpaper_w: 0,
            wallpaper_h: 0,
            missing_fallbacks: 0,
        }
    }

    /// Load & decode bundled compressed wallpaper PNG + icon atlas PNG into RAM arenas (no heap).
    /// `png_scratch` needs ~550 KiB; `temp_wall_argb` holds decoded 960x540 (518,400 u32s) if scaling;
    /// `atlas_argb` holds 48x5040 (241,920 u32s).
    pub fn init_assets(
        &mut self,
        png_scratch: &mut [u8],
        atlas_argb: &mut [u32],
        wallpaper_scaled_dst: &mut [u32],
        dst_w: usize,
        dst_h: usize,
        temp_wall_argb: &mut [u32],
    ) {
        self.init_atlas_from_png(ICON_ATLAS_PNG, png_scratch, atlas_argb);
        self.init_wallpaper_from_png(WALLPAPER_TOKYO_PNG, png_scratch, temp_wall_argb, wallpaper_scaled_dst, dst_w, dst_h);
    }

    pub fn init_atlas_from_png(&mut self, png_bytes: &[u8], png_scratch: &mut [u8], atlas_argb: &mut [u32]) {
        self.atlas_ready = false;
        if atlas_argb.len() < ATLAS_RAW_PIXELS {
            return;
        }
        if let Ok(info) = decode_png(png_bytes, png_scratch, atlas_argb) {
            if info.width == ATLAS_WIDTH && info.height == ATLAS_HEIGHT {
                self.atlas_ready = true;
            }
        }
    }

    pub fn init_wallpaper_from_png(
        &mut self,
        png_bytes: &[u8],
        png_scratch: &mut [u8],
        temp_wall_argb: &mut [u32],
        wallpaper_scaled_dst: &mut [u32],
        dst_w: usize,
        dst_h: usize,
    ) {
        self.wallpaper_ready = false;
        if let Ok(info) = decode_png(png_bytes, png_scratch, temp_wall_argb) {
            if dst_w > 0 && dst_h > 0 && wallpaper_scaled_dst.len() >= dst_w * dst_h {
                for y in 0..dst_h {
                    let sy = (y * info.height) / dst_h;
                    let src_row = &temp_wall_argb[sy * info.width..(sy + 1) * info.width];
                    let dst_row = &mut wallpaper_scaled_dst[y * dst_w..(y + 1) * dst_w];
                    for x in 0..dst_w {
                        let sx = (x * info.width) / dst_w;
                        dst_row[x] = src_row[sx];
                    }
                }
                self.wallpaper_w = dst_w;
                self.wallpaper_h = dst_h;
                self.wallpaper_ready = true;
                return;
            }
        }
        // Fallback placeholder wallpaper pattern on missing/corrupt PNG (never crashes!)
        self.missing_fallbacks = self.missing_fallbacks.saturating_add(1);
        if dst_w > 0 && dst_h > 0 && wallpaper_scaled_dst.len() >= dst_w * dst_h {
            for y in 0..dst_h {
                for x in 0..dst_w {
                    let checker = ((x >> 4) ^ (y >> 4)) & 1;
                    wallpaper_scaled_dst[y * dst_w + x] = if checker == 0 { 0xFF0A_0608 } else { 0xFF14_0A0E };
                }
            }
        }
    }

    /// Render a pre-rasterized icon from atlas (sizes 16/24/32/48), or missing-asset placeholder cleanly.
    pub fn draw_icon_by_name(
        &mut self,
        surface: &mut ArgbSurface<'_>,
        atlas_argb: &[u32],
        name: &str,
        size_px: usize,
        x: i32,
        y: i32,
        clip: ArgbRect,
    ) -> bool {
        let Some((id, sz_idx)) = lookup_icon(name, size_px) else {
            self.missing_fallbacks = self.missing_fallbacks.saturating_add(1);
            draw_missing_asset_placeholder(surface, x, y, size_px as i32, clip);
            return false;
        };
        if !self.atlas_ready || atlas_argb.len() < ATLAS_RAW_PIXELS {
            self.missing_fallbacks = self.missing_fallbacks.saturating_add(1);
            draw_missing_asset_placeholder(surface, x, y, size_px as i32, clip);
            return false;
        }
        let (start_row, sz) = ICON_ATLAS_ENTRIES[id as usize][sz_idx];
        for ry in 0..sz {
            let py = y + ry as i32;
            if py < clip.y || py >= clip.y + clip.h || py < (surface.min_allowed_y as i32) {
                continue;
            }
            let src_off = (start_row + ry) * ATLAS_WIDTH;
            for rx in 0..sz {
                let px = x + rx as i32;
                if px < clip.x || px >= clip.x + clip.w || px < 0 || (px as usize) >= surface.width {
                    continue;
                }
                let src_px = atlas_argb[src_off + rx];
                let a = (src_px >> 24) & 0xFF;
                if a > 0 {
                    let idx = (py as usize) * surface.stride + (px as usize);
                    if idx < surface.pixels.len() {
                        surface.pixels[idx] = blend_pixel_exact(surface.pixels[idx], src_px);
                    }
                }
            }
        }
        true
    }
}

/// Convenience helper parsing bundled UI Sans & Terminal Mono fonts safely.
pub fn parse_bundled_fonts() -> (Option<TtfFont<'static>>, Option<TtfFont<'static>>) {
    (TtfFont::parse(FONT_UI_SANS_TTF).ok(), TtfFont::parse(FONT_TERM_MONO_TTF).ok())
}

/// Render UI Sans or Terminal Mono string through glyph cache cleanly without panicking on missing glyphs.
pub fn render_font_text(
    surface: &mut ArgbSurface<'_>,
    role: FontRole,
    sans: Option<&TtfFont<'_>>,
    mono: Option<&TtfFont<'_>>,
    cache: &mut GlyphCache,
    alpha_pool: &mut [u8],
    x: i32,
    baseline_y: i32,
    px_size: u16,
    text: &str,
    clip: ArgbRect,
    fg_argb: u32,
) -> bool {
    let font_opt = match role {
        FontRole::UiSans => sans,
        FontRole::TerminalMono => mono,
    };
    let Some(font) = font_opt else {
        draw_missing_asset_placeholder(surface, x, baseline_y - (px_size as i32), px_size as i32, clip);
        return false;
    };
    let _ = draw_ttf_text(surface, font, role, cache, alpha_pool, x, baseline_y, px_size, text, clip, fg_argb);
    true
}
