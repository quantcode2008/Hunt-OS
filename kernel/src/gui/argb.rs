// ============================================================================
// Hunt OS - Native GOP 32-bit ARGB Glass Software Renderer
// Pure `no_std`, ZERO heap allocations, ZERO `unsafe` tokens.
// Architecture (`docs/HUNTUI2_SPEC.md`):
//   - 32-bit 0xAARRGGBB backbuffer at native GOP resolution (e.g. 1024x768..1920x1080)
//   - SSE2 Porter-Duff SRC_OVER span blending (injected via ArgbBlitter fn ptrs)
//   - Subpixel 4x4 anti-aliased rounded rects + exact 1 px crisp rounded borders
//   - Precomputed 9-slice radial glow sprites (zero per-pixel sqrt in frame loop)
//   - Damage rectangle clipping + vsync-less 60 fps pacing (16_666 us)
//   - One-shot cached Glass backdrop blur keyed by (wallpaper_gen, layout_gen)
//   - Adaptive Quality fallback (> 16 ms drops glow/blur cleanly to flat fills)
// ============================================================================

use crate::gui::font::glyph8;

pub const TARGET_FPS_60: u32 = 60;
pub const MIN_FRAME_INTERVAL_US: u64 = 16_666;
pub const ADAPTIVE_BUDGET_US: u64 = 16_000;
pub const MAX_DAMAGE_RECTS: usize = 16;
pub const MAX_GLASS_PANELS: usize = 8;
pub const GLOW_RADIUS: usize = 12;

/// Canonical HuntUI2 Glass tokens (`docs/HUNTUI2_SPEC.md`).
pub mod tokens {
    pub const CANVAS_BASE: u32 = 0xFF05_0507;
    pub const TOPBAR_GLASS: u32 = 0xE606_0608;
    pub const PANEL_GLASS_FILL: u32 = 0xC60B_0B0D;
    pub const PANEL_FLAT_FALLBACK: u32 = 0xFF0B_0B0D;
    pub const ELEVATED_CARD_FILL: u32 = 0xD818_2234;
    pub const BORDER_CRIMSON: u32 = 0xFFC5_191B;
    pub const BORDER_SKY_CYAN: u32 = 0xFF38_BDF8;
    pub const GLOW_CRIMSON_RGB: u32 = 0x00E1_1D24;
    pub const OK_GREEN_BG: u32 = 0xFF09_280B;
    pub const OK_GREEN_FG: u32 = 0xFF4A_DE80;
    pub const PERSONA_VIOLET_BG: u32 = 0xFF3B_0D49;
    pub const TEXT_PRIMARY: u32 = 0xFFF4_F4F5;
    pub const TEXT_MUTED: u32 = 0xFFA1_A1AA;
}

/// Bit-exact Porter-Duff SRC_OVER pixel blend matching NASM SSE2 & Host SSE2 intrinsics:
///   t = src * a + dst * (255 - a) + 128
///   out = ((t + (t >> 8)) >> 8) | 0xFF00_0000
#[inline]
pub fn blend_pixel_exact(dst: u32, src: u32) -> u32 {
    let a = (src >> 24) & 0xFF;
    if a == 0 {
        return dst | 0xFF00_0000;
    }
    if a == 255 {
        return src | 0xFF00_0000;
    }
    let inv_a = 255 - a;
    let sr = (src >> 16) & 0xFF;
    let sg = (src >> 8) & 0xFF;
    let sb = src & 0xFF;

    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;

    let tr = sr * a + dr * inv_a + 128;
    let tg = sg * a + dg * inv_a + 128;
    let tb = sb * a + db * inv_a + 128;

    let or = (tr + (tr >> 8)) >> 8;
    let og = (tg + (tg >> 8)) >> 8;
    let ob = (tb + (tb >> 8)) >> 8;
    0xFF00_0000 | ((or & 0xFF) << 16) | ((og & 0xFF) << 8) | (ob & 0xFF)
}

#[inline]
pub fn scale_argb_alpha(argb: u32, coverage: u8) -> u32 {
    if coverage == 255 {
        return argb;
    }
    if coverage == 0 {
        return argb & 0x00FF_FFFF;
    }
    let orig_a = (argb >> 24) & 0xFF;
    let t = orig_a * (coverage as u32) + 128;
    let final_a = ((t + (t >> 8)) >> 8).min(255);
    (final_a << 24) | (argb & 0x00FF_FFFF)
}

pub fn scalar_copy_span(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
}

pub fn scalar_fill_span(dst: &mut [u32], argb: u32) {
    for px in dst.iter_mut() {
        *px = argb;
    }
}

pub fn scalar_blend_span(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    for i in 0..n {
        dst[i] = blend_pixel_exact(dst[i], src[i]);
    }
}

pub fn scalar_fill_blend_span(dst: &mut [u32], argb: u32) {
    let a = (argb >> 24) & 0xFF;
    if a == 0 {
        return;
    }
    if a == 255 {
        scalar_fill_span(dst, argb);
        return;
    }
    for px in dst.iter_mut() {
        *px = blend_pixel_exact(*px, argb);
    }
}

#[derive(Clone, Copy)]
pub struct ArgbBlitter {
    pub copy_span: fn(&mut [u32], &[u32]),
    pub fill_span: fn(&mut [u32], u32),
    pub blend_span: fn(&mut [u32], &[u32]),
    pub fill_blend_span: fn(&mut [u32], u32),
}

pub const SCALAR_BLITTER: ArgbBlitter = ArgbBlitter {
    copy_span: scalar_copy_span,
    fill_span: scalar_fill_span,
    blend_span: scalar_blend_span,
    fill_blend_span: scalar_fill_blend_span,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgbRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl ArgbRect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    pub const fn empty() -> Self {
        Self { x: 0, y: 0, w: 0, h: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = (self.x + self.w).min(other.x + other.w);
        let y1 = (self.y + self.h).min(other.y + other.h);
        if x1 <= x0 || y1 <= y0 {
            Self::empty()
        } else {
            Self::new(x0, y0, x1 - x0, y1 - y0)
        }
    }

    pub fn union(&self, other: &Self) -> Self {
        if self.is_empty() {
            return *other;
        }
        if other.is_empty() {
            return *self;
        }
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = (self.x + self.w).max(other.x + other.w);
        let y1 = (self.y + self.h).max(other.y + other.h);
        Self::new(x0, y0, x1 - x0, y1 - y0)
    }
}

#[derive(Clone, Copy)]
pub struct ArgbDamageTracker {
    pub rects: [ArgbRect; MAX_DAMAGE_RECTS],
    pub count: usize,
}

impl ArgbDamageTracker {
    pub const fn new() -> Self {
        Self {
            rects: [ArgbRect::empty(); MAX_DAMAGE_RECTS],
            count: 0,
        }
    }

    pub fn clear(&mut self) {
        self.count = 0;
    }

    pub fn add(&mut self, rect: ArgbRect, screen_w: i32, screen_h: i32) {
        let clipped = rect.intersect(&ArgbRect::new(0, 0, screen_w, screen_h));
        if clipped.is_empty() {
            return;
        }
        if self.count < MAX_DAMAGE_RECTS {
            self.rects[self.count] = clipped;
            self.count += 1;
        } else {
            self.rects[MAX_DAMAGE_RECTS - 1] = self.rects[MAX_DAMAGE_RECTS - 1].union(&clipped);
        }
    }

    pub fn mark_full(&mut self, screen_w: i32, screen_h: i32) {
        self.clear();
        self.add(ArgbRect::new(0, 0, screen_w, screen_h), screen_w, screen_h);
    }

    pub fn as_slice(&self) -> &[ArgbRect] {
        &self.rects[..self.count]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramePacing {
    Render,
    Throttled60Fps,
}

/// Vsync-less 60 fps pacer (`16_666 us` interval). Never polls VGA vertical retrace ports.
#[derive(Debug, Clone, Copy)]
pub struct Fps60Pacer {
    pub last_present_us: u64,
    pub frames_presented: u64,
    pub frames_throttled: u64,
}

impl Fps60Pacer {
    pub const fn new() -> Self {
        Self {
            last_present_us: 0,
            frames_presented: 0,
            frames_throttled: 0,
        }
    }

    pub fn should_render(&mut self, now_us: u64) -> FramePacing {
        if self.frames_presented > 0 && now_us.saturating_sub(self.last_present_us) < MIN_FRAME_INTERVAL_US {
            self.frames_throttled = self.frames_throttled.saturating_add(1);
            return FramePacing::Throttled60Fps;
        }
        FramePacing::Render
    }

    pub fn commit(&mut self, now_us: u64) {
        self.last_present_us = now_us;
        self.frames_presented = self.frames_presented.saturating_add(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualityTier {
    GlassFull,
    FlatFallback,
}

#[derive(Debug, Clone, Copy)]
pub struct AdaptiveQualityController {
    pub tier: QualityTier,
    pub last_frame_us: u64,
    pub fallback_transitions: u32,
}

impl AdaptiveQualityController {
    pub const fn new() -> Self {
        Self {
            tier: QualityTier::GlassFull,
            last_frame_us: 0,
            fallback_transitions: 0,
        }
    }

    pub fn record_frame_us(&mut self, elapsed_us: u64) -> QualityTier {
        self.last_frame_us = elapsed_us;
        if elapsed_us > ADAPTIVE_BUDGET_US && self.tier != QualityTier::FlatFallback {
            self.tier = QualityTier::FlatFallback;
            self.fallback_transitions = self.fallback_transitions.saturating_add(1);
        }
        self.tier
    }

    pub fn force_tier(&mut self, tier: QualityTier) {
        if self.tier != tier {
            self.tier = tier;
            if tier == QualityTier::FlatFallback {
                self.fallback_transitions = self.fallback_transitions.saturating_add(1);
            }
        }
    }
}

/// Precomputed 9-slice radial neon glow sprite LUT (`GLOW_RADIUS = 12`).
/// Generated once using integer quadratic falloff so drawing panel glow does 0 `sqrt` per frame.
#[derive(Clone, Copy)]
pub struct GlowSpriteAtlas {
    pub color_rgb: u32,
    pub corner_alpha: [u8; GLOW_RADIUS * GLOW_RADIUS],
    pub edge_alpha: [u8; GLOW_RADIUS],
}

impl GlowSpriteAtlas {
    pub const fn new(color_rgb: u32, max_alpha: u8) -> Self {
        let mut corner_alpha = [0u8; GLOW_RADIUS * GLOW_RADIUS];
        let mut edge_alpha = [0u8; GLOW_RADIUS];
        let r = GLOW_RADIUS as i32;
        let max_a = max_alpha as i32;

        let mut d = 0usize;
        while d < GLOW_RADIUS {
            let rem = r - (d as i32);
            let a = (max_a * rem * rem) / (r * r);
            edge_alpha[d] = if a > 255 { 255 } else { a as u8 };
            d += 1;
        }

        let mut ry = 0usize;
        while ry < GLOW_RADIUS {
            let mut rx = 0usize;
            while rx < GLOW_RADIUS {
                let dx = rx as i32;
                let dy = ry as i32;
                let d2 = dx * dx + dy * dy;
                let r2 = r * r;
                let val = if d2 >= r2 {
                    0
                } else {
                    let diff = r2 - d2;
                    (max_a * diff * diff) / (r2 * r2)
                };
                corner_alpha[ry * GLOW_RADIUS + rx] = if val > 255 { 255 } else { val as u8 };
                rx += 1;
            }
            ry += 1;
        }

        Self {
            color_rgb: color_rgb & 0x00FF_FFFF,
            corner_alpha,
            edge_alpha,
        }
    }
}

#[derive(Clone, Copy)]
struct CachedPanelMeta {
    rect: ArgbRect,
    offset: usize,
    active: bool,
}

impl CachedPanelMeta {
    const fn empty() -> Self {
        Self {
            rect: ArgbRect::empty(),
            offset: 0,
            active: false,
        }
    }
}

/// Caches the procedural wallpaper & blurred panel backdrops ONCE per `(wallpaper_gen, layout_gen)`.
/// Normal steady frames execute ZERO wallpaper synthesis and ZERO blur passes.
pub struct GlassBackdropCache {
    pub wallpaper_gen: u64,
    pub cached_wallpaper_gen: u64,
    pub cached_w: usize,
    pub cached_h: usize,
    pub layout_gen: u64,
    pub wallpaper_rebuilds: u64,
    pub blur_rebuilds: u64,
    panels: [CachedPanelMeta; MAX_GLASS_PANELS],
    panel_count: usize,
}

impl GlassBackdropCache {
    pub const fn new() -> Self {
        Self {
            wallpaper_gen: 0,
            cached_wallpaper_gen: 0,
            cached_w: 0,
            cached_h: 0,
            layout_gen: 0,
            wallpaper_rebuilds: 0,
            blur_rebuilds: 0,
            panels: [CachedPanelMeta::empty(); MAX_GLASS_PANELS],
            panel_count: 0,
        }
    }

    pub fn ensure_wallpaper(
        &mut self,
        wallpaper_buf: &mut [u32],
        w: usize,
        h: usize,
        wallpaper_gen: u64,
    ) -> bool {
        let need = w * h;
        if wallpaper_buf.len() < need {
            return false;
        }
        if self.wallpaper_rebuilds > 0
            && self.cached_wallpaper_gen == wallpaper_gen
            && self.cached_w == w
            && self.cached_h == h
        {
            return false;
        }
        for y in 0..h {
            let row = &mut wallpaper_buf[y * w..(y + 1) * w];
            for x in 0..w {
                row[x] = sample_wallpaper_pixel(x, y, w, h, wallpaper_gen);
            }
        }
        self.cached_wallpaper_gen = wallpaper_gen;
        self.cached_w = w;
        self.cached_h = h;
        self.wallpaper_rebuilds = self.wallpaper_rebuilds.saturating_add(1);
        true
    }

    pub fn needs_rebuild(&self, screen_w: usize, screen_h: usize, wallpaper_gen: u64, layout_gen: u64, rects: &[ArgbRect]) -> bool {
        if self.blur_rebuilds == 0 || self.wallpaper_gen != wallpaper_gen || self.layout_gen != layout_gen {
            return true;
        }
        let bounds = ArgbRect::new(0, 0, screen_w as i32, screen_h as i32);
        let mut idx = 0usize;
        for r in rects.iter().take(MAX_GLASS_PANELS) {
            let clipped = r.intersect(&bounds);
            if clipped.is_empty() {
                continue;
            }
            if idx >= self.panel_count || self.panels[idx].rect != clipped {
                return true;
            }
            idx += 1;
        }
        idx != self.panel_count
    }

    /// Rebuilds blurred backdrop caches ONCE for each Glass panel if wallpaper/layout changed.
    /// Returns `true` if a blur rebuild ran, `false` if cache hit (0 blur ops).
    pub fn ensure_cached(
        &mut self,
        wallpaper_buf: &[u32],
        cache_buf: &mut [u32],
        screen_w: usize,
        screen_h: usize,
        wallpaper_gen: u64,
        layout_gen: u64,
        panel_rects: &[ArgbRect],
    ) -> bool {
        if !self.needs_rebuild(screen_w, screen_h, wallpaper_gen, layout_gen, panel_rects) {
            return false;
        }
        self.wallpaper_gen = wallpaper_gen;
        self.layout_gen = layout_gen;
        self.panel_count = 0;

        let has_wp = wallpaper_buf.len() >= screen_w * screen_h;
        let mut cursor = 0usize;
        for rect in panel_rects.iter().take(MAX_GLASS_PANELS) {
            let clipped = rect.intersect(&ArgbRect::new(0, 0, screen_w as i32, screen_h as i32));
            if clipped.is_empty() {
                continue;
            }
            let pw = clipped.w as usize;
            let ph = clipped.h as usize;
            let need = pw * ph;
            if cursor + need > cache_buf.len() {
                break;
            }
            let slot = &mut cache_buf[cursor..cursor + need];
            for ly in 0..ph {
                let sy = clipped.y as usize + ly;
                let row = &mut slot[ly * pw..(ly + 1) * pw];
                if has_wp {
                    let wp_off = sy * screen_w + (clipped.x as usize);
                    row.copy_from_slice(&wallpaper_buf[wp_off..wp_off + pw]);
                } else {
                    for lx in 0..pw {
                        row[lx] = sample_wallpaper_pixel(clipped.x as usize + lx, sy, screen_w, screen_h, wallpaper_gen);
                    }
                }
            }
            // Fast 2-pass separable box blur (radius 4) ONCE during cache rebuild
            separable_box_blur_inplace(slot, pw, ph, 4);
            separable_box_blur_inplace(slot, pw, ph, 4);

            self.panels[self.panel_count] = CachedPanelMeta {
                rect: clipped,
                offset: cursor,
                active: true,
            };
            self.panel_count += 1;
            cursor += need;
        }

        self.blur_rebuilds = self.blur_rebuilds.saturating_add(1);
        true
    }

    pub fn get_panel_slice<'a>(&self, idx: usize, cache_buf: &'a [u32]) -> Option<(ArgbRect, &'a [u32])> {
        if idx >= self.panel_count || !self.panels[idx].active {
            return None;
        }
        let m = self.panels[idx];
        let len = (m.rect.w as usize) * (m.rect.h as usize);
        if m.offset + len > cache_buf.len() {
            return None;
        }
        Some((m.rect, &cache_buf[m.offset..m.offset + len]))
    }
}

/// Deterministic Hunt Glass procedural night-skyline + crimson crescent wallpaper (0 heap, 0 assets needed).
#[inline]
pub fn sample_wallpaper_pixel(x: usize, y: usize, w: usize, h: usize, gen: u64) -> u32 {
    let shift = ((gen as usize).wrapping_mul(29)) & 0x3F;
    let grad = ((h.saturating_sub(y)) * 18) / h.max(1);
    let mut r = 8usize + grad / 2;
    let mut g = 6usize + grad / 5;
    let mut b = 14usize + (grad * 2) / 3;

    // Stylized crescent moon highlight near (62% w, 25% h)
    let mx = (w * 62) / 100 + shift;
    let my = (h * 25) / 100;
    let dx = x as isize - mx as isize;
    let dy = y as isize - my as isize;
    let d2 = dx * dx + dy * dy;
    let r_outer = ((h / 11).max(16)) as isize;
    if d2 < r_outer * r_outer {
        let cut_dx = dx - (r_outer / 3);
        let cut_dy = dy + (r_outer / 5);
        if cut_dx * cut_dx + cut_dy * cut_dy > ((r_outer * 7) / 8) * ((r_outer * 7) / 8) {
            r = 225;
            g = 36;
            b = 48;
        }
    }

    // Subtle vertical skyscraper silhouette + floor reflection tint below 68% height
    let col_band = ((x + shift) / 32) % 7;
    let building_top = (h * (42 + col_band * 4)) / 100;
    if y >= building_top && y < (h * 68) / 100 {
        r = r / 2 + 4;
        g = g / 2 + 3;
        b = b / 2 + 8;
        if ((x & 7) == 3) && ((y & 11) == 5) {
            r += 58;
            g += 12;
            b += 16;
        }
    } else if y >= (h * 68) / 100 && (((x ^ y) + shift) & 15) < 4 {
        r += 24;
    }

    0xFF00_0000 | (((r.min(255)) as u32) << 16) | (((g.min(255)) as u32) << 8) | (b.min(255) as u32)
}

/// Fast O(1)-per-pixel separable box blur using a stack row scratch buffer (max width 4096, zero heap).
fn separable_box_blur_inplace(buf: &mut [u32], w: usize, h: usize, radius: usize) {
    if w == 0 || h == 0 || w > 4096 || h > 2160 || radius == 0 || buf.len() < w * h {
        return;
    }
    let diam = (radius * 2 + 1) as u32;
    let mut line = [0u32; 4096];

    // Horizontal sliding sum
    for y in 0..h {
        let row = &mut buf[y * w..(y + 1) * w];
        line[..w].copy_from_slice(row);
        let mut sr = 0u32;
        let mut sg = 0u32;
        let mut sb = 0u32;
        for k in 0..=(radius * 2) {
            let sx = k.saturating_sub(radius).min(w - 1);
            let px = line[sx];
            sr += (px >> 16) & 0xFF;
            sg += (px >> 8) & 0xFF;
            sb += px & 0xFF;
        }
        for x in 0..w {
            row[x] = 0xFF00_0000 | ((sr / diam) << 16) | ((sg / diam) << 8) | (sb / diam);
            let rem_idx = x.saturating_sub(radius);
            let add_idx = (x + radius + 1).min(w - 1);
            let rem = line[rem_idx];
            let add = line[add_idx];
            sr = sr + ((add >> 16) & 0xFF) - ((rem >> 16) & 0xFF);
            sg = sg + ((add >> 8) & 0xFF) - ((rem >> 8) & 0xFF);
            sb = sb + (add & 0xFF) - (rem & 0xFF);
        }
    }

    // Vertical sliding sum
    for x in 0..w {
        for y in 0..h {
            line[y] = buf[y * w + x];
        }
        let mut sr = 0u32;
        let mut sg = 0u32;
        let mut sb = 0u32;
        for k in 0..=(radius * 2) {
            let sy = k.saturating_sub(radius).min(h - 1);
            let px = line[sy];
            sr += (px >> 16) & 0xFF;
            sg += (px >> 8) & 0xFF;
            sb += px & 0xFF;
        }
        for y in 0..h {
            buf[y * w + x] = 0xFF00_0000 | ((sr / diam) << 16) | ((sg / diam) << 8) | (sb / diam);
            let rem_idx = y.saturating_sub(radius);
            let add_idx = (y + radius + 1).min(h - 1);
            let rem = line[rem_idx];
            let add = line[add_idx];
            sr = sr + ((add >> 16) & 0xFF) - ((rem >> 16) & 0xFF);
            sg = sg + ((add >> 8) & 0xFF) - ((rem >> 8) & 0xFF);
            sb = sb + (add & 0xFF) - (rem & 0xFF);
        }
    }
}

/// 4x4 subpixel super-sampling inside one corner pixel (`ox, oy` in `0..r` measured from inner corner pivot).
#[inline]
fn corner_aa_coverage_16(dx_px: i32, dy_px: i32, radius: i32) -> u8 {
    if radius <= 0 {
        return 16;
    }
    let r_sub = radius * 4;
    let r2 = r_sub * r_sub;
    let base_x = dx_px * 4;
    let base_y = dy_px * 4;
    let mut hits = 0u8;
    for sy in 0..4i32 {
        let yy = base_y + sy;
        let y2 = yy * yy;
        for sx in 0..4i32 {
            let xx = base_x + sx;
            if xx * xx + y2 <= r2 {
                hits += 1;
            }
        }
    }
    hits
}

pub struct ArgbSurface<'a> {
    pub pixels: &'a mut [u32],
    pub width: usize,
    pub height: usize,
    pub stride: usize,
    pub min_allowed_y: usize,
    pub blitter: ArgbBlitter,
}

impl<'a> ArgbSurface<'a> {
    pub fn new(
        pixels: &'a mut [u32],
        width: usize,
        height: usize,
        stride: usize,
        min_allowed_y: usize,
        blitter: ArgbBlitter,
    ) -> Self {
        Self {
            pixels,
            width,
            height,
            stride,
            min_allowed_y,
            blitter,
        }
    }

    #[inline]
    pub fn blend_pixel(&mut self, x: i32, y: i32, argb: u32) {
        if x < 0 || y < (self.min_allowed_y as i32) || (x as usize) >= self.width || (y as usize) >= self.height {
            return;
        }
        let idx = (y as usize) * self.stride + (x as usize);
        if idx < self.pixels.len() {
            self.pixels[idx] = blend_pixel_exact(self.pixels[idx], argb);
        }
    }

    pub fn fill_rect_clipped(&mut self, rect: ArgbRect, clip: ArgbRect, argb: u32) {
        let c = rect
            .intersect(&clip)
            .intersect(&ArgbRect::new(0, self.min_allowed_y as i32, self.width as i32, self.height as i32));
        if c.is_empty() {
            return;
        }
        let x0 = c.x as usize;
        let x1 = (c.x + c.w) as usize;
        let alpha = (argb >> 24) & 0xFF;
        if alpha == 0 {
            return;
        }
        for row in (c.y as usize)..((c.y + c.h) as usize) {
            let off = row * self.stride;
            if off + x1 <= self.pixels.len() {
                if alpha == 255 {
                    (self.blitter.fill_span)(&mut self.pixels[off + x0..off + x1], argb);
                } else {
                    (self.blitter.fill_blend_span)(&mut self.pixels[off + x0..off + x1], argb);
                }
            }
        }
    }

    /// Fill anti-aliased rounded rectangle using SSE2 span blending for horizontal runs and 4x4 corner AA.
    pub fn fill_rounded_rect_aa(&mut self, rect: ArgbRect, radius: i32, clip: ArgbRect, argb: u32) {
        let full_clip = clip.intersect(&ArgbRect::new(
            0,
            self.min_allowed_y as i32,
            self.width as i32,
            self.height as i32,
        ));
        let vis = rect.intersect(&full_clip);
        if vis.is_empty() || ((argb >> 24) & 0xFF) == 0 {
            return;
        }
        let r = radius.clamp(0, (rect.w.min(rect.h)) / 2);
        if r <= 0 {
            self.fill_rect_clipped(rect, clip, argb);
            return;
        }

        let x0 = rect.x;
        let x1 = rect.x + rect.w;
        let y0 = rect.y;
        let y1 = rect.y + rect.h;

        for y in vis.y..(vis.y + vis.h) {
            let dy_corner = if y < y0 + r {
                Some(y0 + r - 1 - y)
            } else if y >= y1 - r {
                Some(y - (y1 - r))
            } else {
                None
            };

            match dy_corner {
                None => {
                    let row_start = x0.max(vis.x) as usize;
                    let row_end = x1.min(vis.x + vis.w) as usize;
                    if row_end > row_start {
                        let off = (y as usize) * self.stride;
                        if ((argb >> 24) & 0xFF) == 255 {
                            (self.blitter.fill_span)(&mut self.pixels[off + row_start..off + row_end], argb);
                        } else {
                            (self.blitter.fill_blend_span)(&mut self.pixels[off + row_start..off + row_end], argb);
                        }
                    }
                }
                Some(dy) => {
                    // Left corner AA pixels `[x0 .. x0 + r)`
                    let lx_start = x0.max(vis.x);
                    let lx_end = (x0 + r).min(vis.x + vis.w);
                    for x in lx_start..lx_end {
                        let dx = x0 + r - 1 - x;
                        let cov = corner_aa_coverage_16(dx, dy, r);
                        if cov > 0 {
                            let ca = ((cov as u32) * 255 + 8) / 16;
                            self.blend_pixel(x, y, scale_argb_alpha(argb, ca as u8));
                        }
                    }
                    // Middle flat span `[x0 + r .. x1 - r)` via SSE2 span
                    let mx_start = (x0 + r).max(vis.x) as usize;
                    let mx_end = (x1 - r).min(vis.x + vis.w) as usize;
                    if mx_end > mx_start {
                        let off = (y as usize) * self.stride;
                        if ((argb >> 24) & 0xFF) == 255 {
                            (self.blitter.fill_span)(&mut self.pixels[off + mx_start..off + mx_end], argb);
                        } else {
                            (self.blitter.fill_blend_span)(&mut self.pixels[off + mx_start..off + mx_end], argb);
                        }
                    }
                    // Right corner AA pixels `[x1 - r .. x1)`
                    let rx_start = (x1 - r).max(vis.x);
                    let rx_end = x1.min(vis.x + vis.w);
                    for x in rx_start..rx_end {
                        let dx = x - (x1 - r);
                        let cov = corner_aa_coverage_16(dx, dy, r);
                        if cov > 0 {
                            let ca = ((cov as u32) * 255 + 8) / 16;
                            self.blend_pixel(x, y, scale_argb_alpha(argb, ca as u8));
                        }
                    }
                }
            }
        }
    }

    /// Crisp 1 px anti-aliased rounded border using exact `outer_cov(r) - inner_cov(r - 1)`.
    pub fn draw_rounded_border_1px(&mut self, rect: ArgbRect, radius: i32, clip: ArgbRect, border_argb: u32) {
        let full_clip = clip.intersect(&ArgbRect::new(
            0,
            self.min_allowed_y as i32,
            self.width as i32,
            self.height as i32,
        ));
        let vis = rect.intersect(&full_clip);
        if vis.is_empty() || rect.w < 2 || rect.h < 2 {
            return;
        }
        let r = radius.clamp(1, (rect.w.min(rect.h)) / 2);
        let x0 = rect.x;
        let x1 = rect.x + rect.w;
        let y0 = rect.y;
        let y1 = rect.y + rect.h;

        // Top & bottom crisp 1 px horizontal edges (`[x0 + r .. x1 - r)`)
        for edge_y in [y0, y1 - 1] {
            if edge_y >= vis.y && edge_y < vis.y + vis.h {
                let hs = (x0 + r).max(vis.x) as usize;
                let he = (x1 - r).min(vis.x + vis.w) as usize;
                if he > hs {
                    let off = (edge_y as usize) * self.stride;
                    (self.blitter.fill_blend_span)(&mut self.pixels[off + hs..off + he], border_argb);
                }
            }
        }

        // Left & right crisp 1 px vertical edges (`[y0 + r .. y1 - r)`)
        let vs = (y0 + r).max(vis.y);
        let ve = (y1 - r).min(vis.y + vis.h);
        for y in vs..ve {
            if x0 >= vis.x && x0 < vis.x + vis.w {
                self.blend_pixel(x0, y, border_argb);
            }
            if (x1 - 1) >= vis.x && (x1 - 1) < vis.x + vis.w {
                self.blend_pixel(x1 - 1, y, border_argb);
            }
        }

        // 4 anti-aliased corner arcs
        let inner_r = (r - 1).max(0);
        for cy in 0..r {
            let dy = r - 1 - cy;
            for y in [y0 + cy, y1 - 1 - cy] {
                if y < vis.y || y >= vis.y + vis.h {
                    continue;
                }
                for cx in 0..r {
                    let dx = r - 1 - cx;
                    let outer_hits = corner_aa_coverage_16(dx, dy, r);
                    let inner_hits = if dx < inner_r && dy < inner_r {
                        corner_aa_coverage_16(dx, dy, inner_r)
                    } else {
                        0
                    };
                    let ring_hits = outer_hits.saturating_sub(inner_hits);
                    if ring_hits > 0 {
                        let ca = ((ring_hits as u32) * 255 + 8) / 16;
                        let px_col = scale_argb_alpha(border_argb, ca as u8);
                        self.blend_pixel(x0 + cx, y, px_col);
                        self.blend_pixel(x1 - 1 - cx, y, px_col);
                    }
                }
            }
        }
    }

    /// Stamp precomputed 9-slice glow sprite around `rect` without per-pixel sqrt math.
    pub fn draw_precomputed_glow(&mut self, rect: ArgbRect, clip: ArgbRect, atlas: &GlowSpriteAtlas) {
        let r = GLOW_RADIUS as i32;
        let outer = ArgbRect::new(rect.x - r, rect.y - r, rect.w + 2 * r, rect.h + 2 * r);
        let vis = outer.intersect(&clip).intersect(&ArgbRect::new(
            0,
            self.min_allowed_y as i32,
            self.width as i32,
            self.height as i32,
        ));
        if vis.is_empty() {
            return;
        }

        // Top & Bottom horizontal edge glow strips (uses SSE2 fill_blend_span)
        for d in 0..GLOW_RADIUS {
            let a = atlas.edge_alpha[d] as u32;
            if a == 0 {
                continue;
            }
            let c = (a << 24) | atlas.color_rgb;
            let ty = rect.y - 1 - (d as i32);
            let by = rect.y + rect.h + (d as i32);
            for gy in [ty, by] {
                if gy >= vis.y && gy < vis.y + vis.h {
                    let hs = rect.x.max(vis.x) as usize;
                    let he = (rect.x + rect.w).min(vis.x + vis.w) as usize;
                    if he > hs {
                        let off = (gy as usize) * self.stride;
                        (self.blitter.fill_blend_span)(&mut self.pixels[off + hs..off + he], c);
                    }
                }
            }
        }

        // Left & Right vertical edge strips + 4 rotated corner sprites
        let vs = rect.y.max(vis.y);
        let ve = (rect.y + rect.h).min(vis.y + vis.h);
        for d in 0..GLOW_RADIUS {
            let a = atlas.edge_alpha[d] as u32;
            if a == 0 {
                continue;
            }
            let c = (a << 24) | atlas.color_rgb;
            let lx = rect.x - 1 - (d as i32);
            let rx = rect.x + rect.w + (d as i32);
            for y in vs..ve {
                self.blend_pixel(lx, y, c);
                self.blend_pixel(rx, y, c);
            }
        }

        for dy in 0..GLOW_RADIUS {
            for dx in 0..GLOW_RADIUS {
                let a = atlas.corner_alpha[dy * GLOW_RADIUS + dx] as u32;
                if a == 0 {
                    continue;
                }
                let c = (a << 24) | atlas.color_rgb;
                self.blend_pixel(rect.x - 1 - (dx as i32), rect.y - 1 - (dy as i32), c);
                self.blend_pixel(rect.x + rect.w + (dx as i32), rect.y - 1 - (dy as i32), c);
                self.blend_pixel(rect.x - 1 - (dx as i32), rect.y + rect.h + (dy as i32), c);
                self.blend_pixel(rect.x + rect.w + (dx as i32), rect.y + rect.h + (dy as i32), c);
            }
        }
    }

    pub fn draw_text_8x8(&mut self, mut x: i32, y: i32, text: &str, clip: ArgbRect, fg_argb: u32) {
        for &b in text.as_bytes() {
            let g = glyph8(b);
            for (row, &bits) in g.iter().enumerate() {
                let py = y + row as i32;
                if py < clip.y || py >= clip.y + clip.h {
                    continue;
                }
                for col in 0..8i32 {
                    if (bits & (0x80 >> col)) != 0 {
                        let px = x + col;
                        if px >= clip.x && px < clip.x + clip.w {
                            self.blend_pixel(px, py, fg_argb);
                        }
                    }
                }
            }
            x += 8;
        }
    }

    /// Blit a cached blurred backdrop slice clipped to `damage` into backbuffer via SSE2 copy_span.
    pub fn blit_backdrop_slice(&mut self, panel_rect: ArgbRect, panel_cache: &[u32], damage: ArgbRect) {
        let vis = panel_rect
            .intersect(&damage)
            .intersect(&ArgbRect::new(0, self.min_allowed_y as i32, self.width as i32, self.height as i32));
        if vis.is_empty() {
            return;
        }
        let pw = panel_rect.w as usize;
        let x0_local = (vis.x - panel_rect.x) as usize;
        let span_w = vis.w as usize;
        for row in vis.y..(vis.y + vis.h) {
            let ly = (row - panel_rect.y) as usize;
            let src_off = ly * pw + x0_local;
            let dst_off = (row as usize) * self.stride + (vis.x as usize);
            if src_off + span_w <= panel_cache.len() && dst_off + span_w <= self.pixels.len() {
                (self.blitter.copy_span)(
                    &mut self.pixels[dst_off..dst_off + span_w],
                    &panel_cache[src_off..src_off + span_w],
                );
            }
        }
    }
}

/// Copy cached wallpaper spans (via SSE2 copy_span) or flat fallback fill into `clip`.
pub fn render_wallpaper_clipped(
    surface: &mut ArgbSurface<'_>,
    wallpaper_buf: &[u32],
    clip: ArgbRect,
    wallpaper_gen: u64,
    tier: QualityTier,
) {
    let vis = clip.intersect(&ArgbRect::new(
        0,
        surface.min_allowed_y as i32,
        surface.width as i32,
        surface.height as i32,
    ));
    if vis.is_empty() {
        return;
    }
    if tier == QualityTier::FlatFallback {
        surface.fill_rect_clipped(vis, vis, tokens::CANVAS_BASE);
        return;
    }
    let w = surface.width;
    let h = surface.height;
    let x0 = vis.x as usize;
    let x1 = (vis.x + vis.w) as usize;
    let span_w = x1 - x0;
    if wallpaper_buf.len() >= w * h {
        for y in (vis.y as usize)..((vis.y + vis.h) as usize) {
            let src_off = y * w + x0;
            let dst_off = y * surface.stride + x0;
            (surface.blitter.copy_span)(
                &mut surface.pixels[dst_off..dst_off + span_w],
                &wallpaper_buf[src_off..src_off + span_w],
            );
        }
    } else {
        for y in (vis.y as usize)..((vis.y + vis.h) as usize) {
            let off = y * surface.stride;
            for x in x0..x1 {
                surface.pixels[off + x] = sample_wallpaper_pixel(x, y, w, h, wallpaper_gen);
            }
        }
    }
}

/// Render the canonical 5-Primitive Glass Scene (Wallpaper+Blur Glass, AA Rounded Rect, 1px Border, Precomputed Glow, 8x8 Text & Alpha Badge)
/// clipped cleanly to `damage_rects`. Used identically on native GOP in QEMU and in Host golden-hash tests.
pub fn render_glass_scene(
    surface: &mut ArgbSurface<'_>,
    backdrop_cache: &mut GlassBackdropCache,
    wallpaper_buf: &mut [u32],
    cache_buf: &mut [u32],
    glow: &GlowSpriteAtlas,
    wallpaper_gen: u64,
    layout_gen: u64,
    tier: QualityTier,
    damage_rects: &[ArgbRect],
) -> bool {
    let sw = surface.width as i32;
    let sh = surface.height as i32;
    let min_y = surface.min_allowed_y as i32;

    // Proportional/canonical layout anchored for >= 640x480 up to 1920x1080
    let p1 = ArgbRect::new(40, (min_y + 28).min(sh - 160), (sw / 2).clamp(240, 480), (sh / 2).clamp(180, 340));
    let p2 = ArgbRect::new(p1.x + p1.w + 32, min_y + 44, (sw - p1.w - 112).clamp(140, 340), 150);
    let badge = ArgbRect::new(p1.x + 18, p1.y + p1.h - 46, 176, 28);
    let panels = [p1, p2];

    let mut rebuilt = false;
    if tier == QualityTier::GlassFull {
        if backdrop_cache.ensure_wallpaper(wallpaper_buf, surface.width, surface.height, wallpaper_gen) {
            rebuilt = true;
        }
        if backdrop_cache.ensure_cached(
            wallpaper_buf,
            cache_buf,
            surface.width,
            surface.height,
            wallpaper_gen,
            layout_gen,
            &panels,
        ) {
            rebuilt = true;
        }
    }

    for &dmg in damage_rects {
        let clip = dmg.intersect(&ArgbRect::new(0, min_y, sw, sh));
        if clip.is_empty() {
            continue;
        }

        // Primitive 1 base: Wallpaper canvas in clip (SSE2 cached span copy)
        render_wallpaper_clipped(surface, wallpaper_buf, clip, wallpaper_gen, tier);

        if tier == QualityTier::GlassFull {
            // Primitive 4: Precomputed Crimson Glow Sprite behind Glass panel 1
            surface.draw_precomputed_glow(p1, clip, glow);

            // Primitive 1 ("Glass"): blit once-blurred cached backdrop + SSE2 alpha tint
            if let Some((pr, pslice)) = backdrop_cache.get_panel_slice(0, cache_buf) {
                surface.blit_backdrop_slice(pr, pslice, clip);
            }
            surface.fill_rounded_rect_aa(p1, 12, clip, tokens::PANEL_GLASS_FILL);
            // Primitive 3: 1 px anti-aliased Crimson border
            surface.draw_rounded_border_1px(p1, 12, clip, tokens::BORDER_CRIMSON);

            // Primitive 2: Anti-aliased rounded rect (elevated translucent Glass card) + 1 px SkyCyan border
            if let Some((pr, pslice)) = backdrop_cache.get_panel_slice(1, cache_buf) {
                surface.blit_backdrop_slice(pr, pslice, clip);
            }
            surface.fill_rounded_rect_aa(p2, 16, clip, tokens::ELEVATED_CARD_FILL);
            surface.draw_rounded_border_1px(p2, 16, clip, tokens::BORDER_SKY_CYAN);
        } else {
            // Adaptive Quality Flat Fallback: zero blur, zero glow, opaque flat fills + 1px borders
            surface.fill_rounded_rect_aa(p1, 12, clip, tokens::PANEL_FLAT_FALLBACK);
            surface.draw_rounded_border_1px(p1, 12, clip, tokens::BORDER_CRIMSON);
            surface.fill_rounded_rect_aa(p2, 16, clip, 0xFF18_2234);
            surface.draw_rounded_border_1px(p2, 16, clip, tokens::BORDER_SKY_CYAN);
        }

        // Primitive 5: Translucent alpha pill + crisp 8x8 Hunt bitmap typography
        surface.fill_rounded_rect_aa(badge, 5, clip, 0xE015_803D);
        surface.draw_rounded_border_1px(badge, 5, clip, tokens::OK_GREEN_FG);
        surface.draw_text_8x8(p1.x + 18, p1.y + 18, "HUNT GLASS v2 (TOR)", clip, tokens::TEXT_PRIMARY);
        surface.draw_text_8x8(badge.x + 10, badge.y + 10, "TRUSTED PATH OK", clip, tokens::TEXT_PRIMARY);
        surface.draw_text_8x8(p2.x + 16, p2.y + 20, "CAP CARD: compositor", clip, tokens::OK_GREEN_FG);
        surface.draw_text_8x8(
            p2.x + 16,
            p2.y + 40,
            if tier == QualityTier::GlassFull {
                "MODE: GLASS+SSE2"
            } else {
                "MODE: ADAPTIVE FLAT"
            },
            clip,
            tokens::TEXT_MUTED,
        );
    }

    rebuilt
}

/// FNV-1a 64-bit hash of the rendered ARGB backbuffer (used for golden-primitive verification).
pub fn hash_argb_rect(pixels: &[u32], stride: usize, rect: ArgbRect) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for y in rect.y..(rect.y + rect.h) {
        let off = (y as usize) * stride;
        for x in rect.x..(rect.x + rect.w) {
            let px = pixels[off + (x as usize)];
            h ^= (px & 0xFF) as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
            h ^= ((px >> 8) & 0xFF) as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
            h ^= ((px >> 16) & 0xFF) as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
    }
    h
}
