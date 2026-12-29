// ============================================================================
// Hunt OS - Pure `no_std` TrueType Glyph Rasterizer & Fixed-Pool Glyph Cache
// ZERO heap allocations, ZERO `unsafe` tokens, ZERO floating-point instructions.
// Parses bundled SIL OFL 1.1 TTF fonts (UI Sans + Terminal Mono), flattens
// quadratic Bezier curves in fixed-point arithmetic, rasterizes 4x4 subpixel
// anti-aliased coverage bitmaps, and caches them by (font_role, codepoint, px).
// ============================================================================

use crate::gui::argb::{blend_pixel_exact, scale_argb_alpha, ArgbRect, ArgbSurface};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontRole {
    UiSans = 0,
    TerminalMono = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtfError {
    BadHeader,
    MissingTable,
    BadCmap,
    BadGlyph,
}

#[derive(Clone, Copy)]
struct TableSpan {
    off: usize,
    len: usize,
}

impl TableSpan {
    const EMPTY: Self = Self { off: 0, len: 0 };
}

pub struct TtfFont<'a> {
    data: &'a [u8],
    pub units_per_em: u16,
    pub ascent: i16,
    pub descent: i16,
    pub loca_format: i16,
    pub num_glyphs: u16,
    pub num_hmetrics: u16,
    cmap: TableSpan,
    hmtx: TableSpan,
    loca: TableSpan,
    glyf: TableSpan,
}

#[inline]
fn u16_be(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

#[inline]
fn i16_be(d: &[u8], off: usize) -> Option<i16> {
    let b = d.get(off..off + 2)?;
    Some(i16::from_be_bytes([b[0], b[1]]))
}

#[inline]
fn u32_be(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

impl<'a> TtfFont<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, TtfError> {
        if data.len() < 12 {
            return Err(TtfError::BadHeader);
        }
        let num_tables = u16_be(data, 4).ok_or(TtfError::BadHeader)? as usize;
        if 12 + num_tables * 16 > data.len() {
            return Err(TtfError::BadHeader);
        }

        let mut head = TableSpan::EMPTY;
        let mut hhea = TableSpan::EMPTY;
        let mut maxp = TableSpan::EMPTY;
        let mut hmtx = TableSpan::EMPTY;
        let mut cmap = TableSpan::EMPTY;
        let mut loca = TableSpan::EMPTY;
        let mut glyf = TableSpan::EMPTY;

        for i in 0..num_tables {
            let rec = 12 + i * 16;
            let tag = &data[rec..rec + 4];
            let off = u32_be(data, rec + 8).ok_or(TtfError::BadHeader)? as usize;
            let len = u32_be(data, rec + 12).ok_or(TtfError::BadHeader)? as usize;
            if off.checked_add(len).map_or(true, |e| e > data.len()) {
                return Err(TtfError::BadHeader);
            }
            let sp = TableSpan { off, len };
            match tag {
                b"head" => head = sp,
                b"hhea" => hhea = sp,
                b"maxp" => maxp = sp,
                b"hmtx" => hmtx = sp,
                b"cmap" => cmap = sp,
                b"loca" => loca = sp,
                b"glyf" => glyf = sp,
                _ => {}
            }
        }

        if head.len < 54 || hhea.len < 36 || maxp.len < 6 || cmap.len < 4 || hmtx.len < 4 || loca.len == 0 || glyf.len == 0 {
            return Err(TtfError::MissingTable);
        }

        let units_per_em = u16_be(data, head.off + 18).ok_or(TtfError::BadHeader)?;
        let loca_format = i16_be(data, head.off + 50).ok_or(TtfError::BadHeader)?;
        let ascent = i16_be(data, hhea.off + 4).ok_or(TtfError::BadHeader)?;
        let descent = i16_be(data, hhea.off + 6).ok_or(TtfError::BadHeader)?;
        let num_hmetrics = u16_be(data, hhea.off + 34).ok_or(TtfError::BadHeader)?;
        let num_glyphs = u16_be(data, maxp.off + 4).ok_or(TtfError::BadHeader)?;

        if units_per_em == 0 || num_hmetrics == 0 {
            return Err(TtfError::BadHeader);
        }

        Ok(Self {
            data,
            units_per_em,
            ascent,
            descent,
            loca_format,
            num_glyphs,
            num_hmetrics,
            cmap,
            hmtx,
            loca,
            glyf,
        })
    }

    pub fn glyph_index(&self, ch: char) -> Option<u16> {
        let code = ch as u32;
        if code > 0xFFFF {
            return None;
        }
        let c = code as u16;
        let num_sub = u16_be(self.data, self.cmap.off + 2)? as usize;
        let mut chosen_off = None;

        for i in 0..num_sub {
            let rec = self.cmap.off + 4 + i * 8;
            let plat = u16_be(self.data, rec)?;
            let enc = u16_be(self.data, rec + 2)?;
            let rel = u32_be(self.data, rec + 4)? as usize;
            let sub_off = self.cmap.off + rel;
            if u16_be(self.data, sub_off)? == 4 {
                if (plat == 3 && (enc == 1 || enc == 10)) || plat == 0 {
                    chosen_off = Some(sub_off);
                    if plat == 3 {
                        break;
                    }
                }
            }
        }

        let sub = chosen_off?;
        let seg_count_x2 = u16_be(self.data, sub + 6)? as usize;
        let seg_count = seg_count_x2 / 2;
        let end_codes = sub + 14;
        let start_codes = end_codes + seg_count_x2 + 2;
        let id_deltas = start_codes + seg_count_x2;
        let id_range_offs = id_deltas + seg_count_x2;

        for seg in 0..seg_count {
            let end_c = u16_be(self.data, end_codes + seg * 2)?;
            if c > end_c {
                continue;
            }
            let start_c = u16_be(self.data, start_codes + seg * 2)?;
            if c < start_c {
                return None;
            }
            let delta = i16_be(self.data, id_deltas + seg * 2)?;
            let range_off_pos = id_range_offs + seg * 2;
            let range_off = u16_be(self.data, range_off_pos)? as usize;
            let gid = if range_off == 0 {
                (c as i32 + delta as i32) as u16
            } else {
                let g_off = range_off_pos + range_off + ((c - start_c) as usize) * 2;
                let val = u16_be(self.data, g_off)?;
                if val == 0 {
                    0
                } else {
                    (val as i32 + delta as i32) as u16
                }
            };
            return if gid < self.num_glyphs { Some(gid) } else { None };
        }
        None
    }

    pub fn advance_width_units(&self, gid: u16) -> u16 {
        let idx = (gid as usize).min((self.num_hmetrics as usize).saturating_sub(1));
        u16_be(self.data, self.hmtx.off + idx * 4).unwrap_or(self.units_per_em / 2)
    }

    fn glyf_slice(&self, gid: u16) -> Option<&'a [u8]> {
        if gid >= self.num_glyphs {
            return None;
        }
        let g = gid as usize;
        let (s0, s1) = if self.loca_format == 0 {
            let a = (u16_be(self.data, self.loca.off + g * 2)? as usize) * 2;
            let b = (u16_be(self.data, self.loca.off + (g + 1) * 2)? as usize) * 2;
            (a, b)
        } else {
            let a = u32_be(self.data, self.loca.off + g * 4)? as usize;
            let b = u32_be(self.data, self.loca.off + (g + 1) * 4)? as usize;
            (a, b)
        };
        if s1 <= s0 {
            return Some(&[]);
        }
        self.data.get(self.glyf.off + s0..self.glyf.off + s1)
    }
}

#[derive(Clone, Copy)]
struct SubEdge {
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
}

const MAX_POINTS: usize = 256;
const MAX_EDGES: usize = 640;
const BEZIER_STEPS: i32 = 6;

fn push_quadratic_edges(
    edges: &mut [SubEdge; MAX_EDGES],
    edge_cnt: &mut usize,
    p0: (i32, i32),
    p1: (i32, i32),
    p2: (i32, i32),
) {
    let mut prev = p0;
    for s in 1..=BEZIER_STEPS {
        let t = s;
        let inv = BEZIER_STEPS - s;
        let denom = BEZIER_STEPS * BEZIER_STEPS;
        let nx = (inv * inv * p0.0 + 2 * inv * t * p1.0 + t * t * p2.0) / denom;
        let ny = (inv * inv * p0.1 + 2 * inv * t * p1.1 + t * t * p2.1) / denom;
        if prev.1 != ny && *edge_cnt < MAX_EDGES {
            edges[*edge_cnt] = SubEdge {
                x0: prev.0,
                y0: prev.1,
                x1: nx,
                y1: ny,
            };
            *edge_cnt += 1;
        }
        prev = (nx, ny);
    }
}

#[derive(Clone, Copy)]
pub struct RasterizedGlyph {
    pub w: u8,
    pub h: u8,
    pub bearing_x: i8,
    pub bearing_y: i8,
    pub advance_x: u8,
    pub alpha_off: u32,
    pub is_placeholder: bool,
}

impl RasterizedGlyph {
    const EMPTY: Self = Self {
        w: 0,
        h: 0,
        bearing_x: 0,
        bearing_y: 0,
        advance_x: 0,
        alpha_off: 0,
        is_placeholder: false,
    };
}

#[derive(Clone, Copy)]
struct CacheKey {
    role: FontRole,
    codepoint: u32,
    px_size: u16,
}

#[derive(Clone, Copy)]
struct CacheSlot {
    valid: bool,
    key: CacheKey,
    glyph: RasterizedGlyph,
}

impl CacheSlot {
    const EMPTY: Self = Self {
        valid: false,
        key: CacheKey {
            role: FontRole::UiSans,
            codepoint: 0,
            px_size: 0,
        },
        glyph: RasterizedGlyph::EMPTY,
    };
}

pub const GLYPH_CACHE_SLOTS: usize = 256;

/// Fixed-memory TrueType glyph cache (0 heap, 0 unsafe). Stores rasterized 8-bit coverage
/// bitmaps inside caller-provided `alpha_pool: &mut [u8]`.
pub struct GlyphCache {
    slots: [CacheSlot; GLYPH_CACHE_SLOTS],
    next_slot: usize,
    pool_cursor: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub missing_glyph_fallbacks: u64,
}

impl GlyphCache {
    pub const fn new() -> Self {
        Self {
            slots: [CacheSlot::EMPTY; GLYPH_CACHE_SLOTS],
            next_slot: 0,
            pool_cursor: 0,
            cache_hits: 0,
            cache_misses: 0,
            missing_glyph_fallbacks: 0,
        }
    }

    pub fn clear(&mut self) {
        for s in self.slots.iter_mut() {
            *s = CacheSlot::EMPTY;
        }
        self.next_slot = 0;
        self.pool_cursor = 0;
    }

    fn find(&mut self, key: CacheKey) -> Option<RasterizedGlyph> {
        for s in self.slots.iter() {
            if s.valid && s.key.role == key.role && s.key.codepoint == key.codepoint && s.key.px_size == key.px_size {
                self.cache_hits = self.cache_hits.saturating_add(1);
                return Some(s.glyph);
            }
        }
        None
    }

    pub fn get_or_rasterize(
        &mut self,
        font: &TtfFont<'_>,
        role: FontRole,
        ch: char,
        px_size: u16,
        alpha_pool: &mut [u8],
    ) -> RasterizedGlyph {
        let px_size = px_size.clamp(8, 64);
        let key = CacheKey {
            role,
            codepoint: ch as u32,
            px_size,
        };
        if let Some(hit) = self.find(key) {
            return hit;
        }
        self.cache_misses = self.cache_misses.saturating_add(1);

        let glyph = match font.glyph_index(ch) {
            Some(gid) => self.rasterize_glyph_inner(font, gid, px_size, alpha_pool),
            None => {
                self.missing_glyph_fallbacks = self.missing_glyph_fallbacks.saturating_add(1);
                self.rasterize_placeholder(px_size, alpha_pool)
            }
        };

        let slot = self.next_slot % GLYPH_CACHE_SLOTS;
        self.slots[slot] = CacheSlot {
            valid: true,
            key,
            glyph,
        };
        self.next_slot = self.next_slot.wrapping_add(1);
        glyph
    }

    fn alloc_bitmap(&mut self, bytes: usize, alpha_pool: &mut [u8]) -> Option<usize> {
        if bytes == 0 {
            return Some(0);
        }
        if bytes > alpha_pool.len() {
            return None;
        }
        if self.pool_cursor + bytes > alpha_pool.len() {
            // Reset ring pool cleanly without crashing
            self.clear();
        }
        let off = self.pool_cursor;
        self.pool_cursor += bytes;
        for b in &mut alpha_pool[off..off + bytes] {
            *b = 0;
        }
        Some(off)
    }

    fn rasterize_placeholder(&mut self, px_size: u16, alpha_pool: &mut [u8]) -> RasterizedGlyph {
        let w = ((px_size as usize * 3) / 5).clamp(5, 36);
        let h = ((px_size as usize * 3) / 4).clamp(7, 48);
        let off = self.alloc_bitmap(w * h, alpha_pool).unwrap_or(0);
        if off + w * h <= alpha_pool.len() {
            for y in 0..h {
                for x in 0..w {
                    let border = x == 0 || y == 0 || x + 1 == w || y + 1 == h;
                    let diag = x == y || x + y + 1 == w;
                    alpha_pool[off + y * w + x] = if border { 240 } else if diag { 180 } else { 0 };
                }
            }
        }
        RasterizedGlyph {
            w: w as u8,
            h: h as u8,
            bearing_x: 1,
            bearing_y: h as i8,
            advance_x: (w + 2).min(255) as u8,
            alpha_off: off as u32,
            is_placeholder: true,
        }
    }

    fn rasterize_glyph_inner(
        &mut self,
        font: &TtfFont<'_>,
        gid: u16,
        px_size: u16,
        alpha_pool: &mut [u8],
    ) -> RasterizedGlyph {
        let upm = font.units_per_em as i32;
        let adv = (((font.advance_width_units(gid) as i32) * (px_size as i32) + upm / 2) / upm).clamp(1, 255) as u8;

        let Some(g) = font.glyf_slice(gid) else {
            self.missing_glyph_fallbacks = self.missing_glyph_fallbacks.saturating_add(1);
            return self.rasterize_placeholder(px_size, alpha_pool);
        };
        if g.is_empty() {
            // Space or empty glyph
            return RasterizedGlyph {
                w: 0,
                h: 0,
                bearing_x: 0,
                bearing_y: 0,
                advance_x: adv,
                alpha_off: 0,
                is_placeholder: false,
            };
        }
        if g.len() < 10 {
            return self.rasterize_placeholder(px_size, alpha_pool);
        }

        let n_contours = i16_be(g, 0).unwrap_or(0);
        if n_contours <= 0 {
            // Composite or invalid: render clean fallback box if non-simple
            return self.rasterize_placeholder(px_size, alpha_pool);
        }
        let n_contours = n_contours as usize;
        let x_min_u = i16_be(g, 2).unwrap_or(0) as i32;
        let y_min_u = i16_be(g, 4).unwrap_or(0) as i32;
        let x_max_u = i16_be(g, 6).unwrap_or(0) as i32;
        let y_max_u = i16_be(g, 8).unwrap_or(0) as i32;

        // Decode contour endpoints & points
        let mut end_pts = [0u16; 32];
        if n_contours > end_pts.len() || 10 + n_contours * 2 + 2 > g.len() {
            return self.rasterize_placeholder(px_size, alpha_pool);
        }
        for c in 0..n_contours {
            end_pts[c] = u16_be(g, 10 + c * 2).unwrap_or(0);
        }
        let total_pts = (end_pts[n_contours - 1] as usize) + 1;
        if total_pts > MAX_POINTS {
            return self.rasterize_placeholder(px_size, alpha_pool);
        }

        let ins_len = u16_be(g, 10 + n_contours * 2).unwrap_or(0) as usize;
        let mut p_cursor = 10 + n_contours * 2 + 2 + ins_len;
        if p_cursor > g.len() {
            return self.rasterize_placeholder(px_size, alpha_pool);
        }

        let mut flags = [0u8; MAX_POINTS];
        let mut idx = 0usize;
        while idx < total_pts && p_cursor < g.len() {
            let f = g[p_cursor];
            p_cursor += 1;
            flags[idx] = f;
            idx += 1;
            if (f & 0x08) != 0 && p_cursor < g.len() {
                let rep = g[p_cursor] as usize;
                p_cursor += 1;
                for _ in 0..rep {
                    if idx < total_pts {
                        flags[idx] = f;
                        idx += 1;
                    }
                }
            }
        }

        let mut xs = [0i32; MAX_POINTS];
        let mut cur_x = 0i32;
        for i in 0..total_pts {
            let f = flags[i];
            let dx = if (f & 0x02) != 0 {
                if p_cursor >= g.len() { return self.rasterize_placeholder(px_size, alpha_pool); }
                let v = g[p_cursor] as i32;
                p_cursor += 1;
                if (f & 0x10) != 0 { v } else { -v }
            } else if (f & 0x10) != 0 {
                0
            } else {
                let v = i16_be(g, p_cursor).unwrap_or(0) as i32;
                p_cursor += 2;
                v
            };
            cur_x += dx;
            xs[i] = cur_x;
        }

        let mut ys = [0i32; MAX_POINTS];
        let mut cur_y = 0i32;
        for i in 0..total_pts {
            let f = flags[i];
            let dy = if (f & 0x04) != 0 {
                if p_cursor >= g.len() { return self.rasterize_placeholder(px_size, alpha_pool); }
                let v = g[p_cursor] as i32;
                p_cursor += 1;
                if (f & 0x20) != 0 { v } else { -v }
            } else if (f & 0x20) != 0 {
                0
            } else {
                let v = i16_be(g, p_cursor).unwrap_or(0) as i32;
                p_cursor += 2;
                v
            };
            cur_y += dy;
            ys[i] = cur_y;
        }

        // Convert font bounding box into pixel coordinates (4x subpixel scale)
        let sub_scale = (px_size as i32) * 4;
        let bx0 = ((x_min_u * (px_size as i32)) / upm) - 1;
        let bx1 = ((x_max_u * (px_size as i32) + upm - 1) / upm) + 1;
        let by0 = ((y_min_u * (px_size as i32)) / upm) - 1;
        let by1 = ((y_max_u * (px_size as i32) + upm - 1) / upm) + 1;
        let gw = (bx1 - bx0 + 1).clamp(1, 64) as usize;
        let gh = (by1 - by0 + 1).clamp(1, 64) as usize;

        let map_pt = |ux: i32, uy: i32| -> (i32, i32) {
            let px4 = (ux * sub_scale) / upm - bx0 * 4;
            let py4 = by1 * 4 - (uy * sub_scale) / upm;
            (px4, py4)
        };

        // Flatten outlines into subpixel edges
        let mut edges = [SubEdge { x0: 0, y0: 0, x1: 0, y1: 0 }; MAX_EDGES];
        let mut edge_cnt = 0usize;
        let mut c_start = 0usize;
        for c in 0..n_contours {
            let c_end = end_pts[c] as usize;
            let c_len = (c_end + 1).saturating_sub(c_start);
            if c_len < 2 {
                c_start = c_end + 1;
                continue;
            }

            // Build expanded point list handling implicit midpoints
            let mut on_pts = [(0i32, 0i32, true); 128];
            let mut op_cnt = 0usize;
            for k in 0..c_len {
                let i = c_start + k;
                let j = c_start + ((k + 1) % c_len);
                let on_i = (flags[i] & 0x01) != 0;
                let on_j = (flags[j] & 0x01) != 0;
                let pi = map_pt(xs[i], ys[i]);
                if op_cnt < on_pts.len() {
                    on_pts[op_cnt] = (pi.0, pi.1, on_i);
                    op_cnt += 1;
                }
                if !on_i && !on_j && op_cnt < on_pts.len() {
                    let pj = map_pt(xs[j], ys[j]);
                    on_pts[op_cnt] = ((pi.0 + pj.0) / 2, (pi.1 + pj.1) / 2, true);
                    op_cnt += 1;
                }
            }

            // Find first on-curve anchor
            let mut first_on = 0usize;
            while first_on < op_cnt && !on_pts[first_on].2 {
                first_on += 1;
            }
            if first_on == op_cnt || op_cnt < 2 {
                c_start = c_end + 1;
                continue;
            }

            let mut k = 0usize;
            while k < op_cnt {
                let idx0 = (first_on + k) % op_cnt;
                let idx1 = (first_on + k + 1) % op_cnt;
                let p0 = (on_pts[idx0].0, on_pts[idx0].1);
                if on_pts[idx1].2 {
                    let p1 = (on_pts[idx1].0, on_pts[idx1].1);
                    if p0.1 != p1.1 && edge_cnt < MAX_EDGES {
                        edges[edge_cnt] = SubEdge { x0: p0.0, y0: p0.1, x1: p1.0, y1: p1.1 };
                        edge_cnt += 1;
                    }
                    k += 1;
                } else {
                    let idx2 = (first_on + k + 2) % op_cnt;
                    let p1 = (on_pts[idx1].0, on_pts[idx1].1);
                    let p2 = (on_pts[idx2].0, on_pts[idx2].1);
                    push_quadratic_edges(&mut edges, &mut edge_cnt, p0, p1, p2);
                    k += 2;
                }
            }
            c_start = c_end + 1;
        }

        let Some(alpha_off) = self.alloc_bitmap(gw * gh, alpha_pool) else {
            return self.rasterize_placeholder(px_size, alpha_pool);
        };

        // 4x4 subpixel even-odd scanline coverage
        let mut cross_x = [0i32; 64];
        for py in 0..gh {
            let mut row_cov = [0u8; 64];
            for sy in 0..4i32 {
                let y_scan = (py as i32) * 4 + sy;
                let mut cx_cnt = 0usize;
                for ei in 0..edge_cnt {
                    let e = edges[ei];
                    let (ya, yb, xa, xb) = if e.y0 < e.y1 {
                        (e.y0, e.y1, e.x0, e.x1)
                    } else {
                        (e.y1, e.y0, e.x1, e.x0)
                    };
                    if y_scan >= ya && y_scan < yb && yb > ya && cx_cnt < cross_x.len() {
                        let x_int = xa + ((y_scan - ya) * (xb - xa)) / (yb - ya);
                        cross_x[cx_cnt] = x_int;
                        cx_cnt += 1;
                    }
                }
                // Insertion sort crossings
                for i in 1..cx_cnt {
                    let v = cross_x[i];
                    let mut j = i;
                    while j > 0 && cross_x[j - 1] > v {
                        cross_x[j] = cross_x[j - 1];
                        j -= 1;
                    }
                    cross_x[j] = v;
                }
                let mut pair = 0usize;
                while pair + 1 < cx_cnt {
                    let sx0 = cross_x[pair].clamp(0, (gw as i32) * 4);
                    let sx1 = cross_x[pair + 1].clamp(0, (gw as i32) * 4);
                    for sx in sx0..sx1 {
                        let px = (sx / 4) as usize;
                        if px < gw {
                            row_cov[px] = row_cov[px].saturating_add(1);
                        }
                    }
                    pair += 2;
                }
            }
            for px in 0..gw {
                let cov = ((row_cov[px] as u16) * 255 + 8) / 16;
                alpha_pool[alpha_off + py * gw + px] = cov.min(255) as u8;
            }
        }

        RasterizedGlyph {
            w: gw as u8,
            h: gh as u8,
            bearing_x: bx0.clamp(-127, 127) as i8,
            bearing_y: by1.clamp(-127, 127) as i8,
            advance_x: adv,
            alpha_off: alpha_off as u32,
            is_placeholder: false,
        }
    }
}

/// Draw UTF-8 string using bundled TrueType fonts + glyph cache onto 32-bit ARGB surface.
pub fn draw_ttf_text(
    surface: &mut ArgbSurface<'_>,
    font: &TtfFont<'_>,
    role: FontRole,
    cache: &mut GlyphCache,
    alpha_pool: &mut [u8],
    x: i32,
    baseline_y: i32,
    px_size: u16,
    text: &str,
    clip: ArgbRect,
    fg_argb: u32,
) -> i32 {
    let mut pen_x = x;
    for ch in text.chars() {
        let g = cache.get_or_rasterize(font, role, ch, px_size, alpha_pool);
        let gx0 = pen_x + (g.bearing_x as i32);
        let gy0 = baseline_y - (g.bearing_y as i32);
        let gw = g.w as usize;
        let gh = g.h as usize;
        let off = g.alpha_off as usize;
        if gw > 0 && gh > 0 && off + gw * gh <= alpha_pool.len() {
            for py in 0..gh {
                let dy = gy0 + py as i32;
                if dy < clip.y || dy >= clip.y + clip.h || dy < (surface.min_allowed_y as i32) {
                    continue;
                }
                for px in 0..gw {
                    let dx = gx0 + px as i32;
                    if dx < clip.x || dx >= clip.x + clip.w || dx < 0 || (dx as usize) >= surface.width {
                        continue;
                    }
                    let cov = alpha_pool[off + py * gw + px];
                    if cov > 0 {
                        let c = scale_argb_alpha(fg_argb, cov);
                        let p_idx = (dy as usize) * surface.stride + (dx as usize);
                        if p_idx < surface.pixels.len() {
                            surface.pixels[p_idx] = blend_pixel_exact(surface.pixels[p_idx], c);
                        }
                    }
                }
            }
        }
        pen_x += g.advance_x as i32;
    }
    pen_x - x
}
