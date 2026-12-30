//! Hunt OS - `hunt-ui` Minimal Glass Widget Toolkit
//! Pure `#![no_std]`, zero `unsafe`, zero heap allocation.
//! Provides: Button, Label, TextInput, ListView, Tabs, ScrollView, Menu, Dialog.

#![no_std]

#[path = "../../../kernel/src/gui/font.rs"]
pub mod font;

pub const THEME_BG: u32 = 0xFF0B_0B0D;
pub const THEME_SURFACE: u32 = 0xFF16_161A;
pub const THEME_SURFACE_HI: u32 = 0xFF28_0909;
pub const THEME_BORDER: u32 = 0xFF55_1A20;
pub const THEME_ACCENT: u32 = 0xFFE1_1D24;
pub const THEME_ACCENT_BORDER: u32 = 0xFFC5_191B;
pub const THEME_OK: u32 = 0xFF22_C55E;
pub const THEME_TEXT: u32 = 0xFFF4_F4F5;
pub const THEME_MUTED: u32 = 0xFFA1_A1AA;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    pub const fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

pub enum CanvasBackend<'a> {
    Argb32 { buf: &'a mut [u32] },
    Shm4bpp { buf: &'a mut [u8], stride: usize },
}

pub struct UiCanvas<'a> {
    pub width: usize,
    pub height: usize,
    pub backend: CanvasBackend<'a>,
}

const fn argb_to_4bpp(argb: u32) -> u8 {
    match argb {
        THEME_BG => 0,
        THEME_SURFACE => 1,
        THEME_SURFACE_HI => 2,
        THEME_BORDER => 3,
        THEME_MUTED => 4,
        THEME_TEXT => 6,
        THEME_ACCENT_BORDER => 7,
        THEME_ACCENT => 8,
        THEME_OK => 10,
        _ => {
            let r = (argb >> 16) & 0xFF;
            let g = (argb >> 8) & 0xFF;
            let b = argb & 0xFF;
            if r > 180 && g < 90 && b < 90 {
                8
            } else if g > 170 && r < 100 {
                10
            } else if r + g + b > 520 {
                6
            } else if r + g + b > 260 {
                4
            } else {
                1
            }
        }
    }
}

impl<'a> UiCanvas<'a> {
    pub fn new_argb32(buf: &'a mut [u32], width: usize, height: usize) -> Self {
        Self {
            width,
            height,
            backend: CanvasBackend::Argb32 { buf },
        }
    }

    pub fn new_shm4bpp(buf: &'a mut [u8], width: usize, height: usize, stride: usize) -> Self {
        Self {
            width,
            height,
            backend: CanvasBackend::Shm4bpp { buf, stride },
        }
    }

    #[inline]
    pub fn put_pixel(&mut self, x: i32, y: i32, argb: u32) {
        if x < 0 || y < 0 || (x as usize) >= self.width || (y as usize) >= self.height {
            return;
        }
        let ux = x as usize;
        let uy = y as usize;
        match &mut self.backend {
            CanvasBackend::Argb32 { buf } => {
                let idx = uy * self.width + ux;
                if idx < buf.len() {
                    buf[idx] = argb;
                }
            }
            CanvasBackend::Shm4bpp { buf, stride } => {
                let off = uy * *stride + (ux >> 1);
                if off < buf.len() {
                    let c = argb_to_4bpp(argb) & 0x0F;
                    let cur = buf[off];
                    buf[off] = if (ux & 1) == 0 {
                        (cur & 0xF0) | c
                    } else {
                        (cur & 0x0F) | (c << 4)
                    };
                }
            }
        }
    }

    pub fn fill_rect(&mut self, r: Rect, argb: u32) {
        let x0 = r.x.max(0);
        let y0 = r.y.max(0);
        let x1 = (r.x + r.w).min(self.width as i32);
        let y1 = (r.y + r.h).min(self.height as i32);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        for py in y0..y1 {
            for px in x0..x1 {
                self.put_pixel(px, py, argb);
            }
        }
    }

    pub fn draw_border(&mut self, r: Rect, argb: u32) {
        if r.w <= 0 || r.h <= 0 {
            return;
        }
        self.fill_rect(Rect::new(r.x, r.y, r.w, 1), argb);
        self.fill_rect(Rect::new(r.x, r.y + r.h - 1, r.w, 1), argb);
        self.fill_rect(Rect::new(r.x, r.y, 1, r.h), argb);
        self.fill_rect(Rect::new(r.x + r.w - 1, r.y, 1, r.h), argb);
    }

    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, fg: u32, max_w: i32) {
        let max_chars = if max_w <= 0 { usize::MAX } else { (max_w / 8) as usize };
        for (i, ch) in text.chars().take(max_chars).enumerate() {
            let code = ch as u32;
            let idx = if (0x20..=0x7E).contains(&code) {
                (code - 0x20) as usize
            } else {
                0x3F - 0x20
            };
            let glyph = &font::HUNT_FONT_8X8[idx];
            let gx = x + (i as i32) * 8;
            for (row, &bits) in glyph.iter().enumerate() {
                for col in 0..8usize {
                    if ((bits >> (7 - col)) & 1) != 0 {
                        self.put_pixel(gx + (col as i32), y + (row as i32), fg);
                    }
                }
            }
        }
    }

    pub fn fnv1a_hash(&self) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        match &self.backend {
            CanvasBackend::Argb32 { buf } => {
                for &px in buf.iter().take(self.width * self.height) {
                    for b in px.to_le_bytes() {
                        h ^= b as u64;
                        h = h.wrapping_mul(0x0000_0100_0000_01B3);
                    }
                }
            }
            CanvasBackend::Shm4bpp { buf, .. } => {
                for &b in buf.iter() {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x0000_0100_0000_01B3);
                }
            }
        }
        h
    }
}

/// 1. Label widget
#[derive(Debug, Clone, Copy)]
pub struct Label<'a> {
    pub rect: Rect,
    pub text: &'a str,
    pub color: u32,
}

impl<'a> Label<'a> {
    pub const fn new(rect: Rect, text: &'a str, color: u32) -> Self {
        Self { rect, text, color }
    }

    pub fn render(&self, canvas: &mut UiCanvas<'_>) {
        let ty = self.rect.y + ((self.rect.h - 8) / 2).max(0);
        canvas.draw_text(self.rect.x, ty, self.text, self.color, self.rect.w);
    }
}

/// 2. Button widget
#[derive(Debug, Clone, Copy)]
pub struct Button<'a> {
    pub rect: Rect,
    pub label: &'a str,
    pub primary: bool,
    pub pressed: bool,
    pub click_count: u32,
}

impl<'a> Button<'a> {
    pub const fn new(rect: Rect, label: &'a str, primary: bool) -> Self {
        Self {
            rect,
            label,
            primary,
            pressed: false,
            click_count: 0,
        }
    }

    pub fn handle_click(&mut self, px: i32, py: i32) -> bool {
        if self.rect.contains(px, py) {
            self.pressed = true;
            self.click_count = self.click_count.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn render(&self, canvas: &mut UiCanvas<'_>) {
        let bg = if self.pressed {
            THEME_ACCENT_BORDER
        } else if self.primary {
            THEME_SURFACE_HI
        } else {
            THEME_SURFACE
        };
        let border = if self.primary { THEME_ACCENT } else { THEME_BORDER };
        canvas.fill_rect(self.rect, bg);
        canvas.draw_border(self.rect, border);
        let text_w = ((self.label.len() as i32) * 8).min(self.rect.w);
        let tx = self.rect.x + ((self.rect.w - text_w) / 2).max(4);
        let ty = self.rect.y + ((self.rect.h - 8) / 2).max(2);
        canvas.draw_text(tx, ty, self.label, THEME_TEXT, self.rect.w - 8);
    }
}

/// 3. TextInput widget
#[derive(Debug, Clone, Copy)]
pub struct TextInput<'a> {
    pub rect: Rect,
    pub placeholder: &'a str,
    pub buf: [u8; 48],
    pub len: usize,
    pub focused: bool,
}

impl<'a> TextInput<'a> {
    pub const fn new(rect: Rect, placeholder: &'a str) -> Self {
        Self {
            rect,
            placeholder,
            buf: [0; 48],
            len: 0,
            focused: false,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn handle_click(&mut self, px: i32, py: i32) -> bool {
        self.focused = self.rect.contains(px, py);
        self.focused
    }

    pub fn handle_key(&mut self, ch: char) -> bool {
        if !self.focused {
            return false;
        }
        if ch == '\x08' {
            if self.len > 0 {
                self.len -= 1;
                return true;
            }
            return false;
        }
        let b = ch as u8;
        if (0x20..=0x7E).contains(&b) && self.len < self.buf.len() {
            self.buf[self.len] = b;
            self.len += 1;
            return true;
        }
        false
    }

    pub fn render(&self, canvas: &mut UiCanvas<'_>) {
        canvas.fill_rect(self.rect, THEME_SURFACE);
        canvas.draw_border(
            self.rect,
            if self.focused { THEME_ACCENT } else { THEME_BORDER },
        );
        let ty = self.rect.y + ((self.rect.h - 8) / 2).max(2);
        let (s, col) = if self.len > 0 {
            (self.as_str(), THEME_TEXT)
        } else {
            (self.placeholder, THEME_MUTED)
        };
        canvas.draw_text(self.rect.x + 6, ty, s, col, self.rect.w - 14);
        if self.focused {
            let cx = self.rect.x + 6 + (self.len as i32) * 8;
            if cx + 6 < self.rect.x + self.rect.w {
                canvas.fill_rect(Rect::new(cx, ty, 6, 8), THEME_ACCENT);
            }
        }
    }
}

/// 4. ListView widget
#[derive(Debug, Clone, Copy)]
pub struct ListView<'a, const N: usize> {
    pub rect: Rect,
    pub items: [&'a str; N],
    pub count: usize,
    pub selected: usize,
    pub scroll_row: usize,
    pub row_h: i32,
}

impl<'a, const N: usize> ListView<'a, N> {
    pub const fn new(rect: Rect, items: [&'a str; N], count: usize) -> Self {
        Self {
            rect,
            items,
            count,
            selected: 0,
            scroll_row: 0,
            row_h: 16,
        }
    }

    pub fn visible_rows(&self) -> usize {
        (self.rect.h / self.row_h.max(8)).max(1) as usize
    }

    pub fn handle_scroll(&mut self, delta_rows: i32) {
        let vis = self.visible_rows();
        let max_top = self.count.saturating_sub(vis);
        let next = (self.scroll_row as i32 + delta_rows).clamp(0, max_top as i32);
        self.scroll_row = next as usize;
    }

    pub fn handle_click(&mut self, px: i32, py: i32) -> Option<usize> {
        if !self.rect.contains(px, py) {
            return None;
        }
        let rel_row = ((py - self.rect.y) / self.row_h.max(8)) as usize;
        let idx = self.scroll_row + rel_row;
        if idx < self.count {
            self.selected = idx;
            Some(idx)
        } else {
            None
        }
    }

    pub fn render(&self, canvas: &mut UiCanvas<'_>) {
        canvas.fill_rect(self.rect, THEME_SURFACE);
        canvas.draw_border(self.rect, THEME_BORDER);
        let vis = self.visible_rows();
        for row in 0..vis {
            let idx = self.scroll_row + row;
            if idx >= self.count {
                break;
            }
            let rr = Rect::new(
                self.rect.x + 2,
                self.rect.y + (row as i32) * self.row_h + 1,
                self.rect.w - 4,
                self.row_h - 2,
            );
            if idx == self.selected {
                canvas.fill_rect(rr, THEME_SURFACE_HI);
                canvas.draw_border(rr, THEME_ACCENT_BORDER);
            }
            let ty = rr.y + ((rr.h - 8) / 2).max(1);
            canvas.draw_text(rr.x + 4, ty, self.items[idx], THEME_TEXT, rr.w - 8);
        }
    }
}

/// 5. Tabs widget
#[derive(Debug, Clone, Copy)]
pub struct Tabs<'a, const N: usize> {
    pub rect: Rect,
    pub labels: [&'a str; N],
    pub count: usize,
    pub active: usize,
}

impl<'a, const N: usize> Tabs<'a, N> {
    pub const fn new(rect: Rect, labels: [&'a str; N], count: usize) -> Self {
        Self {
            rect,
            labels,
            count,
            active: 0,
        }
    }

    pub fn handle_click(&mut self, px: i32, py: i32) -> Option<usize> {
        if !self.rect.contains(px, py) || self.count == 0 {
            return None;
        }
        let tab_w = (self.rect.w / (self.count as i32)).max(1);
        let idx = (((px - self.rect.x) / tab_w) as usize).min(self.count - 1);
        self.active = idx;
        Some(idx)
    }

    pub fn render(&self, canvas: &mut UiCanvas<'_>) {
        canvas.fill_rect(self.rect, THEME_BG);
        canvas.draw_border(self.rect, THEME_BORDER);
        if self.count == 0 {
            return;
        }
        let tab_w = (self.rect.w / (self.count as i32)).max(1);
        for i in 0..self.count {
            let tr = Rect::new(self.rect.x + (i as i32) * tab_w, self.rect.y, tab_w, self.rect.h);
            if i == self.active {
                canvas.fill_rect(tr, THEME_SURFACE_HI);
                canvas.fill_rect(Rect::new(tr.x + 1, tr.y + tr.h - 2, tr.w - 2, 2), THEME_ACCENT);
            }
            let ty = tr.y + ((tr.h - 8) / 2).max(1);
            let fg = if i == self.active { THEME_TEXT } else { THEME_MUTED };
            canvas.draw_text(tr.x + 6, ty, self.labels[i], fg, tr.w - 8);
        }
    }
}

/// 6. ScrollView + interactive scrollbar track
#[derive(Debug, Clone, Copy)]
pub struct ScrollView {
    pub rect: Rect,
    pub content_h: i32,
    pub scroll_y: i32,
    pub step: i32,
}

impl ScrollView {
    pub const fn new(rect: Rect, content_h: i32) -> Self {
        Self {
            rect,
            content_h,
            scroll_y: 0,
            step: 16,
        }
    }

    pub fn max_scroll(&self) -> i32 {
        (self.content_h - self.rect.h).max(0)
    }

    pub fn scroll_by(&mut self, delta: i32) {
        self.scroll_y = (self.scroll_y + delta).clamp(0, self.max_scroll());
    }

    pub fn handle_click(&mut self, px: i32, py: i32) -> bool {
        let track = Rect::new(self.rect.x + self.rect.w - 10, self.rect.y, 10, self.rect.h);
        if !track.contains(px, py) {
            return false;
        }
        let mid = track.y + track.h / 2;
        if py < mid {
            self.scroll_by(-self.step);
        } else {
            self.scroll_by(self.step);
        }
        true
    }

    pub fn render_scrollbar(&self, canvas: &mut UiCanvas<'_>) {
        let track = Rect::new(self.rect.x + self.rect.w - 8, self.rect.y + 1, 6, self.rect.h - 2);
        canvas.fill_rect(track, THEME_BG);
        let max_s = self.max_scroll();
        let thumb_h = if self.content_h <= self.rect.h || self.content_h <= 0 {
            track.h
        } else {
            ((track.h * self.rect.h) / self.content_h).clamp(10, track.h)
        };
        let thumb_y = if max_s == 0 {
            track.y
        } else {
            track.y + ((self.scroll_y * (track.h - thumb_h)) / max_s)
        };
        canvas.fill_rect(Rect::new(track.x + 1, thumb_y, track.w - 2, thumb_h), THEME_ACCENT);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuAction {
    None,
    Toggled(bool),
    Selected(usize),
    Dismissed,
}

/// 7. Menu dropdown widget
#[derive(Debug, Clone, Copy)]
pub struct Menu<'a, const N: usize> {
    pub bar_rect: Rect,
    pub drop_rect: Rect,
    pub title: &'a str,
    pub items: [&'a str; N],
    pub count: usize,
    pub open: bool,
    pub selected: Option<usize>,
}

impl<'a, const N: usize> Menu<'a, N> {
    pub const fn new(bar_rect: Rect, drop_w: i32, title: &'a str, items: [&'a str; N], count: usize) -> Self {
        let drop_h = (count as i32) * 16 + 4;
        Self {
            bar_rect,
            drop_rect: Rect::new(bar_rect.x, bar_rect.y + bar_rect.h, drop_w, drop_h),
            title,
            items,
            count,
            open: false,
            selected: None,
        }
    }

    pub fn handle_click(&mut self, px: i32, py: i32) -> MenuAction {
        if self.bar_rect.contains(px, py) {
            self.open = !self.open;
            return MenuAction::Toggled(self.open);
        }
        if self.open && self.drop_rect.contains(px, py) {
            let row = ((py - (self.drop_rect.y + 2)) / 16) as usize;
            if row < self.count {
                self.selected = Some(row);
                self.open = false;
                return MenuAction::Selected(row);
            }
        }
        if self.open {
            self.open = false;
            return MenuAction::Dismissed;
        }
        MenuAction::None
    }

    pub fn render(&self, canvas: &mut UiCanvas<'_>) {
        canvas.fill_rect(
            self.bar_rect,
            if self.open { THEME_SURFACE_HI } else { THEME_SURFACE },
        );
        canvas.draw_border(
            self.bar_rect,
            if self.open { THEME_ACCENT } else { THEME_BORDER },
        );
        let ty = self.bar_rect.y + ((self.bar_rect.h - 8) / 2).max(1);
        canvas.draw_text(self.bar_rect.x + 6, ty, self.title, THEME_TEXT, self.bar_rect.w - 8);
        if self.open {
            canvas.fill_rect(self.drop_rect, THEME_BG);
            canvas.draw_border(self.drop_rect, THEME_ACCENT_BORDER);
            for i in 0..self.count {
                let ir = Rect::new(
                    self.drop_rect.x + 2,
                    self.drop_rect.y + 2 + (i as i32) * 16,
                    self.drop_rect.w - 4,
                    14,
                );
                if self.selected == Some(i) {
                    canvas.fill_rect(ir, THEME_SURFACE_HI);
                }
                canvas.draw_text(ir.x + 4, ir.y + 3, self.items[i], THEME_TEXT, ir.w - 6);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogAction {
    None,
    Confirmed,
    Cancelled,
}

/// 8. Dialog modal overlay widget
#[derive(Debug, Clone, Copy)]
pub struct Dialog<'a> {
    pub rect: Rect,
    pub title: &'a str,
    pub message: &'a str,
    pub ok_label: &'a str,
    pub cancel_label: &'a str,
    pub open: bool,
    pub last_action: DialogAction,
}

impl<'a> Dialog<'a> {
    pub const fn new(
        rect: Rect,
        title: &'a str,
        message: &'a str,
        ok_label: &'a str,
        cancel_label: &'a str,
    ) -> Self {
        Self {
            rect,
            title,
            message,
            ok_label,
            cancel_label,
            open: false,
            last_action: DialogAction::None,
        }
    }

    pub fn ok_rect(&self) -> Rect {
        Rect::new(self.rect.x + self.rect.w - 130, self.rect.y + self.rect.h - 24, 56, 18)
    }

    pub fn cancel_rect(&self) -> Rect {
        Rect::new(self.rect.x + self.rect.w - 66, self.rect.y + self.rect.h - 24, 58, 18)
    }

    pub fn handle_click(&mut self, px: i32, py: i32) -> DialogAction {
        if !self.open {
            return DialogAction::None;
        }
        if self.ok_rect().contains(px, py) {
            self.open = false;
            self.last_action = DialogAction::Confirmed;
            return DialogAction::Confirmed;
        }
        if self.cancel_rect().contains(px, py) {
            self.open = false;
            self.last_action = DialogAction::Cancelled;
            return DialogAction::Cancelled;
        }
        DialogAction::None
    }

    pub fn render(&self, canvas: &mut UiCanvas<'_>) {
        if !self.open {
            return;
        }
        canvas.fill_rect(self.rect, THEME_BG);
        canvas.draw_border(self.rect, THEME_ACCENT);
        canvas.fill_rect(Rect::new(self.rect.x + 1, self.rect.y + 1, self.rect.w - 2, 16), THEME_SURFACE_HI);
        canvas.draw_text(self.rect.x + 6, self.rect.y + 5, self.title, THEME_TEXT, self.rect.w - 12);
        canvas.draw_text(self.rect.x + 6, self.rect.y + 24, self.message, THEME_MUTED, self.rect.w - 12);
        let ok_btn = Button::new(self.ok_rect(), self.ok_label, true);
        let cancel_btn = Button::new(self.cancel_rect(), self.cancel_label, false);
        ok_btn.render(canvas);
        cancel_btn.render(canvas);
    }
}
