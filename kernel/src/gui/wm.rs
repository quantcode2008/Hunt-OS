// ============================================================================
// Hunt OS - Master-Stack Tiling Window Manager (80x60 Cell Grid & GOP Hitboxes)
// Invariant: Tiled windows are non-overlapping, stay strictly inside the
// compositor client area (rows 3..59), and never touch the Top Trusted Bar.
// ============================================================================

pub const SCREEN_W: usize = 1024;
pub const SCREEN_H: usize = 768;
pub const KERNEL_BAR_H: usize = 32; // Exact multiple of 4KB scanline pages (32 * 4096B = 128 KiB)
const GAP: usize = 10;

pub const GRID_COLS: usize = 80;
pub const GRID_ROWS: usize = 60;
pub const GRID_CLIENT_TOP: usize = 3; // Rows 0..2 reserved for Kernel Trusted Bar
pub const GRID_FKEY_ROW: usize = 59;  // Row 59 reserved for F-key strip

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    pub fn contains(&self, px: usize, py: usize) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    pub fn overlaps(&self, other: &Rect) -> bool {
        self.x < other.x + other.w
            && self.x + self.w > other.x
            && self.y < other.y + other.h
            && self.y + self.h > other.y
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellRect {
    pub col: u8,
    pub row: u8,
    pub w: u8,
    pub h: u8,
}

impl CellRect {
    pub const fn contains_cell(&self, c: usize, r: usize) -> bool {
        c >= self.col as usize
            && c < (self.col as usize + self.w as usize)
            && r >= self.row as usize
            && r < (self.row as usize + self.h as usize)
    }

    pub const fn overlaps(&self, other: &Self) -> bool {
        (self.col as usize) < (other.col as usize + other.w as usize)
            && (self.col as usize + self.w as usize) > (other.col as usize)
            && (self.row as usize) < (other.row as usize + other.h as usize)
            && (self.row as usize + self.h as usize) > (other.row as usize)
    }

    pub const fn center_cell(&self) -> (usize, usize) {
        (
            self.col as usize + (self.w as usize) / 2,
            self.row as usize + (self.h as usize) / 2,
        )
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneId {
    Terminal = 0,
    QuickSettings = 1,
    AppTile = 2,
}

impl PaneId {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::QuickSettings,
            2 => Self::AppTile,
            _ => Self::Terminal,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmLayoutMode {
    MasterLeft = 0,
    MasterRight = 1,
}

impl WmLayoutMode {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::MasterRight,
            _ => Self::MasterLeft,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusDir {
    Left,
    Right,
    Up,
    Down,
}

/// Map active persona index (0=Anon-Tor, 1=Work-WG, 2=Research) to Hunt 16-color frame index.
pub const fn persona_palette_color(persona_idx: u8) -> u8 {
    match persona_idx {
        0 => 15, // VioletGlow (Anon-Tor)
        1 => 14, // SkyCyan (Work-WG)
        _ => 12, // BrightAmber (Research)
    }
}

/// Stateful Tiling Window Manager operating strictly on the `80x60` logical cell grid.
/// Maintained by the kernel supervisor and synced into Ring 3 compositor snapshots on start/restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GridWmState {
    pub focused: PaneId,
    pub layout_mode: WmLayoutMode,
    pub panes: [CellRect; 3],
    pub scroll_offsets: [u16; 3],
    pub restart_count: u32,
}

impl GridWmState {
    pub const fn compute_panes_const(mode: WmLayoutMode) -> [CellRect; 3] {
        match mode {
            WmLayoutMode::MasterLeft => [
                CellRect { col: 1, row: 4, w: 48, h: 54 },  // Terminal (master left)
                CellRect { col: 50, row: 4, w: 29, h: 28 }, // QuickSettings (top right)
                CellRect { col: 50, row: 33, w: 29, h: 25 },// AppTile (bottom right)
            ],
            WmLayoutMode::MasterRight => [
                CellRect { col: 31, row: 4, w: 48, h: 54 }, // Terminal (master right)
                CellRect { col: 1, row: 4, w: 29, h: 28 },  // QuickSettings (top left)
                CellRect { col: 1, row: 33, w: 29, h: 25 }, // AppTile (bottom left)
            ],
        }
    }

    pub const fn new() -> Self {
        Self {
            focused: PaneId::Terminal,
            layout_mode: WmLayoutMode::MasterLeft,
            panes: Self::compute_panes_const(WmLayoutMode::MasterLeft),
            scroll_offsets: [0; 3],
            restart_count: 0,
        }
    }

    pub fn validate_geometry(panes: &[CellRect; 3]) -> Result<(), &'static str> {
        for (i, r) in panes.iter().enumerate() {
            if r.w < 4 || r.h < 4 {
                return Err("Grid WM tile smaller than minimum box size");
            }
            if (r.col as usize + r.w as usize) > GRID_COLS {
                return Err("Grid WM tile exceeds 80 columns");
            }
            if (r.row as usize) < GRID_CLIENT_TOP
                || (r.row as usize + r.h as usize) > GRID_FKEY_ROW
            {
                return Err("Grid WM tile violates Trusted Bar or F-key strip");
            }
            for j in (i + 1)..panes.len() {
                if r.overlaps(&panes[j]) {
                    return Err("Grid WM tiles overlap on 80x60 grid");
                }
            }
        }
        Ok(())
    }

    pub fn compute_panes(mode: WmLayoutMode) -> Result<[CellRect; 3], &'static str> {
        let panes = Self::compute_panes_const(mode);
        Self::validate_geometry(&panes)?;
        Ok(panes)
    }

    pub fn set_layout(&mut self, mode: WmLayoutMode) -> Result<(), &'static str> {
        let panes = Self::compute_panes(mode)?;
        self.layout_mode = mode;
        self.panes = panes;
        Ok(())
    }

    pub fn toggle_layout(&mut self) -> Result<WmLayoutMode, &'static str> {
        let next = match self.layout_mode {
            WmLayoutMode::MasterLeft => WmLayoutMode::MasterRight,
            WmLayoutMode::MasterRight => WmLayoutMode::MasterLeft,
        };
        self.set_layout(next)?;
        Ok(next)
    }

    pub fn focus_next(&mut self) -> PaneId {
        self.focused = match self.focused {
            PaneId::Terminal => PaneId::QuickSettings,
            PaneId::QuickSettings => PaneId::AppTile,
            PaneId::AppTile => PaneId::Terminal,
        };
        self.focused
    }

    pub fn focus_prev(&mut self) -> PaneId {
        self.focused = match self.focused {
            PaneId::Terminal => PaneId::AppTile,
            PaneId::QuickSettings => PaneId::Terminal,
            PaneId::AppTile => PaneId::QuickSettings,
        };
        self.focused
    }

    pub fn focus_dir(&mut self, dir: FocusDir) -> PaneId {
        let next = match (self.layout_mode, self.focused, dir) {
            (WmLayoutMode::MasterLeft, PaneId::Terminal, FocusDir::Right) => PaneId::QuickSettings,
            (WmLayoutMode::MasterLeft, PaneId::QuickSettings, FocusDir::Left) => PaneId::Terminal,
            (WmLayoutMode::MasterLeft, PaneId::AppTile, FocusDir::Left) => PaneId::Terminal,
            (WmLayoutMode::MasterRight, PaneId::Terminal, FocusDir::Left) => PaneId::QuickSettings,
            (WmLayoutMode::MasterRight, PaneId::QuickSettings, FocusDir::Right) => PaneId::Terminal,
            (WmLayoutMode::MasterRight, PaneId::AppTile, FocusDir::Right) => PaneId::Terminal,
            (_, PaneId::QuickSettings, FocusDir::Down) => PaneId::AppTile,
            (_, PaneId::AppTile, FocusDir::Up) => PaneId::QuickSettings,
            _ => self.focused,
        };
        self.focused = next;
        next
    }

    pub fn pane_at_cell(&self, col: usize, row: usize) -> Option<PaneId> {
        if row < GRID_CLIENT_TOP || row >= GRID_FKEY_ROW || col >= GRID_COLS {
            return None;
        }
        for (idx, rect) in self.panes.iter().enumerate() {
            if rect.contains_cell(col, row) {
                return Some(PaneId::from_u8(idx as u8));
            }
        }
        None
    }

    /// Map logical `640x480` pixel coordinates to `80x60` cell and update mouse focus.
    pub fn focus_at_logical_px(&mut self, lx: usize, ly: usize) -> Option<PaneId> {
        let pane = self.pane_at_cell(lx / 8, ly / 8)?;
        self.focused = pane;
        Some(pane)
    }

    /// Apply scroll wheel delta to a specific pane (`wheel > 0` scrolls down, `wheel < 0` scrolls up).
    pub fn scroll_pane(&mut self, pane: PaneId, wheel_delta: i8) -> u16 {
        let idx = pane as usize;
        if wheel_delta > 0 {
            self.scroll_offsets[idx] = self.scroll_offsets[idx].saturating_add(wheel_delta as u16);
        } else if wheel_delta < 0 {
            self.scroll_offsets[idx] =
                self.scroll_offsets[idx].saturating_sub((-wheel_delta) as u16);
        }
        self.scroll_offsets[idx]
    }

    /// Scroll the pane currently under logical `(lx, ly)` using the mouse wheel delta.
    pub fn scroll_at_logical_px(
        &mut self,
        lx: usize,
        ly: usize,
        wheel_delta: i8,
    ) -> Option<(PaneId, u16)> {
        let pane = self.pane_at_cell(lx / 8, ly / 8)?;
        let off = self.scroll_pane(pane, wheel_delta);
        Some((pane, off))
    }

    /// Capture a supervisor state digest to verify layout & focus restoration across restarts.
    pub fn layout_state_digest(&self) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        let parts = [
            self.focused as u64,
            self.layout_mode as u64,
            self.panes[0].col as u64,
            self.panes[1].col as u64,
            self.panes[2].col as u64,
            self.scroll_offsets[0] as u64,
            self.scroll_offsets[1] as u64,
            self.scroll_offsets[2] as u64,
        ];
        for v in parts {
            h ^= v;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        h
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickToggleId {
    Wifi,
    Bluetooth,
    Vpn,
    Tor,
    Persona,
    Camera,
    Mic,
}

#[derive(Debug, Clone, Copy)]
pub struct TileLayout {
    pub terminal: Rect,
    pub quick_settings: Rect,
    pub limited_app: Rect,
    pub toggle_boxes: [(QuickToggleId, Rect); 7],
}

impl TileLayout {
    pub fn master_stack() -> Result<Self, &'static str> {
        let usable_y = KERNEL_BAR_H + GAP;
        let usable_h = SCREEN_H - usable_y - GAP; // 768 - 40 - 10 = 718
        let master_w = 604;
        let right_x = GAP + master_w + GAP; // 624
        let right_w = SCREEN_W - right_x - GAP; // 390
        let top_right_h = 350;
        let bot_right_y = usable_y + top_right_h + GAP;
        let bot_right_h = usable_h - top_right_h - GAP;

        let terminal = Rect {
            x: GAP,
            y: usable_y,
            w: master_w,
            h: usable_h,
        };
        let quick_settings = Rect {
            x: right_x,
            y: usable_y,
            w: right_w,
            h: top_right_h,
        };
        let limited_app = Rect {
            x: right_x,
            y: bot_right_y,
            w: right_w,
            h: bot_right_h,
        };

        if terminal.overlaps(&quick_settings)
            || terminal.overlaps(&limited_app)
            || quick_settings.overlaps(&limited_app)
        {
            return Err("Tiling WM geometry violation: tiled windows overlap!");
        }
        if terminal.y < KERNEL_BAR_H || quick_settings.y < KERNEL_BAR_H || limited_app.y < KERNEL_BAR_H {
            return Err("Tiling WM security violation: window overlaps kernel bar!");
        }

        let btn_x = right_x + 16;
        let btn_w = right_w - 32;
        let btn_h = 34;
        let start_y = usable_y + 34;

        let toggle_boxes = [
            (QuickToggleId::Wifi, Rect { x: btn_x, y: start_y, w: btn_w, h: btn_h }),
            (QuickToggleId::Bluetooth, Rect { x: btn_x, y: start_y + 42, w: btn_w, h: btn_h }),
            (QuickToggleId::Vpn, Rect { x: btn_x, y: start_y + 84, w: btn_w, h: btn_h }),
            (QuickToggleId::Tor, Rect { x: btn_x, y: start_y + 126, w: btn_w, h: btn_h }),
            (QuickToggleId::Persona, Rect { x: btn_x, y: start_y + 168, w: btn_w, h: btn_h }),
            (QuickToggleId::Camera, Rect { x: btn_x, y: start_y + 210, w: btn_w, h: btn_h }),
            (QuickToggleId::Mic, Rect { x: btn_x, y: start_y + 252, w: btn_w, h: btn_h }),
        ];

        Ok(Self {
            terminal,
            quick_settings,
            limited_app,
            toggle_boxes,
        })
    }

    pub fn hit_test_toggle(&self, px: usize, py: usize) -> Option<QuickToggleId> {
        for &(id, rect) in &self.toggle_boxes {
            if rect.contains(px, py) {
                return Some(id);
            }
        }
        None
    }
}

// ============================================================================
// Floating Window Manager (Title Bar, Min/Max/Close, Focus, Z-Order, Drag, Resize)
// Clamped strictly to client region y >= 24 (below Kernel Trusted Bar) & y+h <= 472.
// ============================================================================

pub const MAX_FLOAT_WINS: usize = 4;
pub const FLOAT_TITLE_H: usize = 15;
pub const FLOAT_BTN_SIZE: usize = 11;
pub const FLOAT_RESIZE_GRIP: usize = 10;
pub const FLOAT_CLIENT_TOP: i16 = 24;
pub const FLOAT_CLIENT_BOTTOM: i16 = 472;
pub const FLOAT_CLIENT_W: i16 = 640;
pub const FLOAT_MIN_W: u16 = 112;
pub const FLOAT_MIN_H: u16 = 56;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloatingWinSnapshot {
    pub x: i16,
    pub y: i16,
    pub w: u16,
    pub h: u16,
    pub flags: u8,     // bit0=visible, bit1=minimized, bit2=maximized, bit3=focused
    pub shm_slot: u8,  // 0..3 => 0x00A8_0000 + shm_slot * 0x20000; 0xFF => none
    pub accent: u8,    // Hunt 16-color index
    pub title_len: u8,
    pub title: [u8; 20],
}

impl FloatingWinSnapshot {
    pub const fn empty() -> Self {
        Self {
            x: 0,
            y: FLOAT_CLIENT_TOP,
            w: 0,
            h: 0,
            flags: 0,
            shm_slot: 0xFF,
            accent: 14,
            title_len: 0,
            title: [0; 20],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloatingWindow {
    pub id: u8,
    pub shm_slot: u8,
    pub visible: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub x: i16,
    pub y: i16,
    pub w: u16,
    pub h: u16,
    pub restore_x: i16,
    pub restore_y: i16,
    pub restore_w: u16,
    pub restore_h: u16,
    pub accent: u8,
    pub title_len: u8,
    pub title: [u8; 20],
}

impl FloatingWindow {
    pub const fn empty() -> Self {
        Self {
            id: 0,
            shm_slot: 0xFF,
            visible: false,
            minimized: false,
            maximized: false,
            x: 0,
            y: FLOAT_CLIENT_TOP,
            w: FLOAT_MIN_W,
            h: FLOAT_MIN_H,
            restore_x: 0,
            restore_y: FLOAT_CLIENT_TOP,
            restore_w: FLOAT_MIN_W,
            restore_h: FLOAT_MIN_H,
            accent: 14,
            title_len: 0,
            title: [0; 20],
        }
    }

    pub fn from_parts(id: u8, title_s: &str, x: i16, y: i16, w: u16, h: u16, shm_slot: u8, accent: u8) -> Self {
        let mut win = Self::empty();
        win.id = id;
        win.shm_slot = shm_slot;
        win.visible = true;
        win.accent = accent & 0x0F;
        let (cx, cy, cw, ch) = FloatingWmState::clamp_rect(x, y, w, h);
        win.x = cx;
        win.y = cy;
        win.w = cw;
        win.h = ch;
        win.restore_x = cx;
        win.restore_y = cy;
        win.restore_w = cw;
        win.restore_h = ch;
        let bytes = title_s.as_bytes();
        let n = bytes.len().min(20);
        win.title[..n].copy_from_slice(&bytes[..n]);
        win.title_len = n as u8;
        win
    }

    #[inline]
    pub fn bounds_rect(&self) -> Rect {
        Rect {
            x: self.x.max(0) as usize,
            y: self.y.max(FLOAT_CLIENT_TOP) as usize,
            w: self.w as usize,
            h: self.h as usize,
        }
    }

    #[inline]
    pub fn title_bar_rect(&self) -> Rect {
        Rect {
            x: self.x.max(0) as usize,
            y: self.y.max(FLOAT_CLIENT_TOP) as usize,
            w: self.w as usize,
            h: FLOAT_TITLE_H,
        }
    }

    #[inline]
    pub fn btn_close_rect(&self) -> Rect {
        let rx = (self.x as usize) + (self.w as usize).saturating_sub(14);
        Rect {
            x: rx,
            y: (self.y as usize) + 2,
            w: FLOAT_BTN_SIZE,
            h: FLOAT_BTN_SIZE,
        }
    }

    #[inline]
    pub fn btn_max_rect(&self) -> Rect {
        let rx = (self.x as usize) + (self.w as usize).saturating_sub(27);
        Rect {
            x: rx,
            y: (self.y as usize) + 2,
            w: FLOAT_BTN_SIZE,
            h: FLOAT_BTN_SIZE,
        }
    }

    #[inline]
    pub fn btn_min_rect(&self) -> Rect {
        let rx = (self.x as usize) + (self.w as usize).saturating_sub(40);
        Rect {
            x: rx,
            y: (self.y as usize) + 2,
            w: FLOAT_BTN_SIZE,
            h: FLOAT_BTN_SIZE,
        }
    }

    #[inline]
    pub fn resize_grip_rect(&self) -> Rect {
        Rect {
            x: (self.x as usize) + (self.w as usize).saturating_sub(FLOAT_RESIZE_GRIP),
            y: (self.y as usize) + (self.h as usize).saturating_sub(FLOAT_RESIZE_GRIP),
            w: FLOAT_RESIZE_GRIP,
            h: FLOAT_RESIZE_GRIP,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatDragMode {
    None,
    Move { win_id: u8, offset_x: i16, offset_y: i16 },
    Resize { win_id: u8, anchor_px: i16, anchor_py: i16, start_w: u16, start_h: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatPointerAction {
    Miss,
    Focused(u8),
    StartMove(u8),
    StartResize(u8),
    Minimized(u8),
    ToggledMaximize(u8, bool),
    Closed(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloatingWmState {
    pub wins: [FloatingWindow; MAX_FLOAT_WINS],
    pub z_order: [u8; MAX_FLOAT_WINS], // back-to-front: z_order[win_count - 1] is topmost
    pub win_count: usize,
    pub focused_id: u8,
    pub drag_mode: FloatDragMode,
}

impl FloatingWmState {
    pub fn clamp_rect(x: i16, y: i16, w: u16, h: u16) -> (i16, i16, u16, u16) {
        let cw = w.clamp(FLOAT_MIN_W, FLOAT_CLIENT_W as u16);
        let max_h = (FLOAT_CLIENT_BOTTOM - FLOAT_CLIENT_TOP) as u16;
        let ch = h.clamp(FLOAT_MIN_H, max_h);
        let cx = x.clamp(0, FLOAT_CLIENT_W - cw as i16);
        let cy = y.clamp(FLOAT_CLIENT_TOP, FLOAT_CLIENT_BOTTOM - ch as i16);
        (cx, cy, cw, ch)
    }

    pub fn new_demo() -> Self {
        let mut st = Self {
            wins: [
                FloatingWindow::from_parts(0, "App A (SHM 0)", 28, 42, 260, 176, 0, 14),
                FloatingWindow::from_parts(1, "App B (SHM 1)", 168, 120, 260, 176, 1, 12),
                FloatingWindow::from_parts(2, "Terminal (hsh)", 320, 210, 290, 220, 2, 15),
                FloatingWindow::empty(),
            ],
            z_order: [0, 1, 2, 3],
            win_count: 3,
            focused_id: 2,
            drag_mode: FloatDragMode::None,
        };
        st.wins[3].visible = false;
        st
    }

    pub fn find_pos_in_z(&self, id: u8) -> Option<usize> {
        (0..self.win_count).find(|&i| self.z_order[i] == id)
    }

    pub fn topmost_visible_id(&self) -> Option<u8> {
        for zi in (0..self.win_count).rev() {
            let id = self.z_order[zi] as usize;
            if id < self.win_count && self.wins[id].visible && !self.wins[id].minimized {
                return Some(id as u8);
            }
        }
        None
    }

    /// Focus and raise a window cleanly to the top of `z_order`.
    pub fn focus_window(&mut self, id: u8) -> bool {
        if (id as usize) >= self.win_count || !self.wins[id as usize].visible {
            return false;
        }
        self.wins[id as usize].minimized = false;
        if let Some(pos) = self.find_pos_in_z(id) {
            for i in pos..(self.win_count - 1) {
                self.z_order[i] = self.z_order[i + 1];
            }
            self.z_order[self.win_count - 1] = id;
        }
        self.focused_id = id;
        true
    }

    pub fn minimize_window(&mut self, id: u8) -> bool {
        if (id as usize) >= self.win_count || !self.wins[id as usize].visible {
            return false;
        }
        self.wins[id as usize].minimized = true;
        self.drag_mode = FloatDragMode::None;
        if self.focused_id == id {
            self.focused_id = self.topmost_visible_id().unwrap_or(0xFF);
        }
        true
    }

    pub fn toggle_maximize(&mut self, id: u8) -> Option<bool> {
        let idx = id as usize;
        if idx >= self.win_count || !self.wins[idx].visible {
            return None;
        }
        let _ = self.focus_window(id);
        let w = &mut self.wins[idx];
        if w.maximized {
            w.maximized = false;
            w.x = w.restore_x;
            w.y = w.restore_y;
            w.w = w.restore_w;
            w.h = w.restore_h;
            Some(false)
        } else {
            w.restore_x = w.x;
            w.restore_y = w.y;
            w.restore_w = w.w;
            w.restore_h = w.h;
            w.maximized = true;
            w.x = 0;
            w.y = FLOAT_CLIENT_TOP;
            w.w = FLOAT_CLIENT_W as u16;
            w.h = (FLOAT_CLIENT_BOTTOM - FLOAT_CLIENT_TOP) as u16;
            Some(true)
        }
    }

    pub fn close_window(&mut self, id: u8) -> bool {
        let idx = id as usize;
        if idx >= self.win_count || !self.wins[idx].visible {
            return false;
        }
        self.wins[idx].visible = false;
        self.drag_mode = FloatDragMode::None;
        if self.focused_id == id {
            self.focused_id = self.topmost_visible_id().unwrap_or(0xFF);
        }
        true
    }

    /// Reopen a closed or minimized window in interactive testing.
    pub fn restore_or_reopen(&mut self, id: u8) -> bool {
        let idx = id as usize;
        if idx >= self.win_count {
            return false;
        }
        self.wins[idx].visible = true;
        self.wins[idx].minimized = false;
        self.focus_window(id)
    }

    /// Hit-test from top of z-order down: handles Close/Max/Min buttons, title drag, corner resize, and focus.
    pub fn pointer_down(&mut self, lx: usize, ly: usize) -> FloatPointerAction {
        self.drag_mode = FloatDragMode::None;
        if ly < FLOAT_CLIENT_TOP as usize || ly >= FLOAT_CLIENT_BOTTOM as usize || lx >= FLOAT_CLIENT_W as usize {
            return FloatPointerAction::Miss;
        }
        let mut hit_id: Option<u8> = None;
        for zi in (0..self.win_count).rev() {
            let id = self.z_order[zi] as usize;
            if id < self.win_count && self.wins[id].visible && !self.wins[id].minimized {
                if self.wins[id].bounds_rect().contains(lx, ly) {
                    hit_id = Some(id as u8);
                    break;
                }
            }
        }
        let Some(id) = hit_id else {
            return FloatPointerAction::Miss;
        };
        let win = self.wins[id as usize];
        if win.btn_close_rect().contains(lx, ly) {
            let _ = self.close_window(id);
            return FloatPointerAction::Closed(id);
        }
        if win.btn_max_rect().contains(lx, ly) {
            let is_max = self.toggle_maximize(id).unwrap_or(false);
            return FloatPointerAction::ToggledMaximize(id, is_max);
        }
        if win.btn_min_rect().contains(lx, ly) {
            let _ = self.minimize_window(id);
            return FloatPointerAction::Minimized(id);
        }
        let _ = self.focus_window(id);
        if win.resize_grip_rect().contains(lx, ly) && !self.wins[id as usize].maximized {
            self.drag_mode = FloatDragMode::Resize {
                win_id: id,
                anchor_px: lx as i16,
                anchor_py: ly as i16,
                start_w: self.wins[id as usize].w,
                start_h: self.wins[id as usize].h,
            };
            return FloatPointerAction::StartResize(id);
        }
        if win.title_bar_rect().contains(lx, ly) && !self.wins[id as usize].maximized {
            self.drag_mode = FloatDragMode::Move {
                win_id: id,
                offset_x: (lx as i16) - self.wins[id as usize].x,
                offset_y: (ly as i16) - self.wins[id as usize].y,
            };
            return FloatPointerAction::StartMove(id);
        }
        FloatPointerAction::Focused(id)
    }

    pub fn pointer_move(&mut self, lx: usize, ly: usize) -> bool {
        match self.drag_mode {
            FloatDragMode::None => false,
            FloatDragMode::Move { win_id, offset_x, offset_y } => {
                let idx = win_id as usize;
                if idx >= self.win_count || !self.wins[idx].visible {
                    self.drag_mode = FloatDragMode::None;
                    return false;
                }
                let nx = (lx as i16).saturating_sub(offset_x);
                let ny = (ly as i16).saturating_sub(offset_y);
                let (cx, cy, cw, ch) = Self::clamp_rect(nx, ny, self.wins[idx].w, self.wins[idx].h);
                self.wins[idx].x = cx;
                self.wins[idx].y = cy;
                self.wins[idx].w = cw;
                self.wins[idx].h = ch;
                true
            }
            FloatDragMode::Resize {
                win_id,
                anchor_px,
                anchor_py,
                start_w,
                start_h,
            } => {
                let idx = win_id as usize;
                if idx >= self.win_count || !self.wins[idx].visible {
                    self.drag_mode = FloatDragMode::None;
                    return false;
                }
                let dx = (lx as i16) - anchor_px;
                let dy = (ly as i16) - anchor_py;
                let raw_w = ((start_w as i32) + (dx as i32)).max(FLOAT_MIN_W as i32);
                let raw_h = ((start_h as i32) + (dy as i32)).max(FLOAT_MIN_H as i32);
                let max_w = (FLOAT_CLIENT_W - self.wins[idx].x).max(FLOAT_MIN_W as i16) as i32;
                let max_h = (FLOAT_CLIENT_BOTTOM - self.wins[idx].y).max(FLOAT_MIN_H as i16) as i32;
                self.wins[idx].w = raw_w.min(max_w) as u16;
                self.wins[idx].h = raw_h.min(max_h) as u16;
                true
            }
        }
    }

    pub fn pointer_up(&mut self) {
        self.drag_mode = FloatDragMode::None;
    }

    pub fn to_snapshots(&self) -> ([FloatingWinSnapshot; MAX_FLOAT_WINS], [u8; MAX_FLOAT_WINS], u8) {
        let mut out = [FloatingWinSnapshot::empty(); MAX_FLOAT_WINS];
        for i in 0..self.win_count.min(MAX_FLOAT_WINS) {
            let w = &self.wins[i];
            let mut flags = 0u8;
            if w.visible {
                flags |= 0x01;
            }
            if w.minimized {
                flags |= 0x02;
            }
            if w.maximized {
                flags |= 0x04;
            }
            if self.focused_id == w.id && w.visible && !w.minimized {
                flags |= 0x08;
            }
            out[i] = FloatingWinSnapshot {
                x: w.x,
                y: w.y,
                w: w.w,
                h: w.h,
                flags,
                shm_slot: w.shm_slot,
                accent: w.accent,
                title_len: w.title_len,
                title: w.title,
            };
        }
        (out, self.z_order, self.win_count as u8)
    }

    pub fn digest(&self) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for v in [self.win_count as u64, self.focused_id as u64] {
            h ^= v;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        for i in 0..self.win_count.min(MAX_FLOAT_WINS) {
            let w = &self.wins[i];
            for v in [
                self.z_order[i] as u64,
                w.x as u16 as u64,
                w.y as u16 as u64,
                w.w as u64,
                w.h as u64,
                w.visible as u64,
                w.minimized as u64,
                w.maximized as u64,
                w.shm_slot as u64,
            ] {
                h ^= v;
                h = h.wrapping_mul(0x0100_0000_01B3);
            }
        }
        h
    }
}
