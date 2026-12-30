// ============================================================================
// Hunt OS - Trusted Input Path (Secure Attention Sequence & PS/2 Routing)
// Invariant: Apps in Ring 3 CANNOT inject or spoof security toggles (Tor, VPN,
// Persona, Wi-Fi, Bluetooth, Camera, Mic). Keystrokes travel from the kernel
// directly to the focused app; no overlay or unfocused app can intercept them.
// Supports 16x16 cursor clamping, scroll wheel, key repeat, and F1..F6/shortcuts.
// ============================================================================

use crate::drivers::ps2::{
    parse_mouse_packet, parse_mouse_packet_intellimouse, parse_scancode, KeyEvent,
};
use crate::gui::wm::{FocusDir, GridWmState, PaneId, QuickToggleId, TileLayout, SCREEN_H, SCREEN_W};
use crate::persona::{PersonaId, PersonaManager};
use crate::serial_print;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmInputEvent {
    None,
    SasArmed,
    FocusChanged(PaneId),
    LayoutToggled,
    PixelConsoleToggle,    // Ctrl+Alt+F1
    ShortcutHelp,          // F1
    ShortcutQuickSettings, // F2
    ShortcutPersona,       // F3
    ShortcutWhy,           // F4
    ShortcutRunDoc,        // F5
    ClearTerminal,         // Ctrl+L
    LauncherToggle,        // Ctrl+Space
    ScrollDelta(i8),       // PgUp / PgDn / Wheel
}

/// Hardware PS/2 typematic key-repeat tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRepeatState {
    pub held_code: Option<u8>,
    pub held_ticks: u32,
    pub delay_ticks: u32,
    pub interval_ticks: u32,
    pub repeat_count: u32,
}

impl KeyRepeatState {
    pub const fn new() -> Self {
        Self {
            held_code: None,
            held_ticks: 0,
            delay_ticks: 15,   // ~500ms at 30Hz
            interval_ticks: 2, // ~66ms repeat period
            repeat_count: 0,
        }
    }

    pub fn on_scancode(&mut self, sc: u8) {
        if (sc & 0x80) != 0 {
            let released = sc & 0x7F;
            if self.held_code == Some(released) {
                self.held_code = None;
                self.held_ticks = 0;
            }
            return;
        }
        // Ignore pure modifier keys for typematic character repeat
        if matches!(sc, 0x1D | 0x38 | 0x2A | 0x36) {
            return;
        }
        if self.held_code != Some(sc) {
            self.held_code = Some(sc);
            self.held_ticks = 0;
        }
    }

    /// Advance 1 frame tick; returns repeated `char` when delay/interval fire.
    pub fn tick(&mut self) -> Option<char> {
        let code = self.held_code?;
        self.held_ticks = self.held_ticks.saturating_add(1);
        if self.held_ticks < self.delay_ticks {
            return None;
        }
        let elapsed = self.held_ticks - self.delay_ticks;
        if elapsed % self.interval_ticks.max(1) == 0 {
            if let KeyEvent::Pressed(ch) = parse_scancode(code) {
                self.repeat_count = self.repeat_count.saturating_add(1);
                return Some(ch);
            }
        }
        None
    }
}

pub struct TrustedInputState {
    pub sas_armed: bool,
    pub cursor_x: usize,
    pub cursor_y: usize,
    pub repeat: KeyRepeatState,
    ctrl_held: bool,
    alt_held: bool,
    shift_held: bool,
    extended_e0: bool,
}

impl TrustedInputState {
    pub const fn new() -> Self {
        Self {
            sas_armed: false,
            cursor_x: SCREEN_W / 2,
            cursor_y: SCREEN_H / 2,
            repeat: KeyRepeatState::new(),
            ctrl_held: false,
            alt_held: false,
            shift_held: false,
            extended_e0: false,
        }
    }

    /// Feed hardware PS/2 Set 1 scancode into kernel-isolated input arbiter (legacy signature).
    pub fn process_ps2_scancode(&mut self, sc: u8) -> Result<(), &'static str> {
        let mut dummy = GridWmState::new();
        let _ = self.process_ps2_scancode_wm(sc, &mut dummy)?;
        Ok(())
    }

    /// Feed hardware PS/2 Set 1 scancode with `80x60` WM focus, shortcuts, key repeat & direct delivery.
    pub fn process_ps2_scancode_wm(
        &mut self,
        sc: u8,
        wm: &mut GridWmState,
    ) -> Result<WmInputEvent, &'static str> {
        if sc == 0xE0 {
            self.extended_e0 = true;
            return Ok(WmInputEvent::None);
        }
        let was_ext = self.extended_e0;
        self.extended_e0 = false;

        if !was_ext {
            self.repeat.on_scancode(sc);
        }

        match sc {
            0x1D => self.ctrl_held = true,
            0x9D => self.ctrl_held = false,
            0x38 => self.alt_held = true,
            0xB8 => self.alt_held = false,
            0x2A | 0x36 => self.shift_held = true,
            0xAA | 0xB6 => self.shift_held = false,
            0x47 if was_ext && self.ctrl_held && self.alt_held => {
                self.sas_armed = true;
                serial_print("[TRUSTED-INPUT] Hardware SAS (Ctrl+Alt+Home) verified -> Kernel Trusted Path ACTIVE\n")?;
                return Ok(WmInputEvent::SasArmed);
            }
            0x49 if was_ext => {
                let _ = wm.scroll_pane(wm.focused, -3);
                return Ok(WmInputEvent::ScrollDelta(-3));
            }
            0x51 if was_ext => {
                let _ = wm.scroll_pane(wm.focused, 3);
                return Ok(WmInputEvent::ScrollDelta(3));
            }
            0x3B if !was_ext && self.ctrl_held && self.alt_held => {
                serial_print("[PIXEL-CONSOLE] Ctrl+Alt+F1 Pixel Console toggle triggered\n")?;
                return Ok(WmInputEvent::PixelConsoleToggle);
            }
            0x3B if !was_ext => return Ok(WmInputEvent::ShortcutHelp),          // F1
            0x3C if !was_ext => {
                wm.focused = PaneId::QuickSettings;
                return Ok(WmInputEvent::ShortcutQuickSettings);                 // F2
            }
            0x3D if !was_ext => return Ok(WmInputEvent::ShortcutPersona),       // F3
            0x3E if !was_ext => return Ok(WmInputEvent::ShortcutWhy),           // F4
            0x3F if !was_ext => return Ok(WmInputEvent::ShortcutRunDoc),        // F5
            0x40 if !was_ext => {
                let p = if self.shift_held {
                    wm.focus_prev()
                } else {
                    wm.focus_next()
                };
                return Ok(WmInputEvent::FocusChanged(p));                       // F6
            }
            0x26 if self.ctrl_held && !was_ext => return Ok(WmInputEvent::ClearTerminal), // Ctrl+L
            0x39 if self.ctrl_held && !was_ext => return Ok(WmInputEvent::LauncherToggle), // Ctrl+Space
            0x23 if self.alt_held && !was_ext => {
                return Ok(WmInputEvent::FocusChanged(wm.focus_dir(FocusDir::Left)));
            }
            0x26 if self.alt_held && !was_ext => {
                return Ok(WmInputEvent::FocusChanged(wm.focus_dir(FocusDir::Right)));
            }
            0x24 if self.alt_held && !was_ext => {
                return Ok(WmInputEvent::FocusChanged(wm.focus_dir(FocusDir::Down)));
            }
            0x25 if self.alt_held && !was_ext => {
                return Ok(WmInputEvent::FocusChanged(wm.focus_dir(FocusDir::Up)));
            }
            0x32 if self.alt_held && !was_ext => {
                let _ = wm.toggle_layout()?;
                return Ok(WmInputEvent::LayoutToggled);
            }
            _ => {
                let _ = parse_scancode(sc);
            }
        }
        Ok(WmInputEvent::None)
    }

    pub fn tick_key_repeat(&mut self) -> Option<char> {
        self.repeat.tick()
    }

    /// Update hardware pointer coordinates from 3-byte PS/2 mouse packet (16x16 cursor bounds).
    pub fn process_ps2_mouse_delta(&mut self, pkt: [u8; 3]) -> Result<bool, &'static str> {
        self.process_ps2_mouse_delta_clamped(pkt, SCREEN_W, SCREEN_H)
    }

    /// Update hardware pointer coordinates clamped to native framebuffer bounds `(max_w, max_h)`.
    pub fn process_ps2_mouse_delta_clamped(
        &mut self,
        pkt: [u8; 3],
        max_w: usize,
        max_h: usize,
    ) -> Result<bool, &'static str> {
        let ev = parse_mouse_packet(&pkt)?;
        let bw = max_w.max(16) - 16;
        let bh = max_h.max(16) - 16;
        let nx = (self.cursor_x as i32 + ev.dx as i32).clamp(0, bw as i32);
        let ny = (self.cursor_y as i32 - ev.dy as i32).clamp(0, bh as i32);
        self.cursor_x = nx as usize;
        self.cursor_y = ny as usize;
        Ok(ev.left_button)
    }

    /// Update hardware pointer directly from VMMouse absolute coordinates (`0..65535`).
    pub fn process_vmmouse_abs(
        &mut self,
        raw_x: u16,
        raw_y: u16,
        left_button: bool,
        max_w: usize,
        max_h: usize,
    ) -> bool {
        let bw = max_w.max(16) - 16;
        let bh = max_h.max(16) - 16;
        self.cursor_x = ((raw_x as usize) * max_w.saturating_sub(1) / 65535).min(bw);
        self.cursor_y = ((raw_y as usize) * max_h.saturating_sub(1) / 65535).min(bh);
        left_button
    }

    /// Update hardware pointer coordinates AND apply `80x60` mouse focus (hover or click inside tile).
    pub fn process_ps2_mouse_wm(
        &mut self,
        pkt: [u8; 3],
        wm: &mut GridWmState,
    ) -> Result<(bool, Option<PaneId>), &'static str> {
        let ev = parse_mouse_packet(&pkt)?;
        let moved = ev.dx != 0 || ev.dy != 0;
        let nx = (self.cursor_x as i32 + ev.dx as i32).clamp(0, (SCREEN_W - 16) as i32);
        let ny = (self.cursor_y as i32 - ev.dy as i32).clamp(0, (SCREEN_H - 16) as i32);
        self.cursor_x = nx as usize;
        self.cursor_y = ny as usize;

        let lx = self.cursor_x * 640 / SCREEN_W.max(1);
        let ly = self.cursor_y * 480 / SCREEN_H.max(1);
        let focused = if ev.left_button || moved {
            wm.focus_at_logical_px(lx, ly)
        } else {
            None
        };
        Ok((ev.left_button, focused))
    }

    /// Process 4-byte IntelliMouse packet (cursor move/focus + scroll wheel delta on hovered tile).
    pub fn process_ps2_wheel_wm(
        &mut self,
        pkt: [u8; 4],
        wm: &mut GridWmState,
    ) -> Result<(bool, i8, Option<PaneId>), &'static str> {
        let ev = parse_mouse_packet_intellimouse(&pkt)?;
        let moved = ev.dx != 0 || ev.dy != 0;
        let nx = (self.cursor_x as i32 + ev.dx as i32).clamp(0, (SCREEN_W - 16) as i32);
        let ny = (self.cursor_y as i32 - ev.dy as i32).clamp(0, (SCREEN_H - 16) as i32);
        self.cursor_x = nx as usize;
        self.cursor_y = ny as usize;

        let lx = self.cursor_x * 640 / SCREEN_W.max(1);
        let ly = self.cursor_y * 480 / SCREEN_H.max(1);
        let focused = if ev.left_button || moved {
            wm.focus_at_logical_px(lx, ly)
        } else {
            None
        };
        let scroll_pane = if ev.wheel != 0 {
            wm.scroll_at_logical_px(lx, ly, ev.wheel).map(|(p, _)| p)
        } else {
            None
        };
        Ok((ev.left_button, ev.wheel, focused.or(scroll_pane)))
    }

    /// Convert hardware pointer position to `640x480` logical pixels.
    pub fn logical_cursor(&self) -> (usize, usize) {
        (
            self.cursor_x * 640 / SCREEN_W.max(1),
            self.cursor_y * 480 / SCREEN_H.max(1),
        )
    }

    /// Invoke Quick-Settings toggle ONLY if Trusted Input Path (`sas_armed`) is active.
    pub fn dispatch_toggle_click(
        &self,
        layout: &TileLayout,
        persona: &mut PersonaManager,
        from_trusted_hw: bool,
    ) -> Result<QuickToggleId, &'static str> {
        if !from_trusted_hw || !self.sas_armed {
            return Err("SECURITY BLOCK: Untrusted toggle attempt rejected (SAS not armed)");
        }
        let target = layout
            .hit_test_toggle(self.cursor_x, self.cursor_y)
            .ok_or("No Quick-Settings control under cursor")?;

        match target {
            QuickToggleId::Wifi => persona.toggle_wifi(),
            QuickToggleId::Bluetooth => persona.toggle_bluetooth(),
            QuickToggleId::Vpn => persona.toggle_vpn(),
            QuickToggleId::Tor => persona.toggle_tor(),
            QuickToggleId::Persona => {
                let next = match persona.active {
                    PersonaId::AnonTor => PersonaId::WorkWireGuard,
                    PersonaId::WorkWireGuard => PersonaId::ResearchEphemeral,
                    PersonaId::ResearchEphemeral => PersonaId::AnonTor,
                };
                persona.switch_to(next)?;
            }
            QuickToggleId::Camera => return persona.attempt_toggle_sensor(true).map(|_| target),
            QuickToggleId::Mic => return persona.attempt_toggle_sensor(false).map(|_| target),
        }
        Ok(target)
    }
}
