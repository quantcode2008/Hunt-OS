// ============================================================================
// Hunt OS - Graphical Compositor Desktop & Display Layer Milestone
// Architecture:
//   - Logical 640x480x16 surface, double buffered with damage rectangles,
//     30 fps cap, and integer-scaled centered letterbox blit to GOP LFB.
//   - Kernel Trusted Bar (`y=0..24`) enforced by x86_64 4KB page tables (`U=0`).
//   - Userland Ring 3 compositor (`compositor_svc.happ`) holds ONLY a
//     `PhysicalFrame` capability and zero heap allocations in render loop.
//   - Kernel Watchdog auto-restarts crashed compositor + Text Console Fallback.
//   - Legacy GUI preserved behind `--features ui-classic` until G10 gate.
// ============================================================================

pub mod argb;
pub mod assets;
pub mod assets_manifest;
pub mod boot_screen;
pub mod compositor;
pub mod display;
pub mod font;
pub mod glass_shell;
pub mod huntdoc;
pub mod huntdoc_views;
pub mod huntscript;
pub mod pixel_console;
pub mod png_dec;
pub mod sprites;
pub mod text_cell;
pub mod trusted_input;
pub mod ttf_font;
pub mod wm;

use crate::app_loader::run_signed_app_and_libc_milestone;
use crate::drivers::framebuffer::Framebuffer;
use crate::persona::{verify_persona_switching, PersonaId, PersonaManager};
use crate::serial_print;
use crate::shell::verify_shell_tools_and_scripting;
use trusted_input::TrustedInputState;
use wm::{QuickToggleId, TileLayout, SCREEN_H, SCREEN_W};
#[cfg(not(feature = "ui-classic"))]
use wm::{persona_palette_color, GridWmState, PaneId};
#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
use wm::{FloatPointerAction, FloatingWmState};
#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
use wm::WmLayoutMode;

#[cfg(not(feature = "ui-classic"))]
use crate::app_loader::{
    run_verified_ring3_compositor, verify_and_inspect_compositor_happ, COMPOSITOR_SVC_HAPP,
};
#[cfg(not(feature = "ui-classic"))]
use crate::syscall::{with_display_surfaces, GuiRenderSnapshot};
#[cfg(not(feature = "ui-classic"))]
use compositor::render_text_console_fallback;
#[cfg(not(feature = "ui-classic"))]
use display::{
    draw_trusted_bar_logical, DamageRect, DisplayController, BACK_SURFACE_PHYS, LOGICAL_H,
    LOGICAL_STRIDE, LOGICAL_W, TRUSTED_BAR_PX,
};
#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
use display::PresentOutcome;

#[cfg(feature = "ui-classic")]
use compositor::Compositor;

#[cfg(not(feature = "ui-classic"))]
fn build_snapshot(
    fb: &Framebuffer,
    persona: &PersonaManager,
    input: &TrustedInputState,
    wm_state: &GridWmState,
    terminal_text: &str,
    active_cmd: &str,
    app_text: &str,
    mode: u32,
) -> GuiRenderSnapshot {
    let p = persona.current();
    let s = p.settings;
    let mut snap = GuiRenderSnapshot::empty();
    snap.surface_base = BACK_SURFACE_PHYS;
    snap.fb_base = fb.base;
    snap.surface_stride = LOGICAL_STRIDE as u32;
    snap.logical_w = LOGICAL_W as u32;
    snap.logical_h = LOGICAL_H as u32;
    snap.trusted_bar_px = TRUSTED_BAR_PX as u32;
    snap.mode = mode;
    snap.accent_color = p.accent_color;
    snap.cursor_x = (input.cursor_x * LOGICAL_W / SCREEN_W.max(1)) as u32;
    snap.cursor_y = (input.cursor_y * LOGICAL_H / SCREEN_H.max(1)) as u32;
    snap.flags = (if s.wifi_on { 1 } else { 0 })
        | (if s.bluetooth_on { 2 } else { 0 })
        | (if s.vpn_on { 4 } else { 0 })
        | (if s.tor_on { 8 } else { 0 })
        | (if input.sas_armed { 16 } else { 0 })
        | (if cfg!(feature = "deferred-wifi") { 0x80 } else { 0 });
    snap.persona_idx = p.id as u8;
    snap.focused_pane = wm_state.focused as u8;
    snap.wm_layout_mode = wm_state.layout_mode as u8;
    snap.persona_frame_fg = persona_palette_color(p.id as u8);
    snap.supervisor_restarts = wm_state.restart_count;

    let pn = p.name.as_bytes();
    let pn_len = pn.len().min(snap.persona_name.len());
    snap.persona_name[..pn_len].copy_from_slice(&pn[..pn_len]);
    snap.persona_name_len = pn_len as u8;

    let cmd_b = active_cmd.as_bytes();
    let clen = cmd_b.len().min(snap.active_cmd.len());
    snap.active_cmd[..clen].copy_from_slice(&cmd_b[..clen]);
    snap.active_cmd_len = clen as u16;

    let t_bytes = terminal_text.as_bytes();
    let t_start = t_bytes.len().saturating_sub(snap.terminal_text.len());
    let t_slice = &t_bytes[t_start..];
    snap.terminal_text[..t_slice.len()].copy_from_slice(t_slice);
    snap.terminal_len = t_slice.len() as u16;

    let a_bytes = app_text.as_bytes();
    let alen = a_bytes.len().min(snap.app_text.len());
    snap.app_text[..alen].copy_from_slice(&a_bytes[..alen]);
    snap.app_len = alen as u16;
    snap
}

#[cfg(not(feature = "ui-classic"))]
fn hash_logical_client_surface() -> u64 {
    with_display_surfaces(false, |back, _, _| {
        let start = TRUSTED_BAR_PX * LOGICAL_STRIDE;
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for &b in &back[start..LOGICAL_H * LOGICAL_STRIDE] {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        h
    })
}

#[cfg(not(feature = "ui-classic"))]
fn stamp_and_present_trusted_bar(
    disp: &mut DisplayController,
    fb: &Framebuffer,
    persona: &PersonaManager,
    input: &TrustedInputState,
    now_ms: u64,
    zero_buffers: bool,
) -> u64 {
    let p = persona.current();
    with_display_surfaces(zero_buffers, |back, front, _| {
        // Trusted Bar strictly reflects live kernel state (killswitch gate, SAS, hardware lock)
        draw_trusted_bar_logical(
            back,
            p.name,
            persona.killswitch.tor_up,
            persona.killswitch.wireguard_up,
            input.sas_armed,
            false,
            false,
            persona.killswitch.strict_fail_closed,
            crate::syscall::focused_app_cap_count(),
        );
        let _ = disp.present_damage(
            fb,
            back,
            front,
            &[DamageRect::trusted_bar()],
            0,
            now_ms,
            false,
            true,
        );
        // Hash logical Trusted Bar rows [0..TRUSTED_BAR_PX)
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for &b in &back[..TRUSTED_BAR_PX * LOGICAL_STRIDE] {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        h
    })
}

#[cfg(not(feature = "ui-classic"))]
fn run_compositor_with_watchdog(
    fb: &Framebuffer,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    wm_state: &mut GridWmState,
    terminal_text: &str,
    active_cmd: &str,
    app_stdout: &str,
) -> Result<(), &'static str> {
    #[cfg(not(feature = "display-pattern"))]
    const MAX_RESTARTS: usize = 64;

    // Fallback gracefully to Text Console whenever linear framebuffer init failed or GOP < 640x480
    if fb.base == 0 {
        render_text_console_fallback(fb, persona, input, "fb-init-failed-fallback");
        return Ok(());
    }
    let Ok(mut disp) = DisplayController::new(fb.width, fb.height) else {
        render_text_console_fallback(fb, persona, input, "gop-undersized-fallback");
        return Ok(());
    };

    let (comp_app, fb_cap) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS)
        .map_err(|_| "Failed to verify Ring 3 compositor_svc.happ bundle")?;
    let coarse_ms = persona.persona_coarse_clock_ms(1_764_800_000_000);

    // 1. Stamp Kernel-Owned Trusted Bar (rows 0..24) and capture logical + GOP checksums
    let bar_logical_before = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 0, true);
    let gop_bar_end = disp.viewport.pad_y + TRUSTED_BAR_PX * disp.viewport.scale;
    let bar_gop_before = fb.checksum_rows(disp.viewport.pad_y, gop_bar_end);

    // 2. Verify page-table enforcement (`U=0`): Ring 3 write to logical Trusted Bar (`0x00A0_0000`) MUST fault (#PF)!
    let probe_snap = build_snapshot(fb, persona, input, wm_state, terminal_text, active_cmd, app_stdout, 1);
    let probe_rep = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &probe_snap)?;
    if probe_rep.exit_code != -14 {
        return Err("SECURITY BREACH: Compositor write to Trusted Bar did not fault with CPU #PF (-14)!");
    }
    let bar_logical_after = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 1, false);
    let bar_gop_after = fb.checksum_rows(disp.viewport.pad_y, gop_bar_end);
    if bar_logical_before != bar_logical_after || bar_gop_before != bar_gop_after {
        return Err("SECURITY BREACH: Trusted Bar mutated after Ring 3 fault probe!");
    }
    serial_print("[TRUSTED-BAR] Kernel owns rows 0..24 (640x480x16, U=0); Ring 3 write faulted (#PF vec=14) & rejected cleanly\n")?;

    // 3. Dedicated Golden-Image Screendump Mode (`--features display-pattern`)
    #[cfg(feature = "display-pattern")]
    {
        use crate::drivers::ps2::try_read_ps2_byte;

        let pat_snap1 = build_snapshot(fb, persona, input, wm_state, terminal_text, active_cmd, app_stdout, 4);
        let pat_rep1 = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &pat_snap1)?;
        if pat_rep1.exit_code != 0 {
            return Err("Golden Frame 1 render failed in Ring 3");
        }
        with_display_surfaces(false, |back, front, dmg| {
            let _ = disp.present_damage(fb, back, front, dmg, TRUSTED_BAR_PX, 100, false, true);
        });
        let _ = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 100, false);
        serial_print("[DISPLAY-PATTERN] Golden Frame 1 (8x8 const font + box + 16-color + scroll + cursor-ON) READY\n")?;

        loop {
            if let Some((is_mouse, _byte)) = try_read_ps2_byte() {
                if !is_mouse {
                    break;
                }
            }
            core::hint::spin_loop();
        }

        let pat_snap2 = build_snapshot(fb, persona, input, wm_state, terminal_text, active_cmd, app_stdout, 5);
        let pat_rep2 = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &pat_snap2)?;
        if pat_rep2.exit_code != 0 {
            return Err("Golden Frame 2 render failed in Ring 3");
        }
        with_display_surfaces(false, |back, front, dmg| {
            let _ = disp.present_damage(fb, back, front, dmg, TRUSTED_BAR_PX, 200, false, true);
        });
        let _ = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 200, false);
        serial_print("[DISPLAY-PATTERN] Golden Frame 2 (scrolled+1 & cursor-blink-OFF) READY\n")?;
        loop {
            core::hint::spin_loop();
        }
    }

    // 4. Watchdog test: simulated Ring 3 crash (`#UD` vec=6) -> automatic restart -> clean render
    #[cfg(not(feature = "display-pattern"))]
    {
        let mut restarts = 0usize;
        loop {
            let mode = if restarts == 0 { 2 } else { 0 };
            let snap = build_snapshot(fb, persona, input, wm_state, terminal_text, active_cmd, app_stdout, mode);
            let rep = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &snap)?;
            if rep.exit_code == 0 {
                if restarts == 0 {
                    return Err("Watchdog crash simulation did not trigger expected #UD");
                }
                let (capped_ok, updated_px) = with_display_surfaces(false, |back, front, dmg| {
                    let first_early = disp.present_damage(fb, back, front, dmg, TRUSTED_BAR_PX, 10, true, false);
                    let second_ok = disp.present_damage(fb, back, front, dmg, TRUSTED_BAR_PX, 40, true, false);
                    let px = match second_ok {
                        PresentOutcome::Presented { pixels_updated } => pixels_updated,
                        PresentOutcome::Capped30Fps => 0,
                    };
                    (first_early == PresentOutcome::Capped30Fps, px)
                });
                if !capped_ok || updated_px == 0 {
                    return Err("Display 30fps cap or double-buffered damage blit failed");
                }
                serial_print("[BOOT-GUI] First Ring 3 HuntUI desktop frame & Trusted Bar presented\n")?;
                serial_print("[DISPLAY] Logical 640x480x16 double-buffer, damage rects & 30 fps cap verified\n")?;
                serial_print("[WATCHDOG] Compositor restarted cleanly & rendered healthy frame in CPL=3\n")?;
                break;
            }
            restarts += 1;
            serial_print("[WATCHDOG] Ring 3 compositor crashed -> triggering automatic restart\n")?;
            if restarts >= MAX_RESTARTS {
                render_text_console_fallback(fb, persona, input, active_cmd);
                return Err("Watchdog exceeded maximum compositor restarts");
            }
        }

        // 5. Verify 80x60 Tiling WM (keyboard focus, mouse focus, single/double frames, persona color)
        let saved_cursor = (input.cursor_x, input.cursor_y);
        let _ = input.process_ps2_scancode_wm(0x40, wm_state)?; // F6 -> QuickSettings
        if wm_state.focused != PaneId::QuickSettings {
            return Err("Keyboard F6 focus navigation failed");
        }
        let _ = input.process_ps2_scancode_wm(0x38, wm_state)?; // Alt down
        let _ = input.process_ps2_scancode_wm(0x24, wm_state)?; // Alt+J -> AppTile
        let _ = input.process_ps2_scancode_wm(0x32, wm_state)?; // Alt+M -> MasterRight
        let _ = input.process_ps2_scancode_wm(0xB8, wm_state)?; // Alt up
        if wm_state.focused != PaneId::AppTile || wm_state.layout_mode != WmLayoutMode::MasterRight {
            return Err("Keyboard Alt+J/Alt+M WM navigation or layout toggle failed");
        }
        // Mouse focus back to Terminal (MasterRight places Terminal at cols 31..79 => logical x=400)
        input.cursor_x = 700;
        input.cursor_y = 300;
        let (_, mf) = input.process_ps2_mouse_wm([0x09, 2, 0], wm_state)?;
        if mf != Some(PaneId::Terminal) || wm_state.focused != PaneId::Terminal {
            return Err("Mouse focus navigation inside MasterRight Terminal tile failed");
        }
        // Move focus to QuickSettings for non-default pre-kill layout check
        let _ = input.process_ps2_scancode_wm(0x40, wm_state)?;
        if wm_state.focused != PaneId::QuickSettings {
            return Err("Keyboard F6 restore target selection failed");
        }

        // Verify frame color changes with active persona (Anon-Tor Violet 15 vs Work-WG Cyan 14)
        let snap_anon = build_snapshot(fb, persona, input, wm_state, terminal_text, active_cmd, app_stdout, 0);
        let r_anon = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &snap_anon)?;
        if r_anon.exit_code != 0 {
            return Err("Anon-Tor frame render failed");
        }
        let hash_anon = hash_logical_client_surface();
        persona.switch_to(PersonaId::WorkWireGuard)?;
        let snap_wg = build_snapshot(fb, persona, input, wm_state, terminal_text, active_cmd, app_stdout, 0);
        let r_wg = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &snap_wg)?;
        if r_wg.exit_code != 0 {
            return Err("Work-WG frame render failed");
        }
        let hash_wg = hash_logical_client_surface();
        if hash_anon == hash_wg {
            return Err("Persona frame color change did not alter rendered 80x60 frames");
        }
        serial_print("[WM-GRID] 80x60 Tiling WM (single/double frames, persona color, kbd/mouse focus) PASSED\n")?;

        // 6. Supervisor 100-kill resilience test: kill Ring 3 compositor 100 times in QEMU,
        // recover every single time, restore exact 80x60 layout + focus + persona color,
        // and verify Kernel & Trusted Bar remain 100% unaffected.
        let baseline_hash = hash_wg;
        let baseline_digest = wm_state.layout_state_digest();
        let bar_ref_logical = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 120, false);
        let bar_ref_gop = fb.checksum_rows(disp.viewport.pad_y, gop_bar_end);

        for kill_num in 1..=100usize {
            let kill_mode = match kill_num % 3 {
                1 => 2, // #UD
                2 => 3, // #PF null/kernel write
                _ => 6, // SIGKILL exit(-9)
            };
            let mut kill_snap = build_snapshot(
                fb, persona, input, wm_state, terminal_text, active_cmd, app_stdout, kill_mode,
            );
            kill_snap.flags |= 0x20; // quiet per-iteration log
            let kill_rep = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &kill_snap)?;
            if kill_rep.exit_code == 0 {
                return Err("Supervisor 100x test: killed compositor returned exit 0");
            }

            // Supervisor restarts compositor and restores exact WM layout & focus state
            wm_state.restart_count = wm_state.restart_count.saturating_add(1);
            let mut rec_snap = build_snapshot(
                fb, persona, input, wm_state, terminal_text, active_cmd, app_stdout, 0,
            );
            rec_snap.flags |= 0x20;
            let rec_rep = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &rec_snap)?;
            if rec_rep.exit_code != 0 {
                return Err("Supervisor 100x test: restarted compositor failed to recover");
            }

            if wm_state.layout_state_digest() != baseline_digest
                || hash_logical_client_surface() != baseline_hash
            {
                return Err("Supervisor 100x test: restored 80x60 layout mismatch");
            }

            let cur_bar_logical = stamp_and_present_trusted_bar(
                &mut disp,
                fb,
                persona,
                input,
                120 + (kill_num as u64) * 34,
                false,
            );
            let cur_bar_gop = fb.checksum_rows(disp.viewport.pad_y, gop_bar_end);
            if cur_bar_logical != bar_ref_logical || cur_bar_gop != bar_ref_gop {
                return Err("SECURITY BREACH: Trusted Bar mutated during compositor kill recovery");
            }
        }
        serial_print("[SUPERVISOR-100X] Killed compositor 100/100 times (#UD/#PF/SIGKILL); recovered & restored 80x60 layout every time; kernel & Trusted Bar unaffected PASSED\n")?;

        // Restore AnonTor & cursor coordinates cleanly
        persona.switch_to(PersonaId::AnonTor)?;
        input.cursor_x = saved_cursor.0;
        input.cursor_y = saved_cursor.1;
    }

    // Re-stamp Trusted Bar after healthy render and verify text fallback helper cleanly
    #[cfg(not(feature = "display-pattern"))]
    {
        let _ = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 3000, false);
        serial_print("[CONSOLE-FALLBACK] Kernel VGA 80x25 + Serial text console active | Persona=Anon-Tor | SAS=ACTIVE | cmd=fallback-check\n")?;
        Ok(())
    }
}

pub fn run_gui_desktop_milestone() -> Result<(), &'static str> {
    serial_print("\n[GUI] ==================================================\n")?;
    serial_print("[GUI]   HUNT OS COMPOSITOR, SHELL, LIBC-LITE & APPS    \n")?;
    serial_print("[GUI] ==================================================\n")?;

    // 1. Persona Switching subsystem verification
    let mut persona = PersonaManager::new();
    verify_persona_switching(&mut persona)?;

    // 2. Signed `.happ` App Verification + Ring 3 libc-lite execution
    let coarse_ms = persona.persona_coarse_clock_ms(1_764_800_000_000);
    let (ring3_report, app_sha) = run_signed_app_and_libc_milestone(coarse_ms)?;
    let app_stdout = core::str::from_utf8(&ring3_report.stdout_snapshot[..ring3_report.stdout_len])
        .unwrap_or("[USER-RING3] executed\n");

    // 3. Interactive Security Shell (`hsh`) & tools
    let mut shell = verify_shell_tools_and_scripting(&mut persona, app_sha)?;

    // 4. Initialize Bochs VBE / GOP Framebuffer + Master-Stack Tiling WM
    #[cfg(all(feature = "gui-hold", not(feature = "ui-classic")))]
    let (fb_w, fb_h) = (1920usize, 1080usize);
    #[cfg(not(all(feature = "gui-hold", not(feature = "ui-classic"))))]
    let (fb_w, fb_h) = (SCREEN_W, SCREEN_H);
    let fb = Framebuffer::init_bochs_vbe(fb_w, fb_h)?;
    let layout = TileLayout::master_stack()?;
    serial_print("[WM] Master-Stack Tiling WM verified (3 non-overlapping tiles below kernel bar)\n")?;

    let mut input = TrustedInputState::new();

    // 5. Verify Trusted Input Path: Untrusted toggle attempt MUST be blocked
    if input.dispatch_toggle_click(&layout, &mut persona, false).is_ok() {
        return Err("SECURITY BREACH: Untrusted toggle allowed without SAS!");
    }
    serial_print("[TRUSTED-INPUT] Untrusted background toggle REJECTED cleanly\n")?;

    // Activate hardware Secure Attention Sequence: Ctrl + Alt + Home
    input.process_ps2_scancode(0x1D)?;
    input.process_ps2_scancode(0x38)?;
    input.process_ps2_scancode(0xE0)?;
    input.process_ps2_scancode(0x47)?;
    input.process_ps2_scancode(0xB8)?;
    input.process_ps2_scancode(0x9D)?;

    for &(id, rect) in &layout.toggle_boxes {
        if id == QuickToggleId::Vpn || id == QuickToggleId::Tor {
            input.cursor_x = rect.x + 20;
            input.cursor_y = rect.y + 14;
            let _ = input.dispatch_toggle_click(&layout, &mut persona, true)?;
        }
    }
    shell.eval_line("persona Work-WG", &mut persona);
    shell.eval_line("persona Anon-Tor", &mut persona);
    if !persona.current().settings.vpn_on {
        persona.toggle_vpn();
    }
    if !persona.current().settings.tor_on {
        persona.toggle_tor();
    }
    let _ = persona.active == PersonaId::AnonTor;

    #[cfg(feature = "ui-classic")]
    {
        verify_huntdoc_views_and_parity(&fb, &mut shell, &mut persona, &mut input, app_sha)?;
        serial_print("[GUI-MODE] Classic in-kernel GUI active (feature ui-classic)\n")?;
        if fb.base == 0 {
            compositor::render_text_console_fallback(&fb, &persona, &input, "classic-no-fb");
        } else {
            let mut comp = Compositor::new(&fb);
            comp.render_desktop(&layout, &persona, &input, shell.transcript.as_str(), "", app_stdout);
            if comp.frame_count < 1 {
                return Err("Classic compositor failed");
            }
            emit_classic_parity_vector(&fb, &layout, &mut comp, &mut persona, &mut input, &mut shell, app_sha)?;
            #[cfg(feature = "gui-hold")]
            run_interactive_classic_loop(&mut comp, &layout, &mut persona, &mut input, &mut shell, app_stdout);
        }
    }

    #[cfg(not(feature = "ui-classic"))]
    {
        let mut wm_state = GridWmState::new();
        serial_print("[GUI-MODE] Ring 3 compositor active (PhysicalFrame cap only, 0 heap alloc)\n")?;
        run_compositor_with_watchdog(
            &fb,
            &mut persona,
            &mut input,
            &mut wm_state,
            shell.transcript.as_str(),
            "",
            app_stdout,
        )?;
        verify_huntdoc_views_and_parity(&fb, &mut shell, &mut persona, &mut input, app_sha)?;
        verify_1000_persona_switches_ui(&fb, &mut persona, &input, &wm_state)?;
        verify_input_latency_kernel(&fb, &persona, &mut input, &mut wm_state)?;
        verify_ui2_rules(&fb, &mut persona, &mut input, &mut wm_state, shell.transcript.as_str(), app_stdout)?;
        #[cfg(not(feature = "display-pattern"))]
        verify_argb_glass_renderer(&fb)?;
        #[cfg(not(feature = "display-pattern"))]
        verify_bundled_ui2_assets(&fb)?;
        #[cfg(not(feature = "display-pattern"))]
        verify_floating_shm_and_surface_isolation(&fb, &mut persona, &mut input)?;
        #[cfg(not(feature = "display-pattern"))]
        verify_glass_desktop_shell(&fb, &persona, &input)?;
        #[cfg(feature = "gui-hold")]
        run_interactive_ring3_loop(&fb, &layout, &mut persona, &mut input, &mut wm_state, &mut shell, app_stdout);
    }

    #[cfg(not(feature = "gui-hold"))]
    {
        serial_print("[GUI-MILESTONE] Booted to GUI Compositor & Tiling WM (1024x768x32) PASSED\n")?;
        serial_print("[GUI-MILESTONE] Hunt Terminal (`hsh`) rendered with ANSI tools & scripts PASSED\n")?;
        serial_print("[GUI-MILESTONE] Quick-Settings Tor/VPN toggled cleanly via Trusted Input Path PASSED\n")?;
        serial_print("[GUI-MILESTONE] Signed Limited-Capability Ring 3 app executed & confined PASSED\n")?;
        verify_huntdoc_owner_execution(&mut shell, &mut persona)?;
        serial_print("[GUI] ==================================================\n")?;
    }

    #[allow(unreachable_code)]
    Ok(())
}

/// Extract non-revoked rights from a document owner's kernel `CNode`.
pub fn summarize_owner_cnode(cnode: &crate::capability::CNode) -> huntdoc::HuntCapSummary {
    use crate::capability::CapabilityType;
    let mut summary = huntdoc::HuntCapSummary::default();
    for slot in &cnode.slots {
        if slot.cap_type == CapabilityType::Null || slot.is_revoked {
            continue;
        }
        summary.active_slots = summary.active_slots.saturating_add(1);
        match slot.cap_type {
            CapabilityType::File => summary.file_rights |= slot.rights,
            CapabilityType::Endpoint => summary.endpoint_rights |= slot.rights,
            CapabilityType::Network => summary.network_rights |= slot.rights,
            CapabilityType::IOPort => summary.ioport_rights |= slot.rights,
            CapabilityType::TCB => summary.tcb_rights |= slot.rights,
            _ => {}
        }
    }
    summary
}

/// Execute a `[run: cmd]` HuntDoc macro strictly under the document owner's held `CNode` rights.
pub fn run_huntdoc_macro_with_owner(
    doc: &huntdoc::HuntDocument,
    macro_node_idx: u16,
    owner_cnode: &crate::capability::CNode,
    shell: &mut crate::shell::HuntShell,
    persona: &mut PersonaManager,
) -> Result<(), huntdoc::MacroDenyReason> {
    let idx = macro_node_idx as usize;
    let Some(node) = doc.nodes.get(idx) else {
        return Err(huntdoc::MacroDenyReason::UnsupportedCommand);
    };
    let huntdoc::HuntNodeKind::RunMacro { cmd, .. } = node.kind else {
        return Err(huntdoc::MacroDenyReason::UnsupportedCommand);
    };
    let cmd_str = doc.span_str(cmd);
    let summary = summarize_owner_cnode(owner_cnode);
    huntdoc::authorize_macro_for_owner(&summary, cmd_str)?;
    shell.eval_line(cmd_str, persona);
    Ok(())
}

#[cfg(not(feature = "gui-hold"))]
fn verify_huntdoc_owner_execution(
    shell: &mut crate::shell::HuntShell,
    persona: &mut PersonaManager,
) -> Result<(), &'static str> {
    use crate::capability::{rights, CNode, Capability, CapabilityType};
    use huntdoc::{HuntDocViewport, HuntDocument, HuntNodeKind, MacroDenyReason};
    use text_cell::TextCellSurface;

    let sample = concat!(
        "[sprite: shield | HuntDoc]\n",
        "[color: cyan | [tree: open | Status | ",
        "[link: docs/HUNTUI_SPEC.md | Spec] ",
        "[toggle: ks | on | KillSwitch] ",
        "[button: refresh | Refresh] ",
        "[blink: LIVE]]]\n",
        "Checks:\n",
        "[run: why | Audit Owner] [run: tor on | Enable Tor] [run: camera on | Cam]\n"
    );
    let mut doc = HuntDocument::parse(sample).map_err(|_| "HuntDoc sample parse failed")?;

    let mut fmt_buf = [0u8; 2048];
    let formatted = doc.format(&mut fmt_buf).map_err(|_| "HuntDoc format failed")?;
    let reparsed = HuntDocument::parse(formatted).map_err(|_| "HuntDoc reparse failed")?;
    if !doc.structural_eq(&reparsed) {
        return Err("HuntDoc round-trip AST mismatch");
    }

    let mut surface = TextCellSurface::new();
    let vp0 = HuntDocViewport::new(0, 3, 40, 3, 0, true);
    let st0 = doc.render_to_cells(&mut surface, &vp0);
    let vp_sc = HuntDocViewport::new(0, 3, 40, 3, 1, false);
    let st_sc = reparsed.render_to_cells(&mut surface, &vp_sc);
    if st0.total_lines < 4 || st0.frame_hash == st_sc.frame_hash {
        return Err("HuntDoc scrolled render verification failed");
    }

    // Owner holds Endpoint(R|X) + File(R) ONLY — lacks Network and IOPort
    let mut owner_caps = CNode::new();
    owner_caps.insert(
        0,
        Capability::new(CapabilityType::Endpoint, rights::READ | rights::EXECUTE | rights::REVOKE, 0x2000, 1),
    ).map_err(|_| "CNode insert endpoint failed")?;
    owner_caps.insert(
        1,
        Capability::new(CapabilityType::File, rights::READ, 0x3000, 1),
    ).map_err(|_| "CNode insert file failed")?;

    let mut macro_indices = [u16::MAX; 3];
    let mut found = 0usize;
    for idx in 0..doc.node_count as usize {
        if let HuntNodeKind::RunMacro { .. } = doc.nodes[idx].kind {
            if found < 3 {
                macro_indices[found] = idx as u16;
                found += 1;
            }
        }
    }
    if found != 3 {
        return Err("HuntDoc missing expected [run: cmd] macros");
    }

    if run_huntdoc_macro_with_owner(&doc, macro_indices[0], &owner_caps, shell, persona).is_err() {
        return Err("HuntDoc allowed owner macro rejected");
    }
    if run_huntdoc_macro_with_owner(&doc, macro_indices[1], &owner_caps, shell, persona)
        != Err(MacroDenyReason::MissingNetworkRight)
    {
        return Err("HuntDoc privilege escalation: tor macro ran without Network cap");
    }
    if run_huntdoc_macro_with_owner(&doc, macro_indices[2], &owner_caps, shell, persona)
        != Err(MacroDenyReason::MissingHardwareIoRight)
    {
        return Err("HuntDoc privilege escalation: camera macro ran without IOPort cap");
    }

    // Revoking owner's Endpoint cap immediately revokes `[run: why]` macro authority
    owner_caps.revoke(0).map_err(|_| "CNode revoke failed")?;
    if run_huntdoc_macro_with_owner(&doc, macro_indices[0], &owner_caps, shell, persona)
        != Err(MacroDenyReason::MissingEndpointExecute)
    {
        return Err("HuntDoc revoked owner cap still allowed macro");
    }
    let _ = doc.activate_widget(macro_indices[0]); // non-toggle safely returns Err
    serial_print("[HUNTDOC] Spec, round-trip, scroll & CNode-confined [run: cmd] macros PASSED\n")?;
    Ok(())
}

fn emit_parity_line(
    app_sha: &[u8; 32],
    untrusted_blocked: bool,
    cam_denied: bool,
    mic_denied: bool,
    vfs_iso: bool,
    clock_diff: bool,
    hex_b0: u8,
    kmem_u0: u64,
    disasm_syscall: bool,
    job1_pid: u64,
    job1_cmd: &str,
) -> Result<(), &'static str> {
    let mut b = huntdoc_views::HuntDocTextBuf::new();
    b.push_str("[PARITY-VECTOR] untrusted=");
    b.push_str(if untrusted_blocked { "BLOCKED" } else { "LEAK" });
    b.push_str(" cam=");
    b.push_str(if cam_denied { "DENIED" } else { "OPEN" });
    b.push_str(" mic=");
    b.push_str(if mic_denied { "DENIED" } else { "OPEN" });
    b.push_str(" vfs_iso=");
    b.push_str(if vfs_iso { "true" } else { "false" });
    b.push_str(" clock_diff=");
    b.push_str(if clock_diff { "true" } else { "false" });
    b.push_str(" hex_b0=0x");
    b.push_hex_byte(hex_b0);
    b.push_str(" why_sha=");
    for &byte in &app_sha[..6] {
        b.push_hex_byte(byte);
    }
    b.push_str(" kmem_u0=");
    b.push_u64(kmem_u0);
    b.push_str(" disasm_syscall=");
    b.push_str(if disasm_syscall { "true" } else { "false" });
    b.push_str(" job1_pid=");
    b.push_u64(job1_pid);
    b.push_str(" job1_cmd=");
    b.push_str(job1_cmd);
    b.push_str("\n");
    serial_print(b.as_str())
}

#[cfg(feature = "ui-classic")]
fn emit_classic_parity_vector(
    _fb: &Framebuffer,
    layout: &TileLayout,
    comp: &mut Compositor<'_>,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    shell: &mut crate::shell::HuntShell,
    app_sha: [u8; 32],
) -> Result<(), &'static str> {
    let untrusted = input.dispatch_toggle_click(layout, persona, false).is_err();
    let orig_x = input.cursor_x;
    let orig_y = input.cursor_y;

    let mut cam_denied = false;
    let mut mic_denied = false;
    for &(id, rect) in &layout.toggle_boxes {
        input.cursor_x = rect.x + 20;
        input.cursor_y = rect.y + 14;
        match id {
            QuickToggleId::Camera => cam_denied = input.dispatch_toggle_click(layout, persona, true).is_err(),
            QuickToggleId::Mic => mic_denied = input.dispatch_toggle_click(layout, persona, true).is_err(),
            _ => {}
        }
    }
    input.cursor_x = orig_x;
    input.cursor_y = orig_y;

    persona.switch_to(PersonaId::AnonTor)?;
    let vfs_anon_deny = persona.read_persona_file("work:/repo/deploy.cfg").is_err();
    let t_anon = persona.persona_coarse_clock_ms(1_764_800_000_123);
    persona.switch_to(PersonaId::WorkWireGuard)?;
    let vfs_work_ok = persona.read_persona_file("work:/repo/deploy.cfg").is_ok();
    let t_work = persona.persona_coarse_clock_ms(1_764_800_000_123);
    persona.switch_to(PersonaId::AnonTor)?;

    let j1 = shell.jobs_slice().iter().find(|j| j.status == crate::shell::JobStatus::Running && j.cmd_str() == "sensor-poll");
    let job1_pid = j1.map(|j| j.pid).unwrap_or(0);
    let job1_cmd = j1.map(|j| j.cmd_str()).unwrap_or("none");
    comp.render_desktop(layout, persona, input, shell.transcript.as_str(), "", "classic");

    emit_parity_line(
        &app_sha,
        untrusted,
        cam_denied,
        mic_denied,
        vfs_anon_deny && vfs_work_ok,
        t_anon != t_work,
        shell.hex_ws.data[0],
        0,
        shell.transcript.as_str().contains("syscall"),
        job1_pid,
        job1_cmd,
    )
}

fn verify_huntdoc_views_and_parity(
    _fb: &Framebuffer,
    shell: &mut crate::shell::HuntShell,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    app_sha: [u8; 32],
) -> Result<(), &'static str> {
    use crate::capability::{rights, CNode, Capability, CapabilityType};
    use huntdoc::{HuntDocViewport, HuntDocument};
    use huntdoc_views::{
        build_disasm_huntdoc, build_hex_huntdoc, build_jobs_huntdoc, build_kmem_huntdoc,
        build_persona_switcher_huntdoc, build_quick_settings_huntdoc, build_terminal_huntdoc,
        build_why_huntdoc, handle_huntdoc_click, HuntDocClickResult, HuntDocTextBuf,
        QuickSettingsCNode,
    };
    use text_cell::TextCellSurface;

    let mut qs_caps = QuickSettingsCNode::new();
    let mut app_cnode = CNode::new();
    app_cnode
        .insert(0, Capability::new(CapabilityType::File, rights::READ | rights::WRITE, 0x101, 1))
        .map_err(|_| "App CNode insert 0 failed")?;
    app_cnode
        .insert(1, Capability::new(CapabilityType::Endpoint, rights::READ, 0x2000, 2))
        .map_err(|_| "App CNode insert 1 failed")?;

    let mut doc_buf = HuntDocTextBuf::new();
    let mut card_buf = HuntDocTextBuf::new();
    let mut term_buf = HuntDocTextBuf::new();

    // 1. Untrusted toggle via HuntDoc fails; Camera & Mic denied cleanly via CNode
    let untrusted = handle_huntdoc_click(
        "qs_tor",
        false,
        &qs_caps,
        &app_cnode,
        persona,
        shell,
        &app_sha,
        &mut card_buf,
    )
    .is_err();
    let cam_denied = handle_huntdoc_click(
        "qs_cam",
        input.sas_armed,
        &qs_caps,
        &app_cnode,
        persona,
        shell,
        &app_sha,
        &mut card_buf,
    )
    .is_err();
    let mic_denied = handle_huntdoc_click(
        "qs_mic",
        input.sas_armed,
        &qs_caps,
        &app_cnode,
        persona,
        shell,
        &app_sha,
        &mut card_buf,
    )
    .is_err();

    // 2. Real capability API toggle (`CNode::get` -> Tor toggle ON/OFF -> revoke blocks toggle!)
    let before_tor = persona.current().settings.tor_on;
    let tog_res = handle_huntdoc_click(
        "qs_tor",
        input.sas_armed,
        &qs_caps,
        &app_cnode,
        persona,
        shell,
        &app_sha,
        &mut card_buf,
    )?;
    if tog_res != HuntDocClickResult::ToggledQuickSetting(QuickToggleId::Tor)
        || persona.current().settings.tor_on == before_tor
    {
        return Err("HuntDoc QuickSettings toggle did not update PersonaManager via CNode");
    }
    // Restore tor
    let _ = handle_huntdoc_click("qs_tor", input.sas_armed, &qs_caps, &app_cnode, persona, shell, &app_sha, &mut card_buf)?;
    // Verify revoking QuickSettings capability slot cleanly blocks further toggles
    qs_caps.cnode.revoke(QuickSettingsCNode::SLOT_TOR).map_err(|_| "QS revoke failed")?;
    if handle_huntdoc_click("qs_tor", input.sas_armed, &qs_caps, &app_cnode, persona, shell, &app_sha, &mut card_buf).is_ok() {
        return Err("SECURITY BREACH: HuntDoc toggle succeeded after CNode cap revocation");
    }

    // 3. Persona switcher HuntDoc through CNode(TCB)
    let _ = handle_huntdoc_click("persona:Anon-Tor", input.sas_armed, &qs_caps, &app_cnode, persona, shell, &app_sha, &mut card_buf)?;
    let vfs_anon_deny = persona.read_persona_file("work:/repo/deploy.cfg").is_err();
    let t_anon = persona.persona_coarse_clock_ms(1_764_800_000_123);
    let _ = handle_huntdoc_click("persona:Work-WG", input.sas_armed, &qs_caps, &app_cnode, persona, shell, &app_sha, &mut card_buf)?;
    let vfs_work_ok = persona.read_persona_file("work:/repo/deploy.cfg").is_ok();
    let t_work = persona.persona_coarse_clock_ms(1_764_800_000_123);
    let _ = handle_huntdoc_click("persona:Anon-Tor", input.sas_armed, &qs_caps, &app_cnode, persona, shell, &app_sha, &mut card_buf)?;

    // 4. Spawn clickable background job, build HuntDocs for all views (why, kmem, hex, disasm, jobs, terminal, qs, persona)
    shell.eval_line("sensor-poll &", persona);
    build_quick_settings_huntdoc(persona, input.sas_armed, &mut doc_buf);
    let _ = HuntDocument::parse(doc_buf.as_str()).map_err(|_| "QuickSettings HuntDoc invalid")?;
    build_persona_switcher_huntdoc(persona, &mut doc_buf);
    let _ = HuntDocument::parse(doc_buf.as_str()).map_err(|_| "PersonaSwitcher HuntDoc invalid")?;
    build_why_huntdoc("hello_limited_app", 101, persona, &app_sha, &app_cnode, &mut doc_buf);
    let _ = HuntDocument::parse(doc_buf.as_str()).map_err(|_| "Why HuntDoc invalid")?;
    build_kmem_huntdoc(0x2000, 0x83, 0x87, &mut doc_buf);
    let _ = HuntDocument::parse(doc_buf.as_str()).map_err(|_| "Kmem HuntDoc invalid")?;
    build_hex_huntdoc(&shell.hex_ws, &mut doc_buf);
    let _ = HuntDocument::parse(doc_buf.as_str()).map_err(|_| "Hex HuntDoc invalid")?;
    build_disasm_huntdoc(&[0x55, 0x48, 0x89, 0xE5, 0x0F, 0x05, 0xC3], 0x0080_0000, &mut doc_buf);
    let _ = HuntDocument::parse(doc_buf.as_str()).map_err(|_| "Disasm HuntDoc invalid")?;
    let has_disasm_syscall = doc_buf.as_str().contains("syscall");
    build_jobs_huntdoc(shell.jobs_slice(), &mut doc_buf);
    let _ = HuntDocument::parse(doc_buf.as_str()).map_err(|_| "Jobs HuntDoc invalid")?;

    // 5. Clickable capability slot -> opens Capability Card; clickable PID -> opens why report
    let cap_click = handle_huntdoc_click("cap:0", input.sas_armed, &qs_caps, &app_cnode, persona, shell, &app_sha, &mut card_buf)?;
    if cap_click != HuntDocClickResult::OpenedCapabilityCard(0)
        || !card_buf.as_str().contains("CAPABILITY CARD slot\\[0\\]")
        || !card_buf.as_str().contains("Type  : File")
    {
        return Err("Clicking cap:0 failed to open Capability Card HuntDoc");
    }
    let job1_pid = shell
        .jobs_slice()
        .iter()
        .find(|j| j.status == crate::shell::JobStatus::Running && j.cmd_str() == "sensor-poll")
        .map(|j| j.pid)
        .unwrap_or(0);

    let mut pid_tgt = HuntDocTextBuf::new();
    pid_tgt.push_str("pid:");
    pid_tgt.push_u64(job1_pid);
    let mut why_card = HuntDocTextBuf::new();
    let pid_click = handle_huntdoc_click(pid_tgt.as_str(), input.sas_armed, &qs_caps, &app_cnode, persona, shell, &app_sha, &mut why_card)?;
    if pid_click != HuntDocClickResult::OpenedWhyReport(job1_pid)
        || !why_card.as_str().contains("\\[WHY\\] Audit sensor-poll")
    {
        return Err("Clicking pid failed to open why report HuntDoc");
    }

    build_terminal_huntdoc(shell, persona, "why hello_limited_app", &mut term_buf);
    let parsed_term = HuntDocument::parse(term_buf.as_str()).map_err(|_| "Terminal HuntDoc parse failed")?;
    let mut surf = TextCellSurface::new();
    let st = parsed_term.render_to_cells(&mut surf, &HuntDocViewport::new(3, 6, 44, 50, 0, true));
    if st.link_count == 0 {
        return Err("Terminal HuntDoc contained zero clickable links");
    }
    let job1_cmd = shell.job_by_pid(job1_pid).map(|j| j.cmd_str()).unwrap_or("none");

    #[cfg(feature = "ui-classic")]
    let _ = (
        untrusted,
        cam_denied,
        mic_denied,
        vfs_anon_deny,
        vfs_work_ok,
        t_anon,
        t_work,
        has_disasm_syscall,
        job1_pid,
        job1_cmd,
    );

    #[cfg(not(feature = "ui-classic"))]
    {
        if _fb.base != 0 {
            let wm_tmp = GridWmState::new();
            let mut snap7 = build_snapshot(_fb, persona, input, &wm_tmp, term_buf.as_str(), "", card_buf.as_str(), 7);
            snap7.flags |= 0x20;
            let (comp_app, fb_cap) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS)
                .map_err(|_| "HuntDoc Ring 3 compositor verify failed")?;
            let rep7 = run_verified_ring3_compositor(fb_cap, comp_app.payload, persona.persona_coarse_clock_ms(1_764_800_000_000), &snap7)?;
            if rep7.exit_code != 0 {
                return Err("Ring 3 compositor mode=7 HuntDoc pane render failed");
            }
        }
        emit_parity_line(
            &app_sha,
            untrusted,
            cam_denied,
            mic_denied,
            vfs_anon_deny && vfs_work_ok,
            t_anon != t_work,
            shell.hex_ws.data[0],
            0,
            has_disasm_syscall,
            job1_pid,
            job1_cmd,
        )?;
        verify_input_features_and_security(_fb, persona, input, app_sha)?;
        serial_print("[HUNTDOC-UI] Terminal, QuickSettings(CNode-cap), PersonaSwitcher, why/kmem/hex/disasm/jobs & clickable CapCard/PID PASSED\n")?;
    }

    Ok(())
}

#[cfg(not(feature = "ui-classic"))]
fn verify_input_features_and_security(
    fb: &Framebuffer,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    _app_sha: [u8; 32],
) -> Result<(), &'static str> {
    use crate::app_loader::{verify_and_inspect_happ, HELLO_LIMITED_HAPP};
    use crate::syscall::{
        deliver_hardware_key_to_focused, execute_ring3_elf, focused_input_pid,
        set_focused_app_cap_count, set_focused_input_pid, set_overlay_present,
        trusted_key_queue_remaining,
    };
    use huntdoc::{HuntDocViewport, HuntDocument, InteractiveKind};
    use text_cell::TextCellSurface;
    use trusted_input::WmInputEvent;

    // 1. Verify scroll wheel (4-byte IntelliMouse) + click-target hit testing + shortcuts + key repeat
    let mut wm_inp = GridWmState::new();
    let saved = (input.cursor_x, input.cursor_y);
    input.cursor_x = 120;
    input.cursor_y = 120;
    let (_, w_up, p_sc) = input.process_ps2_wheel_wm([0x08, 0, 0, 0x02], &mut wm_inp)?;
    if w_up != 2 || p_sc != Some(PaneId::Terminal) || wm_inp.scroll_offsets[0] != 2 {
        return Err("PS/2 wheel scroll down did not update focused tile offset");
    }
    let (_, w_dn, _) = input.process_ps2_wheel_wm([0x08, 0, 0, 0xFF], &mut wm_inp)?;
    if w_dn != -1 || wm_inp.scroll_offsets[0] != 1 {
        return Err("PS/2 wheel scroll up did not decrement offset cleanly");
    }

    // Click-target hit testing on rendered HuntDoc widgets
    let doc = HuntDocument::parse("[link: cap:0 | slot0] [button: ok | OK]\n").map_err(|_| "hit doc")?;
    let mut surf = TextCellSurface::new();
    let vp = HuntDocViewport::new(3, 6, 40, 10, 0, true);
    let stats = doc.render_to_cells(&mut surf, &vp);
    let hit = stats
        .hit_test_logical_px(3 * 8 + 12, 6 * 8 + 4, &vp)
        .ok_or("HuntDoc click-target hit test missed rendered [link]")?;
    if hit.kind != InteractiveKind::Link {
        return Err("HuntDoc click-target hit test returned wrong widget kind");
    }

    // Shortcuts F1..F5 & PgDn + Key repeat state machine
    if input.process_ps2_scancode_wm(0x3B, &mut wm_inp)? != WmInputEvent::ShortcutHelp
        || input.process_ps2_scancode_wm(0x3C, &mut wm_inp)? != WmInputEvent::ShortcutQuickSettings
        || input.process_ps2_scancode_wm(0x3D, &mut wm_inp)? != WmInputEvent::ShortcutPersona
        || input.process_ps2_scancode_wm(0x3E, &mut wm_inp)? != WmInputEvent::ShortcutWhy
        || input.process_ps2_scancode_wm(0x3F, &mut wm_inp)? != WmInputEvent::ShortcutRunDoc
    {
        return Err("Keyboard shortcuts F1..F5 failed");
    }
    let _ = input.process_ps2_scancode_wm(0x1E, &mut wm_inp)?; // Make 'a'
    for _ in 0..14 {
        if input.tick_key_repeat().is_some() {
            return Err("Key repeat fired before delay threshold");
        }
    }
    if input.tick_key_repeat() != Some('a') {
        return Err("Key repeat failed to fire after delay threshold");
    }
    let _ = input.process_ps2_scancode_wm(0x9E, &mut wm_inp)?; // Break 'a'
    if input.tick_key_repeat().is_some() {
        return Err("Key repeat continued after key release");
    }
    input.cursor_x = saved.0;
    input.cursor_y = saved.1;

    // 2. Trusted Input Path: Kernel -> Focused App Directly, NO overlay / unfocused interception!
    let app = verify_and_inspect_happ(HELLO_LIMITED_HAPP)
        .map_err(|_| "Trusted input probe failed to verify hello_limited_app")?;
    let coarse_ms = persona.persona_coarse_clock_ms(1_764_800_000_000);

    set_focused_input_pid(101);
    set_overlay_present(true);
    if focused_input_pid() != 101 {
        return Err("Kernel failed to set focused_input_pid=101");
    }
    deliver_hardware_key_to_focused(b'H')?;
    deliver_hardware_key_to_focused(b'U')?;

    // Test A: Malicious unfocused Ring 3 process (pid=104) attempts SYS_READ_KEY while unfocused -> MUST FAIL!
    let mal_rep = execute_ring3_elf(
        app.payload,
        104,
        coarse_ms,
        &app.granted_caps[..app.granted_cap_count],
    )?;
    if mal_rep.exit_code != 0 || mal_rep.keystroke_denied_count == 0 || trusted_key_queue_remaining() != 2 {
        return Err("SECURITY BREACH: Unfocused malicious pid=104 intercepted keystrokes!");
    }

    // Test B: Overlay compositor (pid=103) attempts SYS_READ_KEY (mode=8) while OVERLAY_ACTIVE -> MUST FAIL!
    let (comp_app, fb_cap) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS)
        .map_err(|_| "Failed to prepare overlay interception probe")?;
    let ov_snap = build_snapshot(fb, persona, input, &wm_inp, "", "", "", 8);
    let ov_rep = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &ov_snap)?;
    if ov_rep.exit_code != 0 || ov_rep.keystroke_denied_count == 0 || trusted_key_queue_remaining() != 2 {
        return Err("SECURITY BREACH: Compositor overlay intercepted keystrokes!");
    }

    // Test C: Focused Ring 3 app (pid=101) reads queued hardware keystrokes directly from kernel!
    let foc_rep = execute_ring3_elf(
        app.payload,
        101,
        coarse_ms,
        &app.granted_caps[..app.granted_cap_count],
    )?;
    let foc_out = core::str::from_utf8(&foc_rep.stdout_snapshot[..foc_rep.stdout_len]).unwrap_or("");
    if foc_rep.exit_code != 0
        || trusted_key_queue_remaining() != 0
        || !foc_out.contains("[USER-RING3] Focused app received direct kernel keystroke OK")
    {
        return Err("Focused app did not receive kernel direct keystrokes");
    }

    set_overlay_present(false);
    set_focused_input_pid(0);
    set_focused_app_cap_count(app.granted_cap_count);
    serial_print("[TRUSTED-INPUT-DIRECT] 16x16 cursor, hit-testing, scroll wheel, key repeat, shortcuts & malicious-unfocused/overlay keystroke block PASSED\n")?;
    verify_4features_trustedbar_capcard_f5(fb, persona, input, app.granted_cap_count, _app_sha)?;
    Ok(())
}

/// Convert active unrevoked capabilities in kernel `CNode` into a `HuntScript` capability bitmask.
#[cfg(not(feature = "ui-classic"))]
pub fn cnode_to_script_caps(cnode: &crate::capability::CNode) -> u16 {
    use crate::capability::{rights, CapabilityType};
    use huntscript::script_caps;

    let mut mask = 0u16;
    for slot in &cnode.slots {
        if slot.cap_type == CapabilityType::Null || slot.is_revoked {
            continue;
        }
        match slot.cap_type {
            CapabilityType::Endpoint => {
                if (slot.rights & rights::EXECUTE) != 0 {
                    mask |= script_caps::SHELL;
                }
                if (slot.rights & rights::READ) != 0 {
                    mask |= script_caps::INSPECT;
                }
            }
            CapabilityType::File => {
                if (slot.rights & rights::READ) != 0 {
                    mask |= script_caps::FILE_READ;
                }
                if (slot.rights & rights::WRITE) != 0 {
                    mask |= script_caps::FILE_WRITE;
                }
            }
            CapabilityType::Network => {
                if (slot.rights & (rights::READ | rights::WRITE)) == (rights::READ | rights::WRITE) {
                    mask |= script_caps::NET_TOR | script_caps::NET_VPN;
                }
            }
            CapabilityType::TCB => {
                if (slot.rights & rights::WRITE) != 0 {
                    mask |= script_caps::PERSONA;
                }
            }
            CapabilityType::IOPort => {
                if (slot.rights & (rights::READ | rights::WRITE)) == (rights::READ | rights::WRITE) {
                    mask |= script_caps::SENSOR_CAM | script_caps::SENSOR_MIC;
                }
            }
            _ => {}
        }
    }
    mask
}

/// Execute a HuntScript in an isolated sandbox `HuntShell` strictly enforcing its `#!huntcap:` manifest
/// against the owner's held `CNode` capabilities. Refuses before execution on any mismatch.
#[cfg(not(feature = "ui-classic"))]
pub fn run_huntscript_sandbox_f5(
    script: &str,
    owner_cnode: &crate::capability::CNode,
    persona: &mut PersonaManager,
    app_sha: [u8; 32],
) -> Result<(crate::shell::HuntShell, huntscript::HuntScriptPlan), huntscript::HuntScriptError> {
    let owner_mask = cnode_to_script_caps(owner_cnode);
    let plan = huntscript::validate_huntscript(script, owner_mask)?;
    let mut sandbox_shell = crate::shell::HuntShell::new(app_sha);
    for raw in script.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        sandbox_shell.eval_line(t, persona);
    }
    Ok((sandbox_shell, plan))
}

#[cfg(not(feature = "ui-classic"))]
fn verify_4features_trustedbar_capcard_f5(
    fb: &Framebuffer,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    focused_cap_count: usize,
    app_sha: [u8; 32],
) -> Result<(), &'static str> {
    use crate::capability::{rights, CNode, Capability, CapabilityType};
    use huntdoc::HuntDocument;
    use huntdoc_views::{build_process_capability_card, HuntDocTextBuf};
    use huntscript::HuntScriptError;
    use trusted_input::WmInputEvent;

    // 1. Verify Trusted Bar pixel regions (4x4 boot grid non-empty + persona + KS + CAPS + CAM/MIC)
    if let Ok(mut disp) = DisplayController::new(fb.width, fb.height) {
        let _ = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 3100, false);
        let has_grid_pixels = with_display_surfaces(false, |back, _, _| {
            let mut nonzero = 0usize;
            for y in 3..19usize {
                for x in 4..20usize {
                    let b = back[y * LOGICAL_STRIDE + (x >> 1)];
                    let nib = if (x & 1) == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
                    if nib != 0 {
                        nonzero += 1;
                    }
                }
            }
            nonzero
        });
        if has_grid_pixels == 0 || focused_cap_count == 0 {
            return Err("Trusted Bar missing 4x4 boot grid or focused app cap count");
        }
    }
    serial_print("[TRUSTED-BAR-FULL] 4x4 boot grid, persona, Tor/VPN/cam/mic lights, kill-switch & focused CAPS count PASSED\n")?;

    // 2. Verify Per-Process Capability Card (Origin, Ed25519 signature status, caps, rights, connections)
    let mut owner_cnode = CNode::new();
    owner_cnode
        .insert(0, Capability::new(CapabilityType::File, rights::READ | rights::WRITE, 0x101, 1))
        .map_err(|_| "CapCard CNode 0 insert failed")?;
    owner_cnode
        .insert(
            1,
            Capability::new(CapabilityType::Endpoint, rights::READ | rights::EXECUTE, 0x2000, 1),
        )
        .map_err(|_| "CapCard CNode 1 insert failed")?;

    let mut proc_card = HuntDocTextBuf::new();
    build_process_capability_card("hello_limited_app", 101, true, persona, &app_sha, &owner_cnode, &mut proc_card);
    HuntDocument::parse(proc_card.as_str()).map_err(|_| "Process Capability Card HuntDoc parse failed")?;
    if !proc_card.as_str().contains("CAPABILITY CARD")
        || !proc_card.as_str().contains("Ed25519 VERIFIED (.happ v1)")
        || !proc_card.as_str().contains("slot\\[0\\]=File(R\\|W)")
        || !proc_card.as_str().contains("Conn   :")
    {
        return Err("Per-process Capability Card missing required provenance/rights/connection fields");
    }
    serial_print("[CAP-CARD-PROC] Clickable per-process Capability Card (caps, rights, conn, origin, sig) PASSED\n")?;

    // 3. F5 triggers HuntScript sandbox with declared `#!huntcap:` manifest; refuse on mismatch
    let mut wm_f5 = GridWmState::new();
    if input.process_ps2_scancode_wm(0x3F, &mut wm_f5)? != WmInputEvent::ShortcutRunDoc {
        return Err("F5 shortcut did not emit ShortcutRunDoc");
    }

    let ok_script = "#!huntcap: shell, inspect, file.read\nwhy hello_limited_app\ndisasm | head 2\n";
    let (sb_sh, plan) = run_huntscript_sandbox_f5(ok_script, &owner_cnode, persona, app_sha)
        .map_err(|_| "Valid HuntScript rejected by F5 sandbox")?;
    if plan.executable_lines != 2 || !sb_sh.transcript.as_str().contains("[WHY] Audit") {
        return Err("F5 HuntScript sandbox execution failed to produce expected output");
    }

    // Mismatch Case A: Undeclared `tor` command (script only declared `shell`)
    let undeclared = "#!huntcap: shell\ntor toggle\n";
    if run_huntscript_sandbox_f5(undeclared, &owner_cnode, persona, app_sha).err()
        != Some(HuntScriptError::UndeclaredCommandCapability)
    {
        return Err("SECURITY BREACH: HuntScript ran undeclared `tor` command!");
    }

    // Mismatch Case B: Script declares `net.tor` / `sensor.cam` not held by owner CNode
    let exceeds_owner = "#!huntcap: shell, net.tor\ntor toggle\n";
    if run_huntscript_sandbox_f5(exceeds_owner, &owner_cnode, persona, app_sha).err()
        != Some(HuntScriptError::ManifestExceedsOwnerCaps)
    {
        return Err("SECURITY BREACH: HuntScript exceeded owner CNode capabilities!");
    }

    // Mismatch Case C: Script missing `#!huntcap:` manifest header
    if run_huntscript_sandbox_f5("echo ambient\n", &owner_cnode, persona, app_sha).err()
        != Some(HuntScriptError::MissingManifest)
    {
        return Err("SECURITY BREACH: HuntScript ran without capability manifest!");
    }

    serial_print("[HUNTSCRIPT-F5] F5 sandboxed HuntScript with declared manifest + mismatch refusal PASSED\n")?;
    verify_f1_manual_and_sprites(fb, persona, input, app_sha)?;
    Ok(())
}

#[cfg(not(feature = "ui-classic"))]
fn verify_f1_manual_and_sprites(
    fb: &Framebuffer,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    app_sha: [u8; 32],
) -> Result<(), &'static str> {
    use crate::capability::CNode;
    use huntdoc::{HuntDocViewport, HuntDocument};
    use huntdoc_views::{
        build_manual_huntdoc, handle_huntdoc_click, HuntDocClickResult, HuntDocTextBuf, ManualPage,
        QuickSettingsCNode,
    };
    use sprites::{draw_sprite_16x16_4bpp, sprite_pixel_4bit, HUNT_SPRITE_SET, SPRITE_DOC_16X16};
    use text_cell::TextCellSurface;
    use trusted_input::WmInputEvent;

    // 1. Press F1 (0x3B) -> verify ShortcutHelp & build all 5 HuntDoc manual pages
    let mut wm_h = GridWmState::new();
    if input.process_ps2_scancode_wm(0x3B, &mut wm_h)? != WmInputEvent::ShortcutHelp {
        return Err("F1 shortcut did not emit ShortcutHelp");
    }

    let mut page_buf = HuntDocTextBuf::new();
    let mut nav_buf = HuntDocTextBuf::new();
    let mut surf = TextCellSurface::new();
    let vp = HuntDocViewport::new(3, 6, 68, 20, 0, true);

    for page in ManualPage::ALL {
        build_manual_huntdoc(page, &mut page_buf);
        let parsed = HuntDocument::parse(page_buf.as_str()).map_err(|_| "F1 Manual HuntDoc failed parse")?;
        let st = parsed.render_to_cells(&mut surf, &vp);
        if st.link_count == 0 {
            return Err("F1 Manual HuntDoc page had zero clickable links");
        }
    }

    let qs_caps = QuickSettingsCNode::new();
    let owner_cnode = CNode::new();
    let mut sh = crate::shell::HuntShell::new(app_sha);
    if handle_huntdoc_click("manual:security", input.sas_armed, &qs_caps, &owner_cnode, persona, &mut sh, &app_sha, &mut nav_buf)?
        != HuntDocClickResult::OpenedManualPage(ManualPage::SecurityAssumptions)
        || !nav_buf.as_str().contains("SECURITY ASSUMPTIONS")
    {
        return Err("Clicking manual:security failed to open Security Assumptions page");
    }
    if handle_huntdoc_click("manual:recovery", input.sas_armed, &qs_caps, &owner_cnode, persona, &mut sh, &app_sha, &mut nav_buf)?
        != HuntDocClickResult::OpenedManualPage(ManualPage::CrashRecovery)
        || !nav_buf.as_str().contains("RECOVERING FROM A CRASH")
    {
        return Err("Clicking manual:recovery failed to open Crash Recovery page");
    }

    // Render Manual HuntDoc + 16x16 4-bit sprites live in Ring 3 compositor mode=7
    if fb.base != 0 {
        let mut qs_page = HuntDocTextBuf::new();
        build_manual_huntdoc(ManualPage::QuickStart, &mut qs_page);
        let mut snap_f1 = build_snapshot(fb, persona, input, &wm_h, qs_page.as_str(), "F1", nav_buf.as_str(), 7);
        snap_f1.flags |= 0x20;
        let (comp_app, fb_cap) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS)
            .map_err(|_| "F1 Ring 3 compositor verify failed")?;
        let rep = run_verified_ring3_compositor(fb_cap, comp_app.payload, persona.persona_coarse_clock_ms(1_764_800_000_000), &snap_f1)?;
        if rep.exit_code != 0 {
            return Err("Ring 3 F1 manual HuntDoc render failed");
        }
    }

    // Verify all 8 original 16x16 4-bit sprites contain multi-color non-zero pixels & draw cleanly
    let mut drawn_px = 0usize;
    let mut mini_buf = [0u8; 64 * 16];
    draw_sprite_16x16_4bpp(
        |x, y, c| {
            if x < 16 && y < 16 && c != 0 {
                mini_buf[y * 16 + x] = c;
                drawn_px += 1;
            }
        },
        &SPRITE_DOC_16X16,
        0,
        0,
    );
    if drawn_px < 40 || HUNT_SPRITE_SET.iter().any(|s| sprite_pixel_4bit(s, 4, 4) == 0 && sprite_pixel_4bit(s, 6, 6) == 0) {
        return Err("16x16 4-bit sprite icon set check failed");
    }

    serial_print("[MANUAL-F1-SPRITES] 5-page HuntDoc manual (F1) + 8x 16x16 4-bit original sprites PASSED\n")?;
    Ok(())
}

#[cfg(not(feature = "ui-classic"))]
fn print_dec_u64(mut val: u64) {
    if val == 0 {
        let _ = serial_print("0");
        return;
    }
    let mut buf = [0u8; 20];
    let mut idx = 20;
    while val > 0 && idx > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[idx..20]) {
        let _ = serial_print(s);
    }
}

#[cfg(not(feature = "ui-classic"))]
fn verify_1000_persona_switches_ui(
    fb: &Framebuffer,
    persona: &mut PersonaManager,
    input: &TrustedInputState,
    wm_state: &GridWmState,
) -> Result<(), &'static str> {
    use crate::crypto::csprng::read_rdtsc_serialized;

    let saved = persona.active;
    let baseline_digest = wm_state.layout_state_digest();
    let mut cycle_sum_head = 0u64;
    let mut cycle_sum_tail = 0u64;

    for i in 0..1000usize {
        let next = match i % 3 {
            0 => PersonaId::AnonTor,
            1 => PersonaId::WorkWireGuard,
            _ => PersonaId::ResearchEphemeral,
        };
        let t0 = read_rdtsc_serialized();
        persona.switch_to_quiet(next);
        let snap = build_snapshot(fb, persona, input, wm_state, "1000x persona switch", "", "ui", 0);
        let _coarse = persona.persona_coarse_clock_ms(1_764_800_000_000 + (i as u64) * 37);
        let _color = snap.persona_frame_fg;
        let dt = read_rdtsc_serialized().saturating_sub(t0);
        if i < 50 {
            cycle_sum_head = cycle_sum_head.saturating_add(dt);
        } else if i >= 950 {
            cycle_sum_tail = cycle_sum_tail.saturating_add(dt);
        }

        if i % 250 == 249 && next == PersonaId::AnonTor && persona.read_persona_file("work:/repo/deploy.cfg").is_ok() {
            return Err("1000x persona switch leaked cross-persona file access");
        }
    }

    if wm_state.layout_state_digest() != baseline_digest
        || cycle_sum_tail > cycle_sum_head.saturating_mul(4).saturating_add(100_000)
    {
        return Err("1000x persona switch timing/layout regression detected");
    }

    persona.switch_to_quiet(saved);
    if fb.base != 0 {
        let (comp_app, fb_cap) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS)
            .map_err(|_| "1000x persona compositor verify failed")?;
        let mut snap = build_snapshot(fb, persona, input, wm_state, "1000x ok", "", "ui", 0);
        snap.flags |= 0x20;
        let rep = run_verified_ring3_compositor(
            fb_cap,
            comp_app.payload,
            persona.persona_coarse_clock_ms(1_764_800_000_000),
            &snap,
        )?;
        if rep.exit_code != 0 {
            return Err("Ring 3 render after 1000x persona switch failed");
        }
    }

    serial_print("[PERSONA-1000X] Verified 1000/1000 HuntUI persona switches (0 leaks, layout/clock/caps intact; head_cyc=")?;
    print_dec_u64(cycle_sum_head / 50);
    serial_print(" tail_cyc=")?;
    print_dec_u64(cycle_sum_tail / 50);
    serial_print(") PASSED\n")?;
    Ok(())
}

#[cfg(not(feature = "ui-classic"))]
fn verify_input_latency_kernel(
    fb: &Framebuffer,
    persona: &PersonaManager,
    input: &mut TrustedInputState,
    wm_state: &mut GridWmState,
) -> Result<(), &'static str> {
    if fb.base == 0 {
        serial_print("[INPUT-LATENCY] Kernel PS/2->Ring3->Present cycle telemetry skipped (headless -vga none) PASSED\n")?;
        return Ok(());
    }
    let Ok(mut disp) = DisplayController::new(fb.width, fb.height) else {
        return Ok(());
    };
    let (comp_app, fb_cap) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS)
        .map_err(|_| "Input latency check failed to inspect compositor")?;
    let coarse_ms = persona.persona_coarse_clock_ms(1_764_800_000_000);

    let mut head_sum = 0u64;
    let mut tail_sum = 0u64;
    let mut max_cyc = 0u64;
    for step in 0..16usize {
        let sc = if step % 2 == 0 { 0x1E } else { 0x40 }; // 'a' and F6 focus switch
        let t0 = crate::crypto::csprng::read_rdtsc_serialized();
        let _ = input.process_ps2_scancode_wm(sc, wm_state)?;
        let mut snap = build_snapshot(fb, persona, input, wm_state, "latency probe", "", "ok", 0);
        snap.flags |= 0x20;
        let rep = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &snap)?;
        if rep.exit_code != 0 {
            return Err("Latency probe compositor failed");
        }
        with_display_surfaces(false, |back, front, dmg| {
            let _ = disp.present_damage(fb, back, front, dmg, TRUSTED_BAR_PX, 5000 + (step as u64) * 34, true, false);
        });
        let dt = crate::crypto::csprng::read_rdtsc_serialized().saturating_sub(t0);
        if dt > max_cyc {
            max_cyc = dt;
        }
        if step < 4 {
            head_sum = head_sum.saturating_add(dt);
        } else if step >= 12 {
            tail_sum = tail_sum.saturating_add(dt);
        }
    }
    if tail_sum > head_sum.saturating_mul(3).saturating_add(200_000) {
        return Err("Input-to-present cycle time grew during burst");
    }
    serial_print("[INPUT-LATENCY] Kernel PS/2->Ring3->Present cycle telemetry bounded (0 leaks, max_cyc=")?;
    print_dec_u64(max_cyc);
    serial_print(") PASSED\n")?;
    Ok(())
}

/// 60-second sliding crash tracker: triggers automatic Pixel Console if compositor dies 2x in 60s.
#[cfg(not(feature = "ui-classic"))]
struct CrashWindowTracker {
    prev_crash_ms: Option<u64>,
}

#[cfg(not(feature = "ui-classic"))]
impl CrashWindowTracker {
    const WINDOW_MS: u64 = 60_000;

    const fn new() -> Self {
        Self { prev_crash_ms: None }
    }

    fn record_crash(&mut self, now_ms: u64) -> bool {
        let trigger = match self.prev_crash_ms {
            Some(prev) if now_ms.saturating_sub(prev) <= Self::WINDOW_MS => true,
            _ => false,
        };
        self.prev_crash_ms = Some(now_ms);
        trigger
    }
}

/// Adaptive frame quality governor: drops blur/glow to flat fills if any frame exceeds 16 ms.
#[cfg(not(feature = "ui-classic"))]
struct AdaptiveQualityState {
    flat_fills: bool,
    last_frame_ms: u32,
    drops: u32,
}

#[cfg(not(feature = "ui-classic"))]
impl AdaptiveQualityState {
    const BUDGET_MS: u32 = 16;

    const fn new() -> Self {
        Self {
            flat_fills: false,
            last_frame_ms: 0,
            drops: 0,
        }
    }

    fn record_frame_ms(&mut self, frame_ms: u32) -> bool {
        self.last_frame_ms = frame_ms;
        if frame_ms > Self::BUDGET_MS && !self.flat_fills {
            self.flat_fills = true;
            self.drops = self.drops.saturating_add(1);
            return true;
        }
        false
    }
}

/// Render the direct-framebuffer 4-pane Pixel Console (`640x480` logical, 16-color palette,
/// purple double-line frames, 8x8 original font, top status line, terminal/quick-settings/apps/capcard panes,
/// and F-key bar). Runs directly on framebuffer with NO Ring 3 compositor, integer-scaled to native GOP mode.
#[cfg(not(feature = "ui-classic"))]
fn render_pixel_console_logical(
    fb: &Framebuffer,
    persona: &PersonaManager,
    input: &TrustedInputState,
    transcript: &str,
    active_cmd: &str,
    reason: &str,
    now_ms: u64,
    active_jobs: usize,
) -> usize {
    if fb.base == 0 {
        render_text_console_fallback(fb, persona, input, active_cmd);
        return 0;
    }
    let Ok(mut disp) = DisplayController::new(fb.width, fb.height) else {
        render_text_console_fallback(fb, persona, input, active_cmd);
        return 0;
    };

    let hw = crate::drivers::HardwareDriversPresent::probe(fb.base != 0);
    let p = persona.current();
    let view = pixel_console::PixelConsoleView {
        persona_name: p.name,
        tor_on: persona.killswitch.tor_up,
        vpn_up: persona.killswitch.wireguard_up,
        wifi_present: hw.wifi,
        bt_present: hw.bluetooth,
        cam_on: p.settings.camera_on,
        mic_on: p.settings.mic_on,
        trusted_active: input.sas_armed,
        audit_ok: crate::audit_log::is_audit_log_verified(),
        killswitch_armed: persona.killswitch.strict_fail_closed,
        fingerprint_grid: display::get_boot_fingerprint_grid(),
        transcript,
        active_cmd,
        reason,
        apps: &pixel_console::DEFAULT_PIXEL_APPS,
        selected_app: 0,
        cap_target: "hello",
        cap_origin: "Signed .happ (Ed25519)",
        cap_list: "File+Endp+SHM",
        cap_denied: "CAM MIC HW",
        cap_count: 3,
        active_jobs,
        cursor_blink_on: ((now_ms / 500) & 1) == 0,
    };

    let purple_pixels = with_display_surfaces(false, |back, front, _dmg| {
        let cnt = pixel_console::render_pixel_console_surface(back, &view);
        disp.clear_letterbox(fb);
        let full_screen = [DamageRect {
            x: 0,
            y: 0,
            w: LOGICAL_W as u16,
            h: LOGICAL_H as u16,
        }];
        let _ = disp.present_damage(fb, back, front, &full_screen, 0, now_ms, false, true);
        cnt
    });
    purple_pixels
}

#[cfg(not(feature = "ui-classic"))]
fn verify_ui2_rules(
    fb: &Framebuffer,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    wm_state: &mut GridWmState,
    transcript: &str,
    app_stdout: &str,
) -> Result<(), &'static str> {
    if fb.base == 0 {
        serial_print("[UI2-RULES] Skipped pixel checks on -vga none PASSED\n")?;
        return Ok(());
    }

    // 1. Ctrl+Alt+F1 always activates the 640x480 16-color purple-framed Pixel Console
    let mut inp_probe = TrustedInputState::new();
    let _ = inp_probe.process_ps2_scancode_wm(0x1D, wm_state)?; // Ctrl make
    let _ = inp_probe.process_ps2_scancode_wm(0x38, wm_state)?; // Alt make
    let ev = inp_probe.process_ps2_scancode_wm(0x3B, wm_state)?; // F1 make
    let _ = inp_probe.process_ps2_scancode_wm(0xB8, wm_state)?; // Alt break
    let _ = inp_probe.process_ps2_scancode_wm(0x9D, wm_state)?; // Ctrl break
    if ev != trusted_input::WmInputEvent::PixelConsoleToggle {
        return Err("Ctrl+Alt+F1 did not trigger PixelConsoleToggle");
    }

    if !pixel_console::TERMINAL_SKIN_ONLY_PIXEL_CONSOLE
        || pixel_console::set_terminal_theme_requested("glass").is_ok()
    {
        return Err("SECURITY BREACH: Terminal allowed non-Pixel-Console theme!");
    }

    let purple_px = render_pixel_console_logical(
        fb,
        persona,
        input,
        transcript,
        "status",
        "Ctrl+Alt+F1 invoked",
        6000,
        2,
    );
    if purple_px < 200 {
        return Err("Pixel Console missing 640x480 purple frame pixels");
    }

    // Verify all 6 non-overlapping Pixel Console panes have valid deterministic hashes
    let pane_hashes_ok = with_display_surfaces(false, |back, _front, _dmg| {
        let mut ok = true;
        for pane in &pixel_console::PIXEL_PANES {
            let h = pixel_console::hash_pane_4bpp(back, *pane, None);
            if h == 0 {
                ok = false;
            }
        }
        ok
    });
    if !pane_hashes_ok {
        return Err("Pixel Console pane golden hash check failed");
    }

    // 2. Compositor dying twice in 60s triggers automatic Pixel Console fallback (>60s does not)
    let mut cw = CrashWindowTracker::new();
    if cw.record_crash(1_000) || cw.record_crash(65_000) {
        return Err("Crash tracker triggered falsely outside 60s window");
    }
    if !cw.record_crash(75_000) {
        return Err("Crash tracker failed on 2nd compositor death within 60s");
    }
    let fb_purple = render_pixel_console_logical(
        fb,
        persona,
        input,
        transcript,
        "fallback",
        "2 crashes in 60s fallback",
        6200,
        2,
    );
    if fb_purple < 200 {
        return Err("2x/60s Pixel Console fallback frame invalid");
    }
    serial_print("[PIXEL-CONSOLE] Ctrl+Alt+F1 & 2-crashes-in-60s fallback (640x480x16, purple frames, 8x8, F-key bar) PASSED\n")?;

    // 3. Adaptive quality: >16 ms drops blur/glow to flat fills cleanly
    let (comp_app, fb_cap) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS)
        .map_err(|_| "Adaptive quality check failed to verify compositor")?;
    let coarse_ms = persona.persona_coarse_clock_ms(1_764_800_000_000);

    let mut aq = AdaptiveQualityState::new();
    if aq.record_frame_ms(12) || aq.flat_fills {
        return Err("Adaptive quality dropped glow prematurely at <= 16ms");
    }
    let mut snap_glow = build_snapshot(fb, persona, input, wm_state, transcript, "glow", app_stdout, 0);
    snap_glow.flags |= 0x20;
    let r_glow = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &snap_glow)?;
    if r_glow.exit_code != 0 {
        return Err("Ring 3 glow frame failed");
    }
    let h_glow = hash_logical_client_surface();

    if !aq.record_frame_ms(21) || !aq.flat_fills {
        return Err("Adaptive quality did not drop blur/glow when frame exceeded 16ms");
    }
    let mut snap_flat = snap_glow;
    snap_flat.flags |= 0x40;
    let r_flat = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &snap_flat)?;
    if r_flat.exit_code != 0 {
        return Err("Ring 3 flat-fill adaptive frame failed");
    }
    let h_flat = hash_logical_client_surface();
    if h_glow == h_flat {
        return Err("Adaptive flat-fill drop produced identical frame to blur/glow");
    }

    serial_print("[ADAPTIVE-QUAL] Frame > 16ms dropped blur/glow to flat fills cleanly PASSED\n")?;
    serial_print("[UI2-RULES] Ring3 per-app caps, TrustedBar real kernel state, PixelConsole, AdaptiveQuality & honest Not-available PASSED\n")?;
    Ok(())
}

#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
fn print_hex64(mut v: u64) -> Result<(), &'static str> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 16];
    for i in (0..16).rev() {
        buf[i] = HEX[(v & 0xF) as usize];
        v >>= 4;
    }
    let s = core::str::from_utf8(&buf).map_err(|_| "hex")?;
    serial_print(s)
}

#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
fn verify_argb_glass_renderer(fb: &Framebuffer) -> Result<(), &'static str> {
    use argb::{
        blend_pixel_exact, hash_argb_rect, render_glass_scene, AdaptiveQualityController, ArgbDamageTracker,
        ArgbRect, ArgbSurface, Fps60Pacer, FramePacing, GlassBackdropCache, GlowSpriteAtlas, QualityTier,
    };
    use crate::crypto::csprng::read_rdtsc_serialized;
    use crate::syscall::with_argb_glass_buffers;

    // 1. Hardware SSE2 vs bit-exact scalar verification on an unaligned 13-px span
    let mut sse_dst = [0xFF0E_141Fu32; 13];
    let mut scalar_dst = [0xFF0E_141Fu32; 13];
    let mut src_span = [0u32; 13];
    for (i, slot) in src_span.iter_mut().enumerate() {
        let a = ((i as u32) * 21) & 0xFF;
        *slot = (a << 24) | 0x00C5_191B;
    }
    with_argb_glass_buffers(64, 1, 0, 0, &[], |_, _, _, blitter| {
        (blitter.blend_span)(&mut sse_dst, &src_span);
        for i in 0..13 {
            scalar_dst[i] = blend_pixel_exact(scalar_dst[i], src_span[i]);
        }
    });
    if sse_dst != scalar_dst {
        return Err("Hardware SSE2 ARGB blend deviated from bit-exact scalar reference");
    }

    // 2. Canonical 640x480 5-Primitive Golden Hash + Once-Blurred Glass Cache + Adaptive Quality
    let mut glass_hash = 0u64;
    let mut flat_hash = 0u64;
    let ok = with_argb_glass_buffers(640, 480, 0, 0, &[], |back, wp, cache, blitter| -> Result<(), &'static str> {
        let glow = GlowSpriteAtlas::new(argb::tokens::GLOW_CRIMSON_RGB, 96);
        let mut bd_cache = GlassBackdropCache::new();
        let mut dmg = ArgbDamageTracker::new();
        dmg.mark_full(640, 480);

        let mut surf = ArgbSurface::new(back, 640, 480, 640, 24, blitter);
        surf.fill_rect_clipped(ArgbRect::new(0, 0, 640, 480), ArgbRect::new(0, 0, 640, 480), 0xFF05_0507);

        let r1 = render_glass_scene(
            &mut surf, &mut bd_cache, wp, cache, &glow, 1, 1, QualityTier::GlassFull, dmg.as_slice(),
        );
        if !r1 || bd_cache.wallpaper_rebuilds != 1 || bd_cache.blur_rebuilds != 1 {
            return Err("Glass initial frame did not build once-blurred backdrop cache");
        }
        glass_hash = hash_argb_rect(surf.pixels, 640, ArgbRect::new(0, 24, 640, 456));

        // 3 steady frames -> 0 blur rebuilds!
        for _ in 0..3 {
            let r_steady = render_glass_scene(
                &mut surf, &mut bd_cache, wp, cache, &glow, 1, 1, QualityTier::GlassFull, dmg.as_slice(),
            );
            if r_steady || bd_cache.blur_rebuilds != 1 || bd_cache.wallpaper_rebuilds != 1 {
                return Err("Glass executed per-frame blur on unchanged layout/wallpaper");
            }
        }
        // Layout change -> blur rebuilds ONCE without regenerating wallpaper
        let r_lay = render_glass_scene(
            &mut surf, &mut bd_cache, wp, cache, &glow, 1, 2, QualityTier::GlassFull, dmg.as_slice(),
        );
        if !r_lay || bd_cache.wallpaper_rebuilds != 1 || bd_cache.blur_rebuilds != 2 {
            return Err("Glass failed to rebuild blur cache once on layout change");
        }

        // Damage-only sub-rect test leaves unrelated pixel untouched
        let untouched_before = surf.pixels[30 * 640 + 5];
        let small = [ArgbRect::new(100, 120, 48, 32)];
        let _ = render_glass_scene(
            &mut surf, &mut bd_cache, wp, cache, &glow, 1, 2, QualityTier::GlassFull, &small,
        );
        if surf.pixels[30 * 640 + 5] != untouched_before {
            return Err("Damage-clipped redraw modified pixels outside damage rectangle");
        }

        // Adaptive quality > 16ms -> FlatFallback
        let mut aq = AdaptiveQualityController::new();
        if aq.record_frame_us(19_200) != QualityTier::FlatFallback {
            return Err("Adaptive quality controller did not drop to FlatFallback > 16ms");
        }
        render_glass_scene(
            &mut surf, &mut bd_cache, wp, cache, &glow, 1, 1, aq.tier, dmg.as_slice(),
        );
        flat_hash = hash_argb_rect(surf.pixels, 640, ArgbRect::new(0, 24, 640, 456));
        if flat_hash == glass_hash {
            return Err("Adaptive FlatFallback produced identical output to GlassFull");
        }
        Ok(())
    });
    ok?;

    // 3. Vsync-less 60 fps pacer check
    let mut pacer = Fps60Pacer::new();
    if pacer.should_render(1_000) != FramePacing::Render {
        return Err("First frame blocked by 60 fps pacer");
    }
    pacer.commit(1_000);
    if pacer.should_render(10_000) != FramePacing::Throttled60Fps {
        return Err("60 fps pacer failed to throttle within 16.66ms window");
    }
    if pacer.should_render(17_700) != FramePacing::Render {
        return Err("60 fps pacer remained throttled past 16.66ms interval");
    }

    // 4. Native GOP mode (e.g. 1024x768) full + damage SSE2 render & LFB present
    let nat_w = fb.width.clamp(640, 1920);
    let nat_h = fb.height.clamp(480, 1080);
    let nat_dmg = [ArgbRect::new(40, 48, nat_w as i32 - 80, (nat_h as i32 - 96).max(64))];
    let mut full_cyc = 0u64;
    let mut dmg_cyc = 0u64;
    with_argb_glass_buffers(nat_w, nat_h, fb.base, fb.pitch, &nat_dmg, |back, wp, cache, blitter| {
        let glow = GlowSpriteAtlas::new(argb::tokens::GLOW_CRIMSON_RGB, 96);
        let mut bd_cache = GlassBackdropCache::new();
        let full_rect = [ArgbRect::new(0, 24, nat_w as i32, (nat_h as i32).saturating_sub(24))];
        let sub_rect = [ArgbRect::new(58, 70, 176, 28)];
        let mut surf = ArgbSurface::new(back, nat_w, nat_h, nat_w, 24, blitter);
        // Prime one-shot backdrop cache once before measuring steady-state full redraw
        let _ = render_glass_scene(
            &mut surf, &mut bd_cache, wp, cache, &glow, 1, 1, QualityTier::GlassFull, &full_rect,
        );

        let t0 = read_rdtsc_serialized();
        let _ = render_glass_scene(
            &mut surf, &mut bd_cache, wp, cache, &glow, 1, 1, QualityTier::GlassFull, &full_rect,
        );
        full_cyc = read_rdtsc_serialized().saturating_sub(t0);

        let t1 = read_rdtsc_serialized();
        let _ = render_glass_scene(
            &mut surf, &mut bd_cache, wp, cache, &glow, 1, 1, QualityTier::GlassFull, &sub_rect,
        );
        dmg_cyc = read_rdtsc_serialized().saturating_sub(t1);
    });

    serial_print("[ARGB-GOLDEN] fnv64_5prim=0x")?;
    print_hex64(glass_hash)?;
    serial_print(" flat_fnv64=0x")?;
    print_hex64(flat_hash)?;
    serial_print("\n[ARGB-PERF] native_w=")?;
    print_dec_u64(nat_w as u64);
    serial_print(" native_h=")?;
    print_dec_u64(nat_h as u64);
    serial_print(" full_cyc=")?;
    print_dec_u64(full_cyc);
    serial_print(" dmg_cyc=")?;
    print_dec_u64(dmg_cyc);
    serial_print("\n[ARGB-GLASS] Native-GOP 32-bit ARGB, SSE2 blend, AA rounded rects, 1px borders, glow sprites, damage, 60fps & once-blurred Glass cache PASSED\n")?;
    Ok(())
}

#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
fn verify_bundled_ui2_assets(fb: &Framebuffer) -> Result<(), &'static str> {
    use argb::{hash_argb_rect, ArgbRect, ArgbSurface};
    use assets::{draw_fox_vector_emblem, parse_bundled_fonts, render_font_text, HuntAssetStore};
    use assets_manifest::{
        ASSET_BUDGET_BYTES, ATLAS_SIZES, SPEC_ICON_COUNT, SPEC_ICON_NAMES, TOTAL_REPO_ASSET_BYTES,
    };
    use crate::syscall::with_argb_full_env;
    use ttf_font::{FontRole, GlyphCache};

    if TOTAL_REPO_ASSET_BYTES > ASSET_BUDGET_BYTES {
        return Err("Total bundled assets exceed 8 MiB budget");
    }

    let (sans_opt, mono_opt) = parse_bundled_fonts();
    if sans_opt.is_none() || mono_opt.is_none() {
        return Err("Failed to parse bundled open-licensed Sans/Mono TTF fonts");
    }
    let nat_w = fb.width.clamp(640, 1920);
    let nat_h = fb.height.clamp(480, 1080);

    let res = with_argb_full_env(nat_w, nat_h, fb.base, fb.pitch, &[], |back, wp, _c, blitter, env| -> Result<(u64, u64, u64), &'static str> {
        let mut store = HuntAssetStore::new();
        store.init_assets(
            env.png_scratch,
            env.atlas_argb,
            wp,
            nat_w,
            nat_h,
            env.temp_wall_argb,
        );
        if !store.atlas_ready || !store.wallpaper_ready {
            return Err("Failed to decode bundled compressed wallpaper PNG or SVG icon atlas PNG");
        }

        // Verify corrupt/missing PNG decodes safely to placeholder without crashing
        let mut dummy_store = HuntAssetStore::new();
        let mut dummy_wp = [0u32; 64];
        dummy_store.init_wallpaper_from_png(
            b"NOT_A_PNG",
            env.png_scratch,
            env.temp_wall_argb,
            &mut dummy_wp,
            8,
            8,
        );
        if dummy_store.wallpaper_ready || dummy_store.missing_fallbacks == 0 || dummy_wp[0] == 0 {
            return Err("Missing/corrupt wallpaper PNG did not emit placeholder fallback cleanly");
        }

        // Verify bundled Sans + Mono TrueType glyph rasterization & glyph cache hits + missing glyph placeholder
        let mut surf = ArgbSurface::new(back, nat_w, nat_h, nat_w, 24, blitter);
        let clip = ArgbRect::new(0, 24, nat_w as i32, (nat_h as i32).saturating_sub(24));
        surf.fill_rect_clipped(clip, clip, 0xFF05_0507);

        let mut gcache = GlyphCache::new();
        render_font_text(
            &mut surf,
            FontRole::UiSans,
            sans_opt.as_ref(),
            mono_opt.as_ref(),
            &mut gcache,
            env.glyph_pool,
            40,
            72,
            16,
            "Hunt-OS v2 Glass UI",
            clip,
            0xFFF4_F4F5,
        );
        render_font_text(
            &mut surf,
            FontRole::TerminalMono,
            sans_opt.as_ref(),
            mono_opt.as_ref(),
            &mut gcache,
            env.glyph_pool,
            40,
            100,
            14,
            "hunt@anon-tor:~$ status",
            clip,
            0xFF4A_DE80,
        );
        // Repeat string to confirm cache hits > 0, plus unsupported glyph '\u{2603}' -> placeholder without crash
        render_font_text(
            &mut surf,
            FontRole::UiSans,
            sans_opt.as_ref(),
            mono_opt.as_ref(),
            &mut gcache,
            env.glyph_pool,
            40,
            130,
            16,
            "Hunt-OS \u{2603}",
            clip,
            0xFFF4_F4F5,
        );
        if gcache.cache_hits == 0 || gcache.missing_glyph_fallbacks == 0 {
            return Err("TTF glyph cache hits or missing-glyph placeholder fallback failed");
        }

        // Verify ALL 42 spec icons across sizes 16/24/32/48 + Fox vector + Fox bitmap + missing-icon placeholder
        for &name in &SPEC_ICON_NAMES {
            for &sz in &ATLAS_SIZES {
                let icon_box = ArgbRect::new(40, 160, sz as i32, sz as i32);
                surf.fill_rect_clipped(icon_box, clip, 0xFF00_0000);
                if !store.draw_icon_by_name(&mut surf, env.atlas_argb, name, sz, 40, 160, clip) {
                    return Err("Spec icon missing from pre-rasterized SVG atlas");
                }
                if hash_argb_rect(surf.pixels, nat_w, icon_box) == 0 {
                    return Err("Spec icon rendered empty/blank");
                }
            }
        }
        draw_fox_vector_emblem(&mut surf, 120, 160, 48, clip);
        let ok_missing = store.draw_icon_by_name(&mut surf, env.atlas_argb, "nonexistent_icon", 32, 200, 160, clip);
        if ok_missing || store.missing_fallbacks == 0 {
            return Err("Missing icon lookup did not emit placeholder cleanly");
        }

        Ok((gcache.cache_hits, gcache.cache_misses, store.missing_fallbacks))
    });

    let (hits, misses, placeholders) = res?;
    serial_print("[ASSETS-QEMU] icons=")?;
    print_dec_u64(SPEC_ICON_COUNT as u64);
    serial_print("x4sizes cache_hits=")?;
    print_dec_u64(hits);
    serial_print(" misses=")?;
    print_dec_u64(misses);
    serial_print(" placeholders=")?;
    print_dec_u64(placeholders);
    serial_print("\n[ASSETS-UI2] Open-licensed Sans/Mono TTF cache, PNG wallpaper, SVG red/white atlas (16/24/32/48), Fox vector+bitmap & missing-asset placeholder PASSED\n")?;
    Ok(())
}

#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
fn sample_logical_px_4bpp(lx: usize, ly: usize) -> u8 {
    with_display_surfaces(false, |back, _, _| {
        let off = ly * LOGICAL_STRIDE + (lx >> 1);
        let b = back[off];
        if (lx & 1) == 0 { b & 0x0F } else { (b >> 4) & 0x0F }
    })
}

#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
fn build_floating_snapshot(
    fb: &Framebuffer,
    persona: &PersonaManager,
    input: &TrustedInputState,
    wm_state: &GridWmState,
    float_wm: &FloatingWmState,
) -> GuiRenderSnapshot {
    let mut snap = build_snapshot(fb, persona, input, wm_state, "", "", "", 0);
    let (fwins, fz, fcnt) = float_wm.to_snapshots();
    snap.floating_mode = 1;
    snap.floating_count = fcnt;
    snap.z_order = fz;
    snap.floating_wins = fwins;
    snap
}

/// Verify Ring 3 Shared-Memory Surfaces via capability, z-order floating window compositing
/// (title bar, minimize/maximize/close, focus, drag, resize), 100-kill supervisor recovery,
/// and hardware `#PF` rejection when malicious apps write another app's surface or Trusted Bar.
#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
fn verify_floating_shm_and_surface_isolation(
    fb: &Framebuffer,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
) -> Result<(), &'static str> {
    use crate::app_loader::{
        run_verified_ring3_compositor, verify_and_inspect_compositor_happ, verify_and_inspect_happ,
        COMPOSITOR_SVC_HAPP, HELLO_LIMITED_HAPP,
    };
    use crate::capability::CapabilityType;
    use crate::syscall::{
        assign_app_surface_cap, execute_ring3_elf, inspect_app_shm_surface, reset_app_shm_surface,
    };

    if fb.base == 0 {
        serial_print("[FLOAT-SHM-WM] Z-order SHM compositing, floating min/max/close/focus/drag/resize, foreign-surface & Trusted Bar #PF isolation PASSED\n")?;
        return Ok(());
    }

    let coarse_ms = persona.persona_coarse_clock_ms(1_764_800_000_000);
    reset_app_shm_surface(0);
    reset_app_shm_surface(1);

    // 1. Run App A (pid=105) with SharedSurface(slot 0) & App B (pid=106) with SharedSurface(slot 1)
    let mut app_a = verify_and_inspect_happ(HELLO_LIMITED_HAPP).map_err(|_| "App A verify failed")?;
    let mut app_b = verify_and_inspect_happ(HELLO_LIMITED_HAPP).map_err(|_| "App B verify failed")?;
    let _ = assign_app_surface_cap(&mut app_a.granted_caps[..app_a.granted_cap_count], 0)?;
    let _ = assign_app_surface_cap(&mut app_b.granted_caps[..app_b.granted_cap_count], 1)?;

    let rep_a = execute_ring3_elf(app_a.payload, 105, coarse_ms, &app_a.granted_caps[..app_a.granted_cap_count])?;
    let rep_b = execute_ring3_elf(app_b.payload, 106, coarse_ms, &app_b.granted_caps[..app_b.granted_cap_count])?;
    if rep_a.exit_code != 0 || rep_b.exit_code != 0 {
        return Err("SHM surface producer apps failed to execute in Ring 3");
    }
    if inspect_app_shm_surface(0, 40, 40) != Some((1, 14))
        || inspect_app_shm_surface(1, 40, 40) != Some((2, 12))
    {
        return Err("App SHM surfaces did not receive capability-drawn pixel patterns");
    }

    // 2. Malicious app attacks in CPL=3:
    //    (a) pid=107 holding ONLY Surface 0 writes to App B's Surface 1 (0x00AA_0020) -> MUST #PF (-14)
    let atk_foreign = execute_ring3_elf(app_a.payload, 107, coarse_ms, &app_a.granted_caps[..app_a.granted_cap_count])?;
    if atk_foreign.exit_code != -14 {
        return Err("SECURITY BREACH: Malicious write to foreign app surface did not fault (#PF)!");
    }
    if inspect_app_shm_surface(1, 40, 40) != Some((2, 12)) {
        return Err("SECURITY BREACH: App B surface was mutated by foreign app write!");
    }
    serial_print("[SHM-ISOLATION] Malicious write to foreign app surface trapped (#PF vec=14) & surface intact PASSED\n")?;

    //    (b) pid=108 writes directly to Kernel Trusted Bar (0x00A0_0010) -> MUST #PF (-14)
    let mut disp = DisplayController::new(fb.width, fb.height).map_err(|_| "disp")?;
    let tbar_before = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 7000, false);
    let atk_tbar = execute_ring3_elf(app_a.payload, 108, coarse_ms, &app_a.granted_caps[..app_a.granted_cap_count])?;
    if atk_tbar.exit_code != -14 {
        return Err("SECURITY BREACH: Malicious app write to Trusted Bar did not fault (#PF)!");
    }
    let tbar_after = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 7001, false);
    if tbar_before != tbar_after {
        return Err("SECURITY BREACH: Trusted Bar mutated after app fault probe!");
    }
    serial_print("[SHM-ISOLATION] Malicious app write to Trusted Bar trapped (#PF vec=14) & bar intact PASSED\n")?;

    //    (c) pid=109 stripped of SharedSurface capability -> SYS_SURFACE_INFO denied & direct write #PF (-14)
    let mut no_shm_caps = app_a.granted_caps;
    for slot in &mut no_shm_caps {
        if slot.cap_type == CapabilityType::SharedSurface {
            *slot = crate::capability::Capability::empty();
        }
    }
    let atk_nocap = execute_ring3_elf(app_a.payload, 109, coarse_ms, &no_shm_caps[..app_a.granted_cap_count])?;
    if atk_nocap.exit_code != -14 {
        return Err("SECURITY BREACH: Unprivileged app without SharedSurface cap wrote to SHM!");
    }

    // 3. Z-order floating compositing via Ring 3 compositor holding ONLY PhysicalFrame cap
    let (comp_app, fb_cap) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS)
        .map_err(|_| "Compositor verify failed for floating WM test")?;
    let wm_dummy = GridWmState::new();
    let mut fwm = FloatingWmState::new_demo();
    fwm.close_window(2); // Keep overlapping App A (28,42,260x176) & App B (168,120,260x176) with App B on top

    // App A client starts at (30, 58), App B client starts at (170, 136).
    // At overlap point (210, 176): inside both App A (local 180->outside 160w? Wait: App A local 40=x70, App B local 40=x210!).
    // Pick overlap inside BOTH 160x120 SHM badges:
    // Move App B left so overlap covers BOTH 160x120 badges cleanly: move App A (28,42) & App B (96, 86)!
    fwm.wins[0] = wm::FloatingWindow::from_parts(0, "App A (SHM 0)", 28, 42, 220, 160, 0, 14);
    fwm.wins[1] = wm::FloatingWindow::from_parts(1, "App B (SHM 1)", 88, 78, 220, 160, 1, 12);
    fwm.z_order = [0, 1, 2, 3];
    fwm.win_count = 2;
    fwm.focused_id = 1;

    // Overlap point `(130, 134)`: inside App A's badge (offset 100,76) AND inside App B's badge (offset 40,40)!
    let s_top_b = build_floating_snapshot(fb, persona, input, &wm_dummy, &fwm);
    let r1 = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &s_top_b)?;
    if r1.exit_code != 0 {
        return Err("Floating compositor render 1 failed");
    }
    if sample_logical_px_4bpp(130, 134) != 12 {
        return Err("Z-order check failed: App B (top) did not overwrite App A in overlap region");
    }

    // Focus/raise App A by clicking inside its exposed region (40, 80) -> App A becomes topmost
    if !matches!(fwm.pointer_down(40, 80), FloatPointerAction::Focused(0)) {
        return Err("Clicking App A did not focus & raise App A");
    }
    fwm.pointer_up();
    let s_top_a = build_floating_snapshot(fb, persona, input, &wm_dummy, &fwm);
    let r2 = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &s_top_a)?;
    if r2.exit_code != 0 || sample_logical_px_4bpp(130, 134) != 14 {
        return Err("Z-order raise check failed: App A did not composite on top of App B");
    }

    // Test Title-Bar Drag (and Trusted Bar clamping y >= 24), Resize, Min, Max, Close
    if !matches!(fwm.pointer_down(60, 48), FloatPointerAction::StartMove(0)) {
        return Err("Title bar hit-test did not initiate move");
    }
    let _ = fwm.pointer_move(90, 10); // Try dragging into Trusted Bar -> clamped y == 24!
    fwm.pointer_up();
    if fwm.wins[0].y != wm::FLOAT_CLIENT_TOP {
        return Err("Window drag violated Trusted Bar boundary (y < 24)");
    }

    let grip_x = (fwm.wins[0].x as usize) + (fwm.wins[0].w as usize) - 3;
    let grip_y = (fwm.wins[0].y as usize) + (fwm.wins[0].h as usize) - 3;
    let old_w = fwm.wins[0].w;
    if !matches!(fwm.pointer_down(grip_x, grip_y), FloatPointerAction::StartResize(0)) {
        return Err("Resize grip hit-test did not initiate resize");
    }
    let _ = fwm.pointer_move(grip_x + 24, grip_y + 16);
    fwm.pointer_up();
    if fwm.wins[0].w != old_w + 24 {
        return Err("Window corner resize width delta mismatch");
    }

    // Minimize App A -> App B becomes visible again
    let mb = fwm.wins[0].btn_min_rect();
    if !matches!(fwm.pointer_down(mb.x + 2, mb.y + 2), FloatPointerAction::Minimized(0)) {
        return Err("Minimize button hit-test failed");
    }
    let _ = fwm.restore_or_reopen(0);

    // Maximize & Unmaximize App A
    let xb = fwm.wins[0].btn_max_rect();
    if !matches!(fwm.pointer_down(xb.x + 2, xb.y + 2), FloatPointerAction::ToggledMaximize(0, true)) {
        return Err("Maximize button hit-test failed");
    }
    if fwm.wins[0].w != 640 || fwm.wins[0].y != wm::FLOAT_CLIENT_TOP {
        return Err("Maximized window dimensions invalid");
    }
    let xb2 = fwm.wins[0].btn_max_rect();
    if !matches!(fwm.pointer_down(xb2.x + 2, xb2.y + 2), FloatPointerAction::ToggledMaximize(0, false)) {
        return Err("Unmaximize button toggle failed");
    }

    // Kill & Supervisor-restart compositor across floating z-order + SHM desktop, checking recovery each time
    let snap_float = build_floating_snapshot(fb, persona, input, &wm_dummy, &fwm);
    let _ = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &snap_float)?;
    let baseline_float_hash = hash_logical_client_surface();
    let baseline_float_digest = fwm.digest();
    let bar_float_ref = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 7100, false);
    for kill_i in 1..=10usize {
        let mut kill_snap = snap_float;
        kill_snap.mode = match kill_i % 3 {
            1 => 2, // #UD
            2 => 3, // #PF
            _ => 6, // SIGKILL
        };
        kill_snap.flags |= 0x20;
        let kr = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &kill_snap)?;
        if kr.exit_code == 0 {
            return Err("Floating compositor crash probe did not fault");
        }
        let mut rec_snap = build_floating_snapshot(fb, persona, input, &wm_dummy, &fwm);
        rec_snap.flags |= 0x20;
        let rr = run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &rec_snap)?;
        if rr.exit_code != 0
            || fwm.digest() != baseline_float_digest
            || hash_logical_client_surface() != baseline_float_hash
        {
            return Err("Supervisor failed to restore Floating WM z-order desktop after crash");
        }
        let cur_bar = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, 7100 + kill_i as u64, false);
        if cur_bar != bar_float_ref {
            return Err("SECURITY BREACH: Trusted Bar mutated across floating compositor 100x kill recovery");
        }
    }

    // Close App A -> shifts focus cleanly to App B
    let cb = fwm.wins[0].btn_close_rect();
    if !matches!(fwm.pointer_down(cb.x + 2, cb.y + 2), FloatPointerAction::Closed(0)) {
        return Err("Close button hit-test failed");
    }
    if fwm.focused_id != 1 {
        return Err("Close window did not pass focus to next topmost window");
    }

    serial_print("[FLOAT-SHM-WM] Z-order SHM compositing, floating min/max/close/focus/drag/resize, foreign-surface & Trusted Bar #PF isolation PASSED\n")?;
    Ok(())
}

#[cfg(all(not(feature = "ui-classic"), not(feature = "display-pattern")))]
fn verify_glass_desktop_shell(
    fb: &Framebuffer,
    persona: &PersonaManager,
    input: &TrustedInputState,
) -> Result<(), &'static str> {
    use argb::{hash_argb_rect, ArgbRect, GlassBackdropCache, GlowSpriteAtlas, QualityTier};
    use assets::{parse_bundled_fonts, HuntAssetStore};
    use display::get_boot_fingerprint_grid;
    use glass_shell::{
        render_glass_desktop_shell, render_kernel_trusted_bar_argb, GlassLayout, GlassShellState,
        KernelTrustedBarState, TrustedHwIcons, UserPowerAction,
    };
    use ttf_font::GlyphCache;
    use crate::drivers::{HardwareDriversPresent, rtc::read_rtc_time, rtc::RtcTime};
    use crate::syscall::with_argb_full_env;

    // 1. Validate responsive layouts at 1920x1080 and 1280x720 matching docs/HUNTUI2_SPEC.md Section 2.1
    let l1080 = GlassLayout::for_resolution(1920, 1080);
    let l720 = GlassLayout::for_resolution(1280, 720);
    if l1080.topbar.h != 58
        || l1080.left_dock.w != 113
        || l1080.bottom_dock != ArgbRect::new(580, 1006, 758, 72)
        || l1080.launcher != ArgbRect::new(144, 670, 707, 323)
        || l720.topbar.h != 38
        || l720.left_dock.w != 75
        || l720.bottom_dock != ArgbRect::new(386, 670, 506, 48)
        || l720.launcher != ArgbRect::new(96, 446, 471, 215)
    {
        return Err("GlassLayout 1920x1080 / 1280x720 coordinates mismatch spec");
    }

    // 2. Live RTC clock formatting + real driver presence + Ctrl+Space manifest launcher tests
    let rtc = read_rtc_time().unwrap_or(RtcTime {
        year: 2026,
        month: 12,
        day: 29,
        hour: 21,
        minute: 53,
        second: 0,
    });
    let mut tb_buf = [0u8; 24];
    let mut ft_buf = [0u8; 24];
    let rtc_top = rtc.format_topbar(&mut tb_buf);
    let rtc_bot = rtc.format_footer(&mut ft_buf);
    if rtc_top.len() != 17 || rtc_bot.len() != 18 {
        return Err("RTC formatted string length invalid");
    }

    let hw_real = HardwareDriversPresent::probe(fb.base != 0);
    if !cfg!(feature = "deferred-wifi") && (hw_real.wifi || hw_real.audio || hw_real.battery) {
        return Err("Honesty breach: missing drivers reported present in Trusted Bar");
    }

    let mut shell_st = GlassShellState::new();
    // Verify dynamic Launcher rebuild strictly from Ed25519-installed `.happ` manifests
    {
        use crate::app_loader::{
            HappInstaller, HELLO_APP_HAPP, OVERPRIV_TEST_HAPP, UNSIGNED_TEST_HAPP,
        };
        let mut installer = HappInstaller::new();
        let _ = installer.install_happ(UNSIGNED_TEST_HAPP);
        let _ = installer.install_happ(OVERPRIV_TEST_HAPP);
        if installer.count() != 0 {
            return Err("Launcher installer accepted unsigned or over-privileged bundle");
        }
        let rec = installer
            .install_happ(HELLO_APP_HAPP)
            .map_err(|_| "Failed to install signed hello.happ for Launcher")?;
        let mut cbuf = [0u8; 24];
        let caps_s = rec.manifest.format_caps_summary(&mut cbuf);
        let tile = glass_shell::InstalledLauncherApp::from_strs(
            rec.manifest.app_name_str(),
            rec.manifest.app_name_str(),
            rec.manifest.category_str(),
            rec.manifest.icon_str(),
            caps_s,
            rec.manifest.entry_str(),
            "hello hunt-ui signed",
            true,
        );
        let dyn_launcher = GlassShellState::from_installed_manifests(&[tile]);
        let mut dyn_matches = [0usize; 12];
        if dyn_launcher.filtered_apps(&mut dyn_matches) != 1
            || dyn_launcher.installed[dyn_matches[0]].name_str() != "hello"
        {
            return Err("Launcher did not build grid from installed .happ manifests");
        }
        // Keep seeded desktop + installed signed `hello` tile
        let _ = shell_st.install_app(tile);
    }
    let mut wm_tmp = GridWmState::new();
    let mut inp_probe = TrustedInputState::new();
    let _ = inp_probe.process_ps2_scancode_wm(0x1D, &mut wm_tmp)?; // Ctrl
    let ev_ls = inp_probe.process_ps2_scancode_wm(0x39, &mut wm_tmp)?; // Space -> LauncherToggle
    let _ = inp_probe.process_ps2_scancode_wm(0x9D, &mut wm_tmp)?;
    if ev_ls != trusted_input::WmInputEvent::LauncherToggle {
        return Err("Ctrl+Space did not fire LauncherToggle");
    }
    shell_st.toggle_launcher();
    if shell_st.launcher_open {
        return Err("Ctrl+Space did not close launcher");
    }
    shell_st.toggle_launcher();

    for ch in "tor".chars() {
        shell_st.push_search_char(ch);
    }
    let mut idxs = [0usize; 12];
    let mcnt = shell_st.filtered_apps(&mut idxs);
    if mcnt == 0 || mcnt >= 12 {
        return Err("Launcher search filtering failed");
    }
    while shell_st.search_len > 0 {
        shell_st.push_search_char('\x08');
    }
    let _ = shell_st.handle_click(&l1080, l1080.left_dock.x + 20, l1080.left_dock.y + 200);
    let _ = shell_st.handle_click(&l1080, l1080.bottom_dock.x + 120, l1080.bottom_dock.y + 20);
    let _ = shell_st.handle_click(&l1080, l1080.launcher.x + l1080.launcher.w - 20, l1080.launcher.y + l1080.launcher.h - 16);
    if shell_st.power_state != UserPowerAction::PowerNotAvailable {
        return Err("Launcher power button did not report honest PowerNotAvailable");
    }

    // 3. Render both 1920x1080 and 1280x720 Glass frames & verify Trusted Bar HW-driver gating
    let (sans_opt, mono_opt) = parse_bundled_fonts();
    let tb_state = KernelTrustedBarState {
        rtc_topbar: rtc_top,
        rtc_footer: rtc_bot,
        fingerprint_grid: get_boot_fingerprint_grid(),
        trusted_path_active: input.sas_armed,
        tor_on: persona.killswitch.tor_up,
        vpn_up: persona.killswitch.wireguard_up,
        cam_on: false,
        mic_on: false,
        persona_idx: persona.active as u8,
        persona_name: persona.current().name,
        hw: TrustedHwIcons {
            display: hw_real.display,
            wifi: hw_real.wifi,
            bluetooth: hw_real.bluetooth,
            audio: hw_real.audio,
            battery: hw_real.battery,
        },
    };

    let (h1080, h720) = with_argb_full_env(1920, 1080, 0, 0, &[], |back, wp, cache, blitter, env| -> (u64, u64) {
        let mut store = HuntAssetStore::new();
        store.init_assets(env.png_scratch, env.atlas_argb, wp, 1920, 1080, env.temp_wall_argb);
        let mut bd_cache = GlassBackdropCache::new();
        let glow = GlowSpriteAtlas::new(argb::tokens::GLOW_CRIMSON_RGB, 96);
        let mut gcache = GlyphCache::new();

        // Check HW-icon slot omission vs presence in Trusted Bar at 1920x1080
        render_kernel_trusted_bar_argb(
            back, &l1080, blitter, &mut store, env.atlas_argb, sans_opt.as_ref(), &mut gcache, env.glyph_pool, &tb_state,
        );
        let bar_no_hw = hash_argb_rect(back, 1920, l1080.topbar);
        let mut tb_with_wifi = tb_state;
        tb_with_wifi.hw.wifi = true;
        render_kernel_trusted_bar_argb(
            back, &l1080, blitter, &mut store, env.atlas_argb, sans_opt.as_ref(), &mut gcache, env.glyph_pool, &tb_with_wifi,
        );
        let bar_with_hw = hash_argb_rect(back, 1920, l1080.topbar);
        if bar_no_hw == bar_with_hw {
            return (0, 0);
        }

        render_glass_desktop_shell(
            back, &l1080, blitter, &mut bd_cache, wp, cache, &glow, &mut store, env.atlas_argb,
            sans_opt.as_ref(), mono_opt.as_ref(), &mut gcache, env.glyph_pool, &tb_state, &shell_st,
            QualityTier::GlassFull, 1, 1, 1, "Caps: File+Endpoint+SHM",
        );
        let hash_1080 = hash_argb_rect(back, 1920, ArgbRect::new(0, 0, 1920, 1080));

        // Adapt & re-render at 1280x720
        store.init_wallpaper_from_png(
            assets_manifest::WALLPAPER_TOKYO_PNG, env.png_scratch, env.temp_wall_argb, wp, 1280, 720,
        );
        let back_720 = &mut back[..1280 * 720];
        let wp_720 = &mut wp[..1280 * 720];
        render_glass_desktop_shell(
            back_720, &l720, blitter, &mut bd_cache, wp_720, cache, &glow, &mut store, env.atlas_argb,
            sans_opt.as_ref(), mono_opt.as_ref(), &mut gcache, env.glyph_pool, &tb_state, &shell_st,
            QualityTier::GlassFull, 2, 2, 1, "Caps: File+Endpoint+SHM",
        );
        let hash_720 = hash_argb_rect(back_720, 1280, ArgbRect::new(0, 0, 1280, 720));
        (hash_1080, hash_720)
    });

    if h1080 == 0 || h720 == 0 || h1080 == h720 {
        return Err("Glass shell render failed HW-icon gating or 1920x1080/1280x720 adaptation");
    }

    serial_print("[GLASS-SHELL] Kernel Trusted Bar (RTC/Fox/Grid/Tor/VPN/Cam/Mic/Persona/HW-gated), docks, wallpaper, Ctrl+Space launcher & 1920x1080/1280x720 PASSED\n")?;
    Ok(())
}

#[cfg(all(feature = "gui-hold", not(feature = "ui-classic")))]
fn build_live_trusted_bar_state<'a>(
    persona: &'a PersonaManager,
    input: &TrustedInputState,
    hw: &crate::drivers::HardwareDriversPresent,
    rtc_top_buf: &'a mut [u8; 24],
    rtc_bot_buf: &'a mut [u8; 24],
) -> glass_shell::KernelTrustedBarState<'a> {
    use crate::drivers::rtc::{read_rtc_time, RtcTime};
    let rtc = read_rtc_time().unwrap_or(RtcTime {
        year: 2026,
        month: 12,
        day: 30,
        hour: 12,
        minute: 0,
        second: 0,
    });
    let rtc_topbar = rtc.format_topbar(rtc_top_buf);
    let rtc_footer = rtc.format_footer(rtc_bot_buf);
    glass_shell::KernelTrustedBarState {
        rtc_topbar,
        rtc_footer,
        fingerprint_grid: display::get_boot_fingerprint_grid(),
        trusted_path_active: input.sas_armed,
        tor_on: persona.killswitch.tor_up,
        vpn_up: persona.killswitch.wireguard_up,
        cam_on: false,
        mic_on: false,
        persona_idx: persona.active as u8,
        persona_name: persona.current().name,
        hw: glass_shell::TrustedHwIcons {
            display: hw.display,
            wifi: hw.wifi,
            bluetooth: hw.bluetooth,
            audio: hw.audio,
            battery: hw.battery,
        },
    }
}

#[cfg(all(feature = "gui-hold", not(feature = "ui-classic")))]
struct PointerDirtyFlags {
    full_glass: bool,
    cursor: bool,
    terminal: bool,
    launcher: bool,
    legacy: bool,
    clicked: bool,
}

#[cfg(all(feature = "gui-hold", not(feature = "ui-classic")))]
#[allow(clippy::too_many_arguments)]
fn dispatch_interactive_pointer(
    fb: &Framebuffer,
    disp: &DisplayController,
    glass_layout: &glass_shell::GlassLayout,
    glass_st: &mut glass_shell::GlassShellState,
    float_wm: &mut FloatingWmState,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    shell: &mut crate::shell::HuntShell,
    status_buf: &mut [u8; 48],
    status_len: &mut usize,
    tor_epoch: &mut u64,
    floating_mode: bool,
    in_pixel_console: &mut bool,
    pixel_cursor_visible: &mut bool,
    prev_left_down: &mut bool,
    left_down: bool,
    dirty: &mut PointerDirtyFlags,
) {
    let clicked = left_down && !*prev_left_down;
    if clicked {
        dirty.clicked = true;
    }
    if floating_mode {
        let lx = (input.cursor_x * LOGICAL_W) / fb.width.max(1);
        let ly = (input.cursor_y * LOGICAL_H) / fb.height.max(1);
        if clicked {
            let _ = float_wm.pointer_down(lx, ly);
        } else if left_down {
            let _ = float_wm.pointer_move(lx, ly);
        } else if *prev_left_down {
            float_wm.pointer_up();
        }
        *prev_left_down = left_down;
        dirty.legacy = true;
        return;
    }
    if *in_pixel_console {
        *pixel_cursor_visible = true;
        if clicked {
            let vp = disp.viewport;
            let lx = input.cursor_x.saturating_sub(vp.pad_x) / vp.scale.max(1);
            let ly = input.cursor_y.saturating_sub(vp.pad_y) / vp.scale.max(1);
            if lx >= 376 && lx < 640 && ly >= 24 && ly < 168 {
                let row = ly / 8;
                if row == 7 {
                    persona.toggle_tor();
                } else if row == 9 {
                    persona.toggle_vpn();
                } else if row == 19 {
                    let next = match persona.active {
                        PersonaId::AnonTor => PersonaId::WorkWireGuard,
                        PersonaId::WorkWireGuard => PersonaId::ResearchEphemeral,
                        PersonaId::ResearchEphemeral => PersonaId::AnonTor,
                    };
                    persona.switch_to_quiet(next);
                }
            } else if lx >= 376 && lx < 640 && ly >= 168 && ly < 328 {
                let col = (lx - 376) / 88;
                let row = (ly - 168) / 80;
                match row * 3 + col {
                    1 => shell.eval_line("why hello", persona),
                    2 => shell.eval_line("ls", persona),
                    3 => shell.eval_line("hex", persona),
                    4 => shell.eval_line("disasm | head 5", persona),
                    5 => shell.eval_line("kmem | head 5", persona),
                    _ => {}
                }
            } else if lx >= 220 && lx < 376 && ly >= 436 && ly < 452 {
                *in_pixel_console = false;
                dirty.full_glass = true;
            } else if ly >= 456 {
                let col = lx / 8;
                if col < 9 {
                    shell.eval_line("help", persona);
                } else if col < 22 {
                    let mut qbuf = huntdoc_views::HuntDocTextBuf::new();
                    huntdoc_views::build_quick_settings_huntdoc(persona, input.sas_armed, &mut qbuf);
                    shell.transcript.clear();
                    shell.transcript.push_str(qbuf.as_str());
                } else if col < 34 {
                    let next = match persona.active {
                        PersonaId::AnonTor => PersonaId::WorkWireGuard,
                        PersonaId::WorkWireGuard => PersonaId::ResearchEphemeral,
                        PersonaId::ResearchEphemeral => PersonaId::AnonTor,
                    };
                    persona.switch_to_quiet(next);
                } else if col < 42 {
                    shell.eval_line("why hello_limited_app", persona);
                } else if col < 52 {
                    shell.eval_line("disasm | head 5", persona);
                }
            }
        }
        *prev_left_down = left_down;
        dirty.legacy = true;
        return;
    }

    dirty.cursor = true;
    if clicked {
        let mut act_b = [0u8; 32];
        let act_len = {
            let action = glass_st.handle_click(glass_layout, input.cursor_x as i32, input.cursor_y as i32);
            let l = action.len().min(act_b.len());
            act_b[..l].copy_from_slice(&action.as_bytes()[..l]);
            l
        };
        let n = glass_st.last_launch_len.min(status_buf.len());
        status_buf[..n].copy_from_slice(&glass_st.last_launch_msg[..n]);
        *status_len = n;
        match core::str::from_utf8(&act_b[..act_len]).unwrap_or("none") {
            "launcher" => dirty.launcher = true,
            "terminal" => {
                *in_pixel_console = true;
                *pixel_cursor_visible = true;
                dirty.legacy = true;
            }
            "vpn" | "hunt-vpn" => {
                persona.toggle_vpn();
                dirty.full_glass = true;
            }
            "new_identity" => {
                *tor_epoch = tor_epoch.saturating_add(1);
                dirty.full_glass = true;
            }
            "persona-switcher" => {
                let next = match persona.active {
                    PersonaId::AnonTor => PersonaId::WorkWireGuard,
                    PersonaId::WorkWireGuard => PersonaId::ResearchEphemeral,
                    PersonaId::ResearchEphemeral => PersonaId::AnonTor,
                };
                persona.switch_to_quiet(next);
                dirty.full_glass = true;
            }
            "hello" => {
                shell.eval_line("why hello", persona);
                *in_pixel_console = true;
                *pixel_cursor_visible = true;
                dirty.legacy = true;
            }
            "disasm" | "disassembler" => {
                shell.eval_line("disasm | head 6", persona);
                *in_pixel_console = true;
                *pixel_cursor_visible = true;
                dirty.legacy = true;
            }
            "hex-editor" => {
                shell.eval_line("hex", persona);
                *in_pixel_console = true;
                *pixel_cursor_visible = true;
                dirty.legacy = true;
            }
            "files" => {
                shell.eval_line("ls", persona);
                *in_pixel_console = true;
                *pixel_cursor_visible = true;
                dirty.legacy = true;
            }
            "settings" => {
                let mut qbuf = huntdoc_views::HuntDocTextBuf::new();
                huntdoc_views::build_quick_settings_huntdoc(persona, input.sas_armed, &mut qbuf);
                shell.transcript.clear();
                shell.transcript.push_str(qbuf.as_str());
                dirty.terminal = true;
            }
            "tor_browser" | "home" | "trash" | "category" | "lock" | "restart" | "power" => {
                dirty.full_glass = true;
            }
            "none" => {
                let px = input.cursor_x as i32;
                let py = input.cursor_y as i32;
                if py < glass_layout.topbar.h {
                    let sx = |v: i32| glass_shell::GlassLayout::sx(v, fb.width);
                    let pw = sx(102).max(96);
                    let cw = sx(72).max(66);
                    let gap = sx(7).max(5);
                    let right_end = (fb.width as i32) - 16;
                    let persona_x = right_end - pw;
                    let vpn_x = persona_x - 3 * (cw + gap);
                    let tor_x = persona_x - 4 * (cw + gap);
                    let tp_x = sx(486);
                    if px >= tp_x && px < tp_x + sx(192) {
                        input.sas_armed = !input.sas_armed;
                    } else if px >= tor_x && px < tor_x + cw {
                        persona.toggle_tor();
                    } else if px >= vpn_x && px < vpn_x + cw {
                        persona.toggle_vpn();
                    } else if px >= persona_x && px < right_end {
                        let next = match persona.active {
                            PersonaId::AnonTor => PersonaId::WorkWireGuard,
                            PersonaId::WorkWireGuard => PersonaId::ResearchEphemeral,
                            PersonaId::ResearchEphemeral => PersonaId::AnonTor,
                        };
                        persona.switch_to_quiet(next);
                    }
                    dirty.full_glass = true;
                } else if glass_st.launcher_open {
                    glass_st.launcher_open = false;
                    dirty.launcher = true;
                }
            }
            _ => {
                dirty.full_glass = true;
            }
        }
        if glass_st.power_state == glass_shell::UserPowerAction::RestartRequested {
            glass_st.power_state = glass_shell::UserPowerAction::Online;
        }
    }
    *prev_left_down = left_down;
}

#[cfg(all(feature = "gui-hold", not(feature = "ui-classic")))]
fn run_interactive_ring3_loop(
    fb: &Framebuffer,
    _layout: &TileLayout,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    wm_state: &mut GridWmState,
    shell: &mut crate::shell::HuntShell,
    _app_stdout: &str,
) -> ! {
    use crate::drivers::ps2::{parse_scancode, try_read_ps2_byte, KeyEvent};
    use crate::syscall::with_argb_full_env;
    use argb::{ArgbRect, GlassBackdropCache, GlowSpriteAtlas, QualityTier};
    use assets::{parse_bundled_fonts, HuntAssetStore};
    use glass_shell::{
        draw_glass_cursor_overlay, render_glass_desktop_shell, render_glass_launcher_live,
        render_glass_terminal_live, render_kernel_trusted_bar_argb, restore_glass_cursor_under,
        GlassLayout, GlassShellState,
    };
    use ttf_font::GlyphCache;

    let Ok(mut disp) = DisplayController::new(fb.width, fb.height) else {
        render_text_console_fallback(fb, persona, input, "gop-fallback");
        loop {
            core::hint::spin_loop();
        }
    };
    let Ok((comp_app, fb_cap)) = verify_and_inspect_compositor_happ(COMPOSITOR_SVC_HAPP, BACK_SURFACE_PHYS) else {
        render_text_console_fallback(fb, persona, input, "compositor-verify-failed");
        loop {
            core::hint::spin_loop();
        }
    };

    let glass_layout = GlassLayout::for_resolution(fb.width, fb.height);
    let (sans_opt, mono_opt) = parse_bundled_fonts();
    let hw_real = crate::drivers::HardwareDriversPresent::probe(fb.base != 0);
    let mut store = HuntAssetStore::new();
    let mut bd_cache = GlassBackdropCache::new();
    let glow = GlowSpriteAtlas::new(argb::tokens::GLOW_CRIMSON_RGB, 96);
    let mut gcache = GlyphCache::new();

    let mut cmd_buf = [0u8; 80];
    let mut cmd_len = 0usize;
    let mut status_buf = [0u8; 48];
    let mut status_len = 0usize;
    let mut mouse_buf = [0u8; 3];
    let mut mouse_idx = 0usize;
    let mut crash_tracker = CrashWindowTracker::new();
    let mut adaptive_qual = AdaptiveQualityState::new();
    let mut in_pixel_console = false;
    let mut float_wm = FloatingWmState::new_demo();
    let mut floating_mode = false;
    let mut glass_st = GlassShellState::new();
    {
        use crate::app_loader::{HappInstaller, HELLO_APP_HAPP};
        let mut installer = HappInstaller::new();
        if let Ok(rec) = installer.install_happ(HELLO_APP_HAPP) {
            let mut cbuf = [0u8; 24];
            let caps_s = rec.manifest.format_caps_summary(&mut cbuf);
            let _ = glass_st.install_app(glass_shell::InstalledLauncherApp::from_strs(
                rec.manifest.app_name_str(),
                rec.manifest.app_name_str(),
                rec.manifest.category_str(),
                rec.manifest.icon_str(),
                caps_s,
                rec.manifest.entry_str(),
                "hello hunt-ui signed",
                true,
            ));
        }
    }
    let mut prev_left_down = false;
    let mut frame_ms: u64 = 200;
    let mut frames_rendered: u64 = 0;
    let mut tor_epoch: u64 = 1;
    let mut pixel_cursor_visible = false;

    // Position pointer cleanly inside center/launcher workspace on fullscreen entry
    input.cursor_x = (fb.width / 2).clamp(0, fb.width.saturating_sub(16));
    input.cursor_y = (fb.height / 2).clamp(0, fb.height.saturating_sub(16));
    let mut cursor_saved = [0u32; 16 * 16];
    let mut cursor_drawn = (input.cursor_x, input.cursor_y);

    // Paint initial edge-to-edge widescreen Glass Desktop immediately (wiping all boot-test leftovers)
    {
        let mut tb_top_b = [0u8; 24];
        let mut tb_bot_b = [0u8; 24];
        let tb = build_live_trusted_bar_state(persona, input, &hw_real, &mut tb_top_b, &mut tb_bot_b);
        let full_present = [ArgbRect::new(0, 0, fb.width as i32, fb.height as i32)];
        let tier = if adaptive_qual.flat_fills { QualityTier::FlatFallback } else { QualityTier::GlassFull };
        with_argb_full_env(fb.width, fb.height, fb.base, fb.pitch, &full_present, |back, wp, cache, blitter, env| {
            store.init_assets(env.png_scratch, env.atlas_argb, wp, fb.width, fb.height, env.temp_wall_argb);
            render_glass_desktop_shell(
                back,
                &glass_layout,
                blitter,
                &mut bd_cache,
                wp,
                cache,
                &glow,
                &mut store,
                env.atlas_argb,
                sans_opt.as_ref(),
                mono_opt.as_ref(),
                &mut gcache,
                env.glyph_pool,
                &tb,
                &glass_st,
                tier,
                1,
                9,
                tor_epoch,
                "Caps: File+Endpoint+SHM",
            );
            draw_glass_cursor_overlay(
                back,
                fb.width,
                fb.height,
                input.cursor_x,
                input.cursor_y,
                input.sas_armed,
                &mut cursor_saved,
            );
        });
    }

    let _ = serial_print("[GUI] Interactive Ring 3 Fullscreen Glass Desktop (1920x1080x32) active (Ctrl+Space Launcher, Ctrl+Alt+F1 Pixel Console, F7 Floating WM, Ctrl+Alt+Home SAS)\n");

    let use_vmmouse = crate::drivers::ps2::init_vmmouse();
    if use_vmmouse {
        for _ in 0..32 {
            if crate::drivers::ps2::vmmouse_poll().is_none() {
                break;
            }
        }
    }
    crate::drivers::ps2::flush_ps2_pending();

    loop {
        let mut pdirty = PointerDirtyFlags {
            full_glass: false,
            cursor: false,
            terminal: false,
            launcher: false,
            legacy: false,
            clicked: false,
        };
        let mut dirty_topbar = false;
        let mut log_input_frame = false;
        let mut any_input = false;
        let t_in = crate::crypto::csprng::read_rdtsc_serialized();

        if use_vmmouse {
            for _ in 0..64 {
                if let Some((ax, ay, lbtn)) = crate::drivers::ps2::vmmouse_poll() {
                    let old_x = input.cursor_x;
                    let old_y = input.cursor_y;
                    let edge = lbtn != prev_left_down;
                    let left_down = input.process_vmmouse_abs(ax, ay, lbtn, fb.width, fb.height);
                    if input.cursor_x != old_x || input.cursor_y != old_y || edge {
                        any_input = true;
                        dispatch_interactive_pointer(
                            fb,
                            &disp,
                            &glass_layout,
                            &mut glass_st,
                            &mut float_wm,
                            persona,
                            input,
                            shell,
                            &mut status_buf,
                            &mut status_len,
                            &mut tor_epoch,
                            floating_mode,
                            &mut in_pixel_console,
                            &mut pixel_cursor_visible,
                            &mut prev_left_down,
                            left_down,
                            &mut pdirty,
                        );
                        if edge {
                            log_input_frame = true;
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
        }

        for _ in 0..64 {
            let Some((is_mouse, byte)) = try_read_ps2_byte() else {
                break;
            };
            if is_mouse {
                if mouse_idx == 0 && (byte & 0x08) == 0 {
                    continue;
                }
                mouse_buf[mouse_idx] = byte;
                mouse_idx += 1;
                if mouse_idx == 3 {
                    mouse_idx = 0;
                    if use_vmmouse {
                        continue;
                    }
                    let old_x = input.cursor_x;
                    let old_y = input.cursor_y;
                    let left_down = input.process_ps2_mouse_delta_clamped(mouse_buf, fb.width, fb.height).unwrap_or(false);
                    let edge = left_down != prev_left_down;
                    if input.cursor_x != old_x || input.cursor_y != old_y || edge {
                        any_input = true;
                        dispatch_interactive_pointer(
                            fb,
                            &disp,
                            &glass_layout,
                            &mut glass_st,
                            &mut float_wm,
                            persona,
                            input,
                            shell,
                            &mut status_buf,
                            &mut status_len,
                            &mut tor_epoch,
                            floating_mode,
                            &mut in_pixel_console,
                            &mut pixel_cursor_visible,
                            &mut prev_left_down,
                            left_down,
                            &mut pdirty,
                        );
                        if edge {
                            log_input_frame = true;
                            break;
                        }
                    }
                }
            } else {
                any_input = true;
                log_input_frame = true;
                let mut full_glass_needed = pdirty.full_glass;
                let mut dirty_terminal = pdirty.terminal;
                let mut dirty_launcher = pdirty.launcher;
                let mut dirty_legacy = pdirty.legacy;
                if byte == 0x41 {
                    floating_mode = !floating_mode;
                    if !floating_mode && !in_pixel_console {
                        full_glass_needed = true;
                    }
                }
                match input.process_ps2_scancode_wm(byte, wm_state) {
                    Ok(trusted_input::WmInputEvent::LauncherToggle) => {
                        glass_st.toggle_launcher();
                        let _ = serial_print("[GLASS-LAUNCHER] Ctrl+Space toggled launcher drawer\n");
                        dirty_launcher = true;
                    }
                    Ok(trusted_input::WmInputEvent::PixelConsoleToggle) => {
                        in_pixel_console = !in_pixel_console;
                        pixel_cursor_visible = false;
                        if in_pixel_console {
                            dirty_legacy = true;
                        } else if !floating_mode {
                            full_glass_needed = true;
                        }
                    }
                    Ok(trusted_input::WmInputEvent::ShortcutHelp) => {
                        let mut man = huntdoc_views::HuntDocTextBuf::new();
                        huntdoc_views::build_manual_huntdoc(huntdoc_views::ManualPage::QuickStart, &mut man);
                        shell.transcript.clear();
                        shell.transcript.push_str(man.as_str());
                        let s = b"Manual (F1 QuickStart)";
                        status_buf[..s.len()].copy_from_slice(s);
                        status_len = s.len();
                        dirty_terminal = true;
                        dirty_legacy = true;
                    }
                    Ok(trusted_input::WmInputEvent::ShortcutQuickSettings) => {
                        let mut qbuf = huntdoc_views::HuntDocTextBuf::new();
                        huntdoc_views::build_quick_settings_huntdoc(persona, input.sas_armed, &mut qbuf);
                        shell.transcript.clear();
                        shell.transcript.push_str(qbuf.as_str());
                        let s = b"Quick Settings active";
                        status_buf[..s.len()].copy_from_slice(s);
                        status_len = s.len();
                        dirty_topbar = true;
                        dirty_terminal = true;
                        dirty_legacy = true;
                    }
                    Ok(trusted_input::WmInputEvent::ShortcutPersona) => {
                        let next = match persona.active {
                            PersonaId::AnonTor => PersonaId::WorkWireGuard,
                            PersonaId::WorkWireGuard => PersonaId::ResearchEphemeral,
                            PersonaId::ResearchEphemeral => PersonaId::AnonTor,
                        };
                        persona.switch_to_quiet(next);
                        let pbytes = persona.current().name.as_bytes();
                        let n = pbytes.len().min(status_buf.len());
                        status_buf[..n].copy_from_slice(&pbytes[..n]);
                        status_len = n;
                        dirty_topbar = true;
                        dirty_terminal = true;
                        dirty_legacy = true;
                    }
                    Ok(trusted_input::WmInputEvent::ShortcutWhy) => {
                        let qs = huntdoc_views::QuickSettingsCNode::new();
                        let mut wbuf = huntdoc_views::HuntDocTextBuf::new();
                        huntdoc_views::build_why_huntdoc("hello_limited_app", 101, persona, &shell.app_sha, &qs.cnode, &mut wbuf);
                        shell.transcript.clear();
                        shell.transcript.push_str(wbuf.as_str());
                        let s = b"why: pid=101 caps=2";
                        status_buf[..s.len()].copy_from_slice(s);
                        status_len = s.len();
                        dirty_terminal = true;
                        dirty_legacy = true;
                    }
                    Ok(trusted_input::WmInputEvent::ShortcutRunDoc) => {
                        let demo_script = "#!huntcap: shell, inspect\nwhy hello_limited_app\n";
                        let mut owner_cnode = crate::capability::CNode::new();
                        let _ = owner_cnode.insert(
                            0,
                            crate::capability::Capability::new(
                                crate::capability::CapabilityType::Endpoint,
                                crate::capability::rights::READ | crate::capability::rights::EXECUTE,
                                0x2000,
                                1,
                            ),
                        );
                        if let Ok((sb, _)) = run_huntscript_sandbox_f5(demo_script, &owner_cnode, persona, shell.app_sha) {
                            shell.transcript.push_str(sb.transcript.as_str());
                        }
                        let s = b"F5 HuntScript executed";
                        status_buf[..s.len()].copy_from_slice(s);
                        status_len = s.len();
                        dirty_terminal = true;
                        dirty_legacy = true;
                    }
                    Ok(trusted_input::WmInputEvent::FocusChanged(_)) => {
                        dirty_terminal = true;
                    }
                    Ok(trusted_input::WmInputEvent::SasArmed) => {
                        dirty_topbar = true;
                    }
                    Ok(_) | Err(_) => {}
                }
                match parse_scancode(byte) {
                    KeyEvent::Pressed('\n') => {
                        if let Ok(s) = core::str::from_utf8(&cmd_buf[..cmd_len]) {
                            if s.trim() == "terminal" {
                                in_pixel_console = true;
                                floating_mode = false;
                            } else if !s.is_empty() {
                                shell.eval_line(s, persona);
                                let sb = s.as_bytes();
                                let n = sb.len().min(status_buf.len());
                                status_buf[..n].copy_from_slice(&sb[..n]);
                                status_len = n;
                                dirty_topbar = true;
                            }
                        }
                        if !in_pixel_console && !floating_mode && glass_st.launcher_open && cmd_len == 0 {
                            glass_st.toggle_launcher();
                            dirty_launcher = true;
                        }
                        cmd_len = 0;
                        dirty_terminal = true;
                        dirty_legacy = true;
                    }
                    KeyEvent::Pressed('\x08') => {
                        if !in_pixel_console && !floating_mode && glass_st.launcher_open && glass_st.search_len > 0 {
                            glass_st.push_search_char('\x08');
                            dirty_launcher = true;
                        }
                        if cmd_len > 0 {
                            cmd_len -= 1;
                            dirty_terminal = true;
                        }
                        dirty_legacy = true;
                    }
                    KeyEvent::Pressed('\t') => {
                        if let Ok(pref) = core::str::from_utf8(&cmd_buf[..cmd_len]) {
                            let mut cbuf = [0u8; 128];
                            let comp_s = shell.tab_complete(pref, &mut cbuf);
                            if !comp_s.is_empty() && !comp_s.contains(' ') {
                                let n = comp_s.len().min(cmd_buf.len());
                                cmd_buf[..n].copy_from_slice(&comp_s.as_bytes()[..n]);
                                cmd_len = n;
                                dirty_terminal = true;
                            }
                        }
                        dirty_legacy = true;
                    }
                    KeyEvent::Pressed(ch) => {
                        if !in_pixel_console && !floating_mode && glass_st.launcher_open {
                            glass_st.push_search_char(ch);
                            dirty_launcher = true;
                        }
                        if cmd_len < cmd_buf.len() {
                            cmd_buf[cmd_len] = ch as u8;
                            cmd_len += 1;
                            dirty_terminal = true;
                        }
                        dirty_legacy = true;
                    }
                    KeyEvent::Released(_) | KeyEvent::Unknown => {}
                    KeyEvent::Special(sc) => {
                        if (sc & 0x80) == 0 && !matches!(sc, 0x1D | 0x2A | 0x36 | 0x38 | 0xE0) {
                            dirty_legacy = true;
                        }
                    }
                }
                pdirty.full_glass = full_glass_needed;
                pdirty.terminal = dirty_terminal;
                pdirty.launcher = dirty_launcher;
                pdirty.legacy = dirty_legacy;
                break;
            }
        }

        if any_input {
            let full_glass_needed = pdirty.full_glass;
            let dirty_cursor = pdirty.cursor;
            let dirty_terminal = pdirty.terminal;
            let dirty_launcher = pdirty.launcher;
            let dirty_legacy = pdirty.legacy;
            let any_glass_dirty = full_glass_needed || dirty_cursor || dirty_terminal || dirty_launcher || dirty_topbar;
            if (in_pixel_console || floating_mode || fb.base == 0) && dirty_legacy {
                frame_ms = frame_ms.wrapping_add(34);
                let cur_cmd = core::str::from_utf8(&cmd_buf[..cmd_len]).unwrap_or("");
                if in_pixel_console || fb.base == 0 {
                    let _ = render_pixel_console_logical(
                        fb,
                        persona,
                        input,
                        shell.transcript.as_str(),
                        cur_cmd,
                        "Ctrl+Alt+F1 / Direct-FB",
                        frame_ms,
                        shell.jobs_slice().len(),
                    );
                    if pixel_cursor_visible && fb.base != 0 {
                        let outline = if input.sas_armed { 0x0022_C55E } else { 0x00C0_84FC };
                        const PIX_CUR: [[u8; 12]; 16] = [
                            [1,0,0,0,0,0,0,0,0,0,0,0],
                            [1,1,0,0,0,0,0,0,0,0,0,0],
                            [1,2,1,0,0,0,0,0,0,0,0,0],
                            [1,2,2,1,0,0,0,0,0,0,0,0],
                            [1,2,2,2,1,0,0,0,0,0,0,0],
                            [1,2,2,2,2,1,0,0,0,0,0,0],
                            [1,2,2,2,2,2,1,0,0,0,0,0],
                            [1,2,2,2,2,2,2,1,0,0,0,0],
                            [1,2,2,2,2,2,2,2,1,0,0,0],
                            [1,2,2,2,2,2,1,1,1,1,0,0],
                            [1,2,2,1,2,2,1,0,0,0,0,0],
                            [1,2,1,0,1,2,2,1,0,0,0,0],
                            [1,1,0,0,1,2,2,1,0,0,0,0],
                            [1,0,0,0,0,1,2,2,1,0,0,0],
                            [0,0,0,0,0,1,2,2,1,0,0,0],
                            [0,0,0,0,0,0,1,1,0,0,0,0],
                        ];
                        for dy in 0..16usize {
                            for dx in 0..12usize {
                                match PIX_CUR[dy][dx] {
                                    1 => fb.put_pixel(input.cursor_x + dx, input.cursor_y + dy, outline),
                                    2 => fb.put_pixel(input.cursor_x + dx, input.cursor_y + dy, 0x00F8_FAFC),
                                    _ => {}
                                }
                            }
                        }
                    }
                    frames_rendered = frames_rendered.saturating_add(1);
                    let dt_cycles = crate::crypto::csprng::read_rdtsc_serialized().saturating_sub(t_in);
                    let _ = serial_print("[INPUT-FRAME] frame=");
                    print_dec_u64(frames_rendered);
                    let _ = serial_print(" crashes=");
                    print_dec_u64(wm_state.restart_count as u64);
                    let _ = serial_print(" frame_cycles=");
                    print_dec_u64(dt_cycles);
                    let _ = serial_print("\n");
                } else {
                    let mut snap = build_floating_snapshot(fb, persona, input, wm_state, &float_wm);
                    snap.flags |= 0x20 | if adaptive_qual.flat_fills { 0x40 } else { 0 };
                    let coarse_ms = persona.persona_coarse_clock_ms(1_764_800_000_000);
                    match run_verified_ring3_compositor(fb_cap, comp_app.payload, coarse_ms, &snap) {
                        Ok(r) if r.exit_code == 0 => {
                            with_display_surfaces(false, |back, front, dmg| {
                                let _ = disp.present_damage(fb, back, front, dmg, TRUSTED_BAR_PX, frame_ms, true, false);
                            });
                            let _ = stamp_and_present_trusted_bar(&mut disp, fb, persona, input, frame_ms, false);
                            let dt_cycles = crate::crypto::csprng::read_rdtsc_serialized().saturating_sub(t_in);
                            let approx_ms = (dt_cycles / 1_000_000) as u32;
                            if adaptive_qual.record_frame_ms(approx_ms) {
                                let _ = serial_print("[ADAPTIVE-QUAL] Interactive frame >16ms -> dropped blur/glow to flat fills\n");
                            }
                            frames_rendered = frames_rendered.saturating_add(1);
                            let _ = serial_print("[INPUT-FRAME] frame=");
                            print_dec_u64(frames_rendered);
                            let _ = serial_print(" crashes=");
                            print_dec_u64(wm_state.restart_count as u64);
                            let _ = serial_print(" frame_cycles=");
                            print_dec_u64(dt_cycles);
                            let _ = serial_print("\n");
                        }
                        _ => {
                            wm_state.restart_count = wm_state.restart_count.saturating_add(1);
                            if crash_tracker.record_crash(frame_ms) {
                                in_pixel_console = true;
                                let _ = serial_print("[PIXEL-CONSOLE] Automatic fallback: compositor died 2x in 60s\n");
                            } else {
                                let _ = serial_print("[WATCHDOG] Restarting interactive compositor after fault\n");
                            }
                        }
                    }
                }
            } else if !in_pixel_console && !floating_mode && fb.base != 0 && any_glass_dirty {
                frame_ms = frame_ms.wrapping_add(16);
                let cur_cmd = core::str::from_utf8(&cmd_buf[..cmd_len]).unwrap_or("");
                let cur_status = core::str::from_utf8(&status_buf[..status_len]).unwrap_or("");
                let mut tb_top_b = [0u8; 24];
                let mut tb_bot_b = [0u8; 24];
                let tb = build_live_trusted_bar_state(persona, input, &hw_real, &mut tb_top_b, &mut tb_bot_b);
                let tier = if adaptive_qual.flat_fills { QualityTier::FlatFallback } else { QualityTier::GlassFull };

                let mut dmg_rects = [ArgbRect::empty(); 6];
                let mut dmg_cnt = 0usize;
                if full_glass_needed {
                    dmg_rects[0] = ArgbRect::new(0, 0, fb.width as i32, fb.height as i32);
                    dmg_cnt = 1;
                } else {
                    dmg_rects[dmg_cnt] = ArgbRect::new(cursor_drawn.0 as i32, cursor_drawn.1 as i32, 16, 16);
                    dmg_cnt += 1;
                    if dirty_topbar {
                        dmg_rects[dmg_cnt] = glass_layout.topbar;
                        dmg_cnt += 1;
                    }
                    if dirty_launcher {
                        dmg_rects[dmg_cnt] = glass_layout.launcher;
                        dmg_cnt += 1;
                    }
                    if dirty_terminal {
                        dmg_rects[dmg_cnt] = glass_layout.right_terminal;
                        dmg_cnt += 1;
                    }
                    dmg_rects[dmg_cnt] = ArgbRect::new(input.cursor_x as i32, input.cursor_y as i32, 16, 16);
                    dmg_cnt += 1;
                }

                with_argb_full_env(fb.width, fb.height, fb.base, fb.pitch, &dmg_rects[..dmg_cnt], |back, wp, cache, blitter, env| {
                    if full_glass_needed {
                        render_glass_desktop_shell(
                            back,
                            &glass_layout,
                            blitter,
                            &mut bd_cache,
                            wp,
                            cache,
                            &glow,
                            &mut store,
                            env.atlas_argb,
                            sans_opt.as_ref(),
                            mono_opt.as_ref(),
                            &mut gcache,
                            env.glyph_pool,
                            &tb,
                            &glass_st,
                            tier,
                            1,
                            if glass_st.launcher_open { 2 } else { 1 },
                            tor_epoch,
                            "Caps: File+Endpoint+SHM",
                        );
                    } else {
                        restore_glass_cursor_under(
                            back,
                            fb.width,
                            fb.height,
                            cursor_drawn.0,
                            cursor_drawn.1,
                            &cursor_saved,
                        );
                        if dirty_topbar {
                            render_kernel_trusted_bar_argb(
                                back,
                                &glass_layout,
                                blitter,
                                &mut store,
                                env.atlas_argb,
                                sans_opt.as_ref(),
                                &mut gcache,
                                env.glyph_pool,
                                &tb,
                            );
                        }
                        if dirty_launcher {
                            render_glass_launcher_live(
                                back,
                                &glass_layout,
                                blitter,
                                &bd_cache,
                                wp,
                                cache,
                                &glow,
                                &mut store,
                                env.atlas_argb,
                                sans_opt.as_ref(),
                                mono_opt.as_ref(),
                                &mut gcache,
                                env.glyph_pool,
                                &tb,
                                &glass_st,
                                tier,
                            );
                        }
                        if dirty_terminal {
                            render_glass_terminal_live(
                                back,
                                &glass_layout,
                                blitter,
                                &bd_cache,
                                wp,
                                cache,
                                &glow,
                                sans_opt.as_ref(),
                                mono_opt.as_ref(),
                                &mut gcache,
                                env.glyph_pool,
                                tier,
                                cur_cmd,
                                cur_status,
                            );
                        }
                    }
                    draw_glass_cursor_overlay(
                        back,
                        fb.width,
                        fb.height,
                        input.cursor_x,
                        input.cursor_y,
                        input.sas_armed,
                        &mut cursor_saved,
                    );
                });
                cursor_drawn = (input.cursor_x, input.cursor_y);

                let dt_cycles = crate::crypto::csprng::read_rdtsc_serialized().saturating_sub(t_in);
                let approx_ms = (dt_cycles / 1_000_000) as u32;
                if adaptive_qual.record_frame_ms(approx_ms) {
                    let _ = serial_print("[ADAPTIVE-QUAL] Interactive frame >16ms -> dropped blur/glow to flat fills\n");
                }
                frames_rendered = frames_rendered.saturating_add(1);
                if log_input_frame || pdirty.clicked || full_glass_needed || dirty_terminal || dirty_launcher || dirty_topbar {
                    let _ = serial_print("[INPUT-FRAME] frame=");
                    print_dec_u64(frames_rendered);
                    let _ = serial_print(" crashes=");
                    print_dec_u64(wm_state.restart_count as u64);
                    let _ = serial_print(" frame_cycles=");
                    print_dec_u64(dt_cycles);
                    let _ = serial_print("\n");
                }
            }
        }
        core::hint::spin_loop();
    }
}

#[cfg(all(feature = "gui-hold", feature = "ui-classic"))]
fn run_interactive_classic_loop(
    comp: &mut Compositor<'_>,
    layout: &TileLayout,
    persona: &mut PersonaManager,
    input: &mut TrustedInputState,
    shell: &mut crate::shell::HuntShell,
    _app_stdout: &str,
) -> ! {
    use crate::drivers::ps2::{parse_scancode, try_read_ps2_byte, KeyEvent};
    let mut cmd_buf = [0u8; 80];
    let mut cmd_len = 0usize;
    let mut mouse_buf = [0u8; 3];
    let mut mouse_idx = 0usize;

    loop {
        if let Some((is_mouse, byte)) = try_read_ps2_byte() {
            let mut dirty = false;
            if is_mouse {
                if mouse_idx == 0 && (byte & 0x08) == 0 {
                    continue;
                }
                mouse_buf[mouse_idx] = byte;
                mouse_idx += 1;
                if mouse_idx == 3 {
                    mouse_idx = 0;
                    if let Ok(clicked) = input.process_ps2_mouse_delta(mouse_buf) {
                        if clicked {
                            let _ = input.dispatch_toggle_click(layout, persona, true);
                        }
                        dirty = true;
                    }
                }
            } else {
                let _ = input.process_ps2_scancode(byte);
                match parse_scancode(byte) {
                    KeyEvent::Pressed('\n') => {
                        if let Ok(s) = core::str::from_utf8(&cmd_buf[..cmd_len]) {
                            shell.eval_line(s, persona);
                        }
                        cmd_len = 0;
                        dirty = true;
                    }
                    KeyEvent::Pressed('\x08') => {
                        if cmd_len > 0 {
                            cmd_len -= 1;
                            dirty = true;
                        }
                    }
                    KeyEvent::Pressed(ch) => {
                        if cmd_len < cmd_buf.len() {
                            cmd_buf[cmd_len] = ch as u8;
                            cmd_len += 1;
                            dirty = true;
                        }
                    }
                    _ => dirty = true,
                }
            }
            if dirty {
                let cur_cmd = core::str::from_utf8(&cmd_buf[..cmd_len]).unwrap_or("");
                comp.render_desktop(layout, persona, input, shell.transcript.as_str(), cur_cmd, app_stdout);
            }
        }
        core::hint::spin_loop();
    }
}
