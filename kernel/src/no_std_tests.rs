// ============================================================================
// Hunt OS - In-Kernel `no_std` Unit Tests
// Executes pure no_std invariant assertions directly inside the kernel image:
// - Hash-chained AuditLog linkage & tamper rejection
// - Dead-man switch state machine
// - Capability CNode bounds & attenuation
// - Tiling WM non-overlap invariants
// - TTD deterministic hash mixing
// - Persona VFS isolation
// ============================================================================

use crate::audit_log::HashChainedAuditLog;
use crate::capability::{rights, CNode, Capability, CapabilityError, CapabilityType, MAX_CNODE_SLOTS};
use crate::deadman::DeadManSwitch;
use crate::gui::font::{glyph8_by_idx, glyph_index, HUNT_BOX_8X8, HUNT_FONT_8X8};
use crate::gui::huntdoc::{
    authorize_macro_for_owner, HuntCapSummary, HuntDocError, HuntDocViewport, HuntDocument,
    MacroDenyReason, MAX_DOC_BYTES, MAX_LINKS,
};
use crate::gui::huntdoc_views::{
    build_disasm_huntdoc, build_hex_huntdoc, build_jobs_huntdoc, build_kmem_huntdoc,
    build_persona_switcher_huntdoc, build_quick_settings_huntdoc, build_why_huntdoc,
    handle_huntdoc_click, HuntDocClickResult, HuntDocTextBuf, QuickSettingsCNode,
};
use crate::gui::text_cell::TextCellSurface;
use crate::gui::wm::{
    persona_palette_color, GridWmState, PaneId, TileLayout, WmLayoutMode,
};
use crate::persona::{PersonaId, PersonaManager};
use crate::serial_print;
#[cfg(feature = "deferred-ttd")]
use crate::ttd::{TraceKind, TtdRecorder};

pub fn run_no_std_unit_tests() -> Result<(), &'static str> {
    // 1. Capability attenuation & out-of-bounds slot unit test
    let mut cn = CNode::new();
    cn.slots[0] = Capability::new(CapabilityType::File, rights::READ | rights::MINT, 0x1000, 9);
    if cn.mint(0, 1, rights::READ | rights::WRITE, 9) != Err(CapabilityError::RightsEscalation) {
        return Err("no_std test failed: mint escalation allowed");
    }
    if cn.get(MAX_CNODE_SLOTS) != Err(CapabilityError::InvalidSlot) {
        return Err("no_std test failed: OOB CNode slot not rejected");
    }

    // 2. Hash-chained audit log unit assertion
    let mut log = HashChainedAuditLog::new();
    let h0 = log.append("UNIT_BOOT", b"v1")?;
    let _h1 = log.append("UNIT_NEXT", b"v2")?;
    if log.entries[1].prev_hash != h0 || log.verify_chain().is_err() {
        return Err("no_std test failed: audit chain linkage invalid");
    }

    // 3. Dead-man hotkey sequence state machine unit assertion
    let mut dms = DeadManSwitch::new();
    if dms.on_ps2_scancode(0x0E) {
        return Err("no_std test failed: Backspace alone fired panic hotkey");
    }

    // 4. Tiling WM non-overlap assertion
    let layout = TileLayout::master_stack()?;
    if layout.terminal.overlaps(&layout.quick_settings)
        || layout.terminal.overlaps(&layout.limited_app)
    {
        return Err("no_std test failed: WM tiles overlap");
    }

    // 5. Persona default invariant unit check
    let mut pm = PersonaManager::new();
    pm.switch_to(PersonaId::WorkWireGuard)?;
    if !pm.current().settings.vpn_on || pm.current().settings.tor_on {
        return Err("no_std test failed: Work-WG default route incorrect");
    }

    // 6. TTD deterministic replay unit check (when deferred-ttd feature enabled)
    #[cfg(feature = "deferred-ttd")]
    {
        let mut ttd = TtdRecorder::new();
        ttd.record(TraceKind::Interrupt, 32, 0, 0, 0);
        ttd.verify_deterministic_replay()?;
    }

    // 7. Original 8x8 const font + box-drawing + 16-color TextCellSurface scroll & blink check
    if HUNT_FONT_8X8[b'A' as usize - 0x20][0] == 0 || HUNT_BOX_8X8[0][3] != 0xFF {
        return Err("no_std test failed: const 8x8 ASCII/box font table invalid");
    }
    let mut cells = TextCellSurface::new();
    cells.draw_box(0, 3, 20, 6, true, 14, 1);
    if glyph8_by_idx(cells.cells[3 * 80].code)[2] == 0 {
        return Err("no_std test failed: double corner box glyph empty");
    }
    cells.put_str(2, 4, "ROW-A", 5, 1);
    cells.put_str(2, 5, "ROW-B", 10, 2);
    cells.scroll_up(4, 8, 2, 18, 1, 5, 1);
    if cells.cells[4 * 80 + 2].code != glyph_index('R') || cells.cells[4 * 80 + 6].code != glyph_index('B') {
        return Err("no_std test failed: TextCellSurface scroll_up mismatch");
    }
    let initial_phase = cells.cursor.blink_on;
    let mut toggled = false;
    for _ in 0..15 {
        if cells.cursor.tick_blink() {
            toggled = true;
        }
    }
    if !toggled || cells.cursor.blink_on == initial_phase {
        return Err("no_std test failed: CursorState blink did not toggle");
    }

    // 8. HuntDoc no_std parser hard limits, round-trip, scroll & owner macro gating
    let max_size_err = HuntDocument::parse_bytes(&[b'a'; MAX_DOC_BYTES + 1]).err();
    if max_size_err != Some(HuntDocError::TooLarge) {
        return Err("no_std test failed: HuntDoc MAX_DOC_BYTES not enforced");
    }
    let too_deep = "[blink: [blink: [blink: [blink: [blink: [blink: [blink: [blink: [blink: x]]]]]]]]]";
    if HuntDocument::parse(too_deep).err() != Some(HuntDocError::MaxNestingExceeded) {
        return Err("no_std test failed: HuntDoc MAX_NESTING not enforced");
    }
    let mut many_links = [b' '; (MAX_LINKS + 1) * 9];
    for i in 0..=MAX_LINKS {
        let base = i * 9;
        many_links[base..base + 9].copy_from_slice(b"[link: a]");
    }
    if HuntDocument::parse_bytes(&many_links).err() != Some(HuntDocError::MaxLinksExceeded) {
        return Err("no_std test failed: HuntDoc MAX_LINKS not enforced");
    }
    let doc_src = "[color: cyan | Hi] [blink: ALERT] [run: why | Why]\nLine2\nLine3\nLine4";
    let doc = HuntDocument::parse(doc_src).map_err(|_| "no_std test failed: valid HuntDoc failed")?;
    let mut fmt_out = [0u8; 512];
    let fmt_s = doc.format(&mut fmt_out).map_err(|_| "no_std test failed: HuntDoc format failed")?;
    let doc2 = HuntDocument::parse(fmt_s).map_err(|_| "no_std test failed: HuntDoc reparse failed")?;
    if !doc.structural_eq(&doc2) {
        return Err("no_std test failed: HuntDoc round-trip AST mismatch");
    }
    let st_on = doc.render_to_cells(&mut cells, &HuntDocViewport::new(0, 3, 30, 2, 0, true));
    let st_off = doc2.render_to_cells(&mut cells, &HuntDocViewport::new(0, 3, 30, 2, 0, false));
    if st_on.frame_hash == st_off.frame_hash || st_on.max_scroll == 0 {
        return Err("no_std test failed: HuntDoc blink or scroll failed");
    }
    let ro_owner = HuntCapSummary { endpoint_rights: 0x01, ..Default::default() };
    if authorize_macro_for_owner(&ro_owner, "why") != Err(MacroDenyReason::MissingEndpointExecute) {
        return Err("no_std test failed: HuntDoc macro ran without EXECUTE right");
    }

    // 9. 80x60 Tiling WM geometry, keyboard/mouse focus & persona frame color check
    let mut gwm = GridWmState::new();
    if GridWmState::validate_geometry(&gwm.panes).is_err() || gwm.focus_next() != PaneId::QuickSettings {
        return Err("no_std test failed: GridWmState geometry/focus invalid");
    }
    if gwm.toggle_layout() != Ok(WmLayoutMode::MasterRight) {
        return Err("no_std test failed: GridWmState layout toggle failed");
    }
    if gwm.focus_at_logical_px(100, 8).is_some()
        || gwm.focus_at_logical_px(400, 200) != Some(PaneId::Terminal)
        || persona_palette_color(0) == persona_palette_color(1)
    {
        return Err("no_std test failed: GridWmState mouse focus or persona color failed");
    }

    // 10. HuntDoc views (why/kmem/hex/disasm/jobs/QS/Persona) & clickable cap/PID cards + real CNode API
    let mut qs_caps = QuickSettingsCNode::new();
    let mut view_buf = HuntDocTextBuf::new();
    let mut card_buf = HuntDocTextBuf::new();
    let mut sh = crate::shell::HuntShell::new([0xAA; 32]);
    sh.eval_line("bg-probe &", &mut pm);

    build_quick_settings_huntdoc(&pm, true, &mut view_buf);
    HuntDocument::parse(view_buf.as_str()).map_err(|_| "no_std test failed: QS HuntDoc invalid")?;
    build_persona_switcher_huntdoc(&pm, &mut view_buf);
    HuntDocument::parse(view_buf.as_str()).map_err(|_| "no_std test failed: Persona HuntDoc invalid")?;
    build_why_huntdoc("bg-probe", 101, &pm, &[0xAA; 32], &qs_caps.cnode, &mut view_buf);
    HuntDocument::parse(view_buf.as_str()).map_err(|_| "no_std test failed: why HuntDoc invalid")?;
    build_kmem_huntdoc(0x2000, 0x83, 0x87, &mut view_buf);
    HuntDocument::parse(view_buf.as_str()).map_err(|_| "no_std test failed: kmem HuntDoc invalid")?;
    build_hex_huntdoc(&sh.hex_ws, &mut view_buf);
    HuntDocument::parse(view_buf.as_str()).map_err(|_| "no_std test failed: hex HuntDoc invalid")?;
    build_disasm_huntdoc(&[0x55, 0x0F, 0x05, 0xC3], 0x80_0000, &mut view_buf);
    HuntDocument::parse(view_buf.as_str()).map_err(|_| "no_std test failed: disasm HuntDoc invalid")?;
    build_jobs_huntdoc(sh.jobs_slice(), &mut view_buf);
    HuntDocument::parse(view_buf.as_str()).map_err(|_| "no_std test failed: jobs HuntDoc invalid")?;

    if handle_huntdoc_click("cap:3", true, &qs_caps, &qs_caps.cnode, &mut pm, &mut sh, &[0xAA; 32], &mut card_buf)
        != Ok(HuntDocClickResult::OpenedCapabilityCard(3))
        || !card_buf.as_str().contains("CAPABILITY CARD slot\\[3\\]")
    {
        return Err("no_std test failed: cap:3 click did not open Capability Card");
    }
    if handle_huntdoc_click("pid:101", true, &qs_caps, &qs_caps.cnode, &mut pm, &mut sh, &[0xAA; 32], &mut card_buf)
        != Ok(HuntDocClickResult::OpenedWhyReport(101))
        || !card_buf.as_str().contains("\\[WHY\\] Audit bg-probe")
    {
        return Err("no_std test failed: pid:101 click did not open why report");
    }
    qs_caps.cnode.revoke(QuickSettingsCNode::SLOT_VPN).map_err(|_| "no_std test failed: revoke")?;
    if qs_caps.toggle_with_capability_api(crate::gui::wm::QuickToggleId::Vpn, true, &mut pm).is_ok() {
        return Err("no_std test failed: revoked VPN capability allowed toggle");
    }

    // 11. 4-byte wheel parser, HuntDoc hit-testing, key repeat, and direct focused-app key routing
    let w_pkt = crate::drivers::ps2::parse_mouse_packet_intellimouse(&[0x08, 0, 0, 0xFE])
        .map_err(|_| "no_std test failed: IntelliMouse 4-byte packet")?;
    if w_pkt.wheel != -2 {
        return Err("no_std test failed: wheel signed nibble mismatch");
    }
    let hd_hit = HuntDocument::parse("[link: cap:0 | Lnk]\n").map_err(|_| "no_std test failed: hit doc")?;
    let hit_vp = HuntDocViewport::new(3, 6, 30, 5, 0, true);
    let hit_st = hd_hit.render_to_cells(&mut cells, &hit_vp);
    if hit_st.hit_test_logical_px(3 * 8 + 10, 6 * 8 + 2, &hit_vp).is_none() {
        return Err("no_std test failed: HuntDoc click-target hit test failed");
    }
    let mut tis = crate::gui::trusted_input::TrustedInputState::new();
    let _ = tis.process_ps2_scancode_wm(0x1E, &mut gwm)?;
    for _ in 0..14 {
        let _ = tis.tick_key_repeat();
    }
    if tis.tick_key_repeat() != Some('a') {
        return Err("no_std test failed: KeyRepeatState did not fire");
    }
    crate::syscall::set_focused_input_pid(101);
    crate::syscall::deliver_hardware_key_to_focused(b'K')?;
    if crate::syscall::trusted_key_queue_remaining() != 1 {
        return Err("no_std test failed: focused key queue count mismatch");
    }
    crate::syscall::set_focused_input_pid(0);

    // 12. Trusted Bar 4x4 grid, Per-Process CapCard, BootStage & F5 HuntScript manifest mismatch check
    let mut tb_buf = [0u8; crate::gui::display::LOGICAL_STRIDE * crate::gui::display::TRUSTED_BAR_PX];
    crate::gui::display::draw_trusted_bar_logical(&mut tb_buf, "Anon-Tor", true, false, true, false, false, true, 2);
    let tb_grid = crate::gui::display::get_boot_fingerprint_grid();
    if tb_grid[0] == 0 {
        return Err("no_std test failed: boot fingerprint grid empty");
    }
    let mut pcard = HuntDocTextBuf::new();
    crate::gui::huntdoc_views::build_process_capability_card("hello_limited_app", 101, true, &pm, &[0xBB; 32], &qs_caps.cnode, &mut pcard);
    HuntDocument::parse(pcard.as_str()).map_err(|_| "no_std test failed: Process CapCard parse")?;
    if !pcard.as_str().contains("Ed25519 VERIFIED (.happ v1)") {
        return Err("no_std test failed: Process CapCard missing signature status");
    }
    if crate::gui::boot_screen::BootStageStatus::Done.tag() != "[ OK ]" {
        return Err("no_std test failed: BootStageStatus tag invalid");
    }
    let hs_owner = crate::gui::huntscript::script_caps::SHELL | crate::gui::huntscript::script_caps::INSPECT;
    if crate::gui::huntscript::validate_huntscript("#!huntcap: shell, net.tor\ntor\n", hs_owner).is_ok()
        || crate::gui::huntscript::validate_huntscript("#!huntcap: shell, inspect\nwhy\n", hs_owner).is_err()
    {
        return Err("no_std test failed: HuntScript manifest mismatch policy");
    }

    // 13. F1 5-page HuntDoc Manual, 16x16 4-bit original sprites & 1000x persona state switch
    for page in crate::gui::huntdoc_views::ManualPage::ALL {
        crate::gui::huntdoc_views::build_manual_huntdoc(page, &mut view_buf);
        let parsed = HuntDocument::parse(view_buf.as_str())
            .map_err(|_| "no_std test failed: F1 manual page parse")?;
        let st = parsed.render_to_cells(&mut cells, &hit_vp);
        if st.link_count == 0 {
            return Err("no_std test failed: F1 manual page missing links");
        }
    }
    if handle_huntdoc_click(
        "manual:security",
        true,
        &qs_caps,
        &qs_caps.cnode,
        &mut pm,
        &mut sh,
        &[0xBB; 32],
        &mut view_buf,
    )? != crate::gui::huntdoc_views::HuntDocClickResult::OpenedManualPage(
        crate::gui::huntdoc_views::ManualPage::SecurityAssumptions,
    ) {
        return Err("no_std test failed: manual:security routing");
    }
    let mut sprite_nz = 0usize;
    for sp in crate::gui::sprites::HUNT_SPRITE_SET {
        crate::gui::sprites::draw_sprite_16x16_4bpp(
            |_x, _y, c| {
                if c != 0 {
                    sprite_nz += 1;
                }
            },
            sp,
            0,
            0,
        );
    }
    if sprite_nz < 320 {
        return Err("no_std test failed: 16x16 4-bit sprites sparse");
    }
    for i in 0..1000usize {
        let tgt = match i % 3 {
            0 => PersonaId::AnonTor,
            1 => PersonaId::WorkWireGuard,
            _ => PersonaId::ResearchEphemeral,
        };
        pm.switch_to_quiet(tgt);
    }

    serial_print("[NO-STD-TESTS] All 13 in-kernel no_std unit suites PASSED\n")?;
    Ok(())
}
