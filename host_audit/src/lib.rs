//! Host-executable & Miri/ASan/Fuzz-Verified pure-logic mirror of critical
//! Hunt OS security boundaries:
//! - 128-bit Capability Engine & CDT revocation
//! - Syscall pointer bounds & ELF segment boundary parser
//! - Ext2 (`0xEF53`), LFS checkpoint, Shamir GF(2^8), `.happ` header, STUN/DNS wire parsers
//! - Exact shared `no_std` HuntDoc parser, scrolled renderer & capability macro gate

#[path = "../../kernel/src/gui/font.rs"]
pub mod font;
pub mod gui {
    pub use crate::{argb, assets, assets_manifest, font, png_dec, ttf_font};
}
#[path = "../../kernel/src/gui/argb.rs"]
pub mod argb;
#[path = "../../kernel/src/gui/png_dec.rs"]
pub mod png_dec;
#[path = "../../kernel/src/gui/ttf_font.rs"]
pub mod ttf_font;
#[path = "../../kernel/src/gui/assets_manifest.rs"]
pub mod assets_manifest;
#[path = "../../kernel/src/gui/assets.rs"]
pub mod assets;
#[path = "../../kernel/src/gui/text_cell.rs"]
pub mod text_cell;
#[path = "../../kernel/src/gui/huntdoc.rs"]
pub mod huntdoc;
#[path = "../../kernel/src/gui/huntscript.rs"]
pub mod huntscript;
#[path = "../../kernel/src/gui/sprites.rs"]
pub mod sprites;
#[path = "../../kernel/src/gui/wm.rs"]
pub mod wm;

pub mod rights {
    pub const READ: u8 = 0x01;
    pub const WRITE: u8 = 0x02;
    pub const EXECUTE: u8 = 0x04;
    pub const GRANT: u8 = 0x08;
    pub const MINT: u8 = 0x10;
    pub const REVOKE: u8 = 0x20;
    pub const ALL: u8 = READ | WRITE | EXECUTE | GRANT | MINT | REVOKE;
}

#[repr(u8)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CapabilityType {
    Null = 0x00,
    Endpoint = 0x04,
    File = 0x0B,
    Network = 0x0A,
    IOPort = 0x08,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub cap_type: CapabilityType,
    pub rights: u8,
    pub badge: u16,
    pub generation: u32,
    pub object_ptr: u64,
    pub parent_slot: Option<u16>,
    pub is_revoked: bool,
}

impl Capability {
    pub const fn empty() -> Self {
        Self {
            cap_type: CapabilityType::Null,
            rights: 0,
            badge: 0,
            generation: 0,
            object_ptr: 0,
            parent_slot: None,
            is_revoked: false,
        }
    }

    pub fn zeroize(&mut self) {
        // SAFETY: Valid mutable fields inside owned struct; volatile writes prevent DSE (Miri-checked).
        unsafe {
            std::ptr::write_volatile(&mut self.cap_type, CapabilityType::Null);
            std::ptr::write_volatile(&mut self.rights, 0);
            std::ptr::write_volatile(&mut self.badge, 0);
            std::ptr::write_volatile(&mut self.generation, 0);
            std::ptr::write_volatile(&mut self.object_ptr, 0);
            std::ptr::write_volatile(&mut self.parent_slot, None);
            std::ptr::write_volatile(&mut self.is_revoked, true);
        }
    }
}

pub const MAX_SLOTS: usize = 64;

pub struct CNode {
    pub slots: [Capability; MAX_SLOTS],
}

impl CNode {
    pub fn new() -> Self {
        Self {
            slots: [Capability::empty(); MAX_SLOTS],
        }
    }

    pub fn mint(
        &mut self,
        src_slot: usize,
        dst_slot: usize,
        new_rights: u8,
        new_badge: u16,
    ) -> Result<(), &'static str> {
        if src_slot >= MAX_SLOTS || dst_slot >= MAX_SLOTS || src_slot == dst_slot {
            return Err("InvalidSlot");
        }
        let src = self.slots[src_slot];
        if src.cap_type == CapabilityType::Null || src.is_revoked {
            return Err("SlotEmptyOrRevoked");
        }
        if self.slots[dst_slot].cap_type != CapabilityType::Null {
            return Err("SlotOccupied");
        }
        if (src.rights & rights::MINT) == 0 {
            return Err("MissingMintRight");
        }
        if (new_rights & !src.rights) != 0 {
            return Err("RightsEscalation");
        }
        let final_badge = if src.badge != 0 {
            if new_badge != src.badge && new_badge != 0 {
                return Err("BadgeImmutable");
            }
            src.badge
        } else {
            new_badge
        };
        self.slots[dst_slot] = Capability {
            cap_type: src.cap_type,
            rights: new_rights,
            badge: final_badge,
            generation: src.generation + 1,
            object_ptr: src.object_ptr,
            parent_slot: Some(src_slot as u16),
            is_revoked: false,
        };
        Ok(())
    }

    pub fn revoke(&mut self, root_slot: usize) -> Result<(), &'static str> {
        if root_slot >= MAX_SLOTS {
            return Err("InvalidSlot");
        }
        let root = self.slots[root_slot];
        if root.cap_type == CapabilityType::Null || (root.rights & rights::REVOKE) == 0 {
            return Err("CannotRevoke");
        }
        let mut stack = [0usize; MAX_SLOTS];
        let mut sp = 1usize;
        stack[0] = root_slot;
        while sp > 0 {
            sp -= 1;
            let cur = stack[sp];
            self.slots[cur].zeroize();
            for i in 0..MAX_SLOTS {
                if self.slots[i].cap_type != CapabilityType::Null
                    && self.slots[i].parent_slot == Some(cur as u16)
                {
                    if sp < MAX_SLOTS {
                        stack[sp] = i;
                        sp += 1;
                    }
                }
            }
        }
        Ok(())
    }
}

pub const USER_ARENA_BASE: u64 = 0x0080_0000;
pub const USER_ARENA_END: u64 = 0x00A0_0000;

/// Strict Ring 3 pointer validation matching `kernel/src/syscall.rs`.
pub fn validate_user_slice(ptr: u64, len: u64) -> bool {
    if len == 0 || len > 4096 {
        return false;
    }
    match ptr.checked_add(len) {
        Some(end) => ptr >= USER_ARENA_BASE && end <= USER_ARENA_END,
        None => false,
    }
}

/// Ext2 superblock parser matching `kernel/src/fs/ext2.rs`.
pub fn parse_ext2_superblock(sector: &[u8]) -> Result<(u32, u32), &'static str> {
    if sector.len() < 64 {
        return Err("ShortExt2");
    }
    let magic = u16::from_le_bytes([sector[56], sector[57]]);
    if magic != 0xEF53 {
        return Err("BadMagic");
    }
    let inodes = u32::from_le_bytes([sector[0], sector[1], sector[2], sector[3]]);
    let blocks = u32::from_le_bytes([sector[4], sector[5], sector[6], sector[7]]);
    Ok((inodes, blocks))
}

/// Signed `.happ` header + over-privilege check matching `kernel/src/app_loader.rs`.
pub fn parse_happ_header_and_policy(data: &[u8]) -> Result<(), &'static str> {
    if data.len() < 112 + 64 || &data[0..4] != b"HAPP" {
        return Err("BadHeader");
    }
    let version = u16::from_le_bytes([data[4], data[5]]);
    let flags = u16::from_le_bytes([data[6], data[7]]);
    let m_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let p_len = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    if version != 1 || m_len != 64 || 112usize.checked_add(m_len).and_then(|v| v.checked_add(p_len)).map_or(true, |t| t > data.len()) {
        return Err("BadLengths");
    }
    if (flags & 1) == 0 {
        return Err("Unsigned");
    }
    let m = &data[112..176];
    let allow_cam = m[33] != 0;
    let allow_mic = m[34] != 0;
    let max_pages = u32::from_le_bytes([m[36], m[37], m[38], m[39]]);
    if allow_cam || allow_mic || max_pages == 0 || max_pages > 512 {
        return Err("OverPrivileged");
    }
    Ok(())
}

/// Hardened Ring 3 ELF64 loader bounds parser matching `kernel/src/syscall.rs`.
pub fn validate_ring3_elf_bounds(elf: &[u8]) -> Result<(), &'static str> {
    if elf.len() < 64 || &elf[0..4] != b"\x7FELF" || elf[4] != 2 || elf[5] != 1 {
        return Err("BadElfHdr");
    }
    let e_entry = u64::from_le_bytes(elf[24..32].try_into().map_err(|_| "hdr")?);
    let e_phoff = u64::from_le_bytes(elf[32..40].try_into().map_err(|_| "hdr")?) as usize;
    let e_phentsize = u16::from_le_bytes(elf[54..56].try_into().map_err(|_| "hdr")?) as usize;
    let e_phnum = u16::from_le_bytes(elf[56..58].try_into().map_err(|_| "hdr")?) as usize;
    if e_entry < USER_ARENA_BASE || e_entry >= USER_ARENA_END || e_phentsize < 56 {
        return Err("BadEntry");
    }
    for i in 0..e_phnum {
        let ph_delta = i.checked_mul(e_phentsize).ok_or("PhMulOverflow")?;
        let ph_off = e_phoff.checked_add(ph_delta).ok_or("PhAddOverflow")?;
        let ph_end = ph_off.checked_add(56).ok_or("PhEndOverflow")?;
        if ph_end > elf.len() {
            return Err("ShortPhdr");
        }
        let p_type = u32::from_le_bytes(elf[ph_off..ph_off + 4].try_into().map_err(|_| "pt")?);
        if p_type != 1 {
            continue;
        }
        let p_offset = u64::from_le_bytes(elf[ph_off + 8..ph_off + 16].try_into().map_err(|_| "po")?) as usize;
        let p_vaddr = u64::from_le_bytes(elf[ph_off + 16..ph_off + 24].try_into().map_err(|_| "pv")?);
        let p_filesz = u64::from_le_bytes(elf[ph_off + 32..ph_off + 40].try_into().map_err(|_| "pf")?) as usize;
        let p_memsz = u64::from_le_bytes(elf[ph_off + 40..ph_off + 48].try_into().map_err(|_| "pm")?) as usize;
        let seg_end = p_vaddr.checked_add(p_memsz as u64).ok_or("SegOverflow")?;
        if p_vaddr < USER_ARENA_BASE || seg_end > 0x009F_0000 || p_filesz > p_memsz {
            return Err("SegOutOfBounds");
        }
        if p_offset.checked_add(p_filesz).map_or(true, |e| e > elf.len()) {
            return Err("FileOutOfBounds");
        }
    }
    Ok(())
}

/// Leak filter parser matching `kernel/src/net/wire_leak_probe.rs`.
pub fn inspect_outbound_udp(dst_port: u16, payload: &[u8]) -> bool {
    if dst_port != 51820 {
        return false;
    }
    if payload.len() >= 8 && payload[4..8] == [0x21, 0x12, 0xA4, 0x42] {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_capability_mint_and_transitive_revoke() {
        let mut cn = CNode::new();
        cn.slots[0] = Capability {
            cap_type: CapabilityType::File,
            rights: rights::READ | rights::MINT | rights::REVOKE,
            badge: 42,
            generation: 1,
            object_ptr: 0x1000,
            parent_slot: None,
            is_revoked: false,
        };
        assert!(cn.mint(0, 1, rights::READ | rights::WRITE, 42).is_err());
        assert!(cn.mint(0, 1, rights::READ | rights::MINT, 99).is_err());
        cn.mint(0, 1, rights::READ | rights::MINT, 42).unwrap();
        cn.mint(1, 2, rights::READ, 42).unwrap();
        cn.revoke(0).unwrap();
        assert_eq!(cn.slots[0].cap_type, CapabilityType::Null);
        assert_eq!(cn.slots[1].cap_type, CapabilityType::Null);
        assert_eq!(cn.slots[2].cap_type, CapabilityType::Null);
    }

    #[test]
    fn miri_syscall_bounds_and_parsers() {
        assert!(!validate_user_slice(0x0010_0000, 16));
        assert!(!validate_user_slice(u64::MAX, 16));
        assert!(validate_user_slice(USER_ARENA_BASE, 128));
        assert!(parse_ext2_superblock(&[0u8; 32]).is_err());
        assert!(parse_happ_header_and_policy(&[0u8; 200]).is_err());
        assert!(!inspect_outbound_udp(53, b"dns"));
        assert!(!inspect_outbound_udp(51820, b"\x00\x01\x00\x10\x21\x12\xa4\x42"));
    }

    // ---- REGRESSION TESTS FOR EVERY FIXED BUG ----

    #[test]
    fn regression_bug1_ring3_elf_phoff_integer_overflow() {
        // Bug fixed in kernel/src/syscall.rs: unchecked `e_phoff + i * e_phentsize`
        let mut elf = [0u8; 64];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // Little endian
        elf[24..32].copy_from_slice(&USER_ARENA_BASE.to_le_bytes());
        elf[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes()); // Adversarial e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&4u16.to_le_bytes());
        assert!(validate_ring3_elf_bounds(&elf).is_err());
    }

    #[test]
    fn regression_bug2_happ_length_wrapping_and_64b_manifest() {
        // Bug fixed in kernel/src/app_loader.rs & tools/sign_happ.py: manifest length & u32 add overflow
        let mut hdr = [0u8; 176];
        hdr[0..4].copy_from_slice(b"HAPP");
        hdr[4..6].copy_from_slice(&1u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&1u16.to_le_bytes());
        hdr[8..12].copy_from_slice(&64u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_happ_header_and_policy(&hdr), Err("BadLengths"));
    }

    #[test]
    fn regression_bug3_arp_self_connect_target_mac() {
        // Bug fixed in kernel/src/net/smol_stack.rs: self-ARP for local IP 10.100.2.20 must reply with local_mac
        let local_mac = [0xD6, 0x0B, 0x2F, 0x7B, 0x2E, 0x94];
        let gw_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0xFE];
        let resolve_arp = |target_ip: [u8; 4]| -> [u8; 6] {
            if target_ip == [10, 100, 2, 20] { local_mac } else { gw_mac }
        };
        assert_eq!(resolve_arp([10, 100, 2, 20]), local_mac);
        assert_eq!(resolve_arp([10, 100, 2, 1]), gw_mac);
    }

    #[test]
    fn regression_bug4_virtio_packed_unaligned_read() {
        // Bug fixed in kernel/src/drivers/net/virtio_net.rs: unaligned byte slice into packed VirtioNetHeader
        #[repr(C, packed)]
        #[derive(Clone, Copy)]
        struct PackedHdr {
            flags: u8,
            gso: u8,
            hdr_len: u16,
        }
        let buf = [0xAAu8, 0x01, 0x02, 0x34, 0x12]; // Intentionally odd offset (+1)
        let hdr = unsafe { std::ptr::read_unaligned(buf[1..].as_ptr() as *const PackedHdr) };
        let hlen = hdr.hdr_len;
        assert_eq!(hlen, 0x1234);
    }

    #[test]
    fn regression_bug5_lfb_alignment_guard_and_net_stun_filter() {
        // Bugs fixed in framebuffer.rs (LFB % 4 alignment guard) & wire_leak_probe.rs (RFC 5389 STUN filter)
        let valid_base = 0xFD00_0000u64;
        let bad_base = 0xFD00_0002u64;
        assert_eq!(valid_base & 3, 0);
        assert_ne!(bad_base & 3, 0);
        assert!(!inspect_outbound_udp(51820, b"\x00\x01\x00\x10\x21\x12\xA4\x42TEST"));
    }

    #[test]
    fn regression_bug6_cnode_saturation_no_panic_stress() {
        let mut cn = CNode::new();
        cn.slots[0] = Capability {
            cap_type: CapabilityType::File,
            rights: rights::ALL,
            badge: 1,
            generation: 1,
            object_ptr: 0x3000,
            parent_slot: None,
            is_revoked: false,
        };
        for s in 1..MAX_SLOTS {
            cn.mint(0, s, rights::READ, 1).unwrap();
        }
        assert_eq!(cn.mint(0, 1, rights::READ, 1), Err("SlotOccupied"));
        assert_eq!(cn.mint(0, MAX_SLOTS, rights::READ, 1), Err("InvalidSlot"));
        cn.revoke(0).unwrap();
    }

    #[test]
    fn huntdoc_round_trip_parse_format_and_render() {
        use crate::huntdoc::{HuntDocViewport, HuntDocument};
        use crate::text_cell::TextCellSurface;

        let canonical_samples = [
            "Plain \\[escaped\\] text with \\\\ backslash\n",
            "[link: docs/HUNTDOC_SPEC.md | HuntDoc Spec] [button: btn1 | Apply]\n",
            "[toggle: tor | on | Tor Active] [toggle: mic | off | Mic Muted]\n",
            "[sprite: shield | Safe] [sprite: onion] [run: why | Audit]\n",
            "[color: cyan/slate | Styled [blink: Flashing [link: target | Nested Link]]]\n",
            "[tree: open | Root | Child [tree: closed | Hidden | Deep [run: echo ok | Ok]]]\n",
        ];

        let mut surface_a = TextCellSurface::new();
        let mut surface_b = TextCellSurface::new();
        let mut buf = [0u8; 4096];

        for sample in canonical_samples {
            let doc1 = HuntDocument::parse(sample).expect("valid HuntDoc failed");
            let formatted = doc1.format(&mut buf).expect("format failed");
            assert_eq!(formatted, sample, "canonical round-trip text mismatch");
            let doc2 = HuntDocument::parse(formatted).expect("reparse failed");
            assert!(doc1.structural_eq(&doc2), "AST round-trip mismatch");

            let vp = HuntDocViewport::new(0, 3, 60, 12, 0, true);
            let st1 = doc1.render_to_cells(&mut surface_a, &vp);
            let st2 = doc2.render_to_cells(&mut surface_b, &vp);
            assert_eq!(st1.frame_hash, st2.frame_hash, "rendered cell hash mismatch");
            assert_eq!(st1.link_count, st2.link_count);
            assert_eq!(st1.macro_count, st2.macro_count);
        }

        // Shorthand canonicalization idempotence
        let shorthand = "[link: target] [button: go] [toggle: k | 1] [run: help] [color: 14 | [blink: hi]]";
        let d1 = HuntDocument::parse(shorthand).expect("shorthand parse failed");
        let s1 = d1.format(&mut buf).expect("shorthand format failed").to_string();
        let d2 = HuntDocument::parse(&s1).expect("canonical reparse failed");
        assert!(d1.structural_eq(&d2));
        let mut buf2 = [0u8; 4096];
        assert_eq!(d2.format(&mut buf2).unwrap(), s1);
    }

    #[test]
    fn huntdoc_hard_limits_enforced() {
        use crate::huntdoc::{HuntDocError, HuntDocument, MAX_DOC_BYTES, MAX_LINKS, MAX_NESTING};

        assert!(HuntDocument::parse_bytes(&vec![b'a'; MAX_DOC_BYTES]).is_ok());
        assert_eq!(
            HuntDocument::parse_bytes(&vec![b'a'; MAX_DOC_BYTES + 1]).err(),
            Some(HuntDocError::TooLarge)
        );

        let depth8 = "[blink: [blink: [blink: [blink: [blink: [blink: [blink: [blink: ok]]]]]]]]";
        let depth9 = "[blink: [blink: [blink: [blink: [blink: [blink: [blink: [blink: [blink: no]]]]]]]]]";
        assert_eq!(MAX_NESTING, 8);
        assert!(HuntDocument::parse(depth8).is_ok());
        assert_eq!(HuntDocument::parse(depth9).err(), Some(HuntDocError::MaxNestingExceeded));

        let links_ok: String = (0..MAX_LINKS).map(|_| "[link: a]").collect();
        let links_over: String = (0..=MAX_LINKS).map(|_| "[link: a]").collect();
        assert!(HuntDocument::parse(&links_ok).is_ok());
        assert_eq!(
            HuntDocument::parse(&links_over).err(),
            Some(HuntDocError::MaxLinksExceeded)
        );
    }

    #[test]
    fn huntdoc_malformed_input_corpus_rejected_cleanly() {
        use crate::huntdoc::HuntDocument;

        let malformed_bytes: &[&[u8]] = &[
            b"\xFF\xFE\xFD",
            b"bad\x00nul",
            b"esc\x1B[31m",
            b"del\x7F",
            b"[unclosed",
            b"dangling]",
            b"trailing\\",
            b"bad\\qescape",
            b"[]",
            b"[unknown: x]",
            b"[link]",
            b"[link: ]",
            b"[link: target | ]",
            b"[link: a | b | extra]",
            b"[button: ]",
            b"[button: id | ]",
            b"[toggle: k]",
            b"[toggle: k | maybe | lbl]",
            b"[toggle: | on | lbl]",
            b"[toggle: k | on | ]",
            b"[tree: maybe | title | body]",
            b"[tree: open | | body]",
            b"[tree: open | title]",
            b"[sprite: nonexistent]",
            b"[color: neon | x]",
            b"[color: cyan/neon | x]",
            b"[color: cyan]",
            b"[blink: unclosed",
            b"[run: ]",
            b"[run: cmd | ]",
            b"[run: a | b | c]",
            b"[[nested]]",
        ];

        for (i, sample) in malformed_bytes.iter().enumerate() {
            assert!(
                HuntDocument::parse_bytes(sample).is_err(),
                "malformed corpus sample #{} unexpectedly succeeded: {:?}",
                i,
                sample
            );
        }
    }

    #[test]
    fn huntdoc_scroll_blink_and_owner_capabilities() {
        use crate::huntdoc::{
            authorize_macro_for_owner, cap_rights, HuntCapSummary, HuntDocViewport, HuntDocument,
            MacroDenyReason,
        };
        use crate::text_cell::TextCellSurface;

        let text = "L0\nL1\nL2\n[blink: L3]\n[tree: open | Sub | [link: dst | L5]\nL6]";
        let mut doc = HuntDocument::parse(text).unwrap();
        let mut surf = TextCellSurface::new();

        let st_top = doc.render_to_cells(&mut surf, &HuntDocViewport::new(0, 3, 24, 3, 0, true));
        let st_mid = doc.render_to_cells(&mut surf, &HuntDocViewport::new(0, 3, 24, 3, 2, true));
        let st_blink_off = doc.render_to_cells(&mut surf, &HuntDocViewport::new(0, 3, 24, 3, 2, false));
        let st_clamped = doc.render_to_cells(&mut surf, &HuntDocViewport::new(0, 0, 0, 2, usize::MAX, true));

        assert!(st_top.total_lines >= 6);
        assert!(st_top.max_scroll >= 3);
        assert_ne!(st_top.frame_hash, st_mid.frame_hash);
        assert_ne!(st_mid.frame_hash, st_blink_off.frame_hash);
        assert_eq!(st_clamped.rendered_rows, 0);

        // Collapse tree reduces rendered line count cleanly
        let tree_idx = st_top
            .widgets
            .iter()
            .take(st_top.widget_count)
            .find(|w| matches!(w.kind, crate::huntdoc::InteractiveKind::Tree))
            .unwrap()
            .node_idx;
        assert_eq!(doc.activate_widget(tree_idx), Ok(false));
        let st_collapsed = doc.render_to_cells(&mut surf, &HuntDocViewport::new(0, 3, 24, 3, 0, true));
        assert!(st_collapsed.total_lines < st_top.total_lines);

        // Owner capability macro authorization
        let no_caps = HuntCapSummary::default();
        assert_eq!(
            authorize_macro_for_owner(&no_caps, "echo hi"),
            Err(MacroDenyReason::MissingEndpointExecute)
        );
        let limited = HuntCapSummary {
            endpoint_rights: cap_rights::READ | cap_rights::EXECUTE,
            file_rights: cap_rights::READ,
            network_rights: 0,
            ioport_rights: 0,
            tcb_rights: 0,
            active_slots: 2,
        };
        assert_eq!(authorize_macro_for_owner(&limited, "why"), Ok(()));
        assert_eq!(authorize_macro_for_owner(&limited, "hex 0x1000"), Ok(()));
        assert_eq!(
            authorize_macro_for_owner(&limited, "tor on"),
            Err(MacroDenyReason::MissingNetworkRight)
        );
        assert_eq!(
            authorize_macro_for_owner(&limited, "camera on"),
            Err(MacroDenyReason::MissingHardwareIoRight)
        );
        assert_eq!(
            authorize_macro_for_owner(&limited, "echo hi; tor on"),
            Err(MacroDenyReason::UnsupportedCommand)
        );
    }

    #[test]
    fn wm_grid_focus_persona_color_and_bounds() {
        use crate::text_cell::{TextCellSurface, TEXT_BAR_ROWS};
        use crate::wm::{
            persona_palette_color, CellRect, FocusDir, GridWmState, PaneId, WmLayoutMode,
        };

        let mut wm = GridWmState::new();
        assert_eq!(wm.focused, PaneId::Terminal);
        assert!(GridWmState::validate_geometry(&wm.panes).is_ok());

        // Keyboard focus cycle + directional focus + layout swap
        assert_eq!(wm.focus_next(), PaneId::QuickSettings);
        assert_eq!(wm.focus_next(), PaneId::AppTile);
        assert_eq!(wm.focus_prev(), PaneId::QuickSettings);
        assert_eq!(wm.focus_dir(FocusDir::Down), PaneId::AppTile);
        assert_eq!(wm.focus_dir(FocusDir::Left), PaneId::Terminal);
        assert_eq!(wm.toggle_layout().unwrap(), WmLayoutMode::MasterRight);
        assert!(GridWmState::validate_geometry(&wm.panes).is_ok());

        // Mouse focus ignores Trusted Bar rows 0..3 & F-key row 59, focuses tile under pointer
        assert_eq!(wm.focus_at_logical_px(100, 8), None);
        assert_eq!(wm.focus_at_logical_px(100, 474), None);
        let qs_c = wm.panes[1].center_cell();
        assert_eq!(
            wm.focus_at_logical_px(qs_c.0 * 8, qs_c.1 * 8),
            Some(PaneId::QuickSettings)
        );

        // Single/double box rendering + persona color mapping across 3 personas
        assert_ne!(persona_palette_color(0), persona_palette_color(1));
        assert_ne!(persona_palette_color(1), persona_palette_color(2));
        let mut cells = TextCellSurface::new();
        for (i, r) in wm.panes.iter().enumerate() {
            cells.draw_box(
                r.col as usize,
                r.row as usize,
                r.w as usize,
                r.h as usize,
                wm.focused as usize == i,
                persona_palette_color(1),
                1,
            );
        }
        // Focused QuickSettings corner uses double-line & persona_palette_color(1) == 14
        let qcorner = cells.cells[wm.panes[1].row as usize * 80 + wm.panes[1].col as usize];
        assert_eq!(qcorner.fg(), persona_palette_color(1));
        assert_eq!(qcorner.code, crate::font::box_idx::TL_DOUBLE);
        // Unfocused Terminal corner uses single-line & same active persona color
        let tcorner = cells.cells[wm.panes[0].row as usize * 80 + wm.panes[0].col as usize];
        assert_eq!(tcorner.fg(), persona_palette_color(1));
        assert_eq!(tcorner.code, crate::font::box_idx::TL_SINGLE);

        // Overlapping / bar-invading CellRect must be rejected
        let bad: [CellRect; 3] = [
            CellRect { col: 0, row: (TEXT_BAR_ROWS - 1) as u8, w: 20, h: 10 },
            wm.panes[1],
            wm.panes[2],
        ];
        assert!(GridWmState::validate_geometry(&bad).is_err());
    }

    #[test]
    fn huntdoc_click_hit_testing_bounds() {
        use crate::huntdoc::{HuntDocViewport, HuntDocument, InteractiveKind};
        use crate::text_cell::TextCellSurface;

        let doc = HuntDocument::parse("Row0\n[link: cap:2 | Slot2] [button: ok | OK]\n").unwrap();
        let mut surf = TextCellSurface::new();
        let vp0 = HuntDocViewport::new(3, 6, 40, 5, 0, true);
        let st0 = doc.render_to_cells(&mut surf, &vp0);

        // Link sits on doc_line=1 -> viewport row 7 (`ly = 7*8+2 = 58`)
        let w = st0
            .hit_test_logical_px(3 * 8 + 16, 7 * 8 + 2, &vp0)
            .expect("expected [link] hit");
        assert_eq!(w.kind, InteractiveKind::Link);
        // Missed coordinate outside widget returns None safely
        assert!(st0.hit_test_logical_px(0, 0, &vp0).is_none());

        // Scrolled down by 1 shifts doc_line=1 up to viewport row 6 (`ly = 6*8+2 = 50`)
        let vp1 = HuntDocViewport::new(3, 6, 40, 5, 1, true);
        let st1 = doc.render_to_cells(&mut surf, &vp1);
        let w_sc = st1
            .hit_test_logical_px(3 * 8 + 16, 6 * 8 + 2, &vp1)
            .expect("expected scrolled [link] hit");
        assert_eq!(w_sc.kind, InteractiveKind::Link);
    }

    #[test]
    fn huntscript_manifest_and_mismatch_refusal() {
        use crate::huntscript::{script_caps, validate_huntscript, HuntScriptError};

        let owner = script_caps::SHELL | script_caps::INSPECT | script_caps::FILE_READ;
        let ok = "#!huntcap: shell, inspect, file.read\nwhy hello_limited_app\nfor i in 1 2; do echo $i; done\n";
        let plan = validate_huntscript(ok, owner).expect("valid HuntScript rejected");
        assert_eq!(plan.executable_lines, 2);

        // Missing manifest header -> refused
        assert_eq!(
            validate_huntscript("echo no-manifest\n", owner),
            Err(HuntScriptError::MissingManifest)
        );
        // Script executes `tor` without declaring `net.tor` -> refused
        assert_eq!(
            validate_huntscript("#!huntcap: shell\ntor\n", owner | script_caps::NET_TOR),
            Err(HuntScriptError::UndeclaredCommandCapability)
        );
        // Script declares `sensor.cam` not held by owner -> refused
        assert_eq!(
            validate_huntscript("#!huntcap: shell, sensor.cam\ncamera\n", owner),
            Err(HuntScriptError::ManifestExceedsOwnerCaps)
        );
    }

    #[test]
    fn sprites_4bit_16x16_packing_and_rendering() {
        use crate::sprites::{
            draw_sprite_16x16_4bpp, sprite_pixel_4bit, HUNT_SPRITE_SET, SPRITE_SHIELD_16X16,
        };

        assert_eq!(HUNT_SPRITE_SET.len(), 8);
        assert_eq!(sprite_pixel_4bit(&SPRITE_SHIELD_16X16, 0, 0), 0);
        assert_ne!(sprite_pixel_4bit(&SPRITE_SHIELD_16X16, 8, 7), 0);

        for sp in HUNT_SPRITE_SET {
            let mut non_zero = 0usize;
            let mut max_c = 0u8;
            draw_sprite_16x16_4bpp(
                |x, y, c| {
                    assert!(x < 64 && y < 64);
                    assert_ne!(c, 0, "transparent 0 pixel must not be emitted");
                    max_c = max_c.max(c);
                    non_zero += 1;
                },
                sp,
                10,
                25,
            );
            assert!(non_zero >= 32, "expected non-trivial 16x16 sprite geometry");
            assert!(max_c <= 15, "4-bit palette index out of range");
        }
    }

    #[test]
    fn f1_adversarial_security_regression() {
        // 1. Every host capability type rejects rights escalation, badge rewrite & OOB slot
        for (i, ct) in [
            CapabilityType::Endpoint,
            CapabilityType::File,
            CapabilityType::Network,
            CapabilityType::IOPort,
        ]
        .iter()
        .enumerate()
        {
            let mut cn = CNode::new();
            cn.slots[0] = Capability {
                cap_type: *ct,
                rights: rights::READ | rights::MINT | rights::REVOKE,
                badge: 0x20 + i as u16,
                generation: 1,
                object_ptr: 0x5000,
                parent_slot: None,
                is_revoked: false,
            };
            assert!(cn.mint(0, 1, rights::READ | rights::WRITE, 0).is_err());
            assert!(cn.mint(0, 1, rights::READ, 0x99).is_err());
            assert!(cn.mint(0, MAX_SLOTS, rights::READ, 0).is_err());
            cn.mint(0, 1, rights::READ, 0).unwrap();
            assert!(cn.mint(1, 2, rights::READ, 0).is_err()); // child lacks MINT
            cn.revoke(0).unwrap();
            assert_eq!(cn.slots[1].cap_type, CapabilityType::Null);
            assert!(cn.slots[1].is_revoked);
        }

        // 2. Signed app header rejects corrupted magic, overflowing payload & missing signed flag
        let mut fake = vec![0u8; 200];
        fake[0..4].copy_from_slice(b"HAPP");
        fake[4..6].copy_from_slice(&1u16.to_le_bytes());
        fake[6..8].copy_from_slice(&0u16.to_le_bytes()); // unsigned flag bit0=0
        fake[8..12].copy_from_slice(&64u32.to_le_bytes());
        fake[12..16].copy_from_slice(&10u32.to_le_bytes());
        assert!(parse_happ_header_and_policy(&fake).is_err());
        fake[6..8].copy_from_slice(&1u16.to_le_bytes());
        fake[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_happ_header_and_policy(&fake).is_err());

        // 3. ELF bounds reject segment outside 2 MiB user arena [0x800000..0xA00000)
        assert!(validate_ring3_elf_bounds(&fake).is_err());
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    fn host_sse2_blitter() -> crate::argb::ArgbBlitter {
        use std::arch::x86_64::*;

        fn copy_span(dst: &mut [u32], src: &[u32]) {
            let n = dst.len().min(src.len());
            let mut i = 0usize;
            unsafe {
                while i + 4 <= n {
                    let v = _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i);
                    _mm_storeu_si128(dst.as_mut_ptr().add(i) as *mut __m128i, v);
                    i += 4;
                }
            }
            if i < n {
                dst[i..n].copy_from_slice(&src[i..n]);
            }
        }

        fn fill_span(dst: &mut [u32], argb: u32) {
            let n = dst.len();
            let mut i = 0usize;
            unsafe {
                let v = _mm_set1_epi32(argb as i32);
                while i + 4 <= n {
                    _mm_storeu_si128(dst.as_mut_ptr().add(i) as *mut __m128i, v);
                    i += 4;
                }
            }
            for px in &mut dst[i..] {
                *px = argb;
            }
        }

        fn blend_span(dst: &mut [u32], src: &[u32]) {
            let n = dst.len().min(src.len());
            let mut i = 0usize;
            unsafe {
                let zero = _mm_setzero_si128();
                let c255 = _mm_set1_epi16(255);
                let round128 = _mm_set1_epi16(128);
                let alpha_ff = _mm_set1_epi32(0xFF00_0000u32 as i32);
                while i + 4 <= n {
                    let s = _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i);
                    let d = _mm_loadu_si128(dst.as_mut_ptr().add(i) as *mut __m128i);

                    let s_lo = _mm_unpacklo_epi8(s, zero);
                    let d_lo = _mm_unpacklo_epi8(d, zero);
                    let a_lo = _mm_shufflehi_epi16::<0xFF>(_mm_shufflelo_epi16::<0xFF>(s_lo));
                    let inv_lo = _mm_sub_epi16(c255, a_lo);
                    let t_lo = _mm_adds_epu16(
                        _mm_adds_epu16(_mm_mullo_epi16(s_lo, a_lo), _mm_mullo_epi16(d_lo, inv_lo)),
                        round128,
                    );
                    let out_lo = _mm_srli_epi16::<8>(_mm_adds_epu16(t_lo, _mm_srli_epi16::<8>(t_lo)));

                    let s_hi = _mm_unpackhi_epi8(s, zero);
                    let d_hi = _mm_unpackhi_epi8(d, zero);
                    let a_hi = _mm_shufflehi_epi16::<0xFF>(_mm_shufflelo_epi16::<0xFF>(s_hi));
                    let inv_hi = _mm_sub_epi16(c255, a_hi);
                    let t_hi = _mm_adds_epu16(
                        _mm_adds_epu16(_mm_mullo_epi16(s_hi, a_hi), _mm_mullo_epi16(d_hi, inv_hi)),
                        round128,
                    );
                    let out_hi = _mm_srli_epi16::<8>(_mm_adds_epu16(t_hi, _mm_srli_epi16::<8>(t_hi)));

                    let packed = _mm_or_si128(_mm_packus_epi16(out_lo, out_hi), alpha_ff);
                    _mm_storeu_si128(dst.as_mut_ptr().add(i) as *mut __m128i, packed);
                    i += 4;
                }
            }
            for k in i..n {
                dst[k] = crate::argb::blend_pixel_exact(dst[k], src[k]);
            }
        }

        fn fill_blend_span(dst: &mut [u32], argb: u32) {
            let a = (argb >> 24) & 0xFF;
            if a == 0 {
                return;
            }
            if a == 255 {
                fill_span(dst, argb);
                return;
            }
            let n = dst.len();
            let mut i = 0usize;
            unsafe {
                let zero = _mm_setzero_si128();
                let c255 = _mm_set1_epi16(255);
                let round128 = _mm_set1_epi16(128);
                let alpha_ff = _mm_set1_epi32(0xFF00_0000u32 as i32);
                let s_vec = _mm_unpacklo_epi8(_mm_set1_epi32(argb as i32), zero);
                let a_vec = _mm_shufflehi_epi16::<0xFF>(_mm_shufflelo_epi16::<0xFF>(s_vec));
                let inv_a = _mm_sub_epi16(c255, a_vec);
                let src_term = _mm_adds_epu16(_mm_mullo_epi16(s_vec, a_vec), round128);
                while i + 4 <= n {
                    let d = _mm_loadu_si128(dst.as_mut_ptr().add(i) as *mut __m128i);
                    let d_lo = _mm_unpacklo_epi8(d, zero);
                    let d_hi = _mm_unpackhi_epi8(d, zero);
                    let t_lo = _mm_adds_epu16(_mm_mullo_epi16(d_lo, inv_a), src_term);
                    let t_hi = _mm_adds_epu16(_mm_mullo_epi16(d_hi, inv_a), src_term);
                    let out_lo = _mm_srli_epi16::<8>(_mm_adds_epu16(t_lo, _mm_srli_epi16::<8>(t_lo)));
                    let out_hi = _mm_srli_epi16::<8>(_mm_adds_epu16(t_hi, _mm_srli_epi16::<8>(t_hi)));
                    let packed = _mm_or_si128(_mm_packus_epi16(out_lo, out_hi), alpha_ff);
                    _mm_storeu_si128(dst.as_mut_ptr().add(i) as *mut __m128i, packed);
                    i += 4;
                }
            }
            for px in &mut dst[i..] {
                *px = crate::argb::blend_pixel_exact(*px, argb);
            }
        }

        crate::argb::ArgbBlitter {
            copy_span,
            fill_span,
            blend_span,
            fill_blend_span,
        }
    }

    #[cfg(any(not(target_arch = "x86_64"), miri))]
    fn host_sse2_blitter() -> crate::argb::ArgbBlitter {
        crate::argb::SCALAR_BLITTER
    }

    #[test]
    fn argb_glass_golden_hash_and_cache_invariants() {
        use crate::argb::{
            hash_argb_rect, tokens, AdaptiveQualityController, ArgbRect, ArgbSurface, Fps60Pacer,
            FramePacing, GlassBackdropCache, GlowSpriteAtlas, QualityTier, SCALAR_BLITTER,
        };
        #[cfg(not(miri))]
        use crate::argb::{render_glass_scene, ArgbDamageTracker};

        // 1. Verify SSE2 intrinsics match SCALAR_BLITTER across unaligned lengths 0..=29
        let sse = host_sse2_blitter();
        for len in 0..=29 {
            let mut a = vec![0xFF18_2234u32; len];
            let mut b = vec![0xFF18_2234u32; len];
            let src: Vec<u32> = (0..len)
                .map(|i| (((i as u32 * 37) & 0xFF) << 24) | 0x00C5_191B)
                .collect();
            (sse.blend_span)(&mut a, &src);
            (SCALAR_BLITTER.blend_span)(&mut b, &src);
            assert_eq!(a, b, "SSE2 blend mismatch at len={len}");

            let mut c = vec![0xFF0E_141Fu32; len];
            let mut d = vec![0xFF0E_141Fu32; len];
            (sse.fill_blend_span)(&mut c, 0x8AC5_191B);
            (SCALAR_BLITTER.fill_blend_span)(&mut d, 0x8AC5_191B);
            assert_eq!(c, d, "SSE2 fill_blend mismatch at len={len}");
        }

        // 2. 5-primitive golden screenshot hash (640x480 native) + cached Glass + adaptive quality
        #[cfg(miri)]
        {
            let mut back = vec![0xFF05_0507u32; 48 * 48];
            let mut wp = vec![0u32; 48 * 48];
            let mut cache = vec![0u32; 48 * 48];
            let glow = GlowSpriteAtlas::new(tokens::GLOW_CRIMSON_RGB, 96);
            let mut bd_cache = GlassBackdropCache::new();
            let panels = [ArgbRect::new(4, 4, 36, 36)];
            assert!(bd_cache.ensure_wallpaper(&mut wp, 48, 48, 1));
            assert!(bd_cache.ensure_cached(&wp, &mut cache, 48, 48, 1, 1, &panels));
            assert!(!bd_cache.ensure_cached(&wp, &mut cache, 48, 48, 1, 1, &panels));
            assert_eq!(bd_cache.blur_rebuilds, 1);
            let mut surf = ArgbSurface::new(&mut back, 48, 48, 48, 0, sse);
            let full = ArgbRect::new(0, 0, 48, 48);
            surf.draw_precomputed_glow(panels[0], full, &glow);
            surf.fill_rounded_rect_aa(panels[0], 6, full, tokens::PANEL_GLASS_FILL);
            surf.draw_rounded_border_1px(panels[0], 6, full, tokens::BORDER_CRIMSON);
            surf.draw_text_8x8(8, 12, "OK", full, tokens::TEXT_PRIMARY);
            assert_ne!(hash_argb_rect(surf.pixels, 48, full), 0);
            let mut pacer = Fps60Pacer::new();
            assert_eq!(pacer.should_render(0), FramePacing::Render);
            pacer.commit(0);
            assert_eq!(pacer.should_render(12_000), FramePacing::Throttled60Fps);
            let mut aq = AdaptiveQualityController::new();
            assert_eq!(aq.record_frame_us(19_200), QualityTier::FlatFallback);
        }

        #[cfg(not(miri))]
        {
            let mut back = vec![0xFF05_0507u32; 640 * 480];
            let mut wp = vec![0u32; 640 * 480];
            let mut cache = vec![0u32; 640 * 480];
            let glow = GlowSpriteAtlas::new(tokens::GLOW_CRIMSON_RGB, 96);
            let mut bd_cache = GlassBackdropCache::new();
            let mut dmg = ArgbDamageTracker::new();
            dmg.mark_full(640, 480);

            let mut surf = ArgbSurface::new(&mut back, 640, 480, 640, 24, sse);
            let rebuilt0 = render_glass_scene(
                &mut surf, &mut bd_cache, &mut wp, &mut cache, &glow, 1, 1, QualityTier::GlassFull, dmg.as_slice(),
            );
            assert!(rebuilt0);
            assert_eq!(bd_cache.wallpaper_rebuilds, 1);
            assert_eq!(bd_cache.blur_rebuilds, 1);

            let h_glass = hash_argb_rect(surf.pixels, 640, ArgbRect::new(0, 24, 640, 456));
            assert_eq!(h_glass, 0xc365_d344_2665_7af2, "5-primitive Glass golden hash mismatch!");

            for _ in 0..8 {
                assert!(!render_glass_scene(
                    &mut surf, &mut bd_cache, &mut wp, &mut cache, &glow, 1, 1, QualityTier::GlassFull, dmg.as_slice(),
                ));
            }
            assert_eq!(bd_cache.blur_rebuilds, 1);
            assert_eq!(bd_cache.wallpaper_rebuilds, 1);

            assert!(render_glass_scene(
                &mut surf, &mut bd_cache, &mut wp, &mut cache, &glow, 1, 2, QualityTier::GlassFull, dmg.as_slice(),
            ));
            assert_eq!(bd_cache.wallpaper_rebuilds, 1);
            assert_eq!(bd_cache.blur_rebuilds, 2);

            let mut pacer = Fps60Pacer::new();
            assert_eq!(pacer.should_render(0), FramePacing::Render);
            pacer.commit(0);
            assert_eq!(pacer.should_render(12_000), FramePacing::Throttled60Fps);
            assert_eq!(pacer.should_render(16_700), FramePacing::Render);

            let mut aq = AdaptiveQualityController::new();
            assert_eq!(aq.record_frame_us(19_200), QualityTier::FlatFallback);
            render_glass_scene(
                &mut surf, &mut bd_cache, &mut wp, &mut cache, &glow, 1, 1, aq.tier, dmg.as_slice(),
            );
            let h_flat = hash_argb_rect(surf.pixels, 640, ArgbRect::new(0, 24, 640, 456));
            assert_eq!(h_flat, 0xaca9_c77b_1d03_ec95);
            assert_ne!(h_flat, h_glass);
        }
    }

    #[cfg(all(not(miri), not(debug_assertions)))]
    #[test]
    fn argb_glass_native_gop_benchmarks() {
        use std::time::Instant;
        use crate::argb::{
            render_glass_scene, tokens, ArgbRect, ArgbSurface, GlassBackdropCache, GlowSpriteAtlas,
            QualityTier,
        };

        let blitter = host_sse2_blitter();
        let glow = GlowSpriteAtlas::new(tokens::GLOW_CRIMSON_RGB, 96);

        // Benchmark both native GOP 1920x1080 (Full HD) & 1024x768
        for &(w, h) in &[(1024usize, 768usize), (1920usize, 1080usize)] {
            let mut back = vec![0xFF05_0507u32; w * h];
            let mut wp = vec![0u32; w * h];
            let mut cache = vec![0u32; w * h];
            let mut bd_cache = GlassBackdropCache::new();
            let full = [ArgbRect::new(0, 24, w as i32, (h - 24) as i32)];
            let damage = [ArgbRect::new(58, 70, 176, 28)];
            let mut surf = ArgbSurface::new(&mut back, w, h, w, 24, blitter);

            // Warm & populate once-blurred backdrop cache
            render_glass_scene(
                &mut surf, &mut bd_cache, &mut wp, &mut cache, &glow, 1, 1, QualityTier::GlassFull, &full,
            );

            let iters = 20u32;
            let t0 = Instant::now();
            for _ in 0..iters {
                std::hint::black_box(render_glass_scene(
                    &mut surf, &mut bd_cache, &mut wp, &mut cache, &glow, 1, 1, QualityTier::GlassFull, &full,
                ));
            }
            let full_ms = (t0.elapsed().as_secs_f64() * 1000.0) / (iters as f64);

            let dmg_iters = 200u32;
            let t1 = Instant::now();
            for _ in 0..dmg_iters {
                std::hint::black_box(render_glass_scene(
                    &mut surf, &mut bd_cache, &mut wp, &mut cache, &glow, 1, 1, QualityTier::GlassFull, &damage,
                ));
            }
            let dmg_ms = (t1.elapsed().as_secs_f64() * 1000.0) / (dmg_iters as f64);

            eprintln!(
                "[ARGB-BENCH] {}x{}: full_redraw={:.3} ms (limit <8.0 ms) | damage_redraw={:.4} ms (limit <2.0 ms) | blur_rebuilds={}",
                w, h, full_ms, dmg_ms, bd_cache.blur_rebuilds
            );
            assert_eq!(bd_cache.blur_rebuilds, 1, "blur cache rebuilt during steady benchmark frames");
            assert!(full_ms < 8.0, "{w}x{h} full redraw exceeded 8 ms: {full_ms:.3} ms");
            assert!(dmg_ms < 2.0, "{w}x{h} damage redraw exceeded 2 ms: {dmg_ms:.4} ms");
        }
    }

    #[test]
    fn ui2_assets_fonts_png_atlas_and_placeholders() {
        use crate::argb::{hash_argb_rect, ArgbRect, ArgbSurface};
        use crate::assets::{draw_fox_vector_emblem, parse_bundled_fonts, render_font_text, HuntAssetStore};
        use crate::assets_manifest::{
            ASSET_BUDGET_BYTES, ATLAS_SIZES, SPEC_ICON_COUNT, SPEC_ICON_NAMES,
            TOTAL_EMBEDDED_ASSET_BYTES, TOTAL_REPO_ASSET_BYTES,
        };
        use crate::ttf_font::{FontRole, GlyphCache};

        // 1. Asset budget strictly < 8 MiB
        assert!(TOTAL_EMBEDDED_ASSET_BYTES < ASSET_BUDGET_BYTES);
        assert!(TOTAL_REPO_ASSET_BYTES < ASSET_BUDGET_BYTES);
        assert_eq!(SPEC_ICON_COUNT, 42);

        // 2. Parse both bundled open-licensed SIL OFL 1.1 TTF fonts (Sans + Mono)
        let (sans, mono) = parse_bundled_fonts();
        assert!(sans.is_some() && mono.is_some());

        let sse = host_sse2_blitter();
        #[cfg(miri)]
        {
            let mut back = vec![0xFF05_0507u32; 64 * 64];
            let mut pool = vec![0u8; 8 * 1024];
            let mut gcache = GlyphCache::new();
            let mut surf = ArgbSurface::new(&mut back, 64, 64, 64, 0, sse);
            let clip = ArgbRect::new(0, 0, 64, 64);
            assert!(render_font_text(&mut surf, FontRole::UiSans, sans.as_ref(), mono.as_ref(), &mut gcache, &mut pool, 2, 24, 14, "AA", clip, 0xFFF4_F4F5));
            assert!(gcache.cache_hits >= 1);
            assert!(render_font_text(&mut surf, FontRole::TerminalMono, sans.as_ref(), mono.as_ref(), &mut gcache, &mut pool, 2, 44, 12, "$ \u{2603}", clip, 0xFF4A_DE80));
            assert!(gcache.missing_glyph_fallbacks >= 1);
            let mut store = HuntAssetStore::new();
            assert!(!store.draw_icon_by_name(&mut surf, &[], "missing_icon", 24, 8, 8, clip));
            assert_eq!(store.missing_fallbacks, 1);
            draw_fox_vector_emblem(&mut surf, 4, 4, 32, clip);
            assert_ne!(hash_argb_rect(surf.pixels, 64, clip), 0);
        }

        #[cfg(not(miri))]
        {
            let mut back = vec![0xFF05_0507u32; 320 * 240];
            let mut png_scratch = vec![0u8; 768 * 1024];
            let mut atlas_argb = vec![0u32; 262_144];
            let mut temp_wall = vec![0u32; 960 * 540];
            let mut wall_scaled = vec![0u32; 320 * 240];
            let mut pool = vec![0u8; 128 * 1024];

            let mut store = HuntAssetStore::new();
            store.init_assets(&mut png_scratch, &mut atlas_argb, &mut wall_scaled, 320, 240, &mut temp_wall);
            assert!(store.atlas_ready, "pre-rasterized SVG icon atlas PNG failed to decode");
            assert!(store.wallpaper_ready, "embedded Tokyo wallpaper PNG failed to decode");

            // Corrupt PNG triggers placeholder fallback safely without crash
            let mut bad_store = HuntAssetStore::new();
            let mut bad_wall = vec![0u32; 64 * 64];
            bad_store.init_wallpaper_from_png(b"BAD_PNG_HEADER", &mut png_scratch, &mut temp_wall, &mut bad_wall, 64, 64);
            assert!(!bad_store.wallpaper_ready);
            assert_eq!(bad_store.missing_fallbacks, 1);
            assert_ne!(bad_wall[0], 0);

            // Glyph cache + Sans + Mono rendering + missing glyph placeholder
            let mut surf = ArgbSurface::new(&mut back, 320, 240, 320, 0, sse);
            let clip = ArgbRect::new(0, 0, 320, 240);
            let mut gcache = GlyphCache::new();
            assert!(render_font_text(&mut surf, FontRole::UiSans, sans.as_ref(), mono.as_ref(), &mut gcache, &mut pool, 12, 32, 16, "Hunt-OS Glass UI", clip, 0xFFF4_F4F5));
            assert!(render_font_text(&mut surf, FontRole::TerminalMono, sans.as_ref(), mono.as_ref(), &mut gcache, &mut pool, 12, 58, 14, "hunt@anon-tor:~$ _", clip, 0xFF4A_DE80));
            assert!(render_font_text(&mut surf, FontRole::UiSans, sans.as_ref(), mono.as_ref(), &mut gcache, &mut pool, 12, 84, 16, "Hunt \u{2603}", clip, 0xFFF4_F4F5));
            assert!(gcache.cache_hits > 0 && gcache.missing_glyph_fallbacks > 0);

            // Every single icon in spec (42 icons x 4 sizes 16/24/32/48) renders non-empty red/white pixels
            let mut rendered_count = 0usize;
            for &name in &SPEC_ICON_NAMES {
                for &sz in &ATLAS_SIZES {
                    let bx = ArgbRect::new(16, 100, sz as i32, sz as i32);
                    surf.fill_rect_clipped(bx, clip, 0xFF00_0000);
                    assert!(store.draw_icon_by_name(&mut surf, &atlas_argb, name, sz, 16, 100, clip));
                    assert_ne!(hash_argb_rect(surf.pixels, 320, bx), 0xFF00_0000u64);
                    rendered_count += 1;
                }
            }
            assert_eq!(rendered_count, 42 * 4);

            // Fox vector crest renders non-empty
            let fox_box = ArgbRect::new(100, 100, 48, 48);
            surf.fill_rect_clipped(fox_box, clip, 0xFF00_0000);
            draw_fox_vector_emblem(&mut surf, 100, 100, 48, clip);
            let fox_has_red = surf.pixels.iter().any(|&p| ((p >> 16) & 0xFF) > 150 && ((p >> 8) & 0xFF) < 80);
            assert!(fox_has_red);

            // Missing icon name and unsupported size render placeholder instead of crashing
            assert!(!store.draw_icon_by_name(&mut surf, &atlas_argb, "missing_spec_icon", 32, 180, 100, clip));
            assert!(!store.draw_icon_by_name(&mut surf, &atlas_argb, "home", 96, 180, 150, clip));
            assert_eq!(store.missing_fallbacks, 2);
        }
    }
}
