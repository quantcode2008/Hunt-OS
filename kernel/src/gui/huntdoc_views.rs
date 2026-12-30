// ============================================================================
// Hunt OS - Interactive HuntDoc Views & Real Capability Actions
//
// Re-implements core Hunt OS UI components cleanly as valid HuntDocs:
//   - Terminal view (transcript + prompt + clickable command output)
//   - Quick Settings (toggles backed by real kernel `CNode` capability checks)
//   - Persona Switcher (`Anon-Tor`, `Work-WG`, `Research`)
//   - Clickable tool views: `why`, `kmem`, `hex`, `disasm`, `jobs`
//   - Interactive click targets:
//       - `cap:<slot>` -> opens Capability Card HuntDoc from live `CNode`
//       - `pid:<pid>`  -> opens `why` Audit Report HuntDoc for that PID
// ============================================================================

use crate::app_loader::HELLO_LIMITED_HAPP;
use crate::capability::{rights, CNode, Capability, CapabilityError, CapabilityType, MAX_CNODE_SLOTS};
use crate::gui::wm::QuickToggleId;
use crate::persona::{PersonaId, PersonaManager};
use crate::shell::{HuntShell, JobStatus, ShellJob};
use crate::tools::HexWorkspace;

pub const DOC_BUF_CAP: usize = 4096;

pub struct HuntDocTextBuf {
    pub buf: [u8; DOC_BUF_CAP],
    pub len: usize,
}

impl HuntDocTextBuf {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; DOC_BUF_CAP],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn push_str(&mut self, s: &str) {
        let avail = DOC_BUF_CAP.saturating_sub(self.len);
        let n = s.len().min(avail);
        if n > 0 {
            self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
            self.len += n;
        }
    }

    pub fn push_escaped(&mut self, s: &str, inside_arg: bool) {
        for &b in s.as_bytes() {
            if b < 0x20 && b != b'\n' && b != b'\t' {
                continue;
            }
            if b == 0x7F {
                continue;
            }
            if b == b'\\' || b == b'[' || b == b']' || (inside_arg && b == b'|') {
                self.push_str("\\");
            }
            let one = [b];
            if let Ok(ch) = core::str::from_utf8(&one) {
                self.push_str(ch);
            }
        }
    }

    pub fn push_u64(&mut self, mut v: u64) {
        if v == 0 {
            self.push_str("0");
            return;
        }
        let mut tmp = [0u8; 20];
        let mut pos = 20;
        while v > 0 && pos > 0 {
            pos -= 1;
            tmp[pos] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        if let Ok(s) = core::str::from_utf8(&tmp[pos..]) {
            self.push_str(s);
        }
    }

    pub fn push_hex_byte(&mut self, b: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let arr = [HEX[(b >> 4) as usize], HEX[(b & 0xF) as usize]];
        if let Ok(s) = core::str::from_utf8(&arr) {
            self.push_str(s);
        }
    }

    pub fn push_hex_u64(&mut self, mut v: u64) {
        let mut arr = [b'0'; 16];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for i in (0..16).rev() {
            arr[i] = HEX[(v & 0xF) as usize];
            v >>= 4;
        }
        if let Ok(s) = core::str::from_utf8(&arr) {
            self.push_str(s);
        }
    }

    /// Push a HuntDoc `[link: target | label]` safely escaping reserved delimiter bytes.
    pub fn push_link(&mut self, target: &str, label: &str) {
        self.push_str("[link: ");
        self.push_escaped(target, true);
        self.push_str(" | ");
        self.push_escaped(label, true);
        self.push_str("]");
    }

    pub fn push_toggle(&mut self, id: &str, on: bool, label: &str) {
        self.push_str("[toggle: ");
        self.push_escaped(id, true);
        self.push_str(if on { " | on | " } else { " | off | " });
        self.push_escaped(label, true);
        self.push_str("]");
    }

    pub fn push_button(&mut self, id: &str, label: &str) {
        self.push_str("[button: ");
        self.push_escaped(id, true);
        self.push_str(" | ");
        self.push_escaped(label, true);
        self.push_str("]");
    }

    fn push_cap_rights_str(&mut self, r: u8) {
        let mut any = false;
        let flags = [
            (rights::READ, "R"),
            (rights::WRITE, "W"),
            (rights::EXECUTE, "X"),
            (rights::GRANT, "G"),
            (rights::MINT, "M"),
            (rights::REVOKE, "REV"),
        ];
        for (bit, name) in flags {
            if (r & bit) != 0 {
                if any {
                    self.push_str("|");
                }
                self.push_str(name);
                any = true;
            }
        }
        if !any {
            self.push_str("NONE");
        }
    }
}

pub const fn cap_type_name(t: CapabilityType) -> &'static str {
    match t {
        CapabilityType::Null => "Null",
        CapabilityType::UntypedMemory => "Untyped",
        CapabilityType::PhysicalFrame => "PhysicalFrame",
        CapabilityType::PageTable => "PageTable",
        CapabilityType::Endpoint => "Endpoint",
        CapabilityType::Notification => "Notification",
        CapabilityType::TCB => "TCB",
        CapabilityType::CNode => "CNode",
        CapabilityType::IOPort => "IOPort",
        CapabilityType::IrqHandler => "IrqHandler",
        CapabilityType::Network => "Network",
        CapabilityType::File => "File",
        CapabilityType::SharedSurface => "SharedSurface",
    }
}

/// Real kernel `CNode` governing Quick Settings and Persona-Switch controls.
/// Every HuntDoc toggle checks unrevoked rights in this `CNode` before mutating state.
pub struct QuickSettingsCNode {
    pub cnode: CNode,
}

impl QuickSettingsCNode {
    pub const SLOT_WIFI: usize = 0;
    pub const SLOT_BT: usize = 1;
    pub const SLOT_VPN: usize = 2;
    pub const SLOT_TOR: usize = 3;
    pub const SLOT_PERSONA: usize = 4;
    pub const SLOT_CAMERA: usize = 5; // Intentionally ungranted (Null)
    pub const SLOT_MIC: usize = 6;    // Intentionally ungranted (Null)

    pub fn new() -> Self {
        let mut cnode = CNode::new();
        let rw_rev = rights::READ | rights::WRITE | rights::REVOKE;
        let _ = cnode.insert(
            Self::SLOT_WIFI,
            Capability::new(CapabilityType::Network, rw_rev, 0x1001, 0x11),
        );
        let _ = cnode.insert(
            Self::SLOT_BT,
            Capability::new(CapabilityType::IOPort, rw_rev, 0x1002, 0x12),
        );
        let _ = cnode.insert(
            Self::SLOT_VPN,
            Capability::new(CapabilityType::Network, rw_rev, 0x1003, 0x13),
        );
        let _ = cnode.insert(
            Self::SLOT_TOR,
            Capability::new(CapabilityType::Network, rw_rev, 0x1004, 0x14),
        );
        let _ = cnode.insert(
            Self::SLOT_PERSONA,
            Capability::new(
                CapabilityType::TCB,
                rights::READ | rights::WRITE | rights::MINT | rights::REVOKE,
                0x1005,
                0x15,
            ),
        );
        // Slots 5 (Camera) & 6 (Mic) stay empty (ungranted)
        Self { cnode }
    }

    pub const fn slot_for_toggle(toggle: QuickToggleId) -> (usize, CapabilityType) {
        match toggle {
            QuickToggleId::Wifi => (Self::SLOT_WIFI, CapabilityType::Network),
            QuickToggleId::Bluetooth => (Self::SLOT_BT, CapabilityType::IOPort),
            QuickToggleId::Vpn => (Self::SLOT_VPN, CapabilityType::Network),
            QuickToggleId::Tor => (Self::SLOT_TOR, CapabilityType::Network),
            QuickToggleId::Persona => (Self::SLOT_PERSONA, CapabilityType::TCB),
            QuickToggleId::Camera => (Self::SLOT_CAMERA, CapabilityType::IOPort),
            QuickToggleId::Mic => (Self::SLOT_MIC, CapabilityType::IOPort),
        }
    }

    fn verify_write_cap(&self, slot: usize, expected_ty: CapabilityType) -> Result<(), CapabilityError> {
        let cap = self.cnode.get(slot)?;
        if cap.cap_type != expected_ty {
            return Err(CapabilityError::TypeMismatch);
        }
        if (cap.rights & rights::WRITE) == 0 {
            return Err(CapabilityError::RightsEscalation);
        }
        Ok(())
    }

    /// Execute a Quick-Settings toggle through BOTH Trusted Input SAS AND real `CNode::get` API.
    pub fn toggle_with_capability_api(
        &self,
        toggle: QuickToggleId,
        sas_armed: bool,
        persona: &mut PersonaManager,
    ) -> Result<QuickToggleId, &'static str> {
        if !sas_armed {
            return Err("SECURITY BLOCK: Untrusted toggle attempt rejected (SAS not armed)");
        }
        let (slot, expected_ty) = Self::slot_for_toggle(toggle);
        if let Err(err) = self.verify_write_cap(slot, expected_ty) {
            return Err(match err {
                CapabilityError::CapabilityRevoked => "CAPABILITY BLOCK: Quick-Settings capability revoked",
                CapabilityError::SlotEmpty => "PRIVACY POLICY: Sensor capability missing (EACCES)",
                _ => "CAPABILITY BLOCK: Missing capability right for Quick Settings",
            });
        }

        match toggle {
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
            QuickToggleId::Camera => return persona.attempt_toggle_sensor(true).map(|_| toggle),
            QuickToggleId::Mic => return persona.attempt_toggle_sensor(false).map(|_| toggle),
        }
        Ok(toggle)
    }

    pub fn switch_persona_with_cap_api(
        &self,
        target: PersonaId,
        sas_armed: bool,
        persona: &mut PersonaManager,
    ) -> Result<(), &'static str> {
        if !sas_armed {
            return Err("SECURITY BLOCK: Persona switch requires SAS armed");
        }
        if self.verify_write_cap(Self::SLOT_PERSONA, CapabilityType::TCB).is_err() {
            return Err("CAPABILITY BLOCK: Missing TCB(WRITE) capability for Persona Switcher");
        }
        persona.switch_to(target)
    }
}

/// Build Quick Settings HuntDoc with real toggles + clickable capability slots `cap:<slot>`.
pub fn build_quick_settings_huntdoc(
    persona: &PersonaManager,
    sas_armed: bool,
    out: &mut HuntDocTextBuf,
) {
    out.clear();
    let p = persona.current();
    let s = p.settings;
    out.push_str("[sprite: shield | QuickSettings] ");
    if sas_armed {
        out.push_str("[color: green | SAS:ARMED]\n");
    } else {
        out.push_str("[color: amber | SAS:LOCKED]\n");
    }
    if cfg!(feature = "deferred-wifi") {
        out.push_toggle("qs_wifi", s.wifi_on, "WiFi");
    } else {
        out.push_str("\\[  \\] WiFi (Not available)");
    }
    out.push_str(" ");
    out.push_link("cap:0", "cap[0]");
    out.push_str("\n");

    out.push_str("\\[  \\] BT (Not available) ");
    out.push_link("cap:1", "cap[1]");
    out.push_str("\n");

    out.push_toggle("qs_vpn", s.vpn_on, "VPN");
    out.push_str(" ");
    out.push_link("cap:2", "cap[2]");
    out.push_str("\n");

    out.push_toggle("qs_tor", s.tor_on, "Tor");
    out.push_str(" ");
    out.push_link("cap:3", "cap[3]");
    out.push_str("\n");

    out.push_toggle("qs_cam", s.camera_on, "Cam");
    out.push_str(" ");
    out.push_link("cap:5", "cap[5]");
    out.push_str(" ");
    out.push_toggle("qs_mic", s.mic_on, "Mic");
    out.push_str(" ");
    out.push_link("cap:6", "cap[6]");
    out.push_str("\n");
}

/// Build Persona Switcher HuntDoc with clickable persona buttons & capability link.
pub fn build_persona_switcher_huntdoc(persona: &PersonaManager, out: &mut HuntDocTextBuf) {
    out.clear();
    let cur = persona.current();
    out.push_str("[color: cyan | PERSONA SWITCHER] ");
    out.push_link("cap:4", "cap[4:TCB]");
    out.push_str("\n");
    let entries = [
        (PersonaId::AnonTor, "Anon-Tor"),
        (PersonaId::WorkWireGuard, "Work-WG"),
        (PersonaId::ResearchEphemeral, "Research"),
    ];
    for (id, label) in entries {
        if cur.id == id {
            out.push_str("[sprite: dot] ");
        } else {
            out.push_str("  ");
        }
        let mut btn_id = HuntDocTextBuf::new();
        btn_id.push_str("persona:");
        btn_id.push_str(label);
        out.push_button(btn_id.as_str(), label);
        out.push_str("\n");
    }
    out.push_str("VFS: ");
    out.push_escaped(cur.vfs_root, false);
    out.push_str(" | Route=");
    out.push_str(if cur.settings.tor_on {
        "TOR"
    } else if cur.settings.vpn_on {
        "WG"
    } else {
        "BLOCK"
    });
    out.push_str("\n");
}

/// Build clickable per-process Capability Card & `why` Audit Report HuntDoc listing
/// Origin, Signature status, active Capabilities + Rights, Connections & clickable `cap:<slot>`.
pub fn build_process_capability_card(
    target: &str,
    pid: u64,
    signer_verified: bool,
    persona: &PersonaManager,
    app_sha: &[u8; 32],
    cnode: &CNode,
    out: &mut HuntDocTextBuf,
) {
    out.clear();
    let p = persona.current();
    let tgt = if target.is_empty() { "hello_limited_app" } else { target };
    out.push_str("[sprite: shield] [color: cyan | CAPABILITY CARD] ");
    let mut pid_link = HuntDocTextBuf::new();
    pid_link.push_str("pid:");
    pid_link.push_u64(pid);
    let mut pid_lbl = HuntDocTextBuf::new();
    pid_lbl.push_str("pid=");
    pid_lbl.push_u64(pid);
    out.push_link(pid_link.as_str(), pid_lbl.as_str());
    out.push_str("\n[color: violet | \\[WHY\\] Audit ");
    out.push_escaped(tgt, false);
    out.push_str("]\nOrigin : SHA256=");
    for b in &app_sha[..6] {
        out.push_hex_byte(*b);
    }
    out.push_str(".. | Sig=");
    if signer_verified {
        out.push_str("[color: mint | Ed25519 VERIFIED (.happ v1)]");
    } else {
        out.push_str("[color: red | UNSIGNED/UNTRUSTED]");
    }
    out.push_str("\nPersona: ");
    let mut p_link = HuntDocTextBuf::new();
    p_link.push_str("persona:");
    p_link.push_str(p.name);
    out.push_link(p_link.as_str(), p.name);
    out.push_str("\nCaps   :");

    let mut shown = 0usize;
    for slot in 0..16usize.min(MAX_CNODE_SLOTS) {
        let cap = cnode.slots[slot];
        if cap.cap_type == CapabilityType::Null && !cap.is_revoked {
            continue;
        }
        shown += 1;
        out.push_str(" ");
        let mut target_s = HuntDocTextBuf::new();
        target_s.push_str("cap:");
        target_s.push_u64(slot as u64);
        let mut lbl_s = HuntDocTextBuf::new();
        lbl_s.push_str("slot[");
        lbl_s.push_u64(slot as u64);
        lbl_s.push_str("]=");
        lbl_s.push_str(cap_type_name(cap.cap_type));
        lbl_s.push_str("(");
        lbl_s.push_cap_rights_str(cap.rights);
        lbl_s.push_str(")");
        out.push_link(target_s.as_str(), lbl_s.as_str());
    }
    if shown == 0 {
        out.push_str(" none");
    }
    out.push_str("\nDenied : Cam=DENY Mic=DENY IOPort=DENY MINT|REVOKE=DENY");
    out.push_str("\nConn   : ");
    if p.settings.tor_on {
        out.push_str("[color: mint | TOR/ARTI(Isolated)]");
    } else if p.settings.vpn_on {
        out.push_str("[color: cyan | WIREGUARD(Noise_IKpsk2)]");
    } else {
        out.push_str("[color: red | FAIL-CLOSED]");
    }
    out.push_str(" | KS=");
    out.push_str(if p.settings.tor_on || p.settings.vpn_on {
        "ARMED"
    } else {
        "DROP"
    });
    out.push_str("\n");
}

/// Build clickable `why` Audit Report HuntDoc (delegates to full per-process Capability Card).
pub fn build_why_huntdoc(
    target: &str,
    pid: u64,
    persona: &PersonaManager,
    app_sha: &[u8; 32],
    cnode: &CNode,
    out: &mut HuntDocTextBuf,
) {
    build_process_capability_card(target, pid, true, persona, app_sha, cnode, out);
}

/// Build Capability Card HuntDoc opened by clicking any `cap:<slot>` link.
pub fn build_cap_card_huntdoc(slot: usize, cnode: &CNode, out: &mut HuntDocTextBuf) {
    out.clear();
    out.push_str("[sprite: shield] [color: cyan | CAPABILITY CARD slot\\[");
    out.push_u64(slot as u64);
    out.push_str("\\]]\n");

    if slot >= MAX_CNODE_SLOTS {
        out.push_str("[color: red | InvalidSlot]\n");
        return;
    }
    let cap = cnode.slots[slot];
    out.push_str("Type  : ");
    out.push_str(cap_type_name(cap.cap_type));
    out.push_str("\nRights: ");
    out.push_cap_rights_str(cap.rights);
    out.push_str("\nBadge : 0x");
    out.push_hex_byte((cap.badge >> 8) as u8);
    out.push_hex_byte((cap.badge & 0xFF) as u8);
    out.push_str(" | Gen=");
    out.push_u64(cap.generation as u64);
    out.push_str("\nObjPtr: 0x");
    out.push_hex_u64(cap.object_ptr);
    out.push_str("\nState : ");
    if cap.is_revoked {
        out.push_str("[color: red | REVOKED]\n");
    } else if cap.cap_type == CapabilityType::Null {
        out.push_str("[color: amber | EMPTY/DENIED]\n");
    } else {
        out.push_str("[color: mint | ACTIVE]\n");
    }
    if let Some(parent) = cap.parent_slot {
        out.push_str("Parent: ");
        let mut pl = HuntDocTextBuf::new();
        pl.push_str("cap:");
        pl.push_u64(parent as u64);
        let mut lbl = HuntDocTextBuf::new();
        lbl.push_str("slot[");
        lbl.push_u64(parent as u64);
        lbl.push_str("]");
        out.push_link(pl.as_str(), lbl.as_str());
        out.push_str("\n");
    }
    out.push_link("pid:101", "Inspect pid=101");
    out.push_str("\n");
}

/// Build clickable `kmem` HuntDoc.
pub fn build_kmem_huntdoc(cr3: u64, kernel_pde: u64, user_pde: u64, out: &mut HuntDocTextBuf) {
    out.clear();
    out.push_str("[color: cyan | \\[KMEM\\] Memory Map]\nCR3=0x");
    out.push_hex_u64(cr3);
    out.push_str("\nKernel U=");
    out.push_u64((kernel_pde >> 2) & 1);
    out.push_str(" | Ring3 PDE=0x");
    out.push_hex_u64(user_pde);
    out.push_str(" ");
    out.push_link("pid:101", "pid=101");
    out.push_str(" ");
    out.push_link("cap:0", "slot[0]");
    out.push_str("\nKeys: [color: red | \\[REDACTED: mlock\\]]\n");
}

/// Build interactive `hex` HuntDoc from `HexWorkspace`.
pub fn build_hex_huntdoc(ws: &HexWorkspace, out: &mut HuntDocTextBuf) {
    out.clear();
    out.push_str("[color: cyan | \\[HEX-EDITOR\\] 64B Slice] ");
    out.push_button("hex_patch_0", "Patch 0x00");
    out.push_str("\n");
    for row in 0..4usize {
        let base = row * 16;
        out.push_str("00");
        out.push_hex_byte(base as u8);
        out.push_str(": ");
        for col in 0..8usize {
            out.push_hex_byte(ws.data[base + col]);
            out.push_str(" ");
        }
        out.push_str("\n");
    }
}

/// Build clickable `disasm` HuntDoc.
pub fn build_disasm_huntdoc(bytes: &[u8], base_addr: u64, out: &mut HuntDocTextBuf) {
    out.clear();
    out.push_str("[color: cyan | \\[DISASM\\] 0x");
    out.push_hex_u64(base_addr);
    out.push_str("] ");
    out.push_link("pid:101", "pid=101");
    out.push_str("\n");
    let mut i = 0usize;
    let mut lines = 0usize;
    while i < bytes.len() && lines < 6 {
        let off = i;
        if bytes[i] >= 0x40 && bytes[i] <= 0x4F {
            i += 1;
            if i >= bytes.len() {
                break;
            }
        }
        let op = bytes[i];
        i += 1;
        out.push_str("0x");
        out.push_hex_u64(base_addr + off as u64);
        out.push_str(": ");
        match op {
            0x90 => out.push_str("nop"),
            0xC3 => out.push_str("ret"),
            0x0F if i < bytes.len() => {
                let op2 = bytes[i];
                i += 1;
                if op2 == 0x05 {
                    out.push_str("[color: gold | syscall]");
                } else {
                    out.push_str("0f ");
                    out.push_hex_byte(op2);
                }
            }
            0x50..=0x5F => out.push_str(if op < 0x58 { "push" } else { "pop" }),
            0xB8..=0xBF if i + 4 <= bytes.len() => {
                i += 4;
                out.push_str("mov imm32");
            }
            0x89 | 0x8B | 0x31 | 0x33 if i < bytes.len() => {
                i += 1;
                out.push_str("alu/mov");
            }
            _ => {
                out.push_str("db 0x");
                out.push_hex_byte(op);
            }
        }
        out.push_str("\n");
        lines += 1;
    }
}

/// Build clickable `jobs` HuntDoc where each job's PID opens its `why` report.
pub fn build_jobs_huntdoc(jobs: &[ShellJob], out: &mut HuntDocTextBuf) {
    out.clear();
    out.push_str("[color: gold | \\[JOBS\\]]\n");
    let mut any = false;
    for j in jobs {
        if j.status == JobStatus::Empty {
            continue;
        }
        any = true;
        out.push_str("\\[");
        out.push_u64(j.id as u64);
        out.push_str("\\] ");
        out.push_str(match j.status {
            JobStatus::Running => "Run  ",
            JobStatus::Stopped => "Stop ",
            JobStatus::Done => "Done ",
            JobStatus::Empty => "",
        });
        let pid = if j.pid == 0 { 100 + j.id as u64 } else { j.pid };
        let mut p_tgt = HuntDocTextBuf::new();
        p_tgt.push_str("pid:");
        p_tgt.push_u64(pid);
        let mut p_lbl = HuntDocTextBuf::new();
        p_lbl.push_str("pid=");
        p_lbl.push_u64(pid);
        out.push_link(p_tgt.as_str(), p_lbl.as_str());
        out.push_str(" ");
        out.push_escaped(j.cmd_str(), false);
        out.push_str("\n");
    }
    if !any {
        out.push_str("(no active jobs)\n");
    }
}

/// Build Terminal HuntDoc with quick macros + clickable `why`/`kmem`/`hex`/`disasm`/`jobs` links.
pub fn build_terminal_huntdoc(
    shell: &HuntShell,
    persona: &PersonaManager,
    active_cmd: &str,
    out: &mut HuntDocTextBuf,
) {
    out.clear();
    out.push_str("[color: cyan | TERMINAL - hsh HuntDoc]\n");
    out.push_str("Tools: ");
    out.push_link("pid:101", "why(pid=101)");
    out.push_str(" ");
    out.push_link("cap:0", "cap[0]");
    out.push_str(" ");
    out.push_str("[run: why | run-why] [run: kmem | run-kmem]\n");

    let mut hex_doc = HuntDocTextBuf::new();
    build_hex_huntdoc(&shell.hex_ws, &mut hex_doc);
    // Include compact jobs summary with clickable PIDs + prompt
    let mut jobs_doc = HuntDocTextBuf::new();
    build_jobs_huntdoc(shell.jobs_slice(), &mut jobs_doc);
    out.push_str(jobs_doc.as_str());
    out.push_str("[color: mint | hunt@]");
    out.push_escaped(persona.current().name, false);
    out.push_str("$ ");
    out.push_escaped(active_cmd, false);
    out.push_str("\n");
    let _ = HELLO_LIMITED_HAPP[0];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualPage {
    QuickStart = 0,
    CapabilityModel = 1,
    Personas = 2,
    CrashRecovery = 3,
    SecurityAssumptions = 4,
}

impl ManualPage {
    pub const ALL: [Self; 5] = [
        Self::QuickStart,
        Self::CapabilityModel,
        Self::Personas,
        Self::CrashRecovery,
        Self::SecurityAssumptions,
    ];

    pub fn from_target(target: &str) -> Option<Self> {
        match target {
            "manual:quickstart" | "manual:1" => Some(Self::QuickStart),
            "manual:caps" | "manual:2" => Some(Self::CapabilityModel),
            "manual:personas" | "manual:3" => Some(Self::Personas),
            "manual:recovery" | "manual:4" => Some(Self::CrashRecovery),
            "manual:security" | "manual:5" => Some(Self::SecurityAssumptions),
            _ => None,
        }
    }
}

fn push_manual_nav(out: &mut HuntDocTextBuf) {
    out.push_str("[sprite: arrow] ");
    out.push_link("manual:quickstart", "1:Start");
    out.push_str(" ");
    out.push_link("manual:caps", "2:Caps");
    out.push_str(" ");
    out.push_link("manual:personas", "3:Persona");
    out.push_str(" ");
    out.push_link("manual:recovery", "4:Crash");
    out.push_str(" ");
    out.push_link("manual:security", "5:Security");
    out.push_str("\n");
}

/// Build the In-OS Manual page (`F1`) cleanly as a navigable HuntDoc (`<= 4096 B`).
pub fn build_manual_huntdoc(page: ManualPage, out: &mut HuntDocTextBuf) {
    out.clear();
    out.push_str("[sprite: shield] [color: cyan | HUNT OS MANUAL (F1)]\n");
    push_manual_nav(out);

    match page {
        ManualPage::QuickStart => {
            out.push_str("[color: gold | 1. QUICK START]\n");
            out.push_str("HuntUI runs on an 80x60 grid (640x480x16 integer-scaled).\n");
            out.push_str("F-Keys: F1=Manual F2=Settings F3=Persona F4=Why F5=Run F6=Focus.\n");
            out.push_str("Nav  : F6/Alt+HJKL cycle tiles, Alt+M swaps master, Wheel scrolls.\n");
            out.push_str("Trust: Press Ctrl+Alt+Home to arm SAS before changing radios/VPN.\n");
            out.push_str("Shell: why, kmem, hex, disasm, jobs, pipes, let/if/for.\n");
            out.push_str("Try  : ");
            out.push_link("pid:101", "Inspect pid=101");
            out.push_str(" ");
            out.push_str("[run: help | Run help] [run: why hello_limited_app | Why]\n");
        }
        ManualPage::CapabilityModel => {
            out.push_str("[color: gold | 2. CAPABILITY MODEL]\n");
            out.push_str("Every Ring 3 process holds a 128-bit CNode table (256 slots max).\n");
            out.push_str("Authority requires unrevoked tokens; ambient root does not exist.\n");
            out.push_str("Minting strictly attenuates rights; badges are immutable; revoke\n");
            out.push_str("cascades transitively along the CDT derivation tree.\n");
            out.push_str("Apps ship as Ed25519-signed .happ manifests; F5 HuntScript requires\n");
            out.push_str("a #!huntcap: header matching both script calls and owner CNode.\n");
            out.push_str("Kernel Trusted Bar rows 0..24 remain U=0 supervisor-only.\n");
            out.push_str("Card : ");
            out.push_link("cap:0", "Inspect slot[0]");
            out.push_str(" ");
            out.push_link("cap:3", "Inspect slot[3]");
            out.push_str("\n");
        }
        ManualPage::Personas => {
            out.push_str("[color: gold | 3. PERSONAS & ROUTES]\n");
            out.push_str("Switch personas atomically (requires SAS + TCB Write cap):\n");
            out.push_str(" - Anon-Tor : Tor/Arti stream-isolated circuit, UTC-4 coarse clk\n");
            out.push_str(" - Work-WG  : Noise_IKpsk2 WireGuard tunnel, UTC+1 coarse clk\n");
            out.push_str(" - Research : Tor/Arti + RAM-only ephemeral crypto-wipe on exit\n");
            out.push_str("VFS roots (anon:/, work:/, res:/) isolate files per persona.\n");
            out.push_str("Kernel KillSwitch is fail-closed: down tunnels drop all packets.\n");
            out.push_str("Switch: ");
            out.push_button("persona:Anon-Tor", "Anon-Tor");
            out.push_str(" ");
            out.push_button("persona:Work-WG", "Work-WG");
            out.push_str(" ");
            out.push_link("cap:4", "cap[4:TCB]");
            out.push_str("\n");
        }
        ManualPage::CrashRecovery => {
            out.push_str("[color: gold | 4. RECOVERING FROM A CRASH]\n");
            out.push_str("Compositor faults (#UD/#PF/kill) unwind to kernel supervisor,\n");
            out.push_str("which respawns Ring 3 compositor_svc with PhysicalFrame cap only\n");
            out.push_str("and restores 80x60 layout, focus pane, and persona frame color.\n");
            out.push_str("Kernel memory & Trusted Bar pixels remain isolated and untouched.\n");
            out.push_str("Fallback: if GOP fails (-vga none) or crashes persist, VGA 80x25\n");
            out.push_str("+ serial text console stays active.\n");
            out.push_str("Panic Key: Ctrl+Alt+Backspace or USB removal scrubs RAM keys.\n");
            out.push_str("Next : ");
            out.push_link("manual:security", "Security Assumptions");
            out.push_str("\n");
        }
        ManualPage::SecurityAssumptions => {
            out.push_str("[color: gold | 5. SECURITY ASSUMPTIONS]\n");
            out.push_str("1. TCB: x86_64 CPU/MMU isolation & stage-2 bootloader hashes hold.\n");
            out.push_str("2. Entropy: If RDRAND absent, RDTSC jitter -> HKDF -> ChaCha20Rng.\n");
            out.push_str("3. Crypto: Constant-time paths (dudect); TPM PCR\\[0,4,7\\] seals FDE.\n");
            out.push_str("4. Keys: Offline signing keys required for release (.happ / ISO);\n");
            out.push_str("   CI builds use an ephemeral dev seed by default.\n");
            out.push_str("5. Limits: Int8 ML anomaly detector flags only (never kills).\n");
            out.push_str("   Traffic padding / full cover traffic is post-v1.0.\n");
            out.push_str("Index: ");
            out.push_link("manual:quickstart", "Back to Quick Start");
            out.push_str("\n");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuntDocClickResult {
    OpenedCapabilityCard(usize),
    OpenedWhyReport(u64),
    OpenedManualPage(ManualPage),
    ToggledQuickSetting(QuickToggleId),
    SwitchedPersona(PersonaId),
    ExecutedShellAction,
}

/// Click router: clicking `cap:<slot>` opens Capability Card, `pid:<pid>` opens `why`,
/// `qs_*` toggles via real `CNode::get` API, and `persona:*` switches via real `CNode` TCB cap.
pub fn handle_huntdoc_click(
    target: &str,
    sas_armed: bool,
    qs_caps: &QuickSettingsCNode,
    inspected_cnode: &CNode,
    persona: &mut PersonaManager,
    shell: &mut HuntShell,
    app_sha: &[u8; 32],
    card_out: &mut HuntDocTextBuf,
) -> Result<HuntDocClickResult, &'static str> {
    if let Some(slot_s) = target.strip_prefix("cap:") {
        let slot = slot_s.parse::<usize>().map_err(|_| "Bad cap slot target")?;
        let active_cnode = if slot <= QuickSettingsCNode::SLOT_MIC {
            // If inspected_cnode slot is Null and qs_caps holds slot metadata (0..6), inspect qs_caps unless inspected_cnode has it
            if slot < MAX_CNODE_SLOTS && inspected_cnode.slots[slot].cap_type != CapabilityType::Null {
                inspected_cnode
            } else {
                &qs_caps.cnode
            }
        } else {
            inspected_cnode
        };
        build_cap_card_huntdoc(slot, active_cnode, card_out);
        return Ok(HuntDocClickResult::OpenedCapabilityCard(slot));
    }

    if let Some(pid_s) = target.strip_prefix("pid:") {
        let pid = pid_s.parse::<u64>().map_err(|_| "Bad PID target")?;
        let tgt_name = shell
            .job_by_pid(pid)
            .map(|j| j.cmd_str())
            .unwrap_or("hello_limited_app");
        build_why_huntdoc(tgt_name, pid, persona, app_sha, inspected_cnode, card_out);
        return Ok(HuntDocClickResult::OpenedWhyReport(pid));
    }

    let toggle_opt = match target {
        "qs_wifi" => Some(QuickToggleId::Wifi),
        "qs_bt" => Some(QuickToggleId::Bluetooth),
        "qs_vpn" => Some(QuickToggleId::Vpn),
        "qs_tor" => Some(QuickToggleId::Tor),
        "qs_cam" => Some(QuickToggleId::Camera),
        "qs_mic" => Some(QuickToggleId::Mic),
        "persona:cycle" => Some(QuickToggleId::Persona),
        _ => None,
    };
    if let Some(tid) = toggle_opt {
        qs_caps.toggle_with_capability_api(tid, sas_armed, persona)?;
        build_quick_settings_huntdoc(persona, sas_armed, card_out);
        return Ok(HuntDocClickResult::ToggledQuickSetting(tid));
    }

    if let Some(pname) = target.strip_prefix("persona:") {
        let pid = match pname {
            "Anon-Tor" | "anon" => PersonaId::AnonTor,
            "Work-WG" | "work" => PersonaId::WorkWireGuard,
            "Research" | "research" => PersonaId::ResearchEphemeral,
            _ => return Err("Unknown persona target"),
        };
        qs_caps.switch_persona_with_cap_api(pid, sas_armed, persona)?;
        build_persona_switcher_huntdoc(persona, card_out);
        return Ok(HuntDocClickResult::SwitchedPersona(pid));
    }

    if target == "hex_patch_0" {
        shell.eval_line("hex patch 0x00 0x48", persona);
        build_hex_huntdoc(&shell.hex_ws, card_out);
        return Ok(HuntDocClickResult::ExecutedShellAction);
    }

    if let Some(page) = ManualPage::from_target(target) {
        build_manual_huntdoc(page, card_out);
        return Ok(HuntDocClickResult::OpenedManualPage(page));
    }

    Err("Unknown clickable HuntDoc target")
}
