// ============================================================================
// Hunt OS - Capability-Based Security Engine
// References:
// - docs/CAPABILITIES.md
// - docs/THREAT_MODEL.md
// - docs/SYSCALLS.md
// ============================================================================

use crate::serial_print;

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
    UntypedMemory = 0x01,
    PhysicalFrame = 0x02,
    PageTable = 0x03,
    Endpoint = 0x04,
    Notification = 0x05,
    TCB = 0x06,
    CNode = 0x07,
    IOPort = 0x08,
    IrqHandler = 0x09,
    Network = 0x0A,
    File = 0x0B,
    SharedSurface = 0x0C,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CapabilityError {
    InvalidSlot,
    SlotOccupied,
    SlotEmpty,
    RightsEscalation,
    MissingMintRight,
    MissingRevokeRight,
    MissingGrantRight,
    CapabilityRevoked,
    TypeMismatch,
    OverlapViolation,
    IntegerOverflow,
    BadgeImmutable,
    MaxDerivationDepthExceeded,
}

/// 128-bit aligned Capability Descriptor (Intel SDM cache-aligned)
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    pub cap_type: CapabilityType,
    pub rights: u8,
    pub badge: u16,
    pub generation: u32,
    pub object_ptr: u64, // Physical address, frame index, or kernel object pointer
    pub parent_slot: Option<u16>, // Index of parent in CNode for CDT tracking
    pub is_revoked: bool,
    pub _pad: [u8; 5],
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
            _pad: [0; 5],
        }
    }

    pub fn new(cap_type: CapabilityType, rights: u8, object_ptr: u64, badge: u16) -> Self {
        Self {
            cap_type,
            rights,
            badge,
            generation: 1,
            object_ptr,
            parent_slot: None,
            is_revoked: false,
            _pad: [0; 5],
        }
    }

    /// Zeroize all fields upon deletion / revocation using volatile writes to prevent dead-store elimination (CWE-14)
    pub fn zeroize(&mut self) {
        // SAFETY: Volatile writes to all fields to prevent compiler dead-store elimination.
        // Logged as UNSAFE-0008 in docs/UNSAFE.md.
        unsafe {
            core::ptr::write_volatile(&mut self.cap_type, CapabilityType::Null);
            core::ptr::write_volatile(&mut self.rights, 0);
            core::ptr::write_volatile(&mut self.badge, 0);
            core::ptr::write_volatile(&mut self.generation, 0);
            core::ptr::write_volatile(&mut self.object_ptr, 0);
            core::ptr::write_volatile(&mut self.parent_slot, None);
            core::ptr::write_volatile(&mut self.is_revoked, true);
            core::ptr::write_bytes(self._pad.as_mut_ptr(), 0, 5);
        }
    }
}

pub const MAX_CNODE_SLOTS: usize = 256;
pub const MAX_DERIVATION_DEPTH: usize = 32;

/// Capability Space Node (CNode) holding unforgeable capability tokens
pub struct CNode {
    pub slots: [Capability; MAX_CNODE_SLOTS],
    pub generation: u32,
}

impl CNode {
    pub const fn new() -> Self {
        Self {
            slots: [Capability::empty(); MAX_CNODE_SLOTS],
            generation: 1,
        }
    }

    /// Retrieve capability at given slot index, validating bounds and revocation status
    pub fn get(&self, slot: usize) -> Result<&Capability, CapabilityError> {
        if slot >= MAX_CNODE_SLOTS {
            return Err(CapabilityError::InvalidSlot);
        }
        let cap = &self.slots[slot];
        if cap.cap_type == CapabilityType::Null {
            return Err(CapabilityError::SlotEmpty);
        }
        if cap.is_revoked {
            return Err(CapabilityError::CapabilityRevoked);
        }
        Ok(cap)
    }

    /// Retrieve mutable capability at given slot index
    pub fn get_mut(&mut self, slot: usize) -> Result<&mut Capability, CapabilityError> {
        if slot >= MAX_CNODE_SLOTS {
            return Err(CapabilityError::InvalidSlot);
        }
        let cap = &mut self.slots[slot];
        if cap.cap_type == CapabilityType::Null {
            return Err(CapabilityError::SlotEmpty);
        }
        if cap.is_revoked {
            return Err(CapabilityError::CapabilityRevoked);
        }
        Ok(cap)
    }

    /// Insert a new capability into an empty slot
    pub fn insert(&mut self, slot: usize, cap: Capability) -> Result<(), CapabilityError> {
        if slot >= MAX_CNODE_SLOTS {
            return Err(CapabilityError::InvalidSlot);
        }
        if self.slots[slot].cap_type != CapabilityType::Null && !self.slots[slot].is_revoked {
            return Err(CapabilityError::SlotOccupied);
        }
        self.slots[slot] = cap;
        Ok(())
    }

    /// Mint a capability: derive a new capability with equal or LESS rights
    /// INVARIANT 1: (new_rights & !parent.rights) == 0 (Never escalate rights)
    /// INVARIANT 2: Badges are immutable once assigned to prevent spoofing
    pub fn mint(
        &mut self,
        src_slot: usize,
        dest_slot: usize,
        new_rights: u8,
        badge: u16,
    ) -> Result<(), CapabilityError> {
        if src_slot >= MAX_CNODE_SLOTS || dest_slot >= MAX_CNODE_SLOTS {
            return Err(CapabilityError::InvalidSlot);
        }

        let (src_type, src_ptr, src_generation, src_badge) = {
            let src = &self.slots[src_slot];
            if src.cap_type == CapabilityType::Null {
                return Err(CapabilityError::SlotEmpty);
            }
            if src.is_revoked {
                return Err(CapabilityError::CapabilityRevoked);
            }
            if (src.rights & rights::MINT) == 0 {
                return Err(CapabilityError::MissingMintRight);
            }
            // Strict Invariant: Cannot add any right not possessed by source
            if (new_rights & !src.rights) != 0 {
                return Err(CapabilityError::RightsEscalation);
            }
            (src.cap_type, src.object_ptr, src.generation, src.badge)
        };

        // Invariant: Once badged, a capability badge is immutable
        let final_badge = if src_badge != 0 {
            if badge != 0 && badge != src_badge {
                return Err(CapabilityError::BadgeImmutable);
            }
            src_badge
        } else {
            badge
        };

        if self.slots[dest_slot].cap_type != CapabilityType::Null && !self.slots[dest_slot].is_revoked {
            return Err(CapabilityError::SlotOccupied);
        }

        let next_gen = src_generation
            .checked_add(1)
            .ok_or(CapabilityError::IntegerOverflow)?;

        let derived = Capability {
            cap_type: src_type,
            rights: new_rights,
            badge: final_badge,
            generation: next_gen,
            object_ptr: src_ptr,
            parent_slot: Some(src_slot as u16),
            is_revoked: false,
            _pad: [0; 5],
        };

        self.slots[dest_slot] = derived;
        Ok(())
    }

    /// Duplicate a capability into an empty slot. Requires GRANT right to prevent unauthorized delegation.
    pub fn copy_cap(&mut self, src_slot: usize, dest_slot: usize) -> Result<(), CapabilityError> {
        if src_slot >= MAX_CNODE_SLOTS || dest_slot >= MAX_CNODE_SLOTS {
            return Err(CapabilityError::InvalidSlot);
        }
        let src = *self.get(src_slot)?;
        if (src.rights & rights::GRANT) == 0 {
            return Err(CapabilityError::MissingGrantRight);
        }
        // In CDT, copied capability must be tracked as a child of src_slot so revocation cascades
        let mut copy = src;
        copy.parent_slot = Some(src_slot as u16);
        self.insert(dest_slot, copy)
    }

    /// Move a capability: relocates to dest_slot and zeroizes src_slot. Updates CDT parent pointers.
    pub fn move_cap(&mut self, src_slot: usize, dest_slot: usize) -> Result<(), CapabilityError> {
        if src_slot >= MAX_CNODE_SLOTS || dest_slot >= MAX_CNODE_SLOTS {
            return Err(CapabilityError::InvalidSlot);
        }
        let src = *self.get(src_slot)?;
        self.insert(dest_slot, src)?;
        self.slots[src_slot].zeroize();

        // Update all children that referenced src_slot to point to dest_slot
        for slot in self.slots.iter_mut() {
            if slot.parent_slot == Some(src_slot as u16) {
                slot.parent_slot = Some(dest_slot as u16);
            }
        }
        Ok(())
    }

    /// Revoke capability: transitively invalidates all capabilities derived from this slot
    /// INVARIANT: Transitive revocation (revoking parent revokes all children & grandchildren)
    pub fn revoke(&mut self, slot: usize) -> Result<usize, CapabilityError> {
        if slot >= MAX_CNODE_SLOTS {
            return Err(CapabilityError::InvalidSlot);
        }
        let has_revoke_right = {
            let cap = &self.slots[slot];
            if cap.cap_type == CapabilityType::Null {
                return Err(CapabilityError::SlotEmpty);
            }
            if cap.is_revoked {
                return Err(CapabilityError::CapabilityRevoked);
            }
            (cap.rights & rights::REVOKE) != 0
        };

        if !has_revoke_right {
            return Err(CapabilityError::MissingRevokeRight);
        }

        // Recursively invalidate all descendants in CDT with bounded recursion depth
        let mut revoked_count = 0;
        self.revoke_descendants(slot as u16, &mut revoked_count, 1)?;
        // Also zeroize the revoked parent capability itself
        self.slots[slot].zeroize();
        revoked_count += 1;
        Ok(revoked_count)
    }

    fn revoke_descendants(
        &mut self,
        parent_idx: u16,
        count: &mut usize,
        depth: usize,
    ) -> Result<(), CapabilityError> {
        if depth > MAX_DERIVATION_DEPTH {
            return Err(CapabilityError::MaxDerivationDepthExceeded);
        }
        for i in 0..MAX_CNODE_SLOTS {
            if let Some(p) = self.slots[i].parent_slot {
                if p == parent_idx && !self.slots[i].is_revoked {
                    self.slots[i].zeroize();
                    *count += 1;
                    // Bounded transitive recursion
                    self.revoke_descendants(i as u16, count, depth + 1)?;
                }
            }
        }
        Ok(())
    }

    /// Delete a capability from a slot, volatile-zeroizing its memory
    pub fn delete(&mut self, slot: usize) -> Result<(), CapabilityError> {
        if slot >= MAX_CNODE_SLOTS {
            return Err(CapabilityError::InvalidSlot);
        }
        if self.slots[slot].cap_type == CapabilityType::Null {
            return Err(CapabilityError::SlotEmpty);
        }
        self.slots[slot].zeroize();
        Ok(())
    }
}

/// Adversarial Test Suite: Deliberately attempts to violate isolation across 6 attack vectors.
pub fn run_capability_adversary_tests() -> Result<(), &'static str> {
    serial_print("\n[SECURITY] ==================================================\n")?;
    serial_print("[SECURITY]      HUNT OS CAPABILITY ADVERSARIAL TEST SUITE    \n")?;
    serial_print("[SECURITY] ==================================================\n")?;

    let mut cnode = CNode::new();

    // ------------------------------------------------------------------------
    // ATTACK 1: Unauthorized Rights Escalation
    // ------------------------------------------------------------------------
    serial_print("[ADVERSARY] Executing Attack 1: Rights Escalation via Minting...\n")?;

    // Seed slot 1 with a restricted READ-only capability possessing MINT
    let base_cap = Capability::new(
        CapabilityType::UntypedMemory,
        rights::READ | rights::MINT,
        0x1000_0000,
        0,
    );
    cnode.insert(1, base_cap).map_err(|_| "Failed to seed base cap")?;

    // Adversary attempts to mint a capability with WRITE | GRANT from READ-only cap
    match cnode.mint(1, 2, rights::READ | rights::WRITE | rights::GRANT, 0) {
        Err(CapabilityError::RightsEscalation) => {
            serial_print("[DEFENSE] Attack 1.1 THWARTED: Minting WRITE|GRANT from READ rejected (RightsEscalation)\n")?;
        }
        _ => return Err("VULNERABILITY: Escalated rights were improperly granted!"),
    }

    // Adversary attempts to mint all rights (0xFF)
    match cnode.mint(1, 2, rights::ALL, 0) {
        Err(CapabilityError::RightsEscalation) => {
            serial_print("[DEFENSE] Attack 1.2 THWARTED: Minting ALL rights rejected (RightsEscalation)\n")?;
        }
        _ => return Err("VULNERABILITY: Escalated ALL rights were improperly granted!"),
    }

    // Seed slot 3 with capability lacking MINT right
    let no_mint_cap = Capability::new(CapabilityType::UntypedMemory, rights::READ, 0x1000_0000, 0);
    cnode.insert(3, no_mint_cap).map_err(|_| "Failed to seed cap without MINT")?;
    match cnode.mint(3, 4, rights::READ, 0) {
        Err(CapabilityError::MissingMintRight) => {
            serial_print("[DEFENSE] Attack 1.3 THWARTED: Minting without MINT right rejected (MissingMintRight)\n")?;
        }
        _ => return Err("VULNERABILITY: Minting succeeded without MINT authority!"),
    }

    // ------------------------------------------------------------------------
    // ATTACK 2: Transitive Revocation Bypass (Ghost Capabilities)
    // ------------------------------------------------------------------------
    serial_print("[ADVERSARY] Executing Attack 2: Transitive Revocation Bypass...\n")?;

    // Build 4-level delegation tree:
    // Slot 10 (Root: READ | WRITE | MINT | REVOKE | GRANT)
    // -> Slot 11 (Child: READ | WRITE | MINT)
    //    -> Slot 12 (Grandchild: READ | WRITE | MINT)
    //       -> Slot 13 (Great-Grandchild: READ)
    let root_cap = Capability::new(
        CapabilityType::Endpoint,
        rights::READ | rights::WRITE | rights::MINT | rights::REVOKE | rights::GRANT,
        0x2000_0000,
        0,
    );
    cnode.insert(10, root_cap).map_err(|_| "Failed to seed root cap")?;
    cnode.mint(10, 11, rights::READ | rights::WRITE | rights::MINT, 0).map_err(|_| "Failed mint child")?;
    cnode.mint(11, 12, rights::READ | rights::WRITE | rights::MINT, 0).map_err(|_| "Failed mint grandchild")?;
    cnode.mint(12, 13, rights::READ, 0).map_err(|_| "Failed mint great-grandchild")?;

    // Verify all 4 are active
    if cnode.get(10).is_err() || cnode.get(11).is_err() || cnode.get(12).is_err() || cnode.get(13).is_err() {
        return Err("Setup failed: derivation tree incomplete");
    }

    // Revoke root at Slot 10
    let revoked = cnode.revoke(10).map_err(|_| "Revocation failed")?;
    if revoked != 4 {
        return Err("Revocation did not cascade through all descendants + root");
    }

    // Adversary attempts to use child, grandchild, and great-grandchild
    for slot in 11..=13 {
        match cnode.get(slot) {
            Err(CapabilityError::CapabilityRevoked) | Err(CapabilityError::SlotEmpty) => {},
            _ => return Err("VULNERABILITY: Descendant capability survived transitive revocation!"),
        }
    }
    serial_print("[DEFENSE] Attack 2 THWARTED: All transitive descendants invalidated upon ancestor revocation\n")?;

    // ------------------------------------------------------------------------
    // ATTACK 3: Confused Deputy & Unauthorized Capability Delegation
    // ------------------------------------------------------------------------
    serial_print("[ADVERSARY] Executing Attack 3: Unauthorized Capability Delegation & Badge Tampering...\n")?;

    // Slot 20: Capability WITHOUT GRANT right
    let no_grant_cap = Capability::new(CapabilityType::Endpoint, rights::READ | rights::WRITE, 0x3000_0000, 0x55AA);
    cnode.insert(20, no_grant_cap).map_err(|_| "Failed to seed cap without GRANT")?;

    // Adversary attempts to copy capability without GRANT right
    match cnode.copy_cap(20, 21) {
        Err(CapabilityError::MissingGrantRight) => {
            serial_print("[DEFENSE] Attack 3.1 THWARTED: Capability copy denied without GRANT right\n")?;
        }
        _ => return Err("VULNERABILITY: Capability duplicated without GRANT authority!"),
    }

    // Adversary attempts badge tampering: minting a different badge onto an already-badged capability
    let badged_root = Capability::new(CapabilityType::Endpoint, rights::MINT | rights::READ, 0x3000_0000, 0x1234);
    cnode.insert(22, badged_root).map_err(|_| "Failed to seed badged root")?;
    match cnode.mint(22, 23, rights::READ, 0x9999) {
        Err(CapabilityError::BadgeImmutable) => {
            serial_print("[DEFENSE] Attack 3.2 THWARTED: Badge overwrite denied (Badges are immutable once set)\n")?;
        }
        _ => return Err("VULNERABILITY: Attacker spoofed badge on derived capability!"),
    }

    // ------------------------------------------------------------------------
    // ATTACK 4: Out-of-Bounds Slot Index & Integer Boundary Exploitation
    // ------------------------------------------------------------------------
    serial_print("[ADVERSARY] Executing Attack 4: Out-of-Bounds Slot & Integer Boundary Attacks...\n")?;
    let oob_slots = [usize::MAX, 256, 1000, usize::MAX - 1];
    for &oob in &oob_slots {
        if cnode.get(oob) != Err(CapabilityError::InvalidSlot) {
            return Err("VULNERABILITY: OOB slot read did not return InvalidSlot!");
        }
        if cnode.insert(oob, base_cap) != Err(CapabilityError::InvalidSlot) {
            return Err("VULNERABILITY: OOB slot insert did not return InvalidSlot!");
        }
        if cnode.mint(1, oob, rights::READ, 0) != Err(CapabilityError::InvalidSlot) {
            return Err("VULNERABILITY: OOB mint destination did not return InvalidSlot!");
        }
        if cnode.revoke(oob) != Err(CapabilityError::InvalidSlot) {
            return Err("VULNERABILITY: OOB revoke did not return InvalidSlot!");
        }
    }
    serial_print("[DEFENSE] Attack 4 THWARTED: All pathological slot boundaries rejected safely without panic\n")?;

    // ------------------------------------------------------------------------
    // ATTACK 5: Ambient Authority Escape & Forgery
    // ------------------------------------------------------------------------
    serial_print("[ADVERSARY] Executing Attack 5: Ambient Authority & Empty Slot Invocations...\n")?;
    match cnode.get(150) {
        Err(CapabilityError::SlotEmpty) => {
            serial_print("[DEFENSE] Attack 5 THWARTED: Access to unallocated slot rejected (SlotEmpty)\n")?;
        }
        _ => return Err("VULNERABILITY: Empty slot access allowed!"),
    }

    // ------------------------------------------------------------------------
    // ATTACK 6: Use-After-Free & Residual State Extraction (Zeroization)
    // ------------------------------------------------------------------------
    serial_print("[ADVERSARY] Executing Attack 6: Residual State Recovery (Zeroization Check)...\n")?;
    let sensitive_cap = Capability::new(
        CapabilityType::TCB,
        rights::ALL,
        0xDEAD_BEEF_CAFE_BABE,
        0xBEEF,
    );
    cnode.insert(50, sensitive_cap).map_err(|_| "Failed to seed sensitive cap")?;
    cnode.delete(50).map_err(|_| "Failed to delete cap")?;

    // Direct memory inspection of deleted slot to verify zeroization
    let slot_ref = &cnode.slots[50];
    if slot_ref.object_ptr != 0
        || slot_ref.badge != 0
        || slot_ref.rights != 0
        || slot_ref.cap_type != CapabilityType::Null
    {
        return Err("VULNERABILITY: Capability memory was not fully zeroized upon deletion!");
    }
    serial_print("[DEFENSE] Attack 6 THWARTED: Deleted capability memory completely volatile-zeroized\n")?;

    serial_print("[SECURITY] ==================================================\n")?;
    serial_print("[SECURITY]      ALL 6 ADVERSARIAL ISOLATION ATTACKS DEFEATED \n")?;
    serial_print("[SECURITY] ==================================================\n")?;
    Ok(())
}
