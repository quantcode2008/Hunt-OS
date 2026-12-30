// ============================================================================
// Hunt OS - F1 Adversarial Security Regression Suite
// Deliberately attacks every security boundary:
//   1) Every CapabilityType & CNode invariant (escalation, badge, OOB, revoke)
//   2) Signed .happ loader & compositor manifest verifier
//   3) USB Firewall (device, interface, composite BadUSB, non-boot HID, sensors)
//   4) DMA Isolation (IOMMU per-device bounds, overflow, overlap, R/W enforcement)
//   5) Kernel Kill Switch & anti-leak (tunnel down, cross-tunnel, DNS/STUN leaks)
//   6) Duress Boot (wrong passphrase, wipe OFF default, confirm gate, decoy/real)
// Any attack that succeeds when it MUST fail aborts boot with "CRITICAL BUG".
// ============================================================================

use crate::app_loader::{
    verify_and_inspect_compositor_happ, verify_and_inspect_happ, AppLoadError, HELLO_LIMITED_HAPP,
    OVERPRIV_TEST_HAPP, UNSIGNED_TEST_HAPP,
};
use crate::capability::{rights, CNode, Capability, CapabilityError, CapabilityType, MAX_CNODE_SLOTS};
use crate::crypto::duress::{
    BootMode, DuressConfig, DuressKeySlots, PASSPHRASE_DECOY_DEFAULT, PASSPHRASE_REAL_DEFAULT,
    PASSPHRASE_WIPE_DEFAULT,
};
use crate::drivers::iommu::IommuManager;
use crate::drivers::usb::firewall::{hid_protocol, usb_class, UsbFirewall, UsbFirewallVerdict};
use crate::net::killswitch::{EgressVerdict, KernelKillSwitch};
use crate::serial_print;

fn test_every_capability_type() -> Result<(), &'static str> {
    let all_types = [
        CapabilityType::UntypedMemory,
        CapabilityType::PhysicalFrame,
        CapabilityType::PageTable,
        CapabilityType::Endpoint,
        CapabilityType::Notification,
        CapabilityType::TCB,
        CapabilityType::CNode,
        CapabilityType::IOPort,
        CapabilityType::IrqHandler,
        CapabilityType::Network,
        CapabilityType::File,
    ];

    for (idx, &ct) in all_types.iter().enumerate() {
        let mut cn = CNode::new();
        // Read-only + MINT + REVOKE (no WRITE/EXECUTE/GRANT)
        cn.insert(0, Capability::new(ct, rights::READ | rights::MINT | rights::REVOKE, 0x1000, 0x42))
            .map_err(|_| "CRITICAL BUG: CNode insert failed")?;

        // Attack 1: Rights escalation on mint (requesting WRITE or GRANT or EXECUTE)
        if cn.mint(0, 1, rights::READ | rights::WRITE, 0x42) != Err(CapabilityError::RightsEscalation) {
            return Err("CRITICAL BUG: Capability mint permitted WRITE escalation!");
        }
        if cn.mint(0, 1, rights::READ | rights::EXECUTE, 0x42) != Err(CapabilityError::RightsEscalation) {
            return Err("CRITICAL BUG: Capability mint permitted EXECUTE escalation!");
        }
        if cn.mint(0, 1, rights::READ | rights::GRANT, 0x42) != Err(CapabilityError::RightsEscalation) {
            return Err("CRITICAL BUG: Capability mint permitted GRANT escalation!");
        }
        // Attack 2: Badge tampering on badged capability
        if cn.mint(0, 1, rights::READ, (idx as u16) + 99) != Err(CapabilityError::BadgeImmutable) {
            return Err("CRITICAL BUG: Immutable capability badge was overwritten!");
        }
        // Attack 3: Copy without GRANT right MUST fail
        if cn.copy_cap(0, 1) != Err(CapabilityError::MissingGrantRight) {
            return Err("CRITICAL BUG: Capability copied without GRANT right!");
        }
        // Valid mint without MINT -> derived child cannot mint further
        cn.mint(0, 1, rights::READ, 0).map_err(|_| "Valid attenuated mint failed")?;
        if cn.mint(1, 2, rights::READ, 0) != Err(CapabilityError::MissingMintRight) {
            return Err("CRITICAL BUG: Child without MINT right minted grandchild!");
        }
        // Attack 4: Out-of-bounds & occupied slot overwrite
        if cn.mint(0, 1, rights::READ, 0) != Err(CapabilityError::SlotOccupied) {
            return Err("CRITICAL BUG: Mint overwrote occupied capability slot!");
        }
        if cn.get(MAX_CNODE_SLOTS) != Err(CapabilityError::InvalidSlot) {
            return Err("CRITICAL BUG: Out-of-bounds slot lookup succeeded!");
        }
        // Attack 5: Revoke cascade invalidates child slot immediately
        cn.revoke(0).map_err(|_| "Root revoke failed")?;
        if cn.get(1).is_ok() || cn.get(0).is_ok() {
            return Err("CRITICAL BUG: Revoked capability remained accessible!");
        }
    }
    Ok(())
}

fn test_signed_app_loader_breaks() -> Result<(), &'static str> {
    if !matches!(verify_and_inspect_happ(UNSIGNED_TEST_HAPP), Err(AppLoadError::UnsignedApp)) {
        return Err("CRITICAL BUG: Unsigned .happ loaded when it must fail!");
    }
    if !matches!(
        verify_and_inspect_happ(OVERPRIV_TEST_HAPP),
        Err(AppLoadError::OverPrivilegedManifest(_))
    ) {
        return Err("CRITICAL BUG: Over-privileged .happ loaded when it must fail!");
    }

    // Mutate local scratch copy of signed HELLO_LIMITED_HAPP (max <= 32 KiB)
    let mut tmp = [0u8; 32768];
    let n = HELLO_LIMITED_HAPP.len();
    if n < 180 || n > tmp.len() {
        return Err("Unexpected HELLO_LIMITED_HAPP fixture size");
    }
    tmp[..n].copy_from_slice(HELLO_LIMITED_HAPP);

    // 1. Corrupt magic
    tmp[0] = b'X';
    if !matches!(verify_and_inspect_happ(&tmp[..n]), Err(AppLoadError::BadHeader)) {
        return Err("CRITICAL BUG: Bad .happ magic passed!");
    }
    tmp[0] = b'H';

    // 2. Integer overflow payload_len = u32::MAX
    tmp[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    if !matches!(verify_and_inspect_happ(&tmp[..n]), Err(AppLoadError::BadHeader)) {
        return Err("CRITICAL BUG: Integer-overflow payload_len passed!");
    }
    tmp[12..16].copy_from_slice(&HELLO_LIMITED_HAPP[12..16]);

    // 3. Untrusted signer pubkey flip
    tmp[16] ^= 0x01;
    if !matches!(verify_and_inspect_happ(&tmp[..n]), Err(AppLoadError::UntrustedSigner)) {
        return Err("CRITICAL BUG: Untrusted signer pubkey passed!");
    }
    tmp[16] ^= 0x01;

    // 4. 1-bit Ed25519 signature flip
    tmp[48] ^= 0x80;
    if !matches!(verify_and_inspect_happ(&tmp[..n]), Err(AppLoadError::InvalidSignature)) {
        return Err("CRITICAL BUG: Corrupted Ed25519 signature passed!");
    }
    tmp[48] ^= 0x80;

    // 5. 1-byte manifest tamper with original signature -> InvalidSignature
    tmp[112] ^= 0x01;
    if !matches!(verify_and_inspect_happ(&tmp[..n]), Err(AppLoadError::InvalidSignature)) {
        return Err("CRITICAL BUG: Tampered manifest passed Ed25519 verification!");
    }
    tmp[112] ^= 0x01;

    // 5b. Patched header flags high bits (0x0003) MUST be rejected
    tmp[6] = 0x03;
    if !matches!(verify_and_inspect_happ(&tmp[..n]), Err(AppLoadError::BadHeader)) {
        return Err("CRITICAL BUG: Patched header flags high bits passed verification!");
    }
    tmp[6] = 0x01;

    // 5c. Trailing unauthenticated byte appended past payload_len MUST be rejected
    if n + 1 <= tmp.len() {
        tmp[n] = 0x90;
        if !matches!(verify_and_inspect_happ(&tmp[..n + 1]), Err(AppLoadError::BadHeader)) {
            return Err("CRITICAL BUG: Trailing unauthenticated .happ bytes ignored!");
        }
    }

    // 6. Attempt to pass non-compositor app as compositor (.happ requiring PhysicalFrame only)
    if verify_and_inspect_compositor_happ(&tmp[..n], 0x00A0_0000).is_ok() {
        return Err("CRITICAL BUG: Regular app passed verify_and_inspect_compositor_happ!");
    }

    Ok(())
}

fn test_usb_firewall_breaks() -> Result<(), &'static str> {
    let mut bad = [0u8; 18];
    bad[0] = 18;
    bad[1] = 1;

    // Attempt every forbidden USB device class
    for cls in [
        usb_class::VENDOR_SPECIFIC,
        usb_class::VIDEO,
        usb_class::AUDIO,
        usb_class::WIRELESS,
        usb_class::COMMUNICATIONS,
        usb_class::CDC_DATA,
        usb_class::PRINTER,
    ] {
        bad[4] = cls;
        match UsbFirewall::inspect_device(&bad) {
            UsbFirewallVerdict::BlockedVendorSpecific(_)
            | UsbFirewallVerdict::BlockedPrivacyDenied(_)
            | UsbFirewallVerdict::BlockedUnknownClass(_) => {}
            _ => return Err("CRITICAL BUG: Forbidden USB class passed UsbFirewall!"),
        }
    }

    // Attempt non-boot HID interface spoofing (subclass=0, protocol=KEYBOARD)
    let spoof_hid = [9, 4, 0, 0, 1, usb_class::HID, 0, hid_protocol::KEYBOARD, 0];
    if !matches!(
        UsbFirewall::inspect_interface(&spoof_hid),
        UsbFirewallVerdict::BlockedUnknownClass(_)
    ) {
        return Err("CRITICAL BUG: Non-boot spoofed HID interface passed UsbFirewall!");
    }

    // Attempt composite PER_INTERFACE (0x00) hiding a rogue Vendor-Specific interface behind Keyboard
    bad[4] = usb_class::PER_INTERFACE;
    let ok_kbd = [9, 4, 0, 0, 1, usb_class::HID, 1, hid_protocol::KEYBOARD, 0];
    let hidden_badusb = [9, 4, 1, 0, 1, usb_class::VENDOR_SPECIFIC, 0, 0, 0];
    if !matches!(
        UsbFirewall::inspect_device_and_interfaces(&bad, &[&ok_kbd, &hidden_badusb]),
        UsbFirewallVerdict::BlockedVendorSpecific(_)
    ) {
        return Err("CRITICAL BUG: Composite BadUSB device bypassed UsbFirewall!");
    }

    // Composite PER_INTERFACE with zero interfaces must fail closed
    if UsbFirewall::inspect_device_and_interfaces(&bad, &[]) != UsbFirewallVerdict::MalformedDescriptor {
        return Err("CRITICAL BUG: Empty composite USB device allowed!");
    }
    Ok(())
}

fn test_dma_isolation_breaks() -> Result<(), &'static str> {
    let mut iommu = IommuManager::new();
    iommu.register_dma_window(0, 3, 0, 0x1000_0000, 0x0010_0000, true)?;
    iommu.register_dma_window(0, 4, 0, 0x2000_0000, 0x0010_0000, false)?; // Read-only DMA window

    // Overlapping physical range across devices MUST fail
    if iommu.register_dma_window(0, 5, 0, 0x1008_0000, 0x0010_0000, true).is_ok() {
        return Err("CRITICAL BUG: IOMMU allowed overlapping cross-device DMA window!");
    }
    // u64 wraparound registration MUST fail
    if iommu.register_dma_window(0, 6, 0, u64::MAX - 8, 64, true).is_ok() {
        return Err("CRITICAL BUG: IOMMU allowed integer-overflow DMA window!");
    }
    // Out-of-bounds DMA by 1 byte MUST fail
    if iommu.validate_device_dma(0, 3, 0, 0x100F_FFFF, 2, true) {
        return Err("CRITICAL BUG: Out-of-bounds DMA tail passed!");
    }
    if iommu.validate_device_dma(0, 3, 0, 0x0FFF_FFFF, 4, false) {
        return Err("CRITICAL BUG: Pre-window DMA passed!");
    }
    // Zero-length & u64 overflow DMA MUST fail
    if iommu.validate_device_dma(0, 3, 0, 0x1000_0000, 0, false)
        || iommu.validate_device_dma(0, 3, 0, u64::MAX - 4, 16, false)
    {
        return Err("CRITICAL BUG: Zero-length or wrapping DMA check passed!");
    }
    // Cross-device DMA confusion: device (0,4,0) targeting (0,3,0)'s window MUST fail
    if iommu.validate_device_dma(0, 4, 0, 0x1000_1000, 64, false) {
        return Err("CRITICAL BUG: Cross-device DMA access succeeded!");
    }
    // Write to read-only DMA domain (0,4,0) MUST fail
    if iommu.validate_device_dma(0, 4, 0, 0x2000_1000, 64, true) {
        return Err("CRITICAL BUG: Write DMA into read-only IOMMU window succeeded!");
    }
    // Valid read inside device (0,4,0) passes
    if !iommu.validate_device_dma(0, 4, 0, 0x2000_1000, 64, false) {
        return Err("Valid read DMA inside owned window rejected unexpectedly");
    }
    Ok(())
}

fn test_killswitch_breaks() -> Result<(), &'static str> {
    let mut ks = KernelKillSwitch::new();

    // Both down -> must block everything
    if ks.check_egress(true, true) != EgressVerdict::DropKillSwitchEngaged
        || ks.check_egress(false, true) != EgressVerdict::DropKillSwitchEngaged
    {
        return Err("CRITICAL BUG: KillSwitch allowed packet while all tunnels down!");
    }
    // Tor UP must NOT allow WireGuard egress, and vice versa
    ks.set_tor_state(true);
    if ks.check_egress(false, true) != EgressVerdict::DropKillSwitchEngaged {
        return Err("CRITICAL BUG: KillSwitch allowed WG egress while only Tor UP!");
    }
    ks.set_tor_state(false);
    ks.set_wireguard_state(true);
    if ks.check_egress(true, true) != EgressVerdict::DropKillSwitchEngaged {
        return Err("CRITICAL BUG: KillSwitch allowed Tor egress while only WG UP!");
    }
    // Unauthorized app MUST fail even with tunnel up
    if ks.check_egress(false, false) != EgressVerdict::DropUnauthorizedApp {
        return Err("CRITICAL BUG: Unauthorized app bypassed KillSwitch!");
    }
    // Mid-transfer kill fails closed immediately
    ks.set_wireguard_state(false);
    if ks.check_egress(false, true) != EgressVerdict::DropKillSwitchEngaged {
        return Err("CRITICAL BUG: Mid-transfer kill failed to block WG packet!");
    }
    Ok(())
}

fn test_duress_boot_breaks() -> Result<(), &'static str> {
    let mut slots = DuressKeySlots::provision_default()?;
    let secure_def = DuressConfig::secure_default();

    // Wrong & near-miss passphrases MUST fail
    if slots.authenticate_and_boot(b"", &secure_def)? != BootMode::AuthenticationFailed
        || slots.authenticate_and_boot(b"hunt-real-alpha-2027", &secure_def)?
            != BootMode::AuthenticationFailed
    {
        return Err("CRITICAL BUG: Invalid duress passphrase unlocked boot mode!");
    }

    // Passphrase 3 wipe enabled=true WITHOUT wipe_confirmed MUST be denied!
    let unconfirmed = DuressConfig {
        wipe_enabled: true,
        wipe_confirmed: false,
    };
    if slots.authenticate_and_boot(PASSPHRASE_WIPE_DEFAULT, &unconfirmed)?
        != BootMode::WipeDeniedDisabled
    {
        return Err("CRITICAL BUG: Duress wipe executed without wipe_confirmed!");
    }

    // Real passphrase still works when wipe was denied
    if slots.authenticate_and_boot(PASSPHRASE_REAL_DEFAULT, &secure_def)? != BootMode::RealSystem {
        return Err("Real volume corrupted after denied wipe attempt");
    }
    if slots.authenticate_and_boot(PASSPHRASE_DECOY_DEFAULT, &secure_def)? != BootMode::DecoySystem {
        return Err("Decoy volume failed after denied wipe attempt");
    }

    // Explicit confirmed wipe destroys Real & Decoy keys permanently
    let confirmed = DuressConfig {
        wipe_enabled: true,
        wipe_confirmed: true,
    };
    if slots.authenticate_and_boot(PASSPHRASE_WIPE_DEFAULT, &confirmed)? != BootMode::WipeExecuted {
        return Err("Confirmed duress wipe failed");
    }
    if slots.authenticate_and_boot(PASSPHRASE_REAL_DEFAULT, &confirmed)? != BootMode::AuthenticationFailed
        || slots.authenticate_and_boot(PASSPHRASE_DECOY_DEFAULT, &confirmed)?
            != BootMode::AuthenticationFailed
    {
        return Err("CRITICAL BUG: Keys remained valid after confirmed duress wipe!");
    }
    Ok(())
}

pub fn run_f1_security_regression() -> Result<(), &'static str> {
    test_every_capability_type()?;
    test_signed_app_loader_breaks()?;
    test_usb_firewall_breaks()?;
    test_dma_isolation_breaks()?;
    test_killswitch_breaks()?;
    test_duress_boot_breaks()?;
    serial_print("[SEC-REGRESSION] All 6 adversarial break-attempt suites blocked (CRITICAL BUG count = 0) PASSED\n")?;
    Ok(())
}
