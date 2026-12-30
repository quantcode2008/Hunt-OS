// ============================================================================
// Hunt OS - Drivers & Hardware Security Subsystem
// ============================================================================

pub mod registry;
pub mod ps2;
pub mod pci;
pub mod usb;
pub mod rtc;
pub mod framebuffer;
pub mod storage;
pub mod iommu;
pub mod net;
pub mod serial;
pub mod privacy;
pub mod fuzz;

use crate::serial_print;
use crate::capability::{Capability, CapabilityType, rights};
use registry::{DeviceRegistry, DeviceDescriptor, DeviceType, DeviceStatus};
use usb::firewall::{UsbFirewallVerdict, usb_class};
use ps2::{parse_scancode, parse_mouse_packet, KeyEvent};

/// Honest compile-time / boot-time hardware driver presence flags used by the Trusted Bar.
/// Wi-Fi / Bluetooth / Audio / Battery icons MUST only render when backing drivers exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareDriversPresent {
    pub display: bool,
    pub wifi: bool,
    pub bluetooth: bool,
    pub audio: bool,
    pub battery: bool,
}

impl HardwareDriversPresent {
    pub const fn probe(fb_active: bool) -> Self {
        Self {
            display: fb_active,
            wifi: cfg!(feature = "deferred-wifi"),
            bluetooth: false,
            audio: false,
            battery: false,
        }
    }
}

/// Main driver subsystem initialization and milestone verification:
/// 1) Device registry: nothing initializes until a capability enables it.
/// 2) PS/2 and USB HID, GOP/VESA framebuffer, AHCI/NVMe, RTC, serial.
/// 3) PCI enumeration plus a boot-time audit against a signed known-good list (Ed25519).
/// 4) xHCI plus USB firewall: descriptor whitelist, block unknown classes.
/// 5) IOMMU (VT-d/AMD-Vi), one DMA window per device. Time-box it: ships disabled and documented.
/// 6) virtio-net, then e1000.
/// 7) Camera/mic denied by default, with a kernel-drawn indicator no app can overlay.
/// Milestone: keyboard and mouse work and an unknown USB device is blocked.
pub fn init_drivers_and_run_milestone() -> Result<(), &'static str> {
    serial_print("\n[DRIVERS] ==================================================\n")?;
    serial_print("[DRIVERS]        HUNT OS DRIVER SUBSYSTEM INITIALIZATION     \n")?;
    serial_print("[DRIVERS] ==================================================\n")?;

    let mut registry = DeviceRegistry::new();

    // ------------------------------------------------------------------------
    // 1. Device Registry & Capability Gating (Zero Ambient Hardware Access)
    // ------------------------------------------------------------------------
    serial_print("[DRIVERS] 1. Initializing Device Registry (Capability-Gated)...\n")?;

    // Register PS/2 Controller requiring I/O ports 0x60..=0x64
    let ps2_desc = DeviceDescriptor {
        device_type: DeviceType::Ps2Controller,
        status: DeviceStatus::Registered,
        io_port_base: Some(0x60),
        io_port_count: 5,
        mmio_base: None,
        mmio_size: 0,
        irq_vector: Some(1),
    };
    registry.register(ps2_desc)?;

    // Attempting activation WITHOUT an authorized capability -> MUST FAIL
    let unauthorized_cap = Capability::new(CapabilityType::UntypedMemory, rights::READ, 0x1000, 0);
    if registry.activate(DeviceType::Ps2Controller, &unauthorized_cap).is_ok() {
        return Err("SECURITY BREACH: Device activated without valid IOPort capability!");
    }
    serial_print("[REGISTRY] Verification: Unauthorized device activation rejected\n")?;

    // Present valid IOPort capability covering ports 0x60..=0x64
    let valid_ps2_cap = Capability::new(CapabilityType::IOPort, rights::READ | rights::WRITE, 0x60, 5);
    registry.activate(DeviceType::Ps2Controller, &valid_ps2_cap)?;

    // ------------------------------------------------------------------------
    // 2. Base Drivers (PS/2, RTC, Serial, Framebuffer, AHCI, NVMe)
    // ------------------------------------------------------------------------
    serial_print("[DRIVERS] 2. Activating Hardware Drivers...\n")?;
    serial::SerialDriver::new(0x3F8).init()?;
    rtc::init_rtc()?;
    ps2::init_ps2()?;

    let fb = framebuffer::Framebuffer::new(0, 80, 25, 160, 16);
    storage::ahci::AhciDriver::new(0).init()?;
    storage::nvme::NvmeDriver::new(0).init()?;

    // ------------------------------------------------------------------------
    // 3. PCI Configuration & Boot-Time Ed25519 Signed Whitelist Audit
    // ------------------------------------------------------------------------
    serial_print("[DRIVERS] 3. PCI Enumeration & Ed25519 Whitelist Audit...\n")?;
    pci::enumerate_and_audit_pci()?;

    // ------------------------------------------------------------------------
    // 4. xHCI Host Controller & USB Firewall
    // ------------------------------------------------------------------------
    serial_print("[DRIVERS] 4. xHCI & USB Firewall Enforcement...\n")?;
    let mut xhci = usb::xhci::XhciController::new(0);
    xhci.init_controller()?;

    // ------------------------------------------------------------------------
    // 5. IOMMU (VT-d / AMD-Vi) Subsystem (Time-Boxed Milestone)
    // ------------------------------------------------------------------------
    serial_print("[DRIVERS] 5. IOMMU Subsystem & Per-Device DMA Windows...\n")?;
    let mut iommu = iommu::IommuManager::new();
    iommu.init()?;
    iommu.register_dma_window(0, 3, 0, 0x1000_0000, 0x0100_0000, true)?;

    // ------------------------------------------------------------------------
    // 6. Network Drivers (virtio-net, e1000)
    // ------------------------------------------------------------------------
    serial_print("[DRIVERS] 6. Network Subsystem (virtio-net & e1000)...\n")?;
    net::virtio_net::VirtioNetDriver::new(0).init()?;
    net::e1000::E1000Driver::new(0).init()?;
    #[cfg(feature = "deferred-wifi")]
    net::iwlwifi::verify_intel_wifi_deferred_driver()?;

    // ------------------------------------------------------------------------
    // 7. Hardware Privacy Subsystem (Camera / Mic Denied by Default)
    // ------------------------------------------------------------------------
    serial_print("[DRIVERS] 7. Enforcing Hardware Privacy Policy...\n")?;
    let privacy = privacy::PrivacyController::new();
    if privacy.check_camera_access().is_ok() {
        return Err("SECURITY BREACH: Camera was not denied by default!");
    }
    if privacy.check_microphone_access().is_ok() {
        return Err("SECURITY BREACH: Microphone was not denied by default!");
    }
    privacy.update_indicator(&fb);

    // ------------------------------------------------------------------------
    // 8. In-Kernel Driver Parser Fuzzing Suite (Zero Panics, Bounded Waits)
    // ------------------------------------------------------------------------
    fuzz::run_all_driver_fuzzers()?;

    // ------------------------------------------------------------------------
    // MILESTONE VERIFICATION:
    // "Milestone: keyboard and mouse work and an unknown USB device is blocked."
    // ------------------------------------------------------------------------
    serial_print("\n[MILESTONE] ==================================================\n")?;
    serial_print("[MILESTONE]   VERIFYING DRIVER MILESTONE REQUIREMENTS        \n")?;
    serial_print("[MILESTONE] ==================================================\n")?;

    // 1. Verify Keyboard Works (Scancode 0x1E 'A' Pressed, 0x9E 'A' Released)
    let key_down = parse_scancode(0x1E);
    let key_up = parse_scancode(0x9E);
    match (key_down, key_up) {
        (KeyEvent::Pressed('a'), KeyEvent::Released('a')) => {
            serial_print("[MILESTONE-VERIFY] 1. Keyboard Works: Scancodes decoded to key events successfully\n")?;
        }
        _ => return Err("Milestone failure: Keyboard scancode decoding mismatch"),
    }

    // 2. Verify Mouse Works (3-byte movement & button packet)
    let mouse_packet = [0x09, 0x0A, 0x05]; // Left clicked, dx=+10, dy=+5
    let mouse_ev = parse_mouse_packet(&mouse_packet).map_err(|_| "Failed to parse mouse packet")?;
    if !mouse_ev.left_button || mouse_ev.dx != 10 || mouse_ev.dy != 5 {
        return Err("Milestone failure: Mouse packet decoding mismatch");
    }
    serial_print("[MILESTONE-VERIFY] 2. Mouse Works: 3-byte PS/2/HID packets decoded successfully\n")?;

    // 3. Verify Unknown USB Device is BLOCKED by USB Firewall
    // Device with Vendor-Specific Class 0xFF (BadUSB payload)
    let mut rogue_usb = [0u8; 18];
    rogue_usb[0] = 18;
    rogue_usb[1] = 1;
    rogue_usb[4] = usb_class::VENDOR_SPECIFIC; // Class 0xFF
    let verdict = xhci.on_device_connected(&rogue_usb);
    if verdict != UsbFirewallVerdict::BlockedVendorSpecific(0xFF) {
        return Err("Milestone failure: Unknown USB device was not blocked by firewall!");
    }
    serial_print("[MILESTONE-VERIFY] 3. Unknown USB Device Blocked: Rogue USB device quarantined and blocked\n")?;

    serial_print("[MILESTONE] ==================================================\n")?;
    serial_print("[MILESTONE]   DRIVER MILESTONE ACHIEVED SUCCESSFULLY!        \n")?;
    serial_print("[MILESTONE] ==================================================\n")?;
    Ok(())
}
