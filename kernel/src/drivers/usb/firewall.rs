// ============================================================================
// Hunt OS - USB Firewall & Descriptor Whitelist Engine
// Specs:
// - Universal Serial Bus Specification Revision 2.0 / 3.2 Chapter 9 (Descriptors)
// - USB Device Class Definition for Human Interface Devices (HID) 1.11
// Invariant: Zero Ambient USB Trust. Unknown, rogue, or unwhitelisted USB classes are blocked.
// ============================================================================

use crate::serial_print;

pub mod usb_class {
    pub const PER_INTERFACE: u8 = 0x00;
    pub const AUDIO: u8 = 0x01;
    pub const COMMUNICATIONS: u8 = 0x02;
    pub const HID: u8 = 0x03;
    pub const PHYSICAL: u8 = 0x05;
    pub const IMAGE: u8 = 0x06;
    pub const PRINTER: u8 = 0x07;
    pub const MASS_STORAGE: u8 = 0x08;
    pub const HUB: u8 = 0x09;
    pub const CDC_DATA: u8 = 0x0A;
    pub const SMART_CARD: u8 = 0x0B;
    pub const VIDEO: u8 = 0x0E;
    pub const WIRELESS: u8 = 0xE0;
    pub const VENDOR_SPECIFIC: u8 = 0xFF;
}

pub mod hid_protocol {
    pub const NONE: u8 = 0x00;
    pub const KEYBOARD: u8 = 0x01;
    pub const MOUSE: u8 = 0x02;
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UsbFirewallVerdict {
    AllowedKeyboard,
    AllowedMouse,
    AllowedStorage,
    AllowedHub,
    BlockedUnknownClass(u8),
    BlockedVendorSpecific(u8),
    BlockedPrivacyDenied(u8), // Camera or Microphone blocked by default
    MalformedDescriptor,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct UsbDeviceDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub bcd_usb: u16,
    pub b_device_class: u8,
    pub b_device_subclass: u8,
    pub b_device_protocol: u8,
    pub b_max_packet_size0: u8,
    pub id_vendor: u16,
    pub id_product: u16,
    pub bcd_device: u16,
    pub i_manufacturer: u8,
    pub i_product: u8,
    pub i_serial_number: u8,
    pub b_num_configurations: u8,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct UsbInterfaceDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub b_interface_number: u8,
    pub b_alternate_setting: u8,
    pub b_num_endpoints: u8,
    pub b_interface_class: u8,
    pub b_interface_subclass: u8,
    pub b_interface_protocol: u8,
    pub i_interface: u8,
}

pub struct UsbFirewall;

impl UsbFirewall {
    /// Inspect a raw USB Device Descriptor against the strict whitelist policy
    pub fn inspect_device(desc_bytes: &[u8]) -> UsbFirewallVerdict {
        if desc_bytes.len() < 18 {
            return UsbFirewallVerdict::MalformedDescriptor;
        }

        let b_length = desc_bytes[0];
        let b_type = desc_bytes[1];
        if b_length < 18 || b_type != 1 {
            return UsbFirewallVerdict::MalformedDescriptor;
        }

        let device_class = desc_bytes[4];
        let device_subclass = desc_bytes[5];
        let device_protocol = desc_bytes[6];

        match device_class {
            usb_class::PER_INTERFACE => {
                // Class defined at interface level, permitted to parse interfaces
                UsbFirewallVerdict::AllowedHub // Evaluated at interface
            }
            usb_class::HUB => UsbFirewallVerdict::AllowedHub,
            usb_class::HID => {
                if device_subclass == 1 && device_protocol == hid_protocol::KEYBOARD {
                    UsbFirewallVerdict::AllowedKeyboard
                } else if device_subclass == 1 && device_protocol == hid_protocol::MOUSE {
                    UsbFirewallVerdict::AllowedMouse
                } else {
                    UsbFirewallVerdict::BlockedUnknownClass(device_class)
                }
            }
            usb_class::MASS_STORAGE => UsbFirewallVerdict::AllowedStorage,
            usb_class::VIDEO | usb_class::AUDIO => {
                // Rule 7: Camera and Mic denied by default
                UsbFirewallVerdict::BlockedPrivacyDenied(device_class)
            }
            usb_class::VENDOR_SPECIFIC => {
                UsbFirewallVerdict::BlockedVendorSpecific(device_class)
            }
            unknown => UsbFirewallVerdict::BlockedUnknownClass(unknown),
        }
    }

    /// Inspect a raw USB Interface Descriptor against the strict whitelist policy
    pub fn inspect_interface(desc_bytes: &[u8]) -> UsbFirewallVerdict {
        if desc_bytes.len() < 9 {
            return UsbFirewallVerdict::MalformedDescriptor;
        }

        let b_length = desc_bytes[0];
        let b_type = desc_bytes[1];
        if b_length < 9 || b_type != 4 {
            return UsbFirewallVerdict::MalformedDescriptor;
        }

        let iface_class = desc_bytes[5];
        let iface_subclass = desc_bytes[6];
        let iface_protocol = desc_bytes[7];

        match iface_class {
            usb_class::HID => {
                // Strictly require Boot Interface subclass (1) for keyboard/mouse
                if iface_subclass == 1 && iface_protocol == hid_protocol::KEYBOARD {
                    UsbFirewallVerdict::AllowedKeyboard
                } else if iface_subclass == 1 && iface_protocol == hid_protocol::MOUSE {
                    UsbFirewallVerdict::AllowedMouse
                } else {
                    // Non-boot / rogue HID interface blocked cleanly
                    UsbFirewallVerdict::BlockedUnknownClass(iface_class)
                }
            }
            usb_class::MASS_STORAGE => {
                if iface_subclass == 0x06 && iface_protocol == 0x50 {
                    UsbFirewallVerdict::AllowedStorage
                } else {
                    UsbFirewallVerdict::BlockedUnknownClass(iface_class)
                }
            }
            usb_class::VIDEO | usb_class::AUDIO => {
                UsbFirewallVerdict::BlockedPrivacyDenied(iface_class)
            }
            usb_class::VENDOR_SPECIFIC => {
                UsbFirewallVerdict::BlockedVendorSpecific(iface_class)
            }
            unknown => UsbFirewallVerdict::BlockedUnknownClass(unknown),
        }
    }

    /// Fail-closed composite device evaluation: ALL interfaces on a device must pass whitelist checks.
    pub fn inspect_device_and_interfaces(dev_desc: &[u8], ifaces: &[&[u8]]) -> UsbFirewallVerdict {
        let dev_v = Self::inspect_device(dev_desc);
        match dev_v {
            UsbFirewallVerdict::AllowedHub if ifaces.is_empty() && dev_desc.len() >= 5 && dev_desc[4] == usb_class::PER_INTERFACE => {
                // Composite (class 0x00) descriptor with zero declared interfaces fails closed
                return UsbFirewallVerdict::MalformedDescriptor;
            }
            UsbFirewallVerdict::BlockedUnknownClass(_)
            | UsbFirewallVerdict::BlockedVendorSpecific(_)
            | UsbFirewallVerdict::BlockedPrivacyDenied(_)
            | UsbFirewallVerdict::MalformedDescriptor => return dev_v,
            _ => {}
        }
        let mut last_allowed = dev_v;
        for iface in ifaces {
            let iv = Self::inspect_interface(iface);
            match iv {
                UsbFirewallVerdict::AllowedKeyboard
                | UsbFirewallVerdict::AllowedMouse
                | UsbFirewallVerdict::AllowedStorage
                | UsbFirewallVerdict::AllowedHub => last_allowed = iv,
                blocked => return blocked,
            }
        }
        last_allowed
    }
}

/// In-kernel fuzzer testing USB Firewall descriptor parser against malformed and malicious payloads
pub fn fuzz_usb_firewall_parser() -> Result<(), &'static str> {
    // 1. Truncated descriptor test
    let truncated = [0x12, 0x01, 0x00];
    if UsbFirewall::inspect_device(&truncated) != UsbFirewallVerdict::MalformedDescriptor {
        return Err("USB firewall failed on truncated descriptor");
    }

    // 2. Corrupted bLength test
    let mut corrupted = [0u8; 18];
    corrupted[0] = 0x05; // Less than 18
    corrupted[1] = 0x01;
    if UsbFirewall::inspect_device(&corrupted) != UsbFirewallVerdict::MalformedDescriptor {
        return Err("USB firewall failed on illegal bLength");
    }

    // 3. Unknown / Malicious class test (e.g. 0xFF Vendor Specific / BadUSB)
    let mut rogue_badusb = [0u8; 18];
    rogue_badusb[0] = 18;
    rogue_badusb[1] = 1;
    rogue_badusb[4] = usb_class::VENDOR_SPECIFIC; // 0xFF
    match UsbFirewall::inspect_device(&rogue_badusb) {
        UsbFirewallVerdict::BlockedVendorSpecific(0xFF) => {}
        _ => return Err("USB firewall failed to block Vendor Specific class 0xFF"),
    }

    // 4. Privacy denied test (Camera 0x0E)
    let mut camera = [0u8; 18];
    camera[0] = 18;
    camera[1] = 1;
    camera[4] = usb_class::VIDEO; // 0x0E
    match UsbFirewall::inspect_device(&camera) {
        UsbFirewallVerdict::BlockedPrivacyDenied(0x0E) => {}
        _ => return Err("USB firewall failed to block Camera class 0x0E"),
    }

    // 5. Valid HID Keyboard interface test
    let valid_kbd = [9, 4, 0, 0, 1, usb_class::HID, 1, hid_protocol::KEYBOARD, 0];
    if UsbFirewall::inspect_interface(&valid_kbd) != UsbFirewallVerdict::AllowedKeyboard {
        return Err("USB firewall failed to allow valid HID keyboard");
    }

    // 6. Valid HID Mouse interface test
    let valid_mouse = [9, 4, 0, 0, 1, usb_class::HID, 1, hid_protocol::MOUSE, 0];
    if UsbFirewall::inspect_interface(&valid_mouse) != UsbFirewallVerdict::AllowedMouse {
        return Err("USB firewall failed to allow valid HID mouse");
    }

    serial_print("[FUZZ] USB Firewall descriptor whitelist fuzzing passed\n")?;
    Ok(())
}
