// ============================================================================
// Hunt OS - Deferred Feature F2: Intel Wi-Fi (`iwlwifi`) with Firmware Loading
// Strictly gated behind `--features deferred-wifi` (only active post-v1.0).
// Verifies PCI Intel vendor/device ID (AX210 8086:2725 / AX211 8086:51F0),
// SHA-256 firmware ucode digest, and DMA window confinement prior to load.
// ============================================================================

use sha2::{Digest, Sha256};

use crate::drivers::iommu::IommuManager;
use crate::serial_print;

pub const INTEL_VENDOR_ID: u16 = 0x8086;
pub const IWL_AX210_DEV_ID: u16 = 0x2725;
pub const IWL_AX211_DEV_ID: u16 = 0x51F0;
pub const IWL_FW_MAGIC: [u8; 4] = *b"IWL\0";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum IwlFwError {
    UnsupportedDevice,
    BadMagic,
    TruncatedImage,
    DigestMismatch,
    DmaViolation,
}

/// Verify firmware header, SHA-256 integrity, and DMA target containment before staging uCode.
pub fn verify_and_load_intel_fw(
    vendor_id: u16,
    device_id: u16,
    fw_blob: &[u8],
    expected_sha256: &[u8; 32],
    iommu: &IommuManager,
    dma_target_phys: u64,
) -> Result<usize, IwlFwError> {
    if vendor_id != INTEL_VENDOR_ID || !matches!(device_id, IWL_AX210_DEV_ID | IWL_AX211_DEV_ID) {
        return Err(IwlFwError::UnsupportedDevice);
    }
    if fw_blob.len() < 16 {
        return Err(IwlFwError::TruncatedImage);
    }
    if fw_blob[0..4] != IWL_FW_MAGIC {
        return Err(IwlFwError::BadMagic);
    }
    let ucode_len = u32::from_le_bytes([fw_blob[4], fw_blob[5], fw_blob[6], fw_blob[7]]) as usize;
    let total = 8usize.checked_add(ucode_len).ok_or(IwlFwError::TruncatedImage)?;
    if ucode_len == 0 || total > fw_blob.len() {
        return Err(IwlFwError::TruncatedImage);
    }
    let ucode = &fw_blob[8..total];

    let mut hasher = Sha256::new();
    hasher.update(ucode);
    let actual: [u8; 32] = hasher.finalize().into();
    if &actual != expected_sha256 {
        return Err(IwlFwError::DigestMismatch);
    }

    if !iommu.validate_device_dma(0, 5, 0, dma_target_phys, ucode.len() as u64, true) {
        return Err(IwlFwError::DmaViolation);
    }
    Ok(ucode.len())
}

pub fn verify_intel_wifi_deferred_driver() -> Result<(), &'static str> {
    let mut iommu = IommuManager::new();
    iommu.register_dma_window(0, 5, 0, 0x3000_0000, 0x0010_0000, true)?;

    let mut fw = [0u8; 72];
    fw[0..4].copy_from_slice(&IWL_FW_MAGIC);
    fw[4..8].copy_from_slice(&64u32.to_le_bytes());
    for (i, b) in fw[8..72].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17) ^ 0x5A;
    }

    let mut h = Sha256::new();
    h.update(&fw[8..72]);
    let digest: [u8; 32] = h.finalize().into();

    // Tampered firmware MUST be rejected
    let mut bad_digest = digest;
    bad_digest[0] ^= 0xFF;
    if verify_and_load_intel_fw(INTEL_VENDOR_ID, IWL_AX210_DEV_ID, &fw, &bad_digest, &iommu, 0x3000_1000)
        != Err(IwlFwError::DigestMismatch)
    {
        return Err("iwlwifi failed to reject tampered firmware digest");
    }

    // DMA escape outside Intel Wi-Fi IOMMU window MUST be rejected
    if verify_and_load_intel_fw(INTEL_VENDOR_ID, IWL_AX210_DEV_ID, &fw, &digest, &iommu, 0x1000_1000)
        != Err(IwlFwError::DmaViolation)
    {
        return Err("iwlwifi allowed firmware DMA outside device IOMMU window");
    }

    let loaded = verify_and_load_intel_fw(INTEL_VENDOR_ID, IWL_AX210_DEV_ID, &fw, &digest, &iommu, 0x3000_1000)
        .map_err(|_| "iwlwifi valid firmware verification failed")?;
    if loaded != 64 {
        return Err("iwlwifi unexpected ucode load size");
    }

    serial_print("[IWLWIFI-FW] Intel AX210/AX211 SHA-256 verified firmware load + DMA containment PASSED\n")?;
    Ok(())
}
