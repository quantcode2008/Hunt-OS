// ============================================================================
// Hunt OS - Deferred Feature F2: Air-Gapped Acoustic & QR Frame Transfer
// Strictly gated behind `--features deferred-acoustic-qr` (post-v1.0).
// Implements fixed-width QR ASCII/binary chunk encoding (`HQR1` + CRC32) and
// deterministic BFSK audio modem tone-symbol serialization for air-gap I/O.
// ============================================================================

use crate::serial_print;

pub const QR_MAGIC: [u8; 4] = *b"HQR1";
pub const MAX_QR_PAYLOAD: usize = 64;
pub const BFSK_MARK_HZ: u16 = 2200;
pub const BFSK_SPACE_HZ: u16 = 1200;

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Encode payload into a CRC32-authenticated QR frame buffer (`HQR1` header + len + CRC32 + data).
pub fn encode_qr_frame(seq: u16, payload: &[u8], out: &mut [u8; 12 + MAX_QR_PAYLOAD]) -> Result<usize, &'static str> {
    if payload.is_empty() || payload.len() > MAX_QR_PAYLOAD {
        return Err("Invalid QR transfer payload length");
    }
    out[0..4].copy_from_slice(&QR_MAGIC);
    out[4..6].copy_from_slice(&seq.to_le_bytes());
    out[6..8].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    let crc = crc32_ieee(payload);
    out[8..12].copy_from_slice(&crc.to_le_bytes());
    out[12..12 + payload.len()].copy_from_slice(payload);
    Ok(12 + payload.len())
}

/// Verify and decode an air-gapped QR frame, rejecting magic or CRC mismatches.
pub fn decode_qr_frame<'a>(frame: &'a [u8]) -> Result<(u16, &'a [u8]), &'static str> {
    if frame.len() < 13 || frame[0..4] != QR_MAGIC {
        return Err("Invalid HQR1 frame header");
    }
    let seq = u16::from_le_bytes([frame[4], frame[5]]);
    let plen = u16::from_le_bytes([frame[6], frame[7]]) as usize;
    let expected_crc = u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]);
    if plen == 0 || plen > MAX_QR_PAYLOAD || 12 + plen > frame.len() {
        return Err("Truncated or oversized HQR1 frame");
    }
    let payload = &frame[12..12 + plen];
    if crc32_ieee(payload) != expected_crc {
        return Err("HQR1 CRC32 mismatch");
    }
    Ok((seq, payload))
}

/// Modulate bytes MSB-first into BFSK frequencies (`BFSK_MARK_HZ` / `BFSK_SPACE_HZ`).
pub fn modulate_acoustic_bfsk(data: &[u8], tones_hz: &mut [u16]) -> Result<usize, &'static str> {
    let needed = data.len().checked_mul(8).ok_or("BFSK length overflow")?;
    if needed > tones_hz.len() {
        return Err("BFSK output tone buffer too small");
    }
    for (byte_i, &b) in data.iter().enumerate() {
        for bit in 0..8 {
            let is_one = ((b >> (7 - bit)) & 1) != 0;
            tones_hz[byte_i * 8 + bit] = if is_one { BFSK_MARK_HZ } else { BFSK_SPACE_HZ };
        }
    }
    Ok(needed)
}

/// Demodulate BFSK tone array back into bytes.
pub fn demodulate_acoustic_bfsk(tones_hz: &[u16], out: &mut [u8]) -> Result<usize, &'static str> {
    if tones_hz.is_empty() || (tones_hz.len() % 8) != 0 {
        return Err("Invalid BFSK symbol count");
    }
    let nbytes = tones_hz.len() / 8;
    if nbytes > out.len() {
        return Err("BFSK decode output buffer too small");
    }
    for i in 0..nbytes {
        let mut val = 0u8;
        for bit in 0..8 {
            val <<= 1;
            if tones_hz[i * 8 + bit] >= 1700 {
                val |= 1;
            }
        }
        out[i] = val;
    }
    Ok(nbytes)
}

pub fn verify_acoustic_qr_deferred() -> Result<(), &'static str> {
    let msg = b"HUNT-SIGNED-KEY-XFER-V1";
    let mut frame = [0u8; 12 + MAX_QR_PAYLOAD];
    let flen = encode_qr_frame(7, msg, &mut frame)?;

    let mut tones = [0u16; (12 + MAX_QR_PAYLOAD) * 8];
    let ntones = modulate_acoustic_bfsk(&frame[..flen], &mut tones)?;
    let mut decoded_frame = [0u8; 12 + MAX_QR_PAYLOAD];
    let dlen = demodulate_acoustic_bfsk(&tones[..ntones], &mut decoded_frame)?;

    let (seq, dec_msg) = decode_qr_frame(&decoded_frame[..dlen])?;
    if seq != 7 || dec_msg != msg {
        return Err("Acoustic/QR air-gap round-trip payload mismatch");
    }

    // Tamper 1 bit -> CRC32 rejection
    decoded_frame[dlen - 1] ^= 0x01;
    if decode_qr_frame(&decoded_frame[..dlen]).is_ok() {
        return Err("CRITICAL: Acoustic/QR decoder accepted corrupted frame");
    }

    serial_print("[ACOUSTIC-QR] BFSK 1200/2200Hz modem + HQR1 CRC32 air-gap round-trip PASSED\n")?;
    Ok(())
}
