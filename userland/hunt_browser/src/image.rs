use alloc::vec;
use alloc::vec::Vec;

// Reuse Hunt OS's existing pure no_std RFC 1951 DEFLATE + PNG decoder without duplicating code.
#[path = "../../../kernel/src/gui/png_dec.rs"]
mod png_dec;

pub const MAX_IMAGE_DIM: usize = 512;
pub const MAX_IMAGE_PIXELS: usize = 256 * 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Gif,
    Jpeg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedImage {
    pub format: ImageFormat,
    pub width: usize,
    pub height: usize,
    pub argb: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageError {
    UnknownFormat,
    DimensionsExceeded,
    Malformed(&'static str),
}

pub fn sniff_format(bytes: &[u8]) -> Option<ImageFormat> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some(ImageFormat::Png)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(ImageFormat::Gif)
    } else if bytes.starts_with(&[0xFF, 0xD8]) {
        Some(ImageFormat::Jpeg)
    } else {
        None
    }
}

pub fn decode_image_auto(bytes: &[u8]) -> Result<DecodedImage, ImageError> {
    match sniff_format(bytes).ok_or(ImageError::UnknownFormat)? {
        ImageFormat::Png => decode_png(bytes),
        ImageFormat::Gif => decode_gif(bytes),
        ImageFormat::Jpeg => decode_jpeg(bytes),
    }
}

fn decode_png(bytes: &[u8]) -> Result<DecodedImage, ImageError> {
    if bytes.len() < 24 {
        return Err(ImageError::Malformed("PNG too small"));
    }
    // Check IHDR width/height upfront before allocating destination pixel buffer
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as usize;
    if w == 0 || h == 0 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM || w.saturating_mul(h) > MAX_IMAGE_PIXELS {
        return Err(ImageError::DimensionsExceeded);
    }
    let mut argb = vec![0u32; w * h];
    let mut scratch = vec![0u8; 262_144];
    let info = png_dec::decode_png(bytes, &mut scratch, &mut argb)
        .map_err(|_| ImageError::Malformed("PNG decode error"))?;
    Ok(DecodedImage {
        format: ImageFormat::Png,
        width: info.width,
        height: info.height,
        argb,
    })
}

fn decode_gif(bytes: &[u8]) -> Result<DecodedImage, ImageError> {
    if bytes.len() < 13 || (!bytes.starts_with(b"GIF87a") && !bytes.starts_with(b"GIF89a")) {
        return Err(ImageError::Malformed("Bad GIF signature"));
    }
    let screen_w = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
    let screen_h = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
    let packed = bytes[10];
    let has_gct = (packed & 0x80) != 0;
    let gct_entries = 1usize << (((packed & 0x07) as usize) + 1);

    let mut pos = 13usize;
    let mut gct: Vec<u32> = Vec::new();
    if has_gct {
        let gct_bytes = gct_entries * 3;
        if pos + gct_bytes > bytes.len() {
            return Err(ImageError::Malformed("Truncated GIF GCT"));
        }
        for i in 0..gct_entries {
            let b = pos + i * 3;
            gct.push(0xFF00_0000 | ((bytes[b] as u32) << 16) | ((bytes[b + 1] as u32) << 8) | (bytes[b + 2] as u32));
        }
        pos += gct_bytes;
    }

    let mut trans_idx: Option<u8> = None;
    let mut steps = 0usize;
    while pos < bytes.len() {
        steps += 1;
        if steps > 1024 {
            return Err(ImageError::Malformed("Too many GIF blocks"));
        }
        match bytes[pos] {
            0x21 => {
                // Extension block
                if pos + 2 >= bytes.len() {
                    return Err(ImageError::Malformed("Truncated GIF ext"));
                }
                let label = bytes[pos + 1];
                pos += 2;
                if label == 0xF9 && pos + 5 <= bytes.len() && bytes[pos] == 4 {
                    if (bytes[pos + 1] & 0x01) != 0 {
                        trans_idx = Some(bytes[pos + 4]);
                    }
                }
                // Walk sub-blocks cleanly
                while pos < bytes.len() {
                    let sub_len = bytes[pos] as usize;
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    pos = pos.checked_add(sub_len).ok_or(ImageError::Malformed("GIF subblock overflow"))?;
                    if pos > bytes.len() {
                        return Err(ImageError::Malformed("Truncated GIF subblock"));
                    }
                }
            }
            0x2C => {
                // Image Descriptor (9 bytes after 0x2C)
                if pos + 10 > bytes.len() {
                    return Err(ImageError::Malformed("Truncated GIF image desc"));
                }
                let img_w = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as usize;
                let img_h = u16::from_le_bytes([bytes[pos + 7], bytes[pos + 8]]) as usize;
                let ipacked = bytes[pos + 9];
                let w = if img_w > 0 { img_w } else { screen_w };
                let h = if img_h > 0 { img_h } else { screen_h };
                if w == 0 || h == 0 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM || w.saturating_mul(h) > MAX_IMAGE_PIXELS {
                    return Err(ImageError::DimensionsExceeded);
                }
                pos += 10;
                let mut active_pal = gct.clone();
                if (ipacked & 0x80) != 0 {
                    let lct_n = 1usize << (((ipacked & 0x07) as usize) + 1);
                    if pos + lct_n * 3 > bytes.len() {
                        return Err(ImageError::Malformed("Truncated GIF LCT"));
                    }
                    active_pal.clear();
                    for i in 0..lct_n {
                        let b = pos + i * 3;
                        active_pal.push(0xFF00_0000 | ((bytes[b] as u32) << 16) | ((bytes[b + 1] as u32) << 8) | (bytes[b + 2] as u32));
                    }
                    pos += lct_n * 3;
                }
                if pos >= bytes.len() {
                    return Err(ImageError::Malformed("Missing GIF LZW min code size"));
                }
                let min_code_size = bytes[pos] as usize;
                pos += 1;
                if !(2..=8).contains(&min_code_size) {
                    return Err(ImageError::Malformed("Invalid GIF LZW code size"));
                }
                let mut lzw_stream = Vec::new();
                while pos < bytes.len() {
                    let sub_len = bytes[pos] as usize;
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    if pos + sub_len > bytes.len() || lzw_stream.len() + sub_len > 262_144 {
                        return Err(ImageError::Malformed("Corrupt GIF LZW subblock"));
                    }
                    lzw_stream.extend_from_slice(&bytes[pos..pos + sub_len]);
                    pos += sub_len;
                }
                let indices = decode_gif_lzw(&lzw_stream, min_code_size, w * h)?;
                let mut argb = vec![0xFF00_0000u32; w * h];
                for (i, &cidx) in indices.iter().take(w * h).enumerate() {
                    if Some(cidx) == trans_idx {
                        argb[i] = 0x0000_0000;
                    } else if let Some(&col) = active_pal.get(cidx as usize) {
                        argb[i] = col;
                    }
                }
                return Ok(DecodedImage {
                    format: ImageFormat::Gif,
                    width: w,
                    height: h,
                    argb,
                });
            }
            0x3B => break,
            _ => return Err(ImageError::Malformed("Unknown GIF block")),
        }
    }
    Err(ImageError::Malformed("No GIF image frame"))
}

fn decode_gif_lzw(data: &[u8], min_code_size: usize, max_pixels: usize) -> Result<Vec<u8>, ImageError> {
    let clear_code = 1usize << min_code_size;
    let eoi_code = clear_code + 1;
    let mut code_size = min_code_size + 1;
    let mut next_code = eoi_code + 1;

    let mut prefix = vec![0u16; 4096];
    let mut suffix = vec![0u8; 4096];
    for i in 0..clear_code {
        suffix[i] = i as u8;
    }

    let mut bit_buf = 0u32;
    let mut bit_cnt = 0usize;
    let mut byte_idx = 0usize;

    let mut read_code = |cs: usize| -> Option<usize> {
        while bit_cnt < cs {
            if byte_idx >= data.len() {
                return None;
            }
            bit_buf |= (data[byte_idx] as u32) << bit_cnt;
            bit_cnt += 8;
            byte_idx += 1;
        }
        let code = (bit_buf & ((1u32 << cs) - 1)) as usize;
        bit_buf >>= cs;
        bit_cnt -= cs;
        Some(code)
    };

    let mut out = Vec::with_capacity(max_pixels.min(4096));
    let mut prev_code: Option<usize> = None;
    let mut first_char = 0u8;
    let mut stack = [0u8; 4096];

    while let Some(code) = read_code(code_size) {
        if code == clear_code {
            code_size = min_code_size + 1;
            next_code = eoi_code + 1;
            prev_code = None;
            continue;
        }
        if code == eoi_code {
            break;
        }
        let mut sp = 0usize;
        let mut c = code;
        if c == next_code {
            if let Some(p) = prev_code {
                stack[sp] = first_char;
                sp += 1;
                c = p;
            } else {
                return Err(ImageError::Malformed("Invalid initial LZW code"));
            }
        } else if c > next_code {
            return Err(ImageError::Malformed("LZW code out of range"));
        }

        while c >= clear_code {
            if sp >= 4095 || c >= 4096 {
                return Err(ImageError::Malformed("LZW chain loop"));
            }
            stack[sp] = suffix[c];
            sp += 1;
            c = prefix[c] as usize;
        }
        first_char = suffix[c];
        stack[sp] = first_char;
        sp += 1;

        while sp > 0 && out.len() < max_pixels {
            sp -= 1;
            out.push(stack[sp]);
        }

        if let Some(p) = prev_code {
            if next_code < 4096 {
                prefix[next_code] = p as u16;
                suffix[next_code] = first_char;
                next_code += 1;
                if next_code == (1usize << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
        }
        prev_code = Some(code);
        if out.len() >= max_pixels {
            break;
        }
    }
    Ok(out)
}

#[derive(Clone)]
struct JpegHuff {
    min_code: [i32; 17],
    max_code: [i32; 17],
    val_ptr: [usize; 17],
    symbols: Vec<u8>,
}

impl JpegHuff {
    fn build(counts: &[u8; 16], syms: &[u8]) -> Result<Self, ImageError> {
        let mut min_code = [0i32; 17];
        let mut max_code = [-1i32; 17];
        let mut val_ptr = [0usize; 17];
        let mut code = 0i32;
        let mut ptr = 0usize;
        for bits in 1..=16usize {
            val_ptr[bits] = ptr;
            let cnt = counts[bits - 1] as usize;
            if cnt > 0 {
                min_code[bits] = code;
                ptr = ptr.saturating_add(cnt);
                if ptr > syms.len() {
                    return Err(ImageError::Malformed("JPEG DHT overflow"));
                }
                max_code[bits] = code + (cnt as i32) - 1;
                code += cnt as i32;
            }
            code <<= 1;
        }
        Ok(Self {
            min_code,
            max_code,
            val_ptr,
            symbols: syms.to_vec(),
        })
    }
}

struct JpegBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_cnt: usize,
}

impl<'a> JpegBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bit_buf: 0, bit_cnt: 0 }
    }

    fn next_bit(&mut self) -> Result<u32, ImageError> {
        if self.bit_cnt == 0 {
            if self.pos >= self.data.len() {
                return Err(ImageError::Malformed("Truncated JPEG ECS"));
            }
            let b = self.data[self.pos];
            self.pos += 1;
            if b == 0xFF {
                if self.pos < self.data.len() && self.data[self.pos] == 0x00 {
                    self.pos += 1;
                } else {
                    // Restart / EOI marker reached cleanly
                    return Ok(0);
                }
            }
            self.bit_buf = b as u32;
            self.bit_cnt = 8;
        }
        self.bit_cnt -= 1;
        Ok((self.bit_buf >> self.bit_cnt) & 1)
    }

    fn read_bits(&mut self, n: usize) -> Result<i32, ImageError> {
        let mut v = 0i32;
        for _ in 0..n {
            v = (v << 1) | (self.next_bit()? as i32);
        }
        Ok(v)
    }

    fn decode_huff(&mut self, h: &JpegHuff) -> Result<u8, ImageError> {
        let mut code = 0i32;
        for bits in 1..=16usize {
            code = (code << 1) | (self.next_bit()? as i32);
            if h.max_code[bits] >= 0 && code <= h.max_code[bits] {
                let idx = h.val_ptr[bits] + ((code - h.min_code[bits]) as usize);
                return h.symbols.get(idx).copied().ok_or(ImageError::Malformed("Bad JPEG huff idx"));
            }
        }
        Err(ImageError::Malformed("Invalid JPEG Huffman code"))
    }
}

#[inline]
fn receive_extend(br: &mut JpegBitReader<'_>, nbits: usize) -> Result<i32, ImageError> {
    if nbits == 0 {
        return Ok(0);
    }
    if nbits > 15 {
        return Err(ImageError::Malformed("Bad JPEG coeff bits"));
    }
    let val = br.read_bits(nbits)?;
    let threshold = 1i32 << (nbits - 1);
    if val < threshold {
        Ok(val - ((1i32 << nbits) - 1))
    } else {
        Ok(val)
    }
}

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

fn idct_block_dc_fast(coeffs: &[i32; 64], quant: &[u16; 64], out: &mut [i32; 64]) {
    // Integer baseline 8x8 block reconstruction (DC + low-frequency AC contribution, zero-panic bounded)
    let dc = (coeffs[0].saturating_mul(quant[0] as i32)) >> 3;
    let ac_h = (coeffs[1].saturating_mul(quant[1] as i32)) >> 4;
    let ac_v = (coeffs[8].saturating_mul(quant[8] as i32)) >> 4;
    for r in 0..8usize {
        for c in 0..8usize {
            let dh = if c < 4 { ac_h } else { -ac_h };
            let dv = if r < 4 { ac_v } else { -ac_v };
            out[r * 8 + c] = (128 + dc + dh + dv).clamp(0, 255);
        }
    }
}

fn decode_jpeg(bytes: &[u8]) -> Result<DecodedImage, ImageError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(ImageError::Malformed("Missing JPEG SOI"));
    }
    let mut pos = 2usize;
    let mut dqt = [[16u16; 64]; 4];
    let mut dc_huff: [Option<JpegHuff>; 2] = [None, None];
    let mut ac_huff: [Option<JpegHuff>; 2] = [None, None];
    let mut width = 0usize;
    let mut height = 0usize;
    let mut comps = 0usize;
    let mut comp_qt = [0usize; 3];
    let mut sos_data: Option<&[u8]> = None;

    while pos + 2 <= bytes.len() {
        while pos < bytes.len() && bytes[pos] != 0xFF {
            pos += 1;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0xD9 {
            break; // EOI
        }
        if marker == 0x00 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if pos + 2 > bytes.len() {
            return Err(ImageError::Malformed("Truncated JPEG marker len"));
        }
        let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > bytes.len() {
            return Err(ImageError::Malformed("Invalid JPEG segment length"));
        }
        let seg = &bytes[pos + 2..pos + seg_len];
        pos += seg_len;

        match marker {
            0xDB => {
                // DQT
                let mut qpos = 0usize;
                while qpos < seg.len() {
                    let info = seg[qpos];
                    qpos += 1;
                    let prec = (info >> 4) & 0x0F;
                    let id = (info & 0x0F) as usize;
                    if id >= 4 {
                        return Err(ImageError::Malformed("Bad DQT table id"));
                    }
                    let need = if prec == 0 { 64 } else { 128 };
                    if qpos + need > seg.len() {
                        return Err(ImageError::Malformed("Truncated DQT"));
                    }
                    for i in 0..64usize {
                        dqt[id][ZIGZAG[i]] = if prec == 0 {
                            seg[qpos + i] as u16
                        } else {
                            u16::from_be_bytes([seg[qpos + i * 2], seg[qpos + i * 2 + 1]])
                        };
                    }
                    qpos += need;
                }
            }
            0xC0 => {
                // SOF0 Baseline DCT
                if seg.len() < 6 {
                    return Err(ImageError::Malformed("Truncated SOF0"));
                }
                height = u16::from_be_bytes([seg[1], seg[2]]) as usize;
                width = u16::from_be_bytes([seg[3], seg[4]]) as usize;
                comps = seg[5] as usize;
                if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM || width.saturating_mul(height) > MAX_IMAGE_PIXELS {
                    return Err(ImageError::DimensionsExceeded);
                }
                if comps != 1 && comps != 3 {
                    return Err(ImageError::Malformed("Unsupported JPEG component count"));
                }
                if seg.len() < 6 + comps * 3 {
                    return Err(ImageError::Malformed("Truncated SOF0 components"));
                }
                for c in 0..comps {
                    comp_qt[c] = (seg[6 + c * 3 + 2] as usize).min(3);
                }
            }
            0xC4 => {
                // DHT
                let mut hpos = 0usize;
                while hpos < seg.len() {
                    if hpos + 17 > seg.len() {
                        return Err(ImageError::Malformed("Truncated DHT"));
                    }
                    let info = seg[hpos];
                    let class = (info >> 4) & 1;
                    let id = (info & 0x0F) as usize;
                    if id >= 2 {
                        return Err(ImageError::Malformed("Unsupported DHT index"));
                    }
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(&seg[hpos + 1..hpos + 17]);
                    hpos += 17;
                    let total: usize = counts.iter().map(|&c| c as usize).sum();
                    if total > 256 || hpos + total > seg.len() {
                        return Err(ImageError::Malformed("Truncated DHT symbols"));
                    }
                    let tbl = JpegHuff::build(&counts, &seg[hpos..hpos + total])?;
                    hpos += total;
                    if class == 0 {
                        dc_huff[id] = Some(tbl);
                    } else {
                        ac_huff[id] = Some(tbl);
                    }
                }
            }
            0xDA => {
                sos_data = Some(&bytes[pos..]);
                break;
            }
            _ => {}
        }
    }

    if width == 0 || height == 0 || comps == 0 {
        return Err(ImageError::Malformed("Missing JPEG SOF0"));
    }
    let ecs = sos_data.ok_or(ImageError::Malformed("Missing JPEG SOS"))?;
    let mut argb = vec![0xFF00_0000u32; width * height];

    // If Huffman tables present, decode MCU blocks; otherwise return clean placeholder error
    let (Some(dc0), Some(ac0)) = (&dc_huff[0], &ac_huff[0]) else {
        return Err(ImageError::Malformed("Missing JPEG baseline Huffman tables"));
    };
    let dc_tbls = [dc0, dc_huff[1].as_ref().unwrap_or(dc0), dc_huff[1].as_ref().unwrap_or(dc0)];
    let ac_tbls = [ac0, ac_huff[1].as_ref().unwrap_or(ac0), ac_huff[1].as_ref().unwrap_or(ac0)];

    let mut br = JpegBitReader::new(ecs);
    let mcu_w = (width + 7) / 8;
    let mcu_h = (height + 7) / 8;
    let mut prev_dc = [0i32; 3];

    for my in 0..mcu_h {
        for mx in 0..mcu_w {
            let mut planes = [[128i32; 64]; 3];
            for c in 0..comps {
                let mut coeffs = [0i32; 64];
                let dc_bits = br.decode_huff(dc_tbls[c])? as usize;
                let diff = receive_extend(&mut br, dc_bits)?;
                prev_dc[c] = prev_dc[c].saturating_add(diff);
                coeffs[0] = prev_dc[c];
                let mut k = 1usize;
                while k < 64 {
                    let sym = br.decode_huff(ac_tbls[c])?;
                    if sym == 0x00 {
                        break;
                    }
                    let run = (sym >> 4) as usize;
                    let size = (sym & 0x0F) as usize;
                    k += run;
                    if k >= 64 {
                        break;
                    }
                    coeffs[ZIGZAG[k]] = receive_extend(&mut br, size)?;
                    k += 1;
                }
                idct_block_dc_fast(&coeffs, &dqt[comp_qt[c]], &mut planes[c]);
            }
            for by in 0..8usize {
                let py = my * 8 + by;
                if py >= height {
                    continue;
                }
                for bx in 0..8usize {
                    let px = mx * 8 + bx;
                    if px >= width {
                        continue;
                    }
                    let idx = by * 8 + bx;
                    let (r, g, b) = if comps == 1 {
                        let y = planes[0][idx];
                        (y, y, y)
                    } else {
                        let y = planes[0][idx];
                        let cb = planes[1][idx] - 128;
                        let cr = planes[2][idx] - 128;
                        let r = (y + ((cr * 1436) >> 10)).clamp(0, 255);
                        let g = (y - ((cb * 352 + cr * 731) >> 10)).clamp(0, 255);
                        let b = (y + ((cb * 1815) >> 10)).clamp(0, 255);
                        (r, g, b)
                    };
                    argb[py * width + px] = 0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
                }
            }
        }
    }

    Ok(DecodedImage {
        format: ImageFormat::Jpeg,
        width,
        height,
        argb,
    })
}

/// Strip identifying EXIF/XMP/tEXt/iTXt/zTXt/eXIf/COM metadata chunks from PNG, JPEG, and GIF downloads.
pub fn scrub_media_metadata(bytes: &[u8]) -> Vec<u8> {
    match sniff_format(bytes) {
        Some(ImageFormat::Png) => scrub_png_metadata(bytes),
        Some(ImageFormat::Jpeg) => scrub_jpeg_metadata(bytes),
        Some(ImageFormat::Gif) => scrub_gif_metadata(bytes),
        None => bytes.to_vec(),
    }
}

fn scrub_png_metadata(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 8 {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..8]);
    let mut pos = 8usize;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]) as usize;
        let Some(end) = pos.checked_add(12).and_then(|v| v.checked_add(len)) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        let ctype = &bytes[pos + 4..pos + 8];
        if !matches!(ctype, b"tEXt" | b"iTXt" | b"zTXt" | b"eXIf" | b"tIME") {
            out.extend_from_slice(&bytes[pos..end]);
        }
        pos = end;
        if ctype == b"IEND" {
            break;
        }
    }
    out
}

fn scrub_jpeg_metadata(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 4 {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..2]); // SOI
    let mut pos = 2usize;
    while pos + 2 <= bytes.len() {
        if bytes[pos] != 0xFF {
            out.extend_from_slice(&bytes[pos..]);
            break;
        }
        let marker = bytes[pos + 1];
        if marker == 0xDA || marker == 0xD9 {
            out.extend_from_slice(&bytes[pos..]);
            break;
        }
        if (0xD0..=0xD8).contains(&marker) || marker == 0x00 {
            out.extend_from_slice(&bytes[pos..pos + 2]);
            pos += 2;
            continue;
        }
        if pos + 4 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        if seg_len < 2 || pos + 2 + seg_len > bytes.len() {
            break;
        }
        // Strip APP1..APP15 (EXIF/XMP/IPTC/ICC) and COM (0xFE) comments
        if !(0xE1..=0xEF).contains(&marker) && marker != 0xFE {
            out.extend_from_slice(&bytes[pos..pos + 2 + seg_len]);
        }
        pos += 2 + seg_len;
    }
    out
}

fn scrub_gif_metadata(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 13 {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 13usize;
    let packed = bytes[10];
    if (packed & 0x80) != 0 {
        let gct_bytes = (1usize << (((packed & 0x07) as usize) + 1)) * 3;
        if pos + gct_bytes <= bytes.len() {
            pos += gct_bytes;
        }
    }
    out.extend_from_slice(&bytes[..pos]);
    while pos < bytes.len() {
        if bytes[pos] == 0x21 && pos + 2 <= bytes.len() && bytes[pos + 1] == 0xFE {
            // Strip GIF Comment Extension cleanly
            pos += 2;
            while pos < bytes.len() {
                let sub_len = bytes[pos] as usize;
                pos += 1;
                if sub_len == 0 || pos + sub_len > bytes.len() {
                    break;
                }
                pos += sub_len;
            }
            continue;
        }
        out.push(bytes[pos]);
        pos += 1;
    }
    out
}
