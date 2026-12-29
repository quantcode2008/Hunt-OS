// ============================================================================
// Hunt OS - Pure `no_std` PNG & RFC 1951 DEFLATE Decoder
// ZERO heap allocations, ZERO `unsafe` tokens.
// Supports:
//   - Zlib (CMF=8, FDICT=0) + Adler-32 integrity check
//   - DEFLATE BTYPE 0 (stored), 1 (fixed Huffman), 2 (dynamic Huffman)
//   - Multi-IDAT chunked PNGs with IHDR, PLTE, tRNS, IEND
//   - Color types 0 (Gray), 2 (RGB), 3 (Indexed+tRNS), 4 (GrayAlpha), 6 (RGBA)
//   - Scanline filters 0..4 (None, Sub, Up, Average, Paeth)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PngError {
    BadSignature,
    Truncated,
    UnsupportedFormat,
    BadZlibHeader,
    BadHuffman,
    BadBackref,
    BadFilter,
    ChecksumMismatch,
    BufferTooSmall,
}

#[derive(Debug, Clone, Copy)]
pub struct PngInfo {
    pub width: usize,
    pub height: usize,
    pub color_type: u8,
}

const MAX_CODE_BITS: usize = 15;
const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

#[derive(Clone, Copy)]
struct HuffTable<const N: usize> {
    counts: [u16; 16],
    syms: [u16; N],
}

impl<const N: usize> HuffTable<N> {
    const fn empty() -> Self {
        Self {
            counts: [0; 16],
            syms: [0; N],
        }
    }

    fn build(&mut self, lengths: &[u8]) -> Result<(), PngError> {
        self.counts = [0; 16];
        for &len in lengths {
            if (len as usize) > MAX_CODE_BITS {
                return Err(PngError::BadHuffman);
            }
            if len > 0 {
                self.counts[len as usize] += 1;
            }
        }
        let mut left = 1i32;
        for bits in 1..=MAX_CODE_BITS {
            left = (left << 1) - (self.counts[bits] as i32);
            if left < 0 {
                return Err(PngError::BadHuffman);
            }
        }
        let mut offs = [0u16; 16];
        let mut sum = 0u16;
        for bits in 1..=MAX_CODE_BITS {
            offs[bits] = sum;
            sum = sum.saturating_add(self.counts[bits]);
        }
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let idx = offs[len as usize] as usize;
                if idx >= N {
                    return Err(PngError::BadHuffman);
                }
                self.syms[idx] = sym as u16;
                offs[len as usize] += 1;
            }
        }
        Ok(())
    }

    fn decode<'a, S: ByteStream>(&self, br: &mut BitReader<'a, S>) -> Result<u16, PngError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..=MAX_CODE_BITS {
            code |= br.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.syms[index + ((code - first) as usize)]);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(PngError::BadHuffman)
    }
}

trait ByteStream {
    fn next_byte(&mut self) -> Option<u8>;
}

struct IdatChunkStream<'a> {
    png: &'a [u8],
    chunk_pos: usize,
    cur_end: usize,
    cursor: usize,
    finished: bool,
}

impl<'a> IdatChunkStream<'a> {
    fn new(png: &'a [u8], first_chunk_pos: usize) -> Self {
        Self {
            png,
            chunk_pos: first_chunk_pos,
            cur_end: 0,
            cursor: 0,
            finished: false,
        }
    }

    fn advance_chunk(&mut self) -> bool {
        while !self.finished && self.chunk_pos + 12 <= self.png.len() {
            let len = read_be_u32(self.png, self.chunk_pos) as usize;
            let typ = &self.png[self.chunk_pos + 4..self.chunk_pos + 8];
            let data_start = self.chunk_pos + 8;
            let Some(data_end) = data_start.checked_add(len) else {
                self.finished = true;
                return false;
            };
            let Some(next_chunk) = data_end.checked_add(4) else {
                self.finished = true;
                return false;
            };
            if next_chunk > self.png.len() {
                self.finished = true;
                return false;
            }
            self.chunk_pos = next_chunk;
            if typ == b"IDAT" {
                self.cursor = data_start;
                self.cur_end = data_end;
                if self.cursor < self.cur_end {
                    return true;
                }
            } else if typ == b"IEND" {
                self.finished = true;
                return false;
            }
        }
        self.finished = true;
        false
    }
}

impl<'a> ByteStream for IdatChunkStream<'a> {
    fn next_byte(&mut self) -> Option<u8> {
        if self.cursor >= self.cur_end && !self.advance_chunk() {
            return None;
        }
        let b = self.png[self.cursor];
        self.cursor += 1;
        Some(b)
    }
}

struct BitReader<'a, S: ByteStream> {
    stream: &'a mut S,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a, S: ByteStream> BitReader<'a, S> {
    fn new(stream: &'a mut S) -> Self {
        Self {
            stream,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure(&mut self, n: u8) -> Result<(), PngError> {
        while self.bit_cnt < n {
            let b = self.stream.next_byte().ok_or(PngError::Truncated)?;
            self.bit_buf |= (b as u32) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, PngError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_aligned_u8(&mut self) -> Result<u8, PngError> {
        self.align_byte();
        Ok(self.read_bits(8)? as u8)
    }
}

fn inflate_zlib_stream<S: ByteStream>(stream: &mut S, out: &mut [u8]) -> Result<usize, PngError> {
    let cmf = stream.next_byte().ok_or(PngError::Truncated)?;
    let flg = stream.next_byte().ok_or(PngError::Truncated)?;
    if (cmf & 0x0F) != 8 || (((cmf as u16) * 256 + (flg as u16)) % 31) != 0 || (flg & 0x20) != 0 {
        return Err(PngError::BadZlibHeader);
    }

    let mut br = BitReader::new(stream);
    let mut out_pos = 0usize;

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        if btype == 0 {
            let l0 = br.read_aligned_u8()? as u16;
            let l1 = br.read_aligned_u8()? as u16;
            let n0 = br.read_aligned_u8()? as u16;
            let n1 = br.read_aligned_u8()? as u16;
            let len = l0 | (l1 << 8);
            let nlen = n0 | (n1 << 8);
            if len != !nlen {
                return Err(PngError::BadHuffman);
            }
            for _ in 0..len {
                if out_pos >= out.len() {
                    return Err(PngError::BufferTooSmall);
                }
                out[out_pos] = br.read_aligned_u8()?;
                out_pos += 1;
            }
        } else if btype == 1 || btype == 2 {
            let mut lit_tab = HuffTable::<288>::empty();
            let mut dist_tab = HuffTable::<32>::empty();

            if btype == 1 {
                let mut ll = [0u8; 288];
                for i in 0..=143 {
                    ll[i] = 8;
                }
                for i in 144..=255 {
                    ll[i] = 9;
                }
                for i in 256..=279 {
                    ll[i] = 7;
                }
                for i in 280..=287 {
                    ll[i] = 8;
                }
                lit_tab.build(&ll)?;
                let dl = [5u8; 32];
                dist_tab.build(&dl)?;
            } else {
                let hlit = (br.read_bits(5)? as usize) + 257;
                let hdist = (br.read_bits(5)? as usize) + 1;
                let hclen = (br.read_bits(4)? as usize) + 4;
                if hlit > 286 || hdist > 30 || hclen > 19 {
                    return Err(PngError::BadHuffman);
                }
                let mut cl_lens = [0u8; 19];
                for i in 0..hclen {
                    cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
                }
                let mut cl_tab = HuffTable::<19>::empty();
                cl_tab.build(&cl_lens)?;

                let mut lengths = [0u8; 316];
                let total = hlit + hdist;
                let mut idx = 0usize;
                while idx < total {
                    let sym = cl_tab.decode(&mut br)? as usize;
                    if sym < 16 {
                        lengths[idx] = sym as u8;
                        idx += 1;
                    } else if sym == 16 {
                        if idx == 0 {
                            return Err(PngError::BadHuffman);
                        }
                        let rep = 3 + (br.read_bits(2)? as usize);
                        let prev = lengths[idx - 1];
                        for _ in 0..rep {
                            if idx >= total {
                                return Err(PngError::BadHuffman);
                            }
                            lengths[idx] = prev;
                            idx += 1;
                        }
                    } else if sym == 17 {
                        let rep = 3 + (br.read_bits(3)? as usize);
                        for _ in 0..rep {
                            if idx >= total {
                                return Err(PngError::BadHuffman);
                            }
                            lengths[idx] = 0;
                            idx += 1;
                        }
                    } else if sym == 18 {
                        let rep = 11 + (br.read_bits(7)? as usize);
                        for _ in 0..rep {
                            if idx >= total {
                                return Err(PngError::BadHuffman);
                            }
                            lengths[idx] = 0;
                            idx += 1;
                        }
                    } else {
                        return Err(PngError::BadHuffman);
                    }
                }
                lit_tab.build(&lengths[..hlit])?;
                dist_tab.build(&lengths[hlit..total])?;
            }

            loop {
                let sym = lit_tab.decode(&mut br)? as usize;
                if sym < 256 {
                    if out_pos >= out.len() {
                        return Err(PngError::BufferTooSmall);
                    }
                    out[out_pos] = sym as u8;
                    out_pos += 1;
                } else if sym == 256 {
                    break;
                } else if sym <= 285 {
                    let li = sym - 257;
                    let match_len = (LEN_BASE[li] as usize) + (br.read_bits(LEN_EXTRA[li])? as usize);
                    let d_sym = dist_tab.decode(&mut br)? as usize;
                    if d_sym >= 30 {
                        return Err(PngError::BadHuffman);
                    }
                    let dist = (DIST_BASE[d_sym] as usize) + (br.read_bits(DIST_EXTRA[d_sym])? as usize);
                    if dist == 0 || dist > out_pos || out_pos + match_len > out.len() {
                        return Err(PngError::BadBackref);
                    }
                    for _ in 0..match_len {
                        let b = out[out_pos - dist];
                        out[out_pos] = b;
                        out_pos += 1;
                    }
                } else {
                    return Err(PngError::BadHuffman);
                }
            }
        } else {
            return Err(PngError::BadHuffman);
        }

        if bfinal != 0 {
            break;
        }
    }

    // Verify trailing 4-byte Adler-32 checksum over decompressed data
    let mut expected_adler = 0u32;
    for _ in 0..4 {
        let b = br.read_aligned_u8()? as u32;
        expected_adler = (expected_adler << 8) | b;
    }
    if adler32(&out[..out_pos]) != expected_adler {
        return Err(PngError::ChecksumMismatch);
    }
    Ok(out_pos)
}

#[inline]
fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + (byte as u32)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let ai = a as i32;
    let bi = b as i32;
    let ci = c as i32;
    let p = ai + bi - ci;
    let pa = (p - ai).abs();
    let pb = (p - bi).abs();
    let pc = (p - ci).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Decode an embedded PNG (`0/2/3/4/6`, 8-bit non-interlaced) cleanly into `out_argb` (`0xAARRGGBB`)
/// using caller-provided `scratch` (needs at least `height * (1 + width * bytes_per_pixel)`).
pub fn decode_png(png: &[u8], scratch: &mut [u8], out_argb: &mut [u32]) -> Result<PngInfo, PngError> {
    const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    if png.len() < 33 || png[..8] != PNG_SIG {
        return Err(PngError::BadSignature);
    }

    let mut pos = 8usize;
    let mut info: Option<PngInfo> = None;
    let mut palette = [0xFF00_0000u32; 256];
    let mut first_idat_pos = None;

    while pos + 12 <= png.len() {
        let len = read_be_u32(png, pos) as usize;
        let typ = &png[pos + 4..pos + 8];
        let d0 = pos + 8;
        let d1 = d0.checked_add(len).ok_or(PngError::Truncated)?;
        let next = d1.checked_add(4).ok_or(PngError::Truncated)?;
        if next > png.len() {
            return Err(PngError::Truncated);
        }

        if typ == b"IHDR" {
            if len != 13 {
                return Err(PngError::UnsupportedFormat);
            }
            let w = read_be_u32(png, d0) as usize;
            let h = read_be_u32(png, d0 + 4) as usize;
            let depth = png[d0 + 8];
            let ct = png[d0 + 9];
            let comp = png[d0 + 10];
            let filt = png[d0 + 11];
            let inter = png[d0 + 12];
            if w == 0 || h == 0 || depth != 8 || comp != 0 || filt != 0 || inter != 0 || !matches!(ct, 0 | 2 | 3 | 4 | 6) {
                return Err(PngError::UnsupportedFormat);
            }
            info = Some(PngInfo {
                width: w,
                height: h,
                color_type: ct,
            });
        } else if typ == b"PLTE" {
            let entries = (len / 3).min(256);
            for i in 0..entries {
                let r = png[d0 + i * 3] as u32;
                let g = png[d0 + i * 3 + 1] as u32;
                let b = png[d0 + i * 3 + 2] as u32;
                let a = palette[i] & 0xFF00_0000;
                palette[i] = a | (r << 16) | (g << 8) | b;
            }
        } else if typ == b"tRNS" {
            for (i, &alpha) in png[d0..d1].iter().take(256).enumerate() {
                palette[i] = ((alpha as u32) << 24) | (palette[i] & 0x00FF_FFFF);
            }
        } else if typ == b"IDAT" {
            if first_idat_pos.is_none() {
                first_idat_pos = Some(pos);
            }
        } else if typ == b"IEND" {
            break;
        }
        pos = next;
    }

    let png_info = info.ok_or(PngError::BadSignature)?;
    let idat_pos = first_idat_pos.ok_or(PngError::Truncated)?;
    let total_px = png_info.width.checked_mul(png_info.height).ok_or(PngError::BufferTooSmall)?;
    if out_argb.len() < total_px {
        return Err(PngError::BufferTooSmall);
    }

    let bpp = match png_info.color_type {
        0 | 3 => 1usize,
        2 => 3usize,
        4 => 2usize,
        6 => 4usize,
        _ => return Err(PngError::UnsupportedFormat),
    };
    let row_bytes = png_info.width * bpp;
    let raw_stride = 1 + row_bytes;
    let needed_raw = raw_stride.checked_mul(png_info.height).ok_or(PngError::BufferTooSmall)?;
    if scratch.len() < needed_raw {
        return Err(PngError::BufferTooSmall);
    }

    let mut idat_stream = IdatChunkStream::new(png, idat_pos);
    let decomp_len = inflate_zlib_stream(&mut idat_stream, &mut scratch[..needed_raw])?;
    if decomp_len != needed_raw {
        return Err(PngError::Truncated);
    }

    // Reconstruct PNG scanline filters in-place
    for y in 0..png_info.height {
        let cur_start = y * raw_stride + 1;
        let ftype = scratch[cur_start - 1];
        for i in 0..row_bytes {
            let x_byte = scratch[cur_start + i];
            let a = if i >= bpp { scratch[cur_start + i - bpp] } else { 0 };
            let b = if y > 0 { scratch[(y - 1) * raw_stride + 1 + i] } else { 0 };
            let c = if y > 0 && i >= bpp { scratch[(y - 1) * raw_stride + 1 + i - bpp] } else { 0 };
            scratch[cur_start + i] = match ftype {
                0 => x_byte,
                1 => x_byte.wrapping_add(a),
                2 => x_byte.wrapping_add(b),
                3 => x_byte.wrapping_add((((a as u16) + (b as u16)) >> 1) as u8),
                4 => x_byte.wrapping_add(paeth(a, b, c)),
                _ => return Err(PngError::BadFilter),
            };
        }
    }

    // Emit 32-bit ARGB (0xAARRGGBB)
    for y in 0..png_info.height {
        let row = &scratch[y * raw_stride + 1..y * raw_stride + 1 + row_bytes];
        let out_row = &mut out_argb[y * png_info.width..(y + 1) * png_info.width];
        match png_info.color_type {
            3 => {
                for x in 0..png_info.width {
                    out_row[x] = palette[row[x] as usize];
                }
            }
            2 => {
                for x in 0..png_info.width {
                    out_row[x] = 0xFF00_0000
                        | ((row[x * 3] as u32) << 16)
                        | ((row[x * 3 + 1] as u32) << 8)
                        | (row[x * 3 + 2] as u32);
                }
            }
            6 => {
                for x in 0..png_info.width {
                    out_row[x] = ((row[x * 4 + 3] as u32) << 24)
                        | ((row[x * 4] as u32) << 16)
                        | ((row[x * 4 + 1] as u32) << 8)
                        | (row[x * 4 + 2] as u32);
                }
            }
            0 => {
                for x in 0..png_info.width {
                    let g = row[x] as u32;
                    out_row[x] = 0xFF00_0000 | (g << 16) | (g << 8) | g;
                }
            }
            4 => {
                for x in 0..png_info.width {
                    let g = row[x * 2] as u32;
                    let a = row[x * 2 + 1] as u32;
                    out_row[x] = (a << 24) | (g << 16) | (g << 8) | g;
                }
            }
            _ => return Err(PngError::UnsupportedFormat),
        }
    }

    Ok(png_info)
}
