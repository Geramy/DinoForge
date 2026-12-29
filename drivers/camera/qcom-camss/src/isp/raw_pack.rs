use super::types::BayerPattern;
use kernel_hal::HalError;

/// Packs a row of 10-bit Bayer pixels (`0..=1023`) into MIPI CSI-2 RAW10 packed bytes
/// (4 pixels -> 5 bytes: `[P0[9:2], P1[9:2], P2[9:2], P3[9:2], LSBs]`).
pub fn pack_raw10_row(pixels: &[u16], out: &mut [u8]) -> Result<usize, HalError> {
    let needed = (pixels.len() * 5).div_ceil(4);
    if out.len() < needed {
        return Err(HalError::InvalidAlignment);
    }
    let mut p = 0usize;
    let mut o = 0usize;
    while p < pixels.len() {
        let p0 = pixels[p] & 0x3FF;
        let p1 = if p + 1 < pixels.len() { pixels[p + 1] & 0x3FF } else { 0 };
        let p2 = if p + 2 < pixels.len() { pixels[p + 2] & 0x3FF } else { 0 };
        let p3 = if p + 3 < pixels.len() { pixels[p + 3] & 0x3FF } else { 0 };

        out[o] = (p0 >> 2) as u8;
        if o + 1 < needed {
            out[o + 1] = (p1 >> 2) as u8;
        }
        if o + 2 < needed {
            out[o + 2] = (p2 >> 2) as u8;
        }
        if o + 3 < needed {
            out[o + 3] = (p3 >> 2) as u8;
        }
        if o + 4 < needed {
            out[o + 4] = ((p0 & 0x3) as u8)
                | (((p1 & 0x3) as u8) << 2)
                | (((p2 & 0x3) as u8) << 4)
                | (((p3 & 0x3) as u8) << 6);
        }
        p += 4;
        o += 5;
    }
    Ok(needed)
}

/// Unpacks a single 10-bit pixel at `(x, y)` directly from a MIPI RAW10 packed buffer.
#[inline(always)]
pub fn unpack_raw10_pixel(raw10: &[u8], stride_bytes: usize, x: usize, y: usize) -> u16 {
    let group = x >> 2;
    let lane = x & 3;
    let base = y * stride_bytes + group * 5;
    let msb = raw10[base + lane] as u16;
    let lsb = ((raw10[base + 4] >> (lane * 2)) & 0x3) as u16;
    (msb << 2) | lsb
}

/// Packs a row of 12-bit Bayer pixels (`0..=4095`) into MIPI CSI-2 RAW12 packed bytes
/// (2 pixels -> 3 bytes: `[P0[11:4], P1[11:4], (P1[3:0] << 4) | P0[3:0]]`).
pub fn pack_raw12_row(pixels: &[u16], out: &mut [u8]) -> Result<usize, HalError> {
    let needed = (pixels.len() * 3).div_ceil(2);
    if out.len() < needed {
        return Err(HalError::InvalidAlignment);
    }
    let mut p = 0usize;
    let mut o = 0usize;
    while p < pixels.len() {
        let p0 = pixels[p] & 0xFFF;
        let p1 = if p + 1 < pixels.len() { pixels[p + 1] & 0xFFF } else { 0 };
        out[o] = (p0 >> 4) as u8;
        if o + 1 < needed {
            out[o + 1] = (p1 >> 4) as u8;
        }
        if o + 2 < needed {
            out[o + 2] = ((p0 & 0xF) as u8) | (((p1 & 0xF) as u8) << 4);
        }
        p += 2;
        o += 3;
    }
    Ok(needed)
}

/// Unpacks a single 12-bit pixel at `(x, y)` directly from a MIPI RAW12 packed buffer,
/// returning its full 12-bit value (`0..=4095`).
#[inline(always)]
pub fn unpack_raw12_pixel(raw12: &[u8], stride_bytes: usize, x: usize, y: usize) -> u16 {
    let group = x >> 1;
    let lane = x & 1;
    let base = y * stride_bytes + group * 3;
    let msb = raw12[base + lane] as u16;
    let lsb = ((raw12[base + 2] >> (lane * 4)) & 0xF) as u16;
    (msb << 4) | lsb
}

/// Channel identity inside a 2×2 Bayer CFA tile (`0 = R, 1 = Gr/Gb, 2 = B`).
#[inline(always)]
pub(super) const fn bayer_channel(pattern: BayerPattern, x: usize, y: usize) -> u8 {
    let parity = ((y & 1) << 1) | (x & 1);
    match pattern {
        BayerPattern::Rggb => match parity {
            0 => 0, // R
            1 | 2 => 1, // G
            _ => 2, // B
        },
        BayerPattern::Bggr => match parity {
            0 => 2, // B
            1 | 2 => 1, // G
            _ => 0, // R
        },
        BayerPattern::Grbg => match parity {
            0 | 3 => 1, // G
            1 => 0, // R
            _ => 2, // B
        },
        BayerPattern::Gbrg => match parity {
            0 | 3 => 1, // G
            1 => 2, // B
            _ => 0, // R
        },
    }
}

#[inline(always)]
pub(super) fn sub_black_10(v: u16, black: u16) -> u16 {
    if v <= black {
        return 0;
    }
    let range = 1023u32.saturating_sub(black as u32).max(1);
    let scaled = ((v - black) as u32 * 1023) / range;
    scaled.min(1023) as u16
}

