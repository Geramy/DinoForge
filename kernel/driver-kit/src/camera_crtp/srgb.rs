//! Fixed-point integer sRGB gamma LUT and AWB pixel transform.

use super::types::CameraAwbGains;

const fn isqrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

const fn icbrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(3));
    loop {
        let x2 = x * x;
        let next = (2 * x + n / x2) / 3;
        if next >= x {
            return x;
        }
        x = next;
    }
}

const fn srgb_10bit_to_8bit_const(v: usize) -> u8 {
    if v == 0 {
        return 0;
    }
    if v >= 1023 {
        return 255;
    }
    if v <= 3 {
        let num = (v as u128) * 1292 * 255 + (1023 * 50);
        return (num / (1023 * 100)) as u8;
    }
    const Q: u32 = 24;
    let x_q24 = ((v as u128) << Q) / 1023;
    let x_half = isqrt_u128(x_q24 << Q);
    let x_quarter = isqrt_u128(x_half << Q);
    let x_twelfth = icbrt_u128(x_quarter << (2 * Q));

    let p2 = (x_twelfth * x_twelfth) >> Q;
    let p4 = (p2 * p2) >> Q;
    let p5 = (p4 * x_twelfth) >> Q;

    let scaled = (1055 * p5) / 1000;
    let offset = (55u128 << Q) / 1000;
    let srgb_q24 = scaled.saturating_sub(offset);
    let out = (srgb_q24 * 255 + (1u128 << (Q - 1))) >> Q;
    if out > 255 { 255 } else { out as u8 }
}

const fn build_srgb_lut() -> [u8; 1024] {
    let mut lut = [0u8; 1024];
    let mut i = 0;
    while i < 1024 {
        lut[i] = srgb_10bit_to_8bit_const(i);
        i += 1;
    }
    lut
}

/// Precomputed 1 KiB IEC 61966-2-1 sRGB Gamma LUT (`10-bit linear 0..=1023 -> 8-bit sRGB 0..=255`).
pub const SRGB_GAMMA_LUT_10BIT: [u8; 1024] = build_srgb_lut();

/// Fast `#![no_std]` helper applying fixed-point Q8.8 Auto White Balance gains and IEC 61966-2-1
/// sRGB gamma to a 10-bit linear RGB pixel, returning packed `RGBA8888` (`[r, g, b, 0xFF]`).
#[inline(always)]
pub fn apply_awb_srgb_pixel(r10: u16, g10: u16, b10: u16, awb: CameraAwbGains) -> [u8; 4] {
    let r = ((((r10.min(1023) as u32) * (awb.r_q8 as u32)) + 128) >> 8).min(1023) as usize;
    let g = ((((g10.min(1023) as u32) * (awb.g_q8 as u32)) + 128) >> 8).min(1023) as usize;
    let b = ((((b10.min(1023) as u32) * (awb.b_q8 as u32)) + 128) >> 8).min(1023) as usize;
    [
        SRGB_GAMMA_LUT_10BIT[r],
        SRGB_GAMMA_LUT_10BIT[g],
        SRGB_GAMMA_LUT_10BIT[b],
        0xFF,
    ]
}
