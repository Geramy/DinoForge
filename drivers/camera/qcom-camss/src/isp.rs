//! Pure `#![no_std]` Fast Software ISP Pipeline:
//! - MIPI CSI-2 RAW10 / RAW12 Bayer unpacking
//! - Grey-World Auto White Balance (fixed-point Q8.8)
//! - Bilinear RGGB / BGGR / GRBG / GBRG Bayer demosaic + black-level subtraction
//! - Exact compile-time IEC 61966-2-1 sRGB Gamma LUT (10-bit linear -> 8-bit sRGB)
//! - Direct zero-alloc fused downscale into RGBA8888 preview/framebuffer surfaces
//! - Dual-Back Camera Picture-in-Picture (PiP) compositor & Stereo SAD Disparity estimator

use kernel_hal::HalError;

/// Bayer Color Filter Array (CFA) 2×2 tile phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BayerPattern {
    /// Row 0: R G, Row 1: G B (Sony LYT-710 / SM7635 default)
    Rggb,
    /// Row 0: B G, Row 1: G R
    Bggr,
    /// Row 0: G R, Row 1: B G
    Grbg,
    /// Row 0: G B, Row 1: R G
    Gbrg,
}

/// Fixed-point Q8.8 White-Balance channel gains (`256 == 1.00x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwbGains {
    pub r_q8: u16,
    pub g_q8: u16,
    pub b_q8: u16,
}

impl AwbGains {
    pub const UNITY: Self = Self {
        r_q8: 256,
        g_q8: 256,
        b_q8: 256,
    };
}

/// ISP processing configuration knobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IspConfig {
    pub pattern: BayerPattern,
    /// 10-bit optical black pedestal (typically 64 on Sony sensors, 0 for raw synthetic tests)
    pub black_level_10bit: u16,
    /// Automatically estimate grey-world AWB gains per frame
    pub auto_wb: bool,
    /// Manual/locked WB gains used when `auto_wb == false`
    pub manual_wb: AwbGains,
    /// Apply IEC 61966-2-1 sRGB gamma curve (disable for linear debug capture)
    pub apply_srgb_gamma: bool,
}

impl IspConfig {
    pub const fn default_rggb() -> Self {
        Self {
            pattern: BayerPattern::Rggb,
            black_level_10bit: 64,
            auto_wb: true,
            manual_wb: AwbGains::UNITY,
            apply_srgb_gamma: true,
        }
    }
}

/// Corner placement for Dual-View Picture-in-Picture (PiP) overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipCorner {
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

// --- Compile-time exact integer IEC 61966-2-1 sRGB Gamma LUT (10-bit -> 8-bit) ---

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

/// Evaluates IEC 61966-2-1 sRGB transfer function for 10-bit linear input `v` in `0..=1023`
/// using exact fixed-point Q24 math (`x^(1/2.4) = x^(5/12) = (((x^(1/2))^(1/2))^(1/3))^5`).
const fn srgb_10bit_to_8bit_const(v: usize) -> u8 {
    if v == 0 {
        return 0;
    }
    if v >= 1023 {
        return 255;
    }
    // Linear toe: x <= 0.0031308 => v <= 3.202 => v <= 3
    if v <= 3 {
        // 12.92 * (v / 1023) * 255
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
    let p5 = (p4 * x_twelfth) >> Q; // x^(5/12) in Q24

    // srgb = 1.055 * p5 - 0.055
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

/// Precomputed 1 KB IEC 61966-2-1 sRGB Gamma LUT (`10-bit linear 0..=1023 -> 8-bit sRGB 0..=255`).
pub const SRGB_GAMMA_LUT_10BIT: [u8; 1024] = build_srgb_lut();

// --- MIPI CSI-2 RAW10 / RAW12 Packing & Unpacking ---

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
const fn bayer_channel(pattern: BayerPattern, x: usize, y: usize) -> u8 {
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
fn sub_black_10(v: u16, black: u16) -> u16 {
    if v <= black {
        return 0;
    }
    let range = 1023u32.saturating_sub(black as u32).max(1);
    let scaled = ((v - black) as u32 * 1023) / range;
    scaled.min(1023) as u16
}

/// Estimates Grey-World Auto White Balance gains (`Q8.8`) from a packed MIPI RAW10 frame.
///
/// Subsamples large frames cleanly in 2×2 Bayer blocks so 50 MP / 12 MP frames run fast
/// while keeping exact color statistics.
pub fn estimate_grey_world_awb_raw10(
    raw10: &[u8],
    width: usize,
    height: usize,
    stride_bytes: usize,
    pattern: BayerPattern,
    black_level: u16,
) -> AwbGains {
    if width < 2 || height < 2 {
        return AwbGains::UNITY;
    }
    let step_x = ((width / 64).max(1)) * 2;
    let step_y = ((height / 64).max(1)) * 2;

    let mut sum_r = 0u64;
    let mut sum_g = 0u64;
    let mut sum_b = 0u64;
    let mut cnt_r = 0u64;
    let mut cnt_g = 0u64;
    let mut cnt_b = 0u64;

    let mut y = 0usize;
    while y + 1 < height {
        let mut x = 0usize;
        while x + 1 < width {
            for dy in 0..2 {
                for dx in 0..2 {
                    let v = sub_black_10(
                        unpack_raw10_pixel(raw10, stride_bytes, x + dx, y + dy),
                        black_level,
                    ) as u64;
                    match bayer_channel(pattern, x + dx, y + dy) {
                        0 => {
                            sum_r += v;
                            cnt_r += 1;
                        }
                        1 => {
                            sum_g += v;
                            cnt_g += 1;
                        }
                        _ => {
                            sum_b += v;
                            cnt_b += 1;
                        }
                    }
                }
            }
            x += step_x;
        }
        y += step_y;
    }

    if cnt_r == 0 || cnt_g == 0 || cnt_b == 0 {
        return AwbGains::UNITY;
    }
    let avg_r = sum_r / cnt_r;
    let avg_g = sum_g / cnt_g;
    let avg_b = sum_b / cnt_b;
    if avg_g < 4 || avg_r == 0 || avg_b == 0 {
        return AwbGains::UNITY;
    }

    let r_q8 = ((avg_g * 256) / avg_r).clamp(128, 768) as u16;
    let b_q8 = ((avg_g * 256) / avg_b).clamp(128, 768) as u16;
    AwbGains {
        r_q8,
        g_q8: 256,
        b_q8,
    }
}

/// Demosaics a single `(sx, sy)` pixel using 3×3 bilinear Bayer interpolation from a 10-bit reader.
#[inline(always)]
fn demosaic_pixel_10<F: Fn(usize, usize) -> u16>(
    sample: &F,
    width: usize,
    height: usize,
    sx: usize,
    sy: usize,
    pattern: BayerPattern,
) -> (u16, u16, u16) {
    let xm = sx.saturating_sub(1);
    let xp = (sx + 1).min(width - 1);
    let ym = sy.saturating_sub(1);
    let yp = (sy + 1).min(height - 1);

    let c = sample(sx, sy) as u32;
    let l = sample(xm, sy) as u32;
    let r = sample(xp, sy) as u32;
    let u = sample(sx, ym) as u32;
    let d = sample(sx, yp) as u32;
    let ul = sample(xm, ym) as u32;
    let ur = sample(xp, ym) as u32;
    let dl = sample(xm, yp) as u32;
    let dr = sample(xp, yp) as u32;

    match bayer_channel(pattern, sx, sy) {
        0 => {
            // Centered on R
            let g = (l + r + u + d + 2) >> 2;
            let b = (ul + ur + dl + dr + 2) >> 2;
            (c as u16, g as u16, b as u16)
        }
        2 => {
            // Centered on B
            let g = (l + r + u + d + 2) >> 2;
            let red = (ul + ur + dl + dr + 2) >> 2;
            (red as u16, g as u16, c as u16)
        }
        _ => {
            // Centered on G: check whether horizontal neighbor is R or B
            let horiz_is_r = bayer_channel(pattern, xp, sy) == 0;
            let h_avg = (l + r + 1) >> 1;
            let v_avg = (u + d + 1) >> 1;
            if horiz_is_r {
                (h_avg as u16, c as u16, v_avg as u16)
            } else {
                (v_avg as u16, c as u16, h_avg as u16)
            }
        }
    }
}

#[inline(always)]
fn finalize_rgb_to_rgba(
    r10: u16,
    g10: u16,
    b10: u16,
    wb: AwbGains,
    apply_gamma: bool,
) -> [u8; 4] {
    let r = (((r10 as u32) * (wb.r_q8 as u32) + 128) >> 8).min(1023) as usize;
    let g = (((g10 as u32) * (wb.g_q8 as u32) + 128) >> 8).min(1023) as usize;
    let b = (((b10 as u32) * (wb.b_q8 as u32) + 128) >> 8).min(1023) as usize;
    if apply_gamma {
        [
            SRGB_GAMMA_LUT_10BIT[r],
            SRGB_GAMMA_LUT_10BIT[g],
            SRGB_GAMMA_LUT_10BIT[b],
            0xFF,
        ]
    } else {
        [(r >> 2) as u8, (g >> 2) as u8, (b >> 2) as u8, 0xFF]
    }
}

/// Fused zero-alloc `#![no_std]` **MIPI RAW10 Bayer → RGBA8888** demosaic + grey-world AWB +
/// sRGB gamma + downscale directly into a target framebuffer/preview surface.
#[allow(clippy::too_many_arguments)]
pub fn demosaic_raw10_to_rgba_scaled(
    raw10: &[u8],
    src_w: usize,
    src_h: usize,
    src_stride: usize,
    dst_rgba: &mut [u8],
    dst_w: usize,
    dst_h: usize,
    dst_stride_px: usize,
    cfg: &IspConfig,
) -> Result<AwbGains, HalError> {
    if src_w < 2 || src_h < 2 || dst_w == 0 || dst_h == 0 || dst_stride_px < dst_w {
        return Err(HalError::InvalidAlignment);
    }
    let min_src_row = (src_w * 5).div_ceil(4);
    if src_stride < min_src_row || raw10.len() < src_stride * src_h {
        return Err(HalError::InvalidAlignment);
    }
    if dst_rgba.len() < dst_stride_px * dst_h * 4 {
        return Err(HalError::InvalidAlignment);
    }

    let wb = if cfg.auto_wb {
        estimate_grey_world_awb_raw10(
            raw10,
            src_w,
            src_h,
            src_stride,
            cfg.pattern,
            cfg.black_level_10bit,
        )
    } else {
        cfg.manual_wb
    };

    let black = cfg.black_level_10bit;
    let sample = |x: usize, y: usize| -> u16 {
        sub_black_10(unpack_raw10_pixel(raw10, src_stride, x, y), black)
    };

    for dy in 0..dst_h {
        let sy = (dy * src_h) / dst_h;
        let dst_row_off = dy * dst_stride_px * 4;
        for dx in 0..dst_w {
            let sx = (dx * src_w) / dst_w;
            let (r10, g10, b10) = demosaic_pixel_10(&sample, src_w, src_h, sx, sy, cfg.pattern);
            let px = finalize_rgb_to_rgba(r10, g10, b10, wb, cfg.apply_srgb_gamma);
            let off = dst_row_off + dx * 4;
            dst_rgba[off..off + 4].copy_from_slice(&px);
        }
    }
    Ok(wb)
}

/// Fused zero-alloc `#![no_std]` **MIPI RAW12 Bayer → RGBA8888** demosaic + AWB + sRGB gamma +
/// downscale (used by Sony LYT-710 50 MP high-dynamic-range RAW12 mode).
#[allow(clippy::too_many_arguments)]
pub fn demosaic_raw12_to_rgba_scaled(
    raw12: &[u8],
    src_w: usize,
    src_h: usize,
    src_stride: usize,
    dst_rgba: &mut [u8],
    dst_w: usize,
    dst_h: usize,
    dst_stride_px: usize,
    cfg: &IspConfig,
) -> Result<AwbGains, HalError> {
    if src_w < 2 || src_h < 2 || dst_w == 0 || dst_h == 0 || dst_stride_px < dst_w {
        return Err(HalError::InvalidAlignment);
    }
    let min_src_row = (src_w * 3).div_ceil(2);
    if src_stride < min_src_row || raw12.len() < src_stride * src_h {
        return Err(HalError::InvalidAlignment);
    }
    if dst_rgba.len() < dst_stride_px * dst_h * 4 {
        return Err(HalError::InvalidAlignment);
    }

    let black = cfg.black_level_10bit;
    let sample = |x: usize, y: usize| -> u16 {
        let v10 = unpack_raw12_pixel(raw12, src_stride, x, y) >> 2;
        sub_black_10(v10, black)
    };

    let wb = if cfg.auto_wb {
        // Compute grey-world gains directly on the 12->10-bit samples
        let mut sum_r = 0u64;
        let mut sum_g = 0u64;
        let mut sum_b = 0u64;
        let mut cnt_r = 0u64;
        let mut cnt_g = 0u64;
        let mut cnt_b = 0u64;
        let step_x = ((src_w / 64).max(1)) * 2;
        let step_y = ((src_h / 64).max(1)) * 2;
        let mut y = 0usize;
        while y + 1 < src_h {
            let mut x = 0usize;
            while x + 1 < src_w {
                for dy in 0..2 {
                    for dx in 0..2 {
                        let v = sample(x + dx, y + dy) as u64;
                        match bayer_channel(cfg.pattern, x + dx, y + dy) {
                            0 => {
                                sum_r += v;
                                cnt_r += 1;
                            }
                            1 => {
                                sum_g += v;
                                cnt_g += 1;
                            }
                            _ => {
                                sum_b += v;
                                cnt_b += 1;
                            }
                        }
                    }
                }
                x += step_x;
            }
            y += step_y;
        }
        let avg_r = sum_r.checked_div(cnt_r).unwrap_or(0);
        let avg_g = sum_g.checked_div(cnt_g).unwrap_or(0);
        let avg_b = sum_b.checked_div(cnt_b).unwrap_or(0);
        if avg_g < 4 || avg_r == 0 || avg_b == 0 {
            AwbGains::UNITY
        } else {
            AwbGains {
                r_q8: ((avg_g * 256) / avg_r).clamp(128, 768) as u16,
                g_q8: 256,
                b_q8: ((avg_g * 256) / avg_b).clamp(128, 768) as u16,
            }
        }
    } else {
        cfg.manual_wb
    };

    for dy in 0..dst_h {
        let sy = (dy * src_h) / dst_h;
        let dst_row_off = dy * dst_stride_px * 4;
        for dx in 0..dst_w {
            let sx = (dx * src_w) / dst_w;
            let (r10, g10, b10) = demosaic_pixel_10(&sample, src_w, src_h, sx, sy, cfg.pattern);
            let px = finalize_rgb_to_rgba(r10, g10, b10, wb, cfg.apply_srgb_gamma);
            let off = dst_row_off + dx * 4;
            dst_rgba[off..off + 4].copy_from_slice(&px);
        }
    }
    Ok(wb)
}

/// Composites a secondary RGBA8888 camera view onto a primary RGBA8888 framebuffer
/// in Picture-in-Picture (PiP) mode with a crisp 1-pixel white border.
#[allow(clippy::too_many_arguments)]
pub fn composite_pip_rgba(
    primary_rgba: &mut [u8],
    prim_w: usize,
    prim_h: usize,
    prim_stride_px: usize,
    pip_rgba: &[u8],
    pip_w: usize,
    pip_h: usize,
    corner: PipCorner,
    margin_px: usize,
) -> Result<(), HalError> {
    if pip_w == 0
        || pip_h == 0
        || pip_w + margin_px > prim_w
        || pip_h + margin_px > prim_h
        || prim_stride_px < prim_w
        || primary_rgba.len() < prim_stride_px * prim_h * 4
        || pip_rgba.len() < pip_w * pip_h * 4
    {
        return Err(HalError::InvalidAlignment);
    }

    let (x0, y0) = match corner {
        PipCorner::TopLeft => (margin_px, margin_px),
        PipCorner::TopRight => (prim_w - pip_w - margin_px, margin_px),
        PipCorner::BottomLeft => (margin_px, prim_h - pip_h - margin_px),
        PipCorner::BottomRight => (prim_w - pip_w - margin_px, prim_h - pip_h - margin_px),
    };

    for py in 0..pip_h {
        let dst_row = (y0 + py) * prim_stride_px * 4;
        let src_row = py * pip_w * 4;
        for px in 0..pip_w {
            let is_border = px == 0 || py == 0 || px + 1 == pip_w || py + 1 == pip_h;
            let dst_off = dst_row + (x0 + px) * 4;
            if is_border {
                primary_rgba[dst_off..dst_off + 4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
            } else {
                let src_off = src_row + px * 4;
                primary_rgba[dst_off..dst_off + 4]
                    .copy_from_slice(&pip_rgba[src_off..src_off + 4]);
            }
        }
    }
    Ok(())
}

/// Computes an 8-bit horizontal stereo disparity map (`0..=max_disparity`) between aligned
/// Rear Main (`left_rgba`) and Rear Ultrawide (`right_rgba`) preview frames via 3×3 SAD matching.
pub fn compute_stereo_disparity_sad(
    left_rgba: &[u8],
    right_rgba: &[u8],
    width: usize,
    height: usize,
    max_disparity: u8,
    disparity_out: &mut [u8],
) -> Result<(), HalError> {
    if width < 3
        || height < 3
        || left_rgba.len() < width * height * 4
        || right_rgba.len() < width * height * 4
        || disparity_out.len() < width * height
    {
        return Err(HalError::InvalidAlignment);
    }

    #[inline(always)]
    fn luma(rgba: &[u8], w: usize, x: usize, y: usize) -> i32 {
        let o = (y * w + x) * 4;
        // BT.601 integer luma: (77*R + 150*G + 29*B) >> 8
        ((77 * rgba[o] as i32) + (150 * rgba[o + 1] as i32) + (29 * rgba[o + 2] as i32)) >> 8
    }

    for v in disparity_out[..width * height].iter_mut() {
        *v = 0;
    }

    let max_d = (max_disparity as usize).min(width.saturating_sub(2));
    for y in 1..(height - 1) {
        for x in 1..(width - 1) {
            let mut best_d = 0u8;
            let mut best_sad = i32::MAX;
            let limit_d = max_d.min(x - 1);
            for d in 0..=limit_d {
                let mut sad = 0i32;
                for wy in 0..3 {
                    let sy = y + wy - 1;
                    for wx in 0..3 {
                        let lx = x + wx - 1;
                        let rx = lx - d;
                        sad += (luma(left_rgba, width, lx, sy) - luma(right_rgba, width, rx, sy))
                            .abs();
                    }
                }
                if sad < best_sad {
                    best_sad = sad;
                    best_d = d as u8;
                }
            }
            disparity_out[y * width + x] = best_d;
        }
    }
    Ok(())
}
