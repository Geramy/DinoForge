//! Pure `#![no_std]` Fast Software ISP Pipeline:
//! - MIPI CSI-2 RAW10 / RAW12 Bayer unpacking
//! - Grey-World Auto White Balance (fixed-point Q8.8)
//! - Bilinear RGGB / BGGR / GRBG / GBRG Bayer demosaic + black-level subtraction
//! - Exact compile-time IEC 61966-2-1 sRGB Gamma LUT (10-bit linear -> 8-bit sRGB)
//! - Direct zero-alloc fused downscale into RGBA8888 preview/framebuffer surfaces
//! - Dual-Back Camera Picture-in-Picture (PiP) compositor & Stereo SAD Disparity estimator


mod raw_pack;
mod stereo;
mod types;
pub use raw_pack::*;
pub use stereo::*;
pub use types::*;

use kernel_hal::HalError;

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

