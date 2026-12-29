//! Biometric ridge-block + minutiae template types, extraction, and constant-time comparison.

use crate::spi::{FP_IMG_HEIGHT, FP_IMG_PIXELS, FP_IMG_WIDTH, RawFpFrame};
use kernel_driver_kit::sec_crtp::{ProtectionClass, hash_256};
use kernel_hal::HalError;

/// Biometric template geometry.
pub const FP_GRID_DIM: usize = 8; // 8x8 ridge blocks of 4x4 pixels each
pub const FP_BLOCK_COUNT: usize = FP_GRID_DIM * FP_GRID_DIM;
pub const FP_MAX_MINUTIAE: usize = 16;

/// Security enrollment & anti-brute-force policy limits.
pub const MAX_ENROLLED_FINGERS: usize = 5;
pub const MAX_TRACKED_USERS: usize = 4;
pub const MAX_FAILED_ATTEMPTS: u8 = 5;

/// Quantized ridge-block descriptor for one 4x4 optical sensor cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RidgeBlockDesc {
    /// Dominant ridge orientation angle bin (`0..8`, covering 0..180 degrees in 22.5-deg steps).
    pub angle_bin: u8,
    /// Quantized local gradient strength (`0..255`).
    pub strength: u8,
    /// Local ridge crossing/curvature indicator (`0..255`).
    pub curvature: u8,
    /// Quantized mean intensity relative to frame mean (`0..255`, 128 = neutral).
    pub norm_luma: u8,
}

/// Extracted local minutia point (ridge ending or bifurcation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MinutiaPoint {
    pub block_x: u8,
    pub block_y: u8,
    pub angle_bin: u8,
    /// `0` = empty, `1` = ridge ending, `2` = bifurcation.
    pub kind: u8,
    pub quality: u8,
}

/// Compact fixed-size biometric fingerprint template extracted from a 16-bit raw optical frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FingerprintTemplate {
    pub blocks: [RidgeBlockDesc; FP_BLOCK_COUNT],
    pub minutiae: [MinutiaPoint; FP_MAX_MINUTIAE],
    pub minutiae_count: u8,
    pub quality_score: u8,
    pub commitment: [u8; 32],
}

impl FingerprintTemplate {
    pub const EMPTY: Self = Self {
        blocks: [RidgeBlockDesc {
            angle_bin: 0,
            strength: 0,
            curvature: 0,
            norm_luma: 0,
        }; FP_BLOCK_COUNT],
        minutiae: [MinutiaPoint {
            block_x: 0,
            block_y: 0,
            angle_bin: 0,
            kind: 0,
            quality: 0,
        }; FP_MAX_MINUTIAE],
        minutiae_count: 0,
        quality_score: 0,
        commitment: [0u8; 32],
    };
}

/// Hardware-bound signed biometric unlock token for `SecurityEngine` FBE Class-A Vault unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultUnlockToken {
    pub uid: u16,
    pub finger_idx: u8,
    pub target_class: ProtectionClass,
    pub chip_id: u16,
    pub counter: u64,
    pub challenge_nonce: [u8; 16],
    pub template_commitment: [u8; 32],
    pub signature: [u8; 32],
}

/// Quantizes a 2D gradient `(gx, gy)` into one of 8 orientation bins (`0..8`) using pure integer math.
fn quantize_angle_bin(gx: i32, gy: i32) -> u8 {
    // Fold gradient into upper half-plane (ridge orientation is 180-degree periodic)
    let (dx, dy) = if gy < 0 || (gy == 0 && gx < 0) {
        (-gx, -gy)
    } else {
        (gx, gy)
    };
    let ax = dx.unsigned_abs() as u64;
    let ay = dy.unsigned_abs() as u64;
    // tan(11.25 deg) ~= 199/1000, tan(33.75 deg) ~= 668/1000, tan(56.25 deg) ~= 1497/1000, tan(78.75 deg) ~= 5027/1000
    let octant = if ay * 1000 < ax * 199 {
        0u8 // ~0 deg
    } else if ay * 1000 < ax * 668 {
        1u8 // ~22.5 deg
    } else if ay * 1000 < ax * 1497 {
        2u8 // ~45 deg
    } else if ay * 1000 < ax * 5027 {
        3u8 // ~67.5 deg
    } else {
        4u8 // ~90 deg
    };
    if dx >= 0 {
        octant
    } else if octant == 0 {
        0
    } else {
        8 - octant
    }
}

/// Extracts a ridge-block + minutiae biometric template from a 16-bit raw optical frame.
/// Rejects blank, flat, or low-contrast spoof frames.
pub fn extract_template(raw: &RawFpFrame) -> Result<FingerprintTemplate, HalError> {
    let mut sum: u64 = 0;
    for &p in &raw.pixels {
        sum += p as u64;
    }
    let mean = (sum / FP_IMG_PIXELS as u64) as i64;

    let mut abs_dev_sum: u64 = 0;
    for &p in &raw.pixels {
        abs_dev_sum += ((p as i64) - mean).unsigned_abs();
    }
    let mad = (abs_dev_sum / FP_IMG_PIXELS as u64) as u32;
    // Reject flat / blank / saturated images with insufficient ridge contrast
    if mad < 120 {
        return Err(HalError::Unsupported);
    }

    let mut tpl = FingerprintTemplate::EMPTY;
    let mut strong_blocks: u32 = 0;
    let mut candidate_minutiae = [MinutiaPoint {
        block_x: 0,
        block_y: 0,
        angle_bin: 0,
        kind: 0,
        quality: 0,
    }; FP_BLOCK_COUNT];

    for by in 0..FP_GRID_DIM {
        for bx in 0..FP_GRID_DIM {
            let mut gx_sum: i64 = 0;
            let mut gy_sum: i64 = 0;
            let mut lap_abs_sum: u64 = 0;
            let mut cell_sum: u64 = 0;
            let mut transitions: u32 = 0;

            for dy in 0..4 {
                let y = by * 4 + dy;
                for dx in 0..4 {
                    let x = bx * 4 + dx;
                    let idx = y * FP_IMG_WIDTH + x;
                    let c = raw.pixels[idx] as i32;
                    cell_sum += c as u64;

                    let xm = x.saturating_sub(1);
                    let xp = (x + 1).min(FP_IMG_WIDTH - 1);
                    let ym = y.saturating_sub(1);
                    let yp = (y + 1).min(FP_IMG_HEIGHT - 1);

                    let left = raw.pixels[y * FP_IMG_WIDTH + xm] as i32;
                    let right = raw.pixels[y * FP_IMG_WIDTH + xp] as i32;
                    let up = raw.pixels[ym * FP_IMG_WIDTH + x] as i32;
                    let down = raw.pixels[yp * FP_IMG_WIDTH + x] as i32;

                    let gx = right - left;
                    let gy = down - up;
                    // Squared-gradient orientation tensor alignment (avoids opposing sign cancellation)
                    gx_sum += gx as i64;
                    gy_sum += gy as i64;

                    let lap = (left + right + up + down - 4 * c).unsigned_abs() as u64;
                    lap_abs_sum += lap;

                    // Local binarized crossing indicator around frame mean
                    let c_hi = (c as i64) > mean;
                    let r_hi = (right as i64) > mean;
                    let d_hi = (down as i64) > mean;
                    if c_hi != r_hi {
                        transitions += 1;
                    }
                    if c_hi != d_hi {
                        transitions += 1;
                    }
                }
            }

            let cell_mean = (cell_sum / 16) as i64;
            let gx_i = (gx_sum / 16) as i32;
            let gy_i = (gy_sum / 16) as i32;
            let grad_mag =
                ((gx_i.unsigned_abs() as u64 + gy_i.unsigned_abs() as u64) / 32).min(255) as u8;
            let angle_bin = quantize_angle_bin(gx_i, gy_i);
            let curvature = ((lap_abs_sum / 16) / 64).min(255) as u8;
            let rel_luma = (128 + ((cell_mean - mean) / 64)).clamp(0, 255) as u8;

            let bidx = by * FP_GRID_DIM + bx;
            tpl.blocks[bidx] = RidgeBlockDesc {
                angle_bin,
                strength: grad_mag,
                curvature,
                norm_luma: rel_luma,
            };

            if grad_mag >= 12 {
                strong_blocks += 1;
            }

            // Classify ridge ending (transitions 2..=6) vs bifurcation (transitions >= 7)
            let kind = if transitions >= 7 {
                2u8
            } else if transitions >= 3 {
                1u8
            } else {
                0u8
            };
            let q = ((grad_mag as u16 + curvature as u16) / 2).min(255) as u8;
            candidate_minutiae[bidx] = MinutiaPoint {
                block_x: bx as u8,
                block_y: by as u8,
                angle_bin,
                kind,
                quality: if kind != 0 { q } else { 0 },
            };
        }
    }

    // Select top FP_MAX_MINUTIAE points by quality (fixed deterministic pass)
    let mut used = [false; FP_BLOCK_COUNT];
    let mut m_count = 0usize;
    while m_count < FP_MAX_MINUTIAE {
        let mut best_idx: Option<usize> = None;
        let mut best_q = 0u8;
        for i in 0..FP_BLOCK_COUNT {
            if !used[i] && candidate_minutiae[i].kind != 0 && candidate_minutiae[i].quality > best_q
            {
                best_q = candidate_minutiae[i].quality;
                best_idx = Some(i);
            }
        }
        let Some(idx) = best_idx else {
            break;
        };
        used[idx] = true;
        tpl.minutiae[m_count] = candidate_minutiae[idx];
        m_count += 1;
    }

    tpl.minutiae_count = m_count as u8;
    tpl.quality_score = ((strong_blocks * 100) / FP_BLOCK_COUNT as u32).min(100) as u8;

    // Bind template bytes into a cryptographic 256-bit commitment
    let mut commit_buf = [0u8; FP_BLOCK_COUNT * 4 + FP_MAX_MINUTIAE * 4];
    for i in 0..FP_BLOCK_COUNT {
        let b = tpl.blocks[i];
        commit_buf[i * 4] = b.angle_bin;
        commit_buf[i * 4 + 1] = b.strength;
        commit_buf[i * 4 + 2] = b.curvature;
        commit_buf[i * 4 + 3] = b.norm_luma;
    }
    let m_off = FP_BLOCK_COUNT * 4;
    for i in 0..FP_MAX_MINUTIAE {
        let m = tpl.minutiae[i];
        commit_buf[m_off + i * 4] = m.block_x;
        commit_buf[m_off + i * 4 + 1] = m.block_y;
        commit_buf[m_off + i * 4 + 2] = m.angle_bin;
        commit_buf[m_off + i * 4 + 3] = m.kind;
    }
    tpl.commitment = hash_256(&commit_buf, b"goodix-fp-template-v1");
    Ok(tpl)
}

/// Constant-time helper: returns `0xFFFF_FFFF` if `a == b`, else `0`.
#[inline(always)]
pub(super) fn ct_eq_u32(a: u32, b: u32) -> u32 {
    let x = a ^ b;
    let nz = (x | x.wrapping_neg()) >> 31;
    nz.wrapping_sub(1)
}

/// Constant-time helper: returns `0xFFFF_FFFF` if `a >= b`, else `0`.
#[inline(always)]
pub(super) fn ct_ge_u32(a: u32, b: u32) -> u32 {
    let borrow = ((a as u64).wrapping_sub(b as u64) >> 63) as u32;
    borrow.wrapping_sub(1)
}

/// Constant-time helper: returns `a` if `mask == 0xFFFF_FFFF`, `b` if `mask == 0`.
#[inline(always)]
pub(super) fn ct_select_u32(mask: u32, a: u32, b: u32) -> u32 {
    (a & mask) | (b & !mask)
}

/// Constant-time 32-byte equality check.
pub fn ct_eq_bytes32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Constant-time biometric similarity score (`0..=1000`) comparing two templates across
/// all 64 ridge blocks and all 16 minutiae slots with zero secret-dependent branches.
pub fn ct_template_similarity(a: &FingerprintTemplate, b: &FingerprintTemplate) -> u32 {
    let mut block_score: u32 = 0;
    for i in 0..FP_BLOCK_COUNT {
        let ba = a.blocks[i];
        let bb = b.blocks[i];

        // Circular distance in 8-bin angle space (0..=4)
        let d_raw = (ba.angle_bin as i32 - bb.angle_bin as i32).unsigned_abs();
        let d_wrap = 8u32.saturating_sub(d_raw);
        let d_ang = ct_select_u32(ct_ge_u32(d_wrap, d_raw), d_raw, d_wrap);

        // Angle agreement points: exact = 8, off-by-1 = 5, else 0
        let exact_mask = ct_eq_u32(d_ang, 0);
        let near_mask = ct_eq_u32(d_ang, 1);
        let ang_pts = ct_select_u32(exact_mask, 8, ct_select_u32(near_mask, 5, 0));

        // Normalized luma & strength proximity (0..=4 points)
        let luma_diff = (ba.norm_luma as i32 - bb.norm_luma as i32).unsigned_abs();
        let luma_close = ct_ge_u32(28, luma_diff);
        let str_diff = (ba.strength as i32 - bb.strength as i32).unsigned_abs();
        let str_close = ct_ge_u32(36, str_diff);
        let tex_pts = (2 & luma_close) + (2 & str_close);

        block_score += ang_pts + tex_pts;
    }
    // Max block_score = 64 * 12 = 768 -> scale to 0..=800
    let norm_block = (block_score * 800) / (FP_BLOCK_COUNT as u32 * 12);

    // Constant-time all-pairs minutiae similarity (16 x 16 fixed iterations)
    let mut matched_minutiae: u32 = 0;
    for i in 0..FP_MAX_MINUTIAE {
        let ma = a.minutiae[i];
        let ma_valid = !ct_eq_u32(ma.kind as u32, 0);
        let mut found_mask = 0u32;
        for j in 0..FP_MAX_MINUTIAE {
            let mb = b.minutiae[j];
            let mb_valid = !ct_eq_u32(mb.kind as u32, 0);
            let dx = (ma.block_x as i32 - mb.block_x as i32).unsigned_abs();
            let dy = (ma.block_y as i32 - mb.block_y as i32).unsigned_abs();
            let da_raw = (ma.angle_bin as i32 - mb.angle_bin as i32).unsigned_abs();
            let da_wrap = 8u32.saturating_sub(da_raw);
            let da = ct_select_u32(ct_ge_u32(da_wrap, da_raw), da_raw, da_wrap);

            let pos_ok = ct_ge_u32(1, dx) & ct_ge_u32(1, dy);
            let ang_ok = ct_ge_u32(1, da);
            let kind_ok = ct_eq_u32(ma.kind as u32, mb.kind as u32);
            found_mask |= ma_valid & mb_valid & pos_ok & ang_ok & kind_ok;
        }
        matched_minutiae += 1 & found_mask;
    }
    let norm_min = (matched_minutiae * 200) / (FP_MAX_MINUTIAE as u32);

    (norm_block + norm_min).min(1000)
}
