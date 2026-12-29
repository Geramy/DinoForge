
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

