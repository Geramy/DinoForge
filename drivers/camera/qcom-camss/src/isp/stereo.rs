use super::types::PipCorner;
use kernel_hal::HalError;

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
