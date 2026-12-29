use crate::state::{MAX_GFX_LAYERS, SYSCALL_STATE};
use runtime_loom_gfx::HardwareSurface;

/// Snapshot of a retained compositor layer slot for diagnostics and integration tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositorLayerSnapshot {
    pub layer_id: u32,
    pub width: u32,
    pub height: u32,
    pub screen_x: u32,
    pub screen_y: u32,
    pub z_order: u8,
    pub visible: bool,
    pub valid: bool,
    pub buf_virt: u64,
    pub buf_cap_bytes: usize,
}

/// Returns a deterministic snapshot of retained compositor layer `layer_id` (`1..=14`).
pub fn compositor_layer_snapshot(layer_id: u32) -> Option<CompositorLayerSnapshot> {
    let lid = layer_id as usize;
    if !(1..=MAX_GFX_LAYERS).contains(&lid) {
        return None;
    }
    let st = SYSCALL_STATE.lock();
    let slot = st.gfx_layers[lid - 1];
    Some(CompositorLayerSnapshot {
        layer_id,
        width: slot.width,
        height: slot.height,
        screen_x: slot.screen_x,
        screen_y: slot.screen_y,
        z_order: slot.z_order,
        visible: slot.visible,
        valid: slot.valid,
        buf_virt: slot.buf_virt,
        buf_cap_bytes: slot.buf_cap_bytes,
    })
}

/// Returns and preserves the accumulated compositor screen damage rectangle `(x0, y0, x1, y1)`.
pub fn compositor_damage_snapshot() -> Option<(u32, u32, u32, u32)> {
    SYSCALL_STATE.lock().gfx_damage
}

/// Clears the accumulated compositor screen damage rectangle (for deterministic unit tests).
pub fn clear_compositor_damage_for_test() {
    SYSCALL_STATE.lock().gfx_damage = None;
}

/// Composites a scatter-gather VMO-backed retained layer directly onto `dst` clipped to
/// `(clip_x, clip_y, clip_w, clip_h)` with zero contiguous physical reallocation.
#[allow(clippy::too_many_arguments)]
pub fn composite_scatter_gather_layer(
    backing: &crate::state::VmoBacking,
    hhdm_offset: u64,
    layer_w: u32,
    layer_h: u32,
    dst_x: i32,
    dst_y: i32,
    dst: &mut HardwareSurface,
    clip_x: u32,
    clip_y: u32,
    clip_w: u32,
    clip_h: u32,
    is_bgr: bool,
) {
    if layer_w == 0 || layer_h == 0 || clip_w == 0 || clip_h == 0 || backing.page_size == 0 {
        return;
    }
    let cx0 = (clip_x as i32).max(dst_x).max(0);
    let cy0 = (clip_y as i32).max(dst_y).max(0);
    let cx1 = (clip_x.saturating_add(clip_w) as i32)
        .min(dst_x.saturating_add(layer_w as i32))
        .min(dst.width as i32);
    let cy1 = (clip_y.saturating_add(clip_h) as i32)
        .min(dst_y.saturating_add(layer_h as i32))
        .min(dst.height as i32);
    if cx0 >= cx1 || cy0 >= cy1 {
        return;
    }

    let lw = layer_w as usize;
    let ps = backing.page_size;
    for py in cy0..cy1 {
        let sy = (py - dst_y) as usize;
        for px in cx0..cx1 {
            let sx = (px - dst_x) as usize;
            let byte_off = (sy * lw + sx) * 4;
            let pg_idx = byte_off / ps;
            let pg_off = byte_off % ps;
            let spx = if let Some(Some(pa)) = backing.pages.get(pg_idx) {
                unsafe { *((hhdm_offset + pa.as_u64() + pg_off as u64) as *const u32) }
            } else {
                0
            };
            let a = spx >> 24;
            if a == 0 {
                continue;
            }
            let rgba = if is_bgr {
                ((spx & 0x00FF_FFFF) << 8) | a
            } else {
                ((spx & 0xFF) << 24)
                    | (((spx >> 8) & 0xFF) << 16)
                    | (((spx >> 16) & 0xFF) << 8)
                    | a
            };
            dst.put_pixel_blend(px as u32, py as u32, rgba);
        }
    }
}
