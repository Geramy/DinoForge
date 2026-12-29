//! Crisp Anti-Aliased SDF Vector Icon Library for `runtime-loom-gfx`.
//!
//! Every icon scales cleanly from 14px status bar indicators up to 64px+ dock & home squircles
//! using pure SDF anti-aliased primitives (`#![no_std]`, zero assets, zero heap).

mod apps;
mod system;

use crate::surface::HardwareSurface;

/// Draws an anti-aliased vector icon (`icon_id`) cleanly inside `(x, y, w, h)` using `primary`
/// and optional `accent` RGBA colors.
pub fn draw_vector_icon(
    s: &mut HardwareSurface,
    icon_id: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    primary: u32,
    accent: u32,
) {
    if w < 6 || h < 6 {
        return;
    }
    let sec = if accent != 0 { accent } else { primary };
    let cx = x + w / 2;
    let cy = y + h / 2;
    let stroke = (w.min(h) / 11).clamp(1, 4);

    if apps::draw_app_icon(s, icon_id, x, y, w, h, cx, cy, stroke, primary, sec) {
        return;
    }
    system::draw_system_icon(s, icon_id, x, y, w, h, cx, cy, stroke, primary, sec);
}
