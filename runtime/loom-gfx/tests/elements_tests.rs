use runtime_abi::syscall::{GFX_OP_ROUNDED_RECT, ICON_TERMINAL};
use runtime_loom_gfx::{
    Circle, Cursor, DirtyRect, FrostedGlass, GfxElement, Gradient, HardwareSurface, RoundedRect,
    Shadow, Sprite, Stroke, Text,
};

fn render_generic<E: GfxElement>(surf: &mut HardwareSurface, elem: &E) -> DirtyRect {
    surf.draw_element(elem)
}

#[test]
fn crtp_gfx_element_dirty_rect_clamping_and_union_tracking() {
    let mut fb = [0u32; 160 * 120];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 160, 120, 160, true);
    assert!(surf.dirty_rect().is_empty());

    let r1 = RoundedRect::new(10, 12, 40, 24, 6, 0x3366_FFFF);
    let d1 = render_generic(&mut surf, &r1);
    assert_eq!(d1, DirtyRect::new(10, 12, 40, 24));
    assert_eq!(r1.emit_cmd().unwrap().op, GFX_OP_ROUNDED_RECT);

    // Partially out-of-bounds element must clamp dirty rect strictly to surface dimensions.
    let c1 = Circle::new(140, 100, 40, 0, 0xFF44_22FF, 0);
    let d2 = render_generic(&mut surf, &c1);
    assert_eq!(d2, DirtyRect::new(140, 100, 20, 20));

    let union = surf.take_dirty();
    assert_eq!(union, DirtyRect::new(10, 12, 150, 108));
    assert!(surf.dirty_rect().is_empty());
}

#[test]
fn rounded_rect_has_true_circular_anti_aliased_corners() {
    let mut fb = [0u32; 64 * 64];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 64, 64, 64, true);

    // Black background, white rounded rect with r=16 at (8, 8, 48, 48)
    let card = RoundedRect::new(8, 8, 48, 48, 16, 0xFFFF_FFFF);
    render_generic(&mut surf, &card);

    // Exterior corner pixel at (8, 8) is strictly outside the r=16 quarter-circle -> remains black.
    assert_eq!(surf.get_rgb(8, 8), (0, 0, 0));
    // Center of rounded rect is fully opaque white.
    assert_eq!(surf.get_rgb(32, 32), (255, 255, 255));

    // Pixel on the circular arc at (13, 13): distance from corner center (24, 24) is sqrt(10.5^2+10.5^2) ≈ 14.85
    // (radius = 16 -> inside by ~1.15px) vs (12, 12): sqrt(11.5^2+11.5^2) ≈ 16.26 -> fractional AA coverage!
    let aa_px = surf.get_rgb(12, 12);
    assert!(
        aa_px.0 > 0 && aa_px.0 < 255,
        "expected smooth partial AA coverage on circular corner, got {:?}",
        aa_px
    );
    // Symmetric across the other three corners: (51, 12), (12, 51), (51, 51)
    assert_eq!(surf.get_rgb(51, 12), aa_px);
    assert_eq!(surf.get_rgb(12, 51), aa_px);
    assert_eq!(surf.get_rgb(51, 51), aa_px);
}

#[test]
fn frosted_glass_blurs_backdrop_without_outer_halo_or_double_stroke() {
    let mut fb = [0u32; 120 * 80];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 120, 80, 120, true);

    // Paint a high-contrast checkerboard behind the glass panel so blur averages it cleanly.
    for y in 0..80u32 {
        for x in 0..120u32 {
            let col = if ((x / 4) + (y / 4)) % 2 == 0 {
                0x2080_FFFF
            } else {
                0x1020_40FF
            };
            surf.put_pixel_blend(x, y, col);
        }
    }
    let before_outside = surf.get_rgb(10, 10);
    let before_corner = surf.get_rgb(20, 16);

    let glass = FrostedGlass::new(20, 16, 80, 48, 12, 0x1622_35B0, 0xFFFF_FFFF);
    render_generic(&mut surf, &glass);

    // Outside the rounded silhouette corner at (20, 16), the pixel must NOT get any muddy halo!
    assert_eq!(surf.get_rgb(20, 16), before_corner);
    assert_eq!(surf.get_rgb(10, 10), before_outside);

    // Top inner rim should be brighter than bottom inner rim (directional lighting, no harsh double bottom line).
    let top_rim = surf.get_rgb(60, 17);
    let bot_rim = surf.get_rgb(60, 62);
    assert!(
        top_rim.0 as u32 + top_rim.1 as u32 + top_rim.2 as u32
            > bot_rim.0 as u32 + bot_rim.1 as u32 + bot_rim.2 as u32
    );
}

#[test]
fn drop_shadow_feathers_outside_and_skips_interior_core() {
    let mut fb = [0u32; 128 * 128];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 128, 128, 128, true);
    render_generic(&mut surf, &Gradient::rect(0, 0, 128, 128, 0xC8C8_C8FF, 0));

    let shadow = Shadow::new(32, 32, 64, 48, 10, 0x0000_00C0, 12);
    render_generic(&mut surf, &shadow);

    // Interior core of casting rect is untouched (prevents muddying translucent glass cards).
    assert_eq!(surf.get_rgb(64, 56), (200, 200, 200));
    // Immediately beneath bottom edge is darkened, fading smoothly back to (200, 200, 200) past spread.
    let near_bottom = surf.get_rgb(64, 82);
    let far_outside = surf.get_rgb(64, 120);
    assert!(near_bottom.0 < 180);
    assert_eq!(far_outside, (200, 200, 200));
}

#[test]
fn stroke_circle_text_cursor_and_sprite_primitives_rasterize_cleanly() {
    let mut layer_fb = [0u32; 64 * 64];
    let mut layer = HardwareSurface::new_alpha_layer(layer_fb.as_mut_ptr(), 64, 64, 64, true);
    layer.clear_transparent();

    render_generic(&mut layer, &Stroke::new(6, 6, 58, 22, 3, 0x40E0_D0FF, 0x40E0_D080));
    render_generic(&mut layer, &Circle::new(20, 24, 24, 3, 0xFF80_40FF, 0xFF20_60FF));
    let txt = Text::styled(4, 50, 0xFFFF_FFFF, 14, true, "OK");
    assert!(txt.measure_width() > 10);
    render_generic(&mut layer, &txt);

    let mut dst_fb = [0u32; 96 * 96];
    let mut dst = HardwareSurface::new(dst_fb.as_mut_ptr(), 0, 96, 96, 96, true);
    render_generic(&mut dst, &Gradient::aurora(96, 96, 0x0B13_2BFF, 0x1C3F_52FF));
    render_generic(
        &mut dst,
        &Sprite::alpha_layer(&layer, 16, 16, 0, 0, 96, 96, true),
    );
    render_generic(&mut dst, &Sprite::vector_icon(ICON_TERMINAL, 4, 4, 20, 20, 0xFFFF_FFFF, 0x5BC0_BEFF));
    render_generic(&mut dst, &Cursor::new(40, 40));

    // Cursor white border at (40, 40) and jet-black core at (41, 42)
    assert_eq!(dst.get_rgb(40, 40), (255, 255, 255));
    assert_eq!(dst.get_rgb(41, 42), (9, 13, 22));
    assert!(!dst.dirty_rect().is_empty());
}
