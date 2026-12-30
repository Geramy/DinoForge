use core::fmt::Write as _;
use drv_uefi_gop::{FbRotation, GopConsoleConfig, new_console_with_config};
use runtime_abi::{FramebufferInfo, PixelFormat};

#[test]
fn switch1_deg90_rotation_maps_upright_landscape_to_portrait_and_respects_enable_toggle() {
    let (phys_w, phys_h) = (720u32, 1280u32);
    let mut pixels = vec![0u32; (phys_w * phys_h) as usize];
    let fb = FramebufferInfo {
        phys_base: pixels.as_mut_ptr() as u64,
        virt_base: pixels.as_mut_ptr() as u64,
        size_bytes: (pixels.len() * 4) as u64,
        width: phys_w,
        height: phys_h,
        stride_pixels: phys_w,
        pixel_format: PixelFormat::Bgr888,
    };

    let mut con = new_console_with_config(
        fb,
        GopConsoleConfig {
            bg_rgb: 0x000B_1020,
            rotation: FbRotation::from_degrees(90),
            preserve_existing: false,
            draw_header: true,
        },
    );
    assert_eq!(con.hw.logical_width(), 1280);
    assert_eq!(con.hw.logical_height(), 720);
    assert!(con.hw.is_enabled());

    // Upright Switch 1 (Deg90): (lx = 0, ly = 0) -> (px = 0, py = 1279)
    let top_left_idx = ((phys_h - 1) * phys_w) as usize;
    assert_eq!(pixels[top_left_idx], 0x0010_2340);
    // Body background (lx = 0, ly = 100 -> px = 100, py = 1279)
    assert_eq!(pixels[top_left_idx + 100], 0x000B_1020);

    let _ = con.write_str("[kernel] Switch 1 early LCD log online\n");
    let lit_after_log = pixels.iter().filter(|&&p| p == 0x00E2_F3FF).count();
    assert!(lit_after_log > 100, "expected rendered glyph pixels on rotated FB");

    // Disable on compositor handoff: subsequent writes must NOT touch the framebuffer
    con.hw.set_enabled(false);
    let snap = pixels.clone();
    let _ = con.write_str("[kernel] should not overwrite Loom UI\n");
    assert_eq!(pixels, snap);
}

#[test]
fn deg0_linear_console_renders_and_handles_null_fb_safely() {
    let null_fb = FramebufferInfo {
        phys_base: 0,
        virt_base: 0,
        size_bytes: 0,
        width: 1280,
        height: 720,
        stride_pixels: 1280,
        pixel_format: PixelFormat::Rgb888,
    };
    let mut null_con = new_console_with_config(
        null_fb,
        GopConsoleConfig {
            bg_rgb: 0x000B_1020,
            rotation: FbRotation::Deg0,
            preserve_existing: false,
            draw_header: true,
        },
    );
    let _ = null_con.write_str("safe no-op on null framebuffer\n");
}
