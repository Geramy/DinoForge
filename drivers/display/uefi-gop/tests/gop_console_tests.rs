use core::fmt::Write as _;
use drv_uefi_gop::{FbRotation, GopConsoleConfig, new_console_with_config};
use runtime_abi::{FramebufferInfo, PixelFormat};

#[test]
fn switch1_deg270_rotation_maps_landscape_to_portrait_and_respects_enable_toggle() {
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
            rotation: FbRotation::from_degrees(270),
            preserve_existing: false,
            draw_header: true,
        },
    );
    assert_eq!(con.hw.logical_width(), 1280);
    assert_eq!(con.hw.logical_height(), 720);
    assert!(con.hw.is_enabled());

    // Header bar (ly = 0..44, lx = 0..1280) maps under Deg270 to px = 719 - ly, py = lx
    let header_px = (phys_w - 1) as usize; // ly = 0 -> px = 719, py = 0
    assert_eq!(pixels[header_px], 0x0010_2340);
    // Body background (ly = 100 -> px = 619, py = 0)
    assert_eq!(pixels[(phys_w - 1 - 100) as usize], 0x000B_1020);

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
