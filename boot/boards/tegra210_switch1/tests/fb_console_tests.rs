use boot_board_tegra210_switch1::devices::display::{
    DC_CMD_DISPLAY_COMMAND, DC_DISP_BACK_PORCH, DC_DISP_CTRL_MODE_C_DISPLAY, DC_DISP_DISP_ACTIVE,
    DC_DISP_FRONT_PORCH, DC_DISP_REF_TO_SYNC, DC_DISP_SYNC_WIDTH,
};
use boot_board_tegra210_switch1::devices::fb_console::{
    COLOR_BG_NAVY, COLOR_FATAL_BG, COLOR_HEADER_BG, COLOR_TEXT_CYAN, COLOR_TEXT_WHITE, FbConsole,
    SWITCH_LOGICAL_HEIGHT, SWITCH_LOGICAL_WIDTH, SWITCH_PHYS_HEIGHT, SWITCH_PHYS_WIDTH,
    landscape_pixel_index, landscape_to_portrait,
};
use boot_board_tegra210_switch1::TegraDisplay;
use boot_stage_core::config::{BootDisplayConfig, BootStageConfig};
use runtime_abi::PixelFormat;

#[test]
fn landscape_to_portrait_coordinates_match_switch1_rotation() {
    // Upright Switch 1 (USB-C at bottom, 90 deg): (lx, ly) -> (px = ly, py = 1279 - lx)
    assert_eq!(landscape_to_portrait(0, 0), (0, 1279));
    assert_eq!(landscape_to_portrait(1279, 0), (0, 0));
    assert_eq!(landscape_to_portrait(0, 719), (719, 1279));
    assert_eq!(landscape_to_portrait(1279, 719), (719, 0));
    assert_eq!(landscape_to_portrait(100, 200), (200, 1179));

    assert_eq!(landscape_pixel_index(0, 0), 1279 * 720);
    assert_eq!(landscape_pixel_index(1279, 719), 719);
    assert_eq!(SWITCH_PHYS_WIDTH, 720);
    assert_eq!(SWITCH_PHYS_HEIGHT, 1280);
    assert_eq!(SWITCH_LOGICAL_WIDTH, 1280);
    assert_eq!(SWITCH_LOGICAL_HEIGHT, 720);
}

#[test]
fn fb_console_renders_landscape_glyphs_banners_and_scrolls_on_portrait_ram_fb() {
    let mut fb = vec![0u32; SWITCH_PHYS_WIDTH * SWITCH_PHYS_HEIGHT];
    let mut con = FbConsole::new(fb.as_mut_ptr());
    con.clear();

    // Every pixel should start filled with DinoForge dark navy
    assert_eq!(fb[landscape_pixel_index(0, 0)], COLOR_BG_NAVY);
    assert_eq!(fb[landscape_pixel_index(640, 360)], COLOR_BG_NAVY);
    assert_eq!(fb[landscape_pixel_index(1279, 719)], COLOR_BG_NAVY);

    // Header banner populates the top landscape strip (ly = 0..44) -> portrait px = 676..=719
    con.draw_header_banner("DinoForgeOS Switch 1", COLOR_HEADER_BG, COLOR_TEXT_CYAN);
    assert_eq!(fb[landscape_pixel_index(4, 4)], COLOR_HEADER_BG);
    // Rendered glyph 'D' at (lx = 16, ly = 14) must light foreground pixels inside portrait FB
    let mut lit_header_pixels = 0usize;
    for lx in 16..32 {
        for ly in 14..30 {
            if fb[landscape_pixel_index(lx, ly)] == COLOR_TEXT_CYAN {
                lit_header_pixels += 1;
            }
        }
    }
    assert!(lit_header_pixels > 20, "expected crisp 2x 'D' glyph pixels in header");

    // Normal status log line advances cursor and draws cyan/white glyph pixels
    con.write_str("[DINOBOOT-STAGE1] AArch64 EL1 online\n");
    assert_eq!(con.cursor(), (0, 1));
    let mut lit_body_pixels = 0usize;
    for lx in 16..640 {
        for ly in 56..72 {
            if fb[landscape_pixel_index(lx, ly)] == COLOR_TEXT_CYAN {
                lit_body_pixels += 1;
            }
        }
    }
    assert!(lit_body_pixels > 100, "expected rendered status line pixels");

    // FATAL text automatically paints bright-red header banner
    con.write_str("[DINOBOOT-STAGE1] FATAL: test error\n");
    assert_eq!(fb[landscape_pixel_index(4, 4)], COLOR_FATAL_BG);

    // Single-pixel verification at explicit landscape location
    con.put_pixel(321, 123, COLOR_TEXT_WHITE);
    let (px, py) = landscape_to_portrait(321, 123);
    assert_eq!(fb[py * SWITCH_PHYS_WIDTH + px], COLOR_TEXT_WHITE);

    // Scrolling beyond bottom row keeps cursor clamped on last row without panicking
    let (_, max_rows) = con.dimensions_cells();
    for _ in 0..(max_rows + 5) {
        con.write_str("scroll line\n");
    }
    assert_eq!(con.cursor().1, max_rows - 1);
}

#[test]
fn tegra_display_programs_fixed_i2c1_new_master_fsm_and_dc0_timings() {
    let mut dc = vec![0u32; 0x2400 / 4];
    let mut dsi = vec![0u32; 0x200 / 4];
    let mut i2c1 = vec![0u32; 0x100 / 4];
    let mut gpio = vec![0u32; 0x600 / 4];
    let mut pwm = vec![0u32; 0x40 / 4];

    let mut cfg = BootStageConfig::DEFAULT;
    cfg.dc_base = dc.as_mut_ptr() as u64;
    cfg.dsi_base = dsi.as_mut_ptr() as u64;
    cfg.display = BootDisplayConfig {
        enabled: true,
        width: 720,
        height: 1280,
        stride_pixels: 720,
        bpp: 32,
        framebuffer_base: 0xC000_0000,
        backlight_pwm_base: pwm.as_mut_ptr() as u64,
        backlight_duty: 180,
        dsi_lanes: 4,
    };

    let mut disp = TegraDisplay::from_config(&cfg)
        .with_i2c1_base(i2c1.as_mut_ptr() as u64)
        .with_gpio_base(gpio.as_mut_ptr() as u64);
    let fb = disp
        .init_from_config(&cfg.display, 0xffff_8000_0000_0000, PixelFormat::Bgr888, &[], &[])
        .unwrap()
        .unwrap();
    assert_eq!((fb.width, fb.height, fb.phys_base), (720, 1280, 0xC000_0000));

    // Verify fixed Tegra210 I2C1 NEW_MASTER_FSM | DEBOUNCE_4T | NORMAL_MODE_GO and CONFIG_LOAD=0x25
    assert_eq!(i2c1[0], (1 << 1) | (2 << 12) | (1 << 11) | (1 << 9));
    assert_eq!(i2c1[0x8C / 4], 0x25);

    // Verify DC0 exact Switch 1 sync/porch/active timings & continuous display command
    assert_eq!(dc[(DC_DISP_REF_TO_SYNC / 4) as usize], (1 << 16) | 0);
    assert_eq!(dc[(DC_DISP_SYNC_WIDTH / 4) as usize], (1 << 16) | 72);
    assert_eq!(dc[(DC_DISP_BACK_PORCH / 4) as usize], (9 << 16) | 72);
    assert_eq!(dc[(DC_DISP_FRONT_PORCH / 4) as usize], (10 << 16) | 136);
    assert_eq!(dc[(DC_DISP_DISP_ACTIVE / 4) as usize], (1280 << 16) | 720);
    assert_eq!(dc[(DC_CMD_DISPLAY_COMMAND / 4) as usize], DC_DISP_CTRL_MODE_C_DISPLAY);
}
