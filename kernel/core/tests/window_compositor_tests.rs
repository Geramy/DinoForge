//! Compositor dirty-rect layer upload, RGBA/BGRA swizzle, clipping, and Window Handle ABI tests.

use kernel_core::{blit_user_rect_into_layer, swizzle_rb};
use runtime_abi::syscall::{
    CapId, DeviceId, GfxSurfaceBlitAbi, SyscallNr, WIN_EV_CLOSE, WIN_EV_FOCUS, WIN_EV_NONE,
    WIN_EV_OSK_HEIGHT, WIN_EV_RESIZE, WIN_FLAG_BGR8, WIN_FLAG_GLASS_CHROME, WIN_FLAG_LOOM_GPU,
    WindowEventMsg, WindowHandleAbi, WindowPresentMsg,
};

#[test]
fn window_handle_and_blit_abi_sizes_and_constants() {
    assert_eq!(SyscallNr::GfxBlitLayer as u64, 76);

    assert_eq!(core::mem::size_of::<GfxSurfaceBlitAbi>(), 40);
    assert_eq!(core::mem::align_of::<GfxSurfaceBlitAbi>(), 8);

    assert_eq!(core::mem::size_of::<WindowHandleAbi>(), 48);
    assert_eq!(core::mem::align_of::<WindowHandleAbi>(), 4);

    assert_eq!(core::mem::size_of::<WindowEventMsg>(), 32);
    assert_eq!(core::mem::align_of::<WindowEventMsg>(), 8);

    assert_eq!(core::mem::size_of::<WindowPresentMsg>(), 32);
    assert_eq!(core::mem::align_of::<WindowPresentMsg>(), 4);

    assert_eq!(WIN_FLAG_BGR8, 1);
    assert_eq!(WIN_FLAG_LOOM_GPU, 2);
    assert_eq!(WIN_FLAG_GLASS_CHROME, 4);

    assert_eq!(WIN_EV_NONE, 0);
    assert_eq!(WIN_EV_RESIZE, 10);
    assert_eq!(WIN_EV_FOCUS, 11);
    assert_eq!(WIN_EV_CLOSE, 12);
    assert_eq!(WIN_EV_OSK_HEIGHT, 13);

    let handle = WindowHandleAbi {
        window_id: 1,
        layer_id: 4,
        surface_vmo: CapId(0x100),
        event_channel: CapId(0x101),
        present_channel: CapId(0x102),
        gpu_device_id: DeviceId(3),
        width: 1280,
        height: 800,
        stride_pixels: 1280,
        scale_milli: 1000,
        flags: WIN_FLAG_BGR8 | WIN_FLAG_LOOM_GPU | WIN_FLAG_GLASS_CHROME,
        form_factor: 0,
    };
    assert_eq!(handle.layer_id, 4);
    assert_eq!(handle.flags, 7);
}

#[test]
fn dirty_rect_blit_same_format_copies_subrect_and_unions_damage() {
    // 8x6 destination layer initialized with sentinel pixel 0x11223344
    let mut dst = [0x1122_3344u32; 8 * 6];
    // Source buffer with stride 5 (wider than 3px dirty rect) and 2 rows
    let src: [u32; 10] = [
        0xFFAA_BBCC, 0xFF01_0203, 0xFF04_0506, 0xDEAD_BEEF, 0xDEAD_BEEF,
        0xFF10_2030, 0xFF40_5060, 0xFF70_8090, 0xDEAD_BEEF, 0xDEAD_BEEF,
    ];

    let res = blit_user_rect_into_layer(
        &src,
        5,     // src_stride
        true,  // src_is_bgr
        &mut dst,
        8,     // dst_width
        6,     // dst_height
        true,  // dst_is_bgr
        2,     // dst_x
        3,     // dst_y
        3,     // width
        2,     // height
        100,   // layer_screen_x
        50,    // layer_screen_y
        1280,  // screen_width
        800,   // screen_height
        None,  // cur_damage
    );

    assert_eq!(res.pixels_copied, 6);
    assert_eq!(res.clipped_rect, (2, 3, 3, 2));
    assert_eq!(res.screen_damage, Some((102, 53, 105, 55)));

    // Untouched border pixels remain intact
    assert_eq!(dst[0], 0x1122_3344);
    assert_eq!(dst[3 * 8 + 1], 0x1122_3344);
    assert_eq!(dst[3 * 8 + 5], 0x1122_3344);
    // Copied rows match exact source pixels
    assert_eq!(dst[3 * 8 + 2], 0xFFAA_BBCC);
    assert_eq!(dst[3 * 8 + 3], 0xFF01_0203);
    assert_eq!(dst[3 * 8 + 4], 0xFF04_0506);
    assert_eq!(dst[4 * 8 + 2], 0xFF10_2030);
    assert_eq!(dst[4 * 8 + 3], 0xFF40_5060);
    assert_eq!(dst[4 * 8 + 4], 0xFF70_8090);
}

#[test]
fn dirty_rect_blit_swizzles_rgba_to_bgra_and_preserves_alpha_and_green() {
    // Little-endian RGBA8 pixel bytes [R=0x11, G=0x22, B=0x33, A=0xCC] -> 0xCC33_2211
    let rgba_px: u32 = 0xCC33_2211;
    // Expected BGRA8 pixel bytes [B=0x33, G=0x22, R=0x11, A=0xCC] -> 0xCC11_2233
    let expected_bgra: u32 = 0xCC11_2233;
    assert_eq!(swizzle_rb(rgba_px), expected_bgra);
    assert_eq!(swizzle_rb(expected_bgra), rgba_px);

    let src = [rgba_px, 0x80FF_7700, 0xFF00_AA55, 0x0012_3456];
    let mut dst = [0u32; 4 * 4];

    let res = blit_user_rect_into_layer(
        &src,
        2,
        false, // RGBA source
        &mut dst,
        4,
        4,
        true,  // BGRA destination
        1,
        1,
        2,
        2,
        20,
        30,
        800,
        600,
        Some((10, 10, 15, 15)),
    );

    assert_eq!(res.pixels_copied, 4);
    assert_eq!(res.clipped_rect, (1, 1, 2, 2));
    // Union of (10,10)-(15,15) and (21,31)-(23,33) -> (10,10)-(23,33)
    assert_eq!(res.screen_damage, Some((10, 10, 23, 33)));

    assert_eq!(dst[1 * 4 + 1], expected_bgra);
    assert_eq!(dst[1 * 4 + 2], 0x8000_77FF);
    assert_eq!(dst[2 * 4 + 1], 0xFF55_AA00);
    assert_eq!(dst[2 * 4 + 2], 0x0056_3412);
}

#[test]
fn dirty_rect_blit_clips_cleanly_at_layer_and_screen_boundaries() {
    let mut dst = [0u32; 4 * 4];
    let src = [0xFFFF_00AAu32; 4 * 4];

    // Request 4x4 at (2, 3) into a 4x4 layer -> clips to 2x1!
    // Layer at screen (1279, 798) on 1280x800 screen -> screen_x + dst_x = 1281 >= 1280 -> clipped!
    let res = blit_user_rect_into_layer(
        &src,
        4,
        true,
        &mut dst,
        4,
        4,
        true,
        2,
        3,
        4,
        4,
        1276,
        796,
        1280,
        800,
        None,
    );

    assert_eq!(res.pixels_copied, 2);
    assert_eq!(res.clipped_rect, (2, 3, 2, 1));
    // Layer at (1276,796) + (2,3) = (1278,799), size 2x1 -> (1278,799)-(1280,800)
    assert_eq!(res.screen_damage, Some((1278, 799, 1280, 800)));
    assert_eq!(dst[3 * 4 + 2], 0xFFFF_00AA);
    assert_eq!(dst[3 * 4 + 3], 0xFFFF_00AA);
    assert_eq!(dst[3 * 4 + 1], 0);

    // Completely out-of-bounds dst_x/dst_y is a safe no-op
    let oob = blit_user_rect_into_layer(
        &src,
        4,
        true,
        &mut dst,
        4,
        4,
        true,
        4,
        0,
        2,
        2,
        0,
        0,
        1280,
        800,
        res.screen_damage,
    );
    assert_eq!(oob.pixels_copied, 0);
    assert_eq!(oob.screen_damage, res.screen_damage);
}
