use core::sync::atomic::{AtomicU32, Ordering};
use runtime_abi::syscall::LoomGfxCmd;
use runtime_loom_gfx::{
    AmdAqlCmdPacket, AmdHsaChip, AppleM5Chip, DirectScanoutChip, GpuScanoutSurface,
    HardwareSurface, LOOM_OP_FILL_RGBA, LoomChip, LoomDesktopEngine, MemoryUse, build_fill_kernargs,
    chip,
};

#[test]
fn apple_m5_and_amd_hsa_chips_compose_desktop() {
    let mut m5 = LoomDesktopEngine::new(AppleM5Chip::new(), 1920, 1080);
    let mut amd = LoomDesktopEngine::new(AmdHsaChip::new("gfx1201"), 1920, 1080);
    let mut cmds = [LoomGfxCmd::empty(); 8];
    let n = LoomDesktopEngine::<AppleM5Chip>::build_desktop_scene(1920, 1080, &mut cmds);
    assert_eq!(n, 7);
    assert!(m5.render_frame(&cmds[..n], None));
    assert!(amd.render_frame(&cmds[..n], None));
    assert_eq!(m5.chip.completed_dispatches(), 3);
    assert_eq!(amd.chip.completed_packets(), 3);
    assert_eq!(m5.chip.completed_fence(), 3);
    assert_eq!(amd.chip.completed_fence(), 3);
    assert!(m5.chip.last_committed_packet().is_some());
    assert!(amd.chip.last_committed_aql().is_some());
}

#[test]
fn chip_take_returns_real_memory_backed_buffers_and_encodes_aql_with_gpu_scanout() {
    static HOOK_CALLS: AtomicU32 = AtomicU32::new(0);
    fn count_aql(pkt: &AmdAqlCmdPacket) -> bool {
        assert_eq!(pkt.header & 0xFF, chip::HSA_AQL_KERNEL_DISPATCH);
        assert_eq!(pkt.target_surface_iova, 0x0040_8888_0000);
        HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
        true
    }

    let mut chip_dev = AmdHsaChip::new("gfx1151");
    chip_dev.set_submit_hook(count_aql);

    // Verify `take()` returns a real CPU-accessible non-null slice from the chip arena!
    let mut buf = chip_dev.take(256, MemoryUse::FromProcessor);
    assert!(!buf.data.is_null());
    unsafe {
        let s = buf.as_mut_slice().expect("real memory-backed slice");
        s[0] = 0xAB;
        s[63] = 0xCD;
        assert_eq!(buf.as_slice().unwrap()[0], 0xAB);
    }
    chip_dev.give_back(buf);

    // Attach GpuScanoutSurface into LoomDesktopEngine and verify GPU fill kernargs + AQL packets!
    let mut desk = LoomDesktopEngine::new(chip_dev, 1280, 720);
    let gpu_surf = GpuScanoutSurface::new(9, 0xE000_0000, 0x0040_8888_0000, 1280, 720);
    desk.attach_gpu_surface(gpu_surf);

    let mut cmds = [LoomGfxCmd::empty(); 8];
    let n = LoomDesktopEngine::<AmdHsaChip>::build_desktop_scene(1280, 720, &mut cmds);
    assert!(desk.render_frame(&cmds[..n], None));

    assert_eq!(HOOK_CALLS.load(Ordering::Relaxed), 3);
    assert_eq!(desk.gpu_passes_dispatched, 3);
    let ka = desk.last_gpu_fill_kernargs().expect("gpu fill kernargs encoded");
    assert_eq!(ka[0] as u32, LOOM_OP_FILL_RGBA);
    assert_eq!((ka[0] >> 32) as u32, 1280 * 720);
    assert_eq!(ka[3], 0x0040_8888_0000);
    assert_eq!(ka[4], 0x0B13_2BFF);
}

#[test]
fn direct_scanout_draws_desktop_into_hardware_buffer() {
    let mut fb = [0u32; 320 * 200];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0xE000_0000, 320, 200, 320, true);
    let mut desk = LoomDesktopEngine::new(DirectScanoutChip::new(), 320, 200);
    let mut cmds = [LoomGfxCmd::empty(); 8];
    let n = LoomDesktopEngine::<DirectScanoutChip>::build_desktop_scene(320, 200, &mut cmds);
    assert!(desk.render_frame(&cmds[..n], Some(&mut surf)));
    assert_ne!(fb[0], 0);
    assert_ne!(fb[100 * 320 + 60], fb[0]); // Terminal glass window drawn over wallpaper
    assert_eq!(desk.chip.passes_executed(), 3);
    assert_eq!(desk.chip.completed_fence(), 3);
}

#[test]
fn gpu_scanout_surface_builds_fill_kernargs() {
    let surf = GpuScanoutSurface::new(7, 0xE000_0000, 0x0001_0004_0000, 1280, 720);
    assert_eq!(surf.resource_id, 7);
    assert_eq!(surf.fb_phys, 0xE000_0000);
    assert_eq!(surf.gpu_iova, 0x0001_0004_0000);
    assert_eq!(surf.pixel_count(), 1280 * 720);
    assert_eq!(surf.byte_size(), 1280 * 720 * 4);

    let args = surf.fill_kernargs(0x0B13_2BFF);
    assert_eq!(
        args,
        build_fill_kernargs(0x0001_0004_0000, 1280 * 720, 0x0B13_2BFF)
    );
    assert_eq!(args[0] as u32, LOOM_OP_FILL_RGBA);
    assert_eq!((args[0] >> 32) as u32, 1280 * 720);
    assert_eq!(args[1], 0);
    assert_eq!(args[2], 0);
    assert_eq!(args[3], 0x0001_0004_0000);
    assert_eq!(args[4], 0x0B13_2BFF);
}
