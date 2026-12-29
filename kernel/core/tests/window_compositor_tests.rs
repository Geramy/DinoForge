//! Compositor dirty-rect layer upload, RGBA/BGRA swizzle, clipping, and Window Handle ABI tests.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::compositor::{
    clear_compositor_damage_for_test, composite_scatter_gather_layer, compositor_damage_snapshot,
    compositor_layer_snapshot,
};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sandbox::SandboxContext;
use kernel_core::state::{
    VmoBacking, clear_runtime_test_pointers, configure_runtime_for_test, demand_telemetry_snapshot,
};
use kernel_core::sync::SpinLock;
use kernel_core::syscall::ipc::{clear_ipc_tables_for_test, test_cap_vmo_virt, test_set_active_pid};
use kernel_core::syscall::sec_perm::test_set_sandbox;
use kernel_core::syscall::syscall_dispatch;
use kernel_core::{blit_user_rect_into_layer, swizzle_rb};
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    CapId, DeviceId, GfxSurfaceBlitAbi, SyscallNr, WIN_EV_CLOSE, WIN_EV_FOCUS, WIN_EV_NONE,
    WIN_EV_OSK_HEIGHT, WIN_EV_RESIZE, WIN_FLAG_BGR8, WIN_FLAG_GLASS_CHROME, WIN_FLAG_LOOM_GPU,
    WindowEventMsg, WindowHandleAbi, WindowPresentMsg,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};
use runtime_loom_gfx::HardwareSurface;

extern crate alloc;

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

// ---------------------------------------------------------------------------
// Kernel Shared-VMO Compositor Layer Lifecycle, Fast-Path & Teardown Tests
// ---------------------------------------------------------------------------

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static MOCK_PT_MAPS: SpinLock<BTreeMap<u64, u64>> = SpinLock::new(BTreeMap::new());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(10);

#[derive(Clone, Copy)]
struct MockCtx;
impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

struct MockPt;
impl PageTable for MockPt {
    const LEVELS: usize = 4;
    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        _: PageFlags,
        _: PageSize,
        _: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        MOCK_PT_MAPS.lock().insert(va.as_u64() & !4095, pa.as_u64() & !4095);
        Ok(())
    }
    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        MOCK_PT_MAPS
            .lock()
            .remove(&(va.as_u64() & !4095))
            .map(PhysAddr::new)
            .ok_or(HalError::NotMapped)
    }
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let base = va.as_u64() & !4095;
        let off = va.as_u64() & 4095;
        MOCK_PT_MAPS
            .lock()
            .get(&base)
            .map(|&pa| PhysAddr::new(pa + off))
    }
    fn clone_kernel_half(&self, _: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }
    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

struct MockArch;
impl Arch for MockArch {
    type PageTable = MockPt;
    type Context = MockCtx;
    const NAME: &'static str = "mock-arch";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;

    fn early_init() {}
    fn vm_regions() -> VmRegions {
        VmRegions {
            hhdm_base: 0,
            vmalloc_base: 0,
            mmio_base: 0,
            kernel_base: Self::KERNEL_BASE,
        }
    }
    fn active_page_table() -> Self::PageTable {
        MockPt
    }
    fn clear_lower_half(_: &mut Self::PageTable) {}
    fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock",
            timer_name: "mock",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_: SyscallHandler) {}
    unsafe fn enter_userspace(_: u64, _: u64) -> isize {
        0
    }
    fn exit_userspace(_: isize) -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn timer_ticks() -> u64 {
        MOCK_TICKS.load(Ordering::Relaxed)
    }
    fn flush_icache_range(_: u64, _: usize) {}
    fn allocate_msi(_: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_: *mut Self::Context, _: *const Self::Context) {}
    fn cpu_id() -> CpuId {
        CpuId(0)
    }
    fn set_user_tls(_: u64) {}
    fn get_user_tls() -> u64 {
        0
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! {
        loop {
            std::thread::yield_now();
        }
    }
    fn spin_hint() {}
}

struct MockInfo;
impl PlatformInfo for MockInfo {
    const MACHINE_ID: &'static str = "test-compositor";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 2;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b01;
    const USER_CORES_MASK: u64 = 0b11;
    const ALLOW_EXCLUSIVE_PINNING: bool = true;
    const REBAR_SPARSE_APERTURE: bool = true;
    const VIRTUAL_MMIO_BRIDGE: bool = true;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct DummyBlk;
impl BlockDevice for DummyBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        0
    }
    fn read_sector(&mut self, _: u64, _: &mut [u8]) -> Result<(), HalError> {
        Err(HalError::NotMapped)
    }
    fn write_sector(&mut self, _: u64, _: &[u8]) -> Result<(), HalError> {
        Err(HalError::NotMapped)
    }
}

struct MockPlat;
impl PlatformDevices for MockPlat {
    type Info = MockInfo;
    type BootBlock = DummyBlk;
    fn init(_: &BootInfo) -> Self {
        Self
    }
    fn write_console(&mut self, _s: &str) {}
}

struct CompHarness {
    _arena: Box<[u8]>,
    _alloc: Box<BitmapFrameAllocator>,
    _plat: Box<MockPlat>,
    hhdm: u64,
}

impl CompHarness {
    fn new() -> Self {
        MOCK_PT_MAPS.lock().clear();
        clear_runtime_test_pointers();
        clear_ipc_tables_for_test();
        clear_compositor_damage_for_test();

        let total = 130 * 4096;
        let _arena = vec![0u8; total].into_boxed_slice();
        let raw = _arena.as_ptr() as u64;
        let hhdm = (raw + 4095) & !4095;
        let regions = [MemoryRegion {
            base: 4096,
            len: 128 * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut _alloc = Box::new(unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() });
        let mut _plat = Box::new(MockPlat);
        let dev_ptr = (&mut *_plat as *mut MockPlat) as usize;
        let alloc_ptr = (&mut *_alloc as *mut BitmapFrameAllocator) as usize;
        configure_runtime_for_test(dev_ptr, alloc_ptr, hhdm, None);
        test_set_active_pid(1);
        test_set_sandbox(SandboxContext::unrestricted_root(), "");
        Self {
            _arena,
            _alloc,
            _plat,
            hhdm,
        }
    }
}

impl Drop for CompHarness {
    fn drop(&mut self) {
        clear_ipc_tables_for_test();
        clear_runtime_test_pointers();
        MOCK_PT_MAPS.lock().clear();
    }
}

#[inline]
fn sys(nr: SyscallNr, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    syscall_dispatch::<MockArch, MockPlat>(nr as u64, a0, a1, a2, a3, a4, a5)
}

#[inline]
fn pack_xy(x: i32, y: i32) -> u64 {
    ((x as u32 as u64) & 0xFFFF_FFFF) | (((y as u32 as u64) & 0xFFFF_FFFF) << 32)
}

#[test]
fn shared_vmo_layer_create_zero_copy_blit_drag_fast_path_and_clean_teardown() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _h = CompHarness::new();

    // 1. Allocate 128x64 BGRA8 VMO (8 pages = 32768 bytes) & pin for zero-copy HHDM backing
    let vmo_bytes = 128u64 * 64 * 4;
    let vmo_cap = sys(SyscallNr::VmoCreate, vmo_bytes, 0, 0, 0, 0, 0);
    assert!(vmo_cap > 0);
    let phys_base = sys(SyscallNr::VmoPinDma, vmo_cap as u64, 0, 0, 0, 0, 0);
    assert!(phys_base > 0);
    let mapped_va = sys(SyscallNr::VmoMap, vmo_cap as u64, 0, 0, 0, 0, 0);
    assert!(mapped_va > 0);

    // 2. Bind VMO directly to compositor layer via GfxCreateLayer (74)
    let lid = sys(SyscallNr::GfxCreateLayer, 128, 64, vmo_cap as u64, 5, 0, 0);
    assert!(lid >= 1);
    let snap = compositor_layer_snapshot(lid as u32).unwrap();
    assert!(snap.valid && snap.visible);
    assert_eq!((snap.width, snap.height, snap.z_order), (128, 64, 5));

    // Write sentinel pixel into shared VMO via HHDM (simulating client write)
    let (vmo_virt, _) = test_cap_vmo_virt(CapId(vmo_cap as u32)).unwrap();
    let vmo_pixels = unsafe { core::slice::from_raw_parts_mut(vmo_virt as *mut u32, 128 * 64) };
    vmo_pixels[0] = 0xFF11_2233;
    vmo_pixels[128 * 10 + 15] = 0xFFAA_BBCC;

    // 3. Position layer at (100, 80) via GfxSetLayerProps (77)
    assert_eq!(
        sys(
            SyscallNr::GfxSetLayerProps,
            lid as u64,
            pack_xy(100, 80),
            7,
            1,
            0,
            0,
        ),
        0
    );
    clear_compositor_damage_for_test();

    // 4a. Zero-copy dirty rect at (0, 0, 32, 16) via same-VMO VA MUST NOT shrink layer or corrupt pixels!
    let same_vmo_blit = GfxSurfaceBlitAbi {
        layer_id: lid as u32,
        src_stride: 128,
        dst_x: 0,
        dst_y: 0,
        width: 32,
        height: 16,
        is_bgr: 1,
        flags: 0,
        src_pixels_va: mapped_va as u64,
    };
    assert_eq!(
        sys(
            SyscallNr::GfxBlitLayer,
            &same_vmo_blit as *const GfxSurfaceBlitAbi as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        (32 * 16) as isize
    );
    let snap2 = compositor_layer_snapshot(lid as u32).unwrap();
    assert_eq!((snap2.width, snap2.height), (128, 64), "layer must NEVER shrink on (0,0) partial dirty rect");
    assert_eq!(vmo_pixels[128 * 10 + 15], 0xFFAA_BBCC);
    assert_eq!(compositor_damage_snapshot(), Some((100, 80, 132, 96)));

    // 4b. Zero-copy dirty rect via src_pixels_va = 0 (sessiond WindowPresentMsg path)
    clear_compositor_damage_for_test();
    let zc_blit = GfxSurfaceBlitAbi {
        layer_id: lid as u32,
        src_stride: 128,
        dst_x: 10,
        dst_y: 8,
        width: 24,
        height: 12,
        is_bgr: 1,
        flags: WIN_FLAG_LOOM_GPU,
        src_pixels_va: 0,
    };
    assert_eq!(
        sys(
            SyscallNr::GfxBlitLayer,
            &zc_blit as *const GfxSurfaceBlitAbi as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        (24 * 12) as isize
    );
    assert_eq!(compositor_damage_snapshot(), Some((110, 88, 134, 100)));

    // 5. Translate-only drag fast-path via GfxSetLayerProps (77) moves (100,80) -> (240,140)
    clear_compositor_damage_for_test();
    assert_eq!(
        sys(
            SyscallNr::GfxSetLayerProps,
            lid as u64,
            pack_xy(240, 140),
            9,
            1,
            0,
            0,
        ),
        0
    );
    let moved = compositor_layer_snapshot(lid as u32).unwrap();
    assert_eq!((moved.screen_x, moved.screen_y, moved.z_order), (240, 140, 9));
    // Damage covers exact union of old (100,80)-(228,144) and new (240,140)-(368,204)
    assert_eq!(compositor_damage_snapshot(), Some((100, 80, 368, 204)));
    assert_eq!(vmo_pixels[128 * 10 + 15], 0xFFAA_BBCC);

    // 6. Destroy layer (75) + unmap VMO -> zero leaked layers, zero leaked VMO frames!
    assert_eq!(sys(SyscallNr::GfxDestroyLayer, lid as u64, 0, 0, 0, 0, 0), 0);
    let cleared = compositor_layer_snapshot(lid as u32).unwrap();
    assert!(!cleared.valid && cleared.width == 0 && cleared.height == 0 && cleared.buf_virt == 0);

    assert_eq!(sys(SyscallNr::VmoUnmap, mapped_va as u64, vmo_bytes, 0, 0, 0, 0), 0);
    assert_eq!(sys(SyscallNr::FsClose, vmo_cap as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 0);
}

#[test]
fn scatter_gather_vmo_layer_composites_cleanly_across_noncontiguous_pages() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = CompHarness::new();

    // Allocate two intentionally non-contiguous pages (page 2 and page 10) for a 64x32 layer (8192 bytes)
    let p0_pa = PhysAddr::new(2 * 4096);
    let p1_pa = PhysAddr::new(10 * 4096);
    let p0_ptr = (h.hhdm + p0_pa.as_u64()) as *mut u32;
    let p1_ptr = (h.hhdm + p1_pa.as_u64()) as *mut u32;
    unsafe {
        // Row 0, col 0 (in page 0): opaque red BGRA (0xFFFF_0000)
        *p0_ptr = 0xFFFF_0000;
        // Row 16, col 0 (offset 16 * 64 * 4 = 4096 -> byte 0 of page 1): opaque green BGRA (0xFF00_FF00)
        *p1_ptr = 0xFF00_FF00;
    }

    let backing = VmoBacking::new_scatter_gather(
        p0_pa.as_u64(),
        8192,
        4096,
        vec![Some(p0_pa), Some(p1_pa)],
    );
    assert!(!backing.is_physically_contiguous());

    let mut dst_fb = vec![0u32; 128 * 128];
    let mut dst = HardwareSurface::new(dst_fb.as_mut_ptr(), 0, 128, 128, 128, true);
    composite_scatter_gather_layer(
        &backing,
        h.hhdm,
        64,
        32,
        20,
        30,
        &mut dst,
        0,
        0,
        128,
        128,
        true,
    );

    assert_eq!(dst_fb[30 * 128 + 20] & 0x00FF_FFFF, 0x00FF_0000);
    assert_eq!(dst_fb[(30 + 16) * 128 + 20] & 0x00FF_FFFF, 0x0000_FF00);
}

#[test]
fn gfx_create_layer_without_vmo_frees_owned_frames_and_rejects_stale_sg_buf_after_vmo_pin_dma() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut h = CompHarness::new();
    let free_start = h._alloc.free_frames();

    // 1. GfxCreateLayer with vmo_cap = 0 allocates owned contiguous frames and frees them on DestroyLayer.
    let lid = sys(SyscallNr::GfxCreateLayer, 64, 32, 0, 1, 0, 0);
    assert!(lid >= 1);
    assert!(h._alloc.free_frames() < free_start);
    assert_eq!(sys(SyscallNr::GfxDestroyLayer, lid as u64, 0, 0, 0, 0, 0), 0);
    assert_eq!(
        h._alloc.free_frames(),
        free_start,
        "GfxDestroyLayer must free kernel-owned contiguous layer frames"
    );

    // 2. Scatter-gather VmoCreate -> VmoPinDma keeps original pages[0] non-linear unless buf_virt == hhdm + contig_pa!
    let p0_pa = h._alloc.alloc_frame().unwrap();
    let _gap = h._alloc.alloc_frame().unwrap();
    let p1_pa = h._alloc.alloc_frame().unwrap();
    let contig_pa = h._alloc.alloc_contiguous(2).unwrap();
    let mut sg_backing = VmoBacking::new_scatter_gather(
        p0_pa.as_u64(),
        8192,
        4096,
        vec![Some(p0_pa), Some(p1_pa)],
    );
    sg_backing.contiguous_phys = Some(contig_pa);
    sg_backing.contig_page_count = 2;

    // Layer created BEFORE VmoPinDma holds buf_virt = hhdm + p0_pa: MUST NOT use linear path!
    assert!(
        !kernel_core::compositor::test_vmo_backing_linear_ok(
            &sg_backing,
            h.hhdm + p0_pa.as_u64(),
            h.hhdm,
            8192,
        ),
        "scatter-gather pages[0] must NEVER be treated as linear contiguous after VmoPinDma"
    );
    // Partial contig_page_count (< needed_pages) MUST also be rejected from linear path.
    sg_backing.contig_page_count = 1;
    assert!(
        !kernel_core::compositor::test_vmo_backing_linear_ok(
            &sg_backing,
            h.hhdm + contig_pa.as_u64(),
            h.hhdm,
            8192,
        ),
        "contig_page_count < needed_pages must NOT use linear fast path"
    );
    // Full contig_page_count >= needed_pages with matching hhdm + contig_pa IS valid linear.
    sg_backing.contig_page_count = 2;
    assert!(kernel_core::compositor::test_vmo_backing_linear_ok(
        &sg_backing,
        h.hhdm + contig_pa.as_u64(),
        h.hhdm,
        8192,
    ));
}
