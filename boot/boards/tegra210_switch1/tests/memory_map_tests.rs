use boot_board_tegra210_switch1::{Tegra210Board, TegraAuxMmio};
use boot_stage_core::board::{BoardMemoryRegion, PlatformBootBoard};
use boot_stage_core::config::{BootDisplayConfig, BootMemoryTrainingConfig, BootStageConfig};
use runtime_abi::MemoryKind;

fn overlaps(region: &BoardMemoryRegion, base: u64, end: u64) -> bool {
    region.base < end && base < region.base + region.len
}

fn assert_sorted_and_protected(regions: &[BoardMemoryRegion], protected: &[(u64, u64)]) {
    for pair in regions.windows(2) {
        assert!(pair[0].base + pair[0].len <= pair[1].base, "overlapping or unsorted map: {pair:?}");
    }
    for region in regions.iter().filter(|r| r.kind == MemoryKind::Usable) {
        assert!(region.is_usable_ram);
        for &(base, end) in protected {
            assert!(!overlaps(region, base, end), "Usable region overlaps reserved range: {region:?}");
        }
    }
}

fn assert_fully_covered_as(regions: &[BoardMemoryRegion], base: u64, end: u64, kind: MemoryKind) {
    let mut cursor = base;
    for region in regions {
        if region.base > cursor || region.base + region.len <= cursor {
            continue;
        }
        if region.kind != kind {
            break;
        }
        cursor = (region.base + region.len).min(end);
        if cursor == end {
            break;
        }
    }
    assert_eq!(cursor, end, "protected range not fully covered by {kind:?}");
}

#[test]
fn final_map_reserves_stage1_pool_and_framebuffer_before_kernel_allocator() {
    let cfg = BootStageConfig {
        memory_training: BootMemoryTrainingConfig {
            dram_base: 0x8000_0000,
            max_size_mib: 4096,
            ..BootMemoryTrainingConfig::disabled()
        },
        display: BootDisplayConfig {
            enabled: true,
            width: 1280,
            height: 720,
            stride_pixels: 1280,
            bpp: 32,
            framebuffer_base: 0xC000_0000,
            ..BootDisplayConfig::disabled()
        },
        ..BootStageConfig::DEFAULT
    };
    let mut aux = TegraAuxMmio::empty();
    aux.fdt_phys = 0x8300_0000;
    aux.pool_phys_base = 0x8400_0000;
    aux.pool_bytes = 64 * 1024 * 1024;
    let mut board = Tegra210Board::new(&cfg, aux);
    board.attach_initialized_silicon().unwrap();

    let mut map = [BoardMemoryRegion::empty(); 32];
    let count = board.exit_boot_services_and_final_map(&mut map).unwrap();
    let regions = &map[..count];
    let protected = [
        (0x8000_0000, 0x8008_0000),
        (0x8008_0000, 0x8400_0000),
        (0x8400_0000, 0x8800_0000),
        (0xC000_0000, 0xC038_4000),
    ];
    assert_sorted_and_protected(regions, &protected);
    assert_fully_covered_as(regions, 0x8000_0000, 0x8400_0000, MemoryKind::Reserved);
    assert_fully_covered_as(regions, 0x8400_0000, 0x8800_0000, MemoryKind::KernelAndModules);
    assert_fully_covered_as(regions, 0xC000_0000, 0xC038_4000, MemoryKind::Framebuffer);
    assert!(regions.iter().any(|r| r.kind == MemoryKind::Usable));
}

#[test]
fn snapshot_merges_overlapping_mmio_and_rejects_truncated_output() {
    let cfg = BootStageConfig {
        car_base: 0x7000_0000,
        pmc_base: 0x7000_1000,
        memory_training: BootMemoryTrainingConfig {
            dram_base: 0x8000_0000,
            max_size_mib: 256,
            ..BootMemoryTrainingConfig::disabled()
        },
        ..BootStageConfig::DEFAULT
    };
    let mut aux = TegraAuxMmio::empty();
    aux.pool_phys_base = 0x8400_0000;
    aux.pool_bytes = 4 * 1024 * 1024;
    let mut board = Tegra210Board::new(&cfg, aux);
    let mut short = [BoardMemoryRegion::empty(); 1];
    assert_eq!(board.memory_map_snapshot(&mut short).unwrap_err(), "Tegra memory map output buffer too small");

    let mut map = [BoardMemoryRegion::empty(); 32];
    let count = board.memory_map_snapshot(&mut map).unwrap();
    let regions = &map[..count];
    assert_sorted_and_protected(regions, &[(0x8008_0000, 0x8440_0000)]);
    let mmio = regions.iter().find(|r| r.kind == MemoryKind::Mmio).unwrap();
    assert_eq!((mmio.base, mmio.len), (0x7000_0000, 0x1_1000));
    assert!(mmio.is_mmio);
}
