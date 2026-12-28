use core::mem::size_of;
use drv_iommu::{
    AMD_CTRL_CMD_BUF_EN, AMD_CTRL_IOMMU_EN, AMD_MMIO_CMD_BUF_BASE, AMD_MMIO_CTRL,
    AMD_MMIO_DEV_TAB_BASE, AMD_PTE_ADDR_MASK, AMD_PTE_IR, AMD_PTE_IW, AMD_PTE_PR, AmdCmdEntry,
    AmdDte, AmdViIommu, AppleDartIommu, ArmSmmuV3, CMD_COMPLETION_WAIT,
    CMD_INVALIDATE_DEVTAB_ENTRY, CMD_INVALIDATE_IOMMU_PAGES, CMD_SYNC, CMD_TLBI_NH_VA,
    DART_PAGE_SIZE, DART_PTE_ADDR_MASK, DART_PTE_NO_WRITE, DART_PTE_VALID, DART_TCR_REG_BASE,
    DART_TCR_TRANSLATE_ENABLE, DART_TLB_OP_FLUSH, DART_TTBR_REG_BASE, DART_TTBR_VALID,
    SMMU_CR0_CMDQEN, SMMU_CR0_SMMUEN, SMMU_MMIO_CMDQ_BASE, SMMU_MMIO_CR0, SMMU_MMIO_STRTAB_BASE,
    SMMU_PTE_ADDR_MASK, SMMU_PTE_AP_RO, SMMU_PTE_VALID_PAGE, SmmuCd, SmmuCmd, SmmuSte,
    parse_acpi_iort, parse_acpi_ivrs,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, Iommu, PhysAddr};

const PAGE_SIZE_4K: usize = 4096;

/// Real heap-backed physical DMA arena for verifying physical multi-level page tables.
struct ArenaAllocator {
    mem: Vec<u8>,
    base_aligned: usize,
    next_page: usize,
    total_pages: usize,
}

impl ArenaAllocator {
    fn new(num_4k_pages: usize) -> Self {
        // Over-allocate by 16 KiB so we can align base to 16 KiB (for Apple DART too!)
        let mut mem = vec![0u8; num_4k_pages * PAGE_SIZE_4K + DART_PAGE_SIZE];
        let ptr = mem.as_mut_ptr() as usize;
        let aligned = (ptr + DART_PAGE_SIZE - 1) & !(DART_PAGE_SIZE - 1);
        Self {
            mem,
            base_aligned: aligned,
            next_page: 0,
            total_pages: num_4k_pages,
        }
    }

    fn hhdm_offset(&self) -> u64 {
        // Simulated physical RAM starts at 0x0010_0000 (16 KiB-aligned low PA, valid under
        // 40-bit Apple DART, 48-bit SMMUv3, and 52-bit AMD-Vi masks on both macOS and Linux).
        // `hhdm_offset.wrapping_add(pa)` maps every simulated PA back to our host heap buffer!
        let _ = &self.mem;
        (self.base_aligned as u64).wrapping_sub(0x0010_0000)
    }
}

impl FrameAllocator for ArenaAllocator {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.next_page >= self.total_pages {
            return None;
        }
        let addr = 0x0010_0000u64 + (self.next_page * PAGE_SIZE_4K) as u64;
        self.next_page += 1;
        Some(PhysAddr::new(addr))
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        // Align to `count` pages so 4-page allocations are 16 KiB-aligned for Apple DART
        let align_pages = count.next_power_of_two();
        let start = (self.next_page + align_pages - 1) & !(align_pages - 1);
        if start + count > self.total_pages {
            return None;
        }
        let addr = 0x0010_0000u64 + (start * PAGE_SIZE_4K) as u64;
        self.next_page = start + count;
        Some(PhysAddr::new(addr))
    }

    fn dealloc_frame(&mut self, _frame: PhysAddr) {}
}

fn finalize_acpi_checksum(tbl: &mut [u8]) {
    tbl[9] = 0;
    let sum: u8 = tbl.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    tbl[9] = 0u8.wrapping_sub(sum);
}

#[test]
fn hardware_descriptor_and_command_sizes_match_silicon_specs() {
    assert_eq!(size_of::<AmdDte>(), 32);
    assert_eq!(size_of::<AmdCmdEntry>(), 16);
    assert_eq!(size_of::<SmmuSte>(), 64);
    assert_eq!(size_of::<SmmuCd>(), 64);
    assert_eq!(size_of::<SmmuCmd>(), 16);

    assert_eq!(AmdViIommu::NAME, "amd-vi-iommu");
    assert_eq!(AmdViIommu::KIND, DriverKind::Bus);
    assert_eq!(ArmSmmuV3::NAME, "arm-smmu-v3");
    assert_eq!(ArmSmmuV3::KIND, DriverKind::Bus);
    assert_eq!(AppleDartIommu::NAME, "apple-dart-iommu");
    assert_eq!(AppleDartIommu::KIND, DriverKind::Bus);
}

#[test]
fn amd_vi_dte_commands_map_translate_unmap_and_flush() {
    let mut iommu = AmdViIommu::new(None);
    let pt_root = PhysAddr::new(0x0010_0000);
    let dte = iommu
        .install_dte(0, 0x0100, 7, pt_root, true, true)
        .expect("install_dte");
    assert!(dte.is_valid());
    assert_eq!(dte.domain_id(), 7);
    assert_eq!(dte.pt_root(), pt_root);
    assert!(dte.is_readable());
    assert!(dte.is_writable());
    assert_eq!(
        iommu.recent_command(1).unwrap().opcode(),
        CMD_INVALIDATE_DEVTAB_ENTRY
    );
    assert_eq!(iommu.last_command().unwrap().opcode(), CMD_COMPLETION_WAIT);

    iommu
        .map_dma(7, 0x2000_0000, PhysAddr::new(0x8000_0000), 8192, true)
        .expect("map_dma");
    assert_eq!(iommu.active_mappings(), 1);
    assert_eq!(
        iommu.translate(7, 0x2000_1234),
        Some(PhysAddr::new(0x8000_1234))
    );
    assert_eq!(iommu.translate(8, 0x2000_0000), None);
    let pte = iommu.lookup_pte(7, 0x2000_0000).unwrap();
    assert_ne!(pte & AMD_PTE_PR, 0);
    assert_ne!(pte & AMD_PTE_IR, 0);
    assert_ne!(pte & AMD_PTE_IW, 0);

    assert_eq!(
        iommu.map_dma(7, 0x2000_1000, PhysAddr::new(0x9000_0000), 4096, false),
        Err(HalError::AlreadyMapped)
    );
    assert_eq!(
        iommu.map_dma(7, 0x3000_0001, PhysAddr::new(0x9000_0000), 4096, false),
        Err(HalError::InvalidAlignment)
    );

    iommu.flush_iotlb(7);
    assert_eq!(iommu.flush_count(), 1);
    assert_eq!(
        iommu.recent_command(1).unwrap().opcode(),
        CMD_INVALIDATE_IOMMU_PAGES
    );
    assert_eq!(iommu.last_command().unwrap().opcode(), CMD_COMPLETION_WAIT);

    iommu.unmap_dma(7, 0x2000_0000, 8192).expect("unmap_dma");
    assert_eq!(iommu.active_mappings(), 0);
    assert_eq!(iommu.translate(7, 0x2000_0000), None);
    assert_eq!(
        iommu.unmap_dma(7, 0x2000_0000, 8192),
        Err(HalError::NotMapped)
    );
}

#[test]
fn arm_smmu_v3_ste_cd_commands_map_translate_unmap_and_flush() {
    let mut smmu = ArmSmmuV3::new(None);
    let (ste, cd) = smmu
        .install_stream(
            0,
            PhysAddr::new(0x4000_0040),
            PhysAddr::new(0x4001_0000),
            3,
            42,
        )
        .expect("install_stream");
    assert!(ste.is_valid());
    assert_eq!(ste.cd_base(), PhysAddr::new(0x4000_0040));
    assert_eq!(ste.vmid(), 3);
    assert!(cd.is_valid());
    assert_eq!(cd.asid(), 42);
    assert_eq!(cd.ttbr0(), PhysAddr::new(0x4001_0000));
    assert_eq!(smmu.last_command().unwrap().opcode(), CMD_SYNC);

    smmu.map_dma(42, 0x1000_0000, PhysAddr::new(0xC000_0000), 4096, false)
        .expect("map_dma");
    assert_eq!(
        smmu.translate(42, 0x1000_0ABC),
        Some(PhysAddr::new(0xC000_0ABC))
    );
    let pte = smmu.lookup_pte(42, 0x1000_0000).unwrap();
    assert_eq!(pte & SMMU_PTE_VALID_PAGE, SMMU_PTE_VALID_PAGE);
    assert_ne!(pte & SMMU_PTE_AP_RO, 0);

    smmu.flush_iotlb(42);
    assert_eq!(smmu.flush_count(), 1);
    assert_eq!(smmu.recent_command(1).unwrap().opcode(), CMD_TLBI_NH_VA);
    assert_eq!(smmu.last_command().unwrap().opcode(), CMD_SYNC);

    smmu.unmap_dma(42, 0x1000_0000, 4096).expect("unmap_dma");
    assert_eq!(smmu.translate(42, 0x1000_0000), None);
    assert_eq!(smmu.active_mappings(), 0);
}

#[test]
fn apple_dart_16k_granule_ttbr_pte_tlb_op_map_translate_unmap() {
    let mut dart = AppleDartIommu::new(None);
    let ttbr = dart
        .set_ttbr(2, PhysAddr::new(0x0040_0000))
        .expect("set_ttbr");
    assert_ne!(ttbr & DART_TTBR_VALID, 0);
    assert_eq!(dart.ttbr(2), Some(ttbr));

    assert_eq!(
        dart.map_dma(
            2,
            0x0001_1000,
            PhysAddr::new(0x0100_0000),
            DART_PAGE_SIZE,
            true
        ),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        dart.map_dma(2, 0x0001_0000, PhysAddr::new(0x0100_0000), 4096, true),
        Err(HalError::InvalidAlignment)
    );

    dart.map_dma(
        2,
        0x0004_0000,
        PhysAddr::new(0x0200_0000),
        DART_PAGE_SIZE * 2,
        false,
    )
    .expect("map_dma 32 KiB");
    assert_eq!(
        dart.translate(2, 0x0004_7FFF),
        Some(PhysAddr::new(0x0200_7FFF))
    );
    let pte = dart.lookup_pte(2, 0x0004_0000).unwrap();
    assert_eq!(pte & DART_PTE_VALID, DART_PTE_VALID);
    assert_ne!(pte & DART_PTE_NO_WRITE, 0);
    assert_eq!(pte & DART_PTE_ADDR_MASK, 0x0200_0000);

    dart.flush_iotlb(2);
    assert_eq!(dart.flush_count(), 1);
    assert_eq!(dart.last_tlb_op(), DART_TLB_OP_FLUSH | (1 << 2));

    dart.unmap_dma(2, 0x0004_0000, DART_PAGE_SIZE * 2)
        .expect("unmap_dma");
    assert_eq!(dart.translate(2, 0x0004_0000), None);
    assert_eq!(dart.active_mappings(), 0);
    assert_eq!(dart.flush_count(), 2);
}

#[test]
fn hw_bound_amd_vi_walks_multi_page_4level_io_page_tables() {
    let mut mmio = vec![0u8; 0x4000];
    let mut arena = ArenaAllocator::new(64);
    let hhdm = arena.hhdm_offset();
    let mut iommu = AmdViIommu::new(None);
    iommu
        .bind_hardware(mmio.as_mut_ptr() as u64, hhdm, &mut arena)
        .expect("bind_hardware");
    assert!(iommu.is_hw_bound());

    let regs = MmioRegion::new(mmio.as_mut_ptr() as u64);
    assert_ne!(regs.read64_lo_hi(AMD_MMIO_DEV_TAB_BASE), 0);
    assert_ne!(regs.read64_lo_hi(AMD_MMIO_CMD_BUF_BASE), 0);
    assert_ne!(
        regs.read64_lo_hi(AMD_MMIO_CTRL) & (AMD_CTRL_IOMMU_EN | AMD_CTRL_CMD_BUF_EN),
        0
    );

    // Map 3 contiguous 4 KiB pages (12 KiB) and verify EVERY page has its own real PTE in RAM!
    iommu
        .map_dma(
            3,
            0x0001_0000_0000,
            PhysAddr::new(0x0000_5000_0000),
            3 * 4096,
            true,
        )
        .expect("map 3 pages");
    for p in 0..3u64 {
        let pte = iommu
            .walk_hw_pt(3, 0x0001_0000_0000 + p * 4096)
            .expect("leaf PTE must exist in physical page table");
        assert_eq!(pte & AMD_PTE_ADDR_MASK, 0x0000_5000_0000 + p * 4096);
        assert_ne!(pte & AMD_PTE_IW, 0);
    }

    // Unmap clears ALL 3 physical PTEs!
    iommu
        .unmap_dma(3, 0x0001_0000_0000, 3 * 4096)
        .expect("unmap 3 pages");
    for p in 0..3u64 {
        assert_eq!(iommu.walk_hw_pt(3, 0x0001_0000_0000 + p * 4096), None);
    }
}

#[test]
fn hw_bound_smmu_v3_and_apple_dart_walk_real_multi_page_tables() {
    // ARM SMMUv3 4-level Stage-1 walk across 4 pages (16 KiB)
    let mut smmu_mmio = vec![0u8; 0x1000];
    let mut arena1 = ArenaAllocator::new(64);
    let mut smmu = ArmSmmuV3::new(None);
    smmu.bind_hardware(
        smmu_mmio.as_mut_ptr() as u64,
        arena1.hhdm_offset(),
        &mut arena1,
    )
    .expect("smmu bind_hardware");
    let sregs = MmioRegion::new(smmu_mmio.as_mut_ptr() as u64);
    assert_ne!(sregs.read64_lo_hi(SMMU_MMIO_STRTAB_BASE), 0);
    assert_ne!(sregs.read64_lo_hi(SMMU_MMIO_CMDQ_BASE), 0);
    assert_eq!(
        sregs.read32(SMMU_MMIO_CR0),
        SMMU_CR0_SMMUEN | SMMU_CR0_CMDQEN
    );

    smmu.map_dma(
        5,
        0x0002_0000,
        PhysAddr::new(0x0008_0000_0000),
        4 * 4096,
        false,
    )
    .expect("smmu map 4 pages");
    for p in 0..4u64 {
        let pte = smmu
            .walk_hw_pt(5, 0x0002_0000 + p * 4096)
            .expect("smmu leaf PTE");
        assert_eq!(pte & SMMU_PTE_ADDR_MASK, 0x0008_0000_0000 + p * 4096);
        assert_ne!(pte & SMMU_PTE_AP_RO, 0);
    }
    smmu.unmap_dma(5, 0x0002_0000, 4 * 4096).unwrap();
    assert_eq!(smmu.walk_hw_pt(5, 0x0002_3000), None);

    // Apple DART 2-level 16 KiB walk across 3 pages (48 KiB)
    let mut dart_mmio = vec![0u8; 0x1000];
    let mut arena2 = ArenaAllocator::new(64);
    let mut dart = AppleDartIommu::new(None);
    dart.bind_hardware(
        dart_mmio.as_mut_ptr() as u64,
        arena2.hhdm_offset(),
        &mut arena2,
    )
    .expect("dart bind_hardware");
    let dregs = MmioRegion::new(dart_mmio.as_mut_ptr() as u64);
    assert_eq!(dregs.read32(DART_TCR_REG_BASE), DART_TCR_TRANSLATE_ENABLE);

    dart.map_dma(
        1,
        0x0200_0000,
        PhysAddr::new(0x0400_0000),
        3 * DART_PAGE_SIZE,
        true,
    )
    .expect("dart map 48 KiB");
    for p in 0..3u64 {
        let pte = dart
            .walk_hw_pt(1, 0x0200_0000 + p * (DART_PAGE_SIZE as u64))
            .expect("dart leaf PTE");
        assert_eq!(
            pte & DART_PTE_ADDR_MASK,
            0x0400_0000 + p * (DART_PAGE_SIZE as u64)
        );
        assert_eq!(pte & DART_PTE_NO_WRITE, 0);
    }
    // Stream 1 TTBR must have been programmed automatically into MMIO!
    assert_ne!(
        dregs.read32(DART_TTBR_REG_BASE + 16) & (DART_TTBR_VALID as u32),
        0
    );

    dart.unmap_dma(1, 0x0200_0000, 3 * DART_PAGE_SIZE).unwrap();
    assert_eq!(
        dart.walk_hw_pt(1, 0x0200_0000 + 2 * (DART_PAGE_SIZE as u64)),
        None
    );
}

#[test]
fn parse_acpi_ivrs_and_iort_tables_with_checksum_verification() {
    // 1. Build synthetic ACPI IVRS table with 1 extended IVHD (type 0x11, 48 bytes)
    let ivrs_len = 48 + 48;
    let mut ivrs = vec![0u8; ivrs_len];
    ivrs[0..4].copy_from_slice(b"IVRS");
    ivrs[4..8].copy_from_slice(&(ivrs_len as u32).to_le_bytes());
    ivrs[8] = 2; // revision
    // IVHD block @ offset 48 (40B header + two 4B device entries = 48B)
    let b = 48usize;
    ivrs[b] = 0x11; // IVHD type 0x11
    ivrs[b + 1] = 0x03; // flags
    ivrs[b + 2..b + 4].copy_from_slice(&48u16.to_le_bytes());
    ivrs[b + 4..b + 6].copy_from_slice(&0x0002u16.to_le_bytes()); // device_id
    ivrs[b + 6..b + 8].copy_from_slice(&0x0040u16.to_le_bytes()); // cap_offset
    ivrs[b + 8..b + 16].copy_from_slice(&0xFED8_0000u64.to_le_bytes()); // mmio base
    ivrs[b + 16..b + 18].copy_from_slice(&0u16.to_le_bytes()); // segment
    ivrs[b + 18..b + 20].copy_from_slice(&0x0010u16.to_le_bytes()); // iommu_info
    // Device entry 1: START_OF_RANGE (type 3), dev_id = 0x0100
    ivrs[b + 40] = 3;
    ivrs[b + 41..b + 43].copy_from_slice(&0x0100u16.to_le_bytes());
    // Device entry 2: END_OF_RANGE (type 4), dev_id = 0x05FF
    ivrs[b + 44] = 4;
    ivrs[b + 45..b + 47].copy_from_slice(&0x05FFu16.to_le_bytes());
    finalize_acpi_checksum(&mut ivrs);

    let mut units = [None; 4];
    let n_ivrs = parse_acpi_ivrs(&ivrs, &mut units).expect("parse_acpi_ivrs");
    assert_eq!(n_ivrs, 1);
    let u = units[0].unwrap();
    assert_eq!(u.ivhd_type, 0x11);
    assert_eq!(u.mmio_base_phys, 0xFED8_0000);
    assert_eq!(u.device_id, 0x0002);
    assert_eq!(u.dev_id_start, 0x0100);
    assert_eq!(u.dev_id_end, 0x05FF);

    // Corrupt checksum -> must reject
    ivrs[b + 8] ^= 0xFF;
    assert_eq!(
        parse_acpi_ivrs(&ivrs, &mut units),
        Err(HalError::Unsupported)
    );

    // 2. Build synthetic ACPI IORT table with 1 ITS node (type 0, 24B) + 1 SMMUv3 node (type 4, 68B)
    let iort_len = 48 + 24 + 68;
    let mut iort = vec![0u8; iort_len];
    iort[0..4].copy_from_slice(b"IORT");
    iort[4..8].copy_from_slice(&(iort_len as u32).to_le_bytes());
    iort[36..40].copy_from_slice(&2u32.to_le_bytes()); // 2 nodes
    iort[40..44].copy_from_slice(&48u32.to_le_bytes()); // node_offset = 48
    // Node 0: ITS Group (type 0, len 24)
    iort[48] = 0;
    iort[49..51].copy_from_slice(&24u16.to_le_bytes());
    // Node 1: SMMUv3 (type 4, len 68) @ offset 72
    let s = 72usize;
    iort[s] = 4;
    iort[s + 1..s + 3].copy_from_slice(&68u16.to_le_bytes());
    iort[s + 8..s + 12].copy_from_slice(&2u32.to_le_bytes()); // 2 ID mappings
    iort[s + 16..s + 24].copy_from_slice(&0x1500_0000u64.to_le_bytes()); // SMMUv3 MMIO base
    iort[s + 24..s + 28].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // flags
    iort[s + 32..s + 36].copy_from_slice(&0x0000_0000u32.to_le_bytes()); // generic model
    iort[s + 36..s + 40].copy_from_slice(&100u32.to_le_bytes()); // event_gsiv
    iort[s + 40..s + 44].copy_from_slice(&101u32.to_le_bytes()); // pri_gsiv
    iort[s + 44..s + 48].copy_from_slice(&102u32.to_le_bytes()); // gerr_gsiv
    iort[s + 48..s + 52].copy_from_slice(&103u32.to_le_bytes()); // sync_gsiv
    finalize_acpi_checksum(&mut iort);

    let mut smmus = [None; 4];
    let n_iort = parse_acpi_iort(&iort, &mut smmus).expect("parse_acpi_iort");
    assert_eq!(n_iort, 1);
    let node = smmus[0].unwrap();
    assert_eq!(node.mmio_base_phys, 0x1500_0000);
    assert_eq!(node.event_gsiv, 100);
    assert_eq!(node.pri_gsiv, 101);
    assert_eq!(node.gerr_gsiv, 102);
    assert_eq!(node.sync_gsiv, 103);
    assert_eq!(node.id_mapping_count, 2);

    // Corrupt checksum -> must reject
    iort[s + 36] ^= 1;
    assert_eq!(
        parse_acpi_iort(&iort, &mut smmus),
        Err(HalError::Unsupported)
    );
}
