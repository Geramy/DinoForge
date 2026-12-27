use drv_tegra_gm20b::{
    GM20_ARCH_ID, GM20_HEADER_SIZE, GM20_MAGIC, GM20_WARP_SIZE, Gm20CodeObjectHeader,
    Gm20bClockProfile, GpFifoEntry, NV_GMMU_INST_BLOCK, NV_GMMU_INST_BLOCK_TARGET_SYS_COH,
    NV_GMMU_INST_BLOCK_VALID, NV_PFIFO_ENGINE_STATUS, NV_PFIFO_RUNLIST, NV_PFIFO_RUNLIST_BASE,
    NV_PFIFO_RUNLIST_SUBMIT, NV_PGRAPH_STATUS, NV_PMC_BOOT_0, NV_PMC_BOOT_0_ARCH_MAXWELL,
    NV_PMC_BOOT_0_GM20B_DEFAULT, NV_PMC_ENABLE, NV_PMC_ENABLE_ALL, NV_PMC_ENABLE_CE,
    NV_PMC_ENABLE_PFIFO, NV_PMC_ENABLE_PGRAPH, NV_USERMODE_DOORBELL, TEGRA_GM20B_CUDA_CORES,
    TEGRA_GM20B_SM_COUNT, TegraGm20bDevice, TegraGm20bHw, is_maxwell_gm20b, nv_pmc_boot0_arch,
    open_tegra_gm20b, validate_gm20_code_object,
};
use kernel_driver_kit::accel_crtp::AccelKind;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, PhysAddr, VirtAddr};

struct CoherentDma;
impl DmaCoherency for CoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_va: VirtAddr, _len: usize) {}
    fn invalidate_from_device(_va: VirtAddr, _len: usize) {}
}

const SWITCH_4GB_LPDDR4: u64 = 4 * 1024 * 1024 * 1024;

#[test]
fn gpfifo_entry_layout_and_encoding_match_maxwell_spec() {
    assert_eq!(core::mem::size_of::<GpFifoEntry>(), 8);
    assert_eq!(TEGRA_GM20B_SM_COUNT, 2);
    assert_eq!(TEGRA_GM20B_CUDA_CORES, 256);

    let gpu_va = 0x0000_005A_1234_5678u64;
    let entry = GpFifoEntry::new(gpu_va, 64, true);
    assert_eq!(entry.gpu_va(), gpu_va);
    assert_eq!(entry.length_dwords(), 64);
    assert!(entry.sync_wait());

    let entry_nosync = GpFifoEntry::new(0x0000_0001_0000_1000, 16, false);
    assert_eq!(entry_nosync.gpu_va(), 0x0000_0001_0000_1000);
    assert_eq!(entry_nosync.length_dwords(), 16);
    assert!(!entry_nosync.sync_wait());

    assert_eq!(
        nv_pmc_boot0_arch(NV_PMC_BOOT_0_GM20B_DEFAULT),
        NV_PMC_BOOT_0_ARCH_MAXWELL
    );
    assert!(is_maxwell_gm20b(NV_PMC_BOOT_0_GM20B_DEFAULT));
    assert!(!is_maxwell_gm20b(0x13B0_00A1)); // Pascal GP10B != Maxwell GM20B
}

#[test]
fn live_mock_mmio_init_vmo_mapping_and_gpfifo_submission() {
    // 4.2 MiB mock BAR0 covering NV_PMC_BOOT_0 (0x0000) through NV_PGRAPH_STATUS (0x40_0700).
    let mut mock_mmio = vec![0u32; 0x0040_1000 / 4];
    mock_mmio[(NV_PMC_BOOT_0 / 4) as usize] = NV_PMC_BOOT_0_GM20B_DEFAULT;
    let base = mock_mmio.as_mut_ptr() as u64;

    let mut dev: TegraGm20bDevice<CoherentDma> = open_tegra_gm20b(Some(base), SWITCH_4GB_LPDDR4);
    assert_eq!(TegraGm20bHw::NAME, "tegra-gm20b");
    assert_eq!(TegraGm20bHw::KIND, DriverKind::Accelerator);
    assert!(dev.hw.is_mmio_attached());

    let info = dev.info();
    assert_eq!(info.vendor, "NVIDIA");
    assert_eq!(info.isa_name, "gm20b");
    assert_eq!(info.kind, AccelKind::Gpu);
    assert_eq!(info.compute_units, 2);
    assert!(info.unified_memory);
    assert_eq!(info.vram_bytes, SWITCH_4GB_LPDDR4);

    // 1. Bring up GM20B engines and bind GMMU instance block
    let inst_phys = PhysAddr::new(0x8020_0000);
    let boot0 = dev.hw.init_gpu(inst_phys).unwrap();
    assert_eq!(boot0, NV_PMC_BOOT_0_GM20B_DEFAULT);
    assert!(dev.hw.is_initialized());
    assert_eq!(
        mock_mmio[(NV_PMC_ENABLE / 4) as usize],
        NV_PMC_ENABLE_PFIFO | NV_PMC_ENABLE_PGRAPH | NV_PMC_ENABLE_CE
    );
    assert_eq!(mock_mmio[(NV_PMC_ENABLE / 4) as usize], NV_PMC_ENABLE_ALL);
    assert_eq!(
        mock_mmio[(NV_GMMU_INST_BLOCK / 4) as usize],
        ((0x8020_0000u32 >> 12) | NV_GMMU_INST_BLOCK_TARGET_SYS_COH | NV_GMMU_INST_BLOCK_VALID)
    );

    // 2. Map a unified-memory VMO into 40-bit GMMU GPUVA space
    let vmo_phys = PhysAddr::new(0x9000_0000);
    let cmd_iova = dev.map_vmo(vmo_phys, 8192, true).unwrap();
    assert_eq!(dev.hw.mapping_count(), 1);
    let mapping = dev.hw.mapping(0).unwrap();
    assert_eq!(mapping.gpu_va, cmd_iova);
    assert_eq!(mapping.phys_base, vmo_phys);
    assert_eq!(mapping.len_bytes, 8192);
    assert!(mapping.writable);

    // 3. Submit a GPFIFO packet and verify PFIFO runlist + usermode doorbell MMIO writes
    let fence = dev.submit_and_wait(2, cmd_iova, 256).unwrap();
    assert_eq!(fence, 1);
    assert_eq!(dev.stats(), (1, 1));
    assert_eq!(dev.hw.gp_put(), 1);
    assert_eq!(dev.hw.gpfifo_entries().len(), 1);
    assert_eq!(dev.hw.gpfifo_entries()[0].gpu_va(), cmd_iova);
    assert_eq!(dev.hw.gpfifo_entries()[0].length_dwords(), 64);
    assert!(dev.hw.gpfifo_entries()[0].sync_wait());

    assert_eq!(
        mock_mmio[(NV_PFIFO_RUNLIST_BASE / 4) as usize],
        (cmd_iova >> 12) as u32
    );
    assert_eq!(
        mock_mmio[(NV_PFIFO_RUNLIST / 4) as usize],
        NV_PFIFO_RUNLIST_SUBMIT | (2 << 8) | 1
    );
    assert_eq!(
        mock_mmio[(NV_USERMODE_DOORBELL / 4) as usize],
        (2 << 16) | 1
    );

    // 4. Busy PGRAPH / PFIFO engine status accurately reports non-idle
    assert!(dev.hw.is_idle());
    mock_mmio[(NV_PGRAPH_STATUS / 4) as usize] = 0x1;
    assert!(!dev.hw.is_idle());
    mock_mmio[(NV_PGRAPH_STATUS / 4) as usize] = 0x0;
    mock_mmio[(NV_PFIFO_ENGINE_STATUS / 4) as usize] = 0x10;
    assert!(!dev.hw.is_idle());
    mock_mmio[(NV_PFIFO_ENGINE_STATUS / 4) as usize] = 0x0;
    assert!(dev.hw.is_idle());
}

#[test]
fn clock_profiles_and_detached_mode() {
    let mut dev: TegraGm20bDevice<CoherentDma> = open_tegra_gm20b(None, SWITCH_4GB_LPDDR4);
    assert!(!dev.hw.is_mmio_attached());
    assert_eq!(dev.hw.clock_profile(), Gm20bClockProfile::Handheld307Mhz);
    assert!(!dev.hw.clock_profile().is_docked());
    assert_eq!(dev.hw.clock_profile().freq_khz(), 307_200);

    dev.hw.set_clock_profile(Gm20bClockProfile::Handheld460Mhz);
    assert_eq!(dev.hw.clock_profile().freq_mhz(), 460);
    assert!(!dev.hw.clock_profile().is_docked());

    dev.hw.set_clock_profile(Gm20bClockProfile::Docked768Mhz);
    assert_eq!(dev.hw.clock_profile().freq_mhz(), 768);
    assert!(dev.hw.clock_profile().is_docked());

    dev.hw.set_clock_profile(Gm20bClockProfile::Docked921Mhz);
    assert_eq!(dev.hw.clock_profile().freq_khz(), 921_600);
    assert!(dev.hw.clock_profile().is_docked());
    assert!(dev.hw.clock_profile().voltage_mv() > Gm20bClockProfile::Handheld307Mhz.voltage_mv());

    // Safe detached execution without MMIO
    assert_eq!(
        dev.hw.init_gpu(PhysAddr::new(0x8000_0000)).unwrap(),
        NV_PMC_BOOT_0_GM20B_DEFAULT
    );
    let iova = dev.map_vmo(PhysAddr::new(0x8100_0000), 4096, true).unwrap();
    assert_eq!(dev.submit_and_wait(0, iova, 64).unwrap(), 1);
}

#[test]
fn gm20_loom_code_object_validation_and_shader_dispatch() {
    let hdr = Gm20CodeObjectHeader {
        magic: GM20_MAGIC,
        version_major: 1,
        version_minor: 0,
        arch_id: GM20_ARCH_ID,
        code_offset: GM20_HEADER_SIZE as u32,
        code_size: 32,
        reg_count: 32,
        warp_size: GM20_WARP_SIZE,
        shared_mem_bytes: 4096,
        flags: 0x1,
    };

    let mut blob = Vec::new();
    blob.extend_from_slice(&hdr.encode());
    blob.extend_from_slice(&[0x00u8; 32]); // 4 × 8-byte Maxwell SASS instructions

    let parsed = validate_gm20_code_object(&blob).unwrap();
    assert_eq!(parsed, hdr);

    // Dispatch validated GM20 shader through TegraGm20bHw
    let mut dev: TegraGm20bDevice<CoherentDma> = open_tegra_gm20b(None, SWITCH_4GB_LPDDR4);
    let shader_iova = dev.map_vmo(PhysAddr::new(0x8800_0000), 4096, false).unwrap();
    let (dispatched_hdr, fence) = dev.hw.submit_gm20_shader(1, &blob, shader_iova).unwrap();
    assert_eq!(dispatched_hdr.magic, GM20_MAGIC);
    assert_eq!(fence, 1);
    assert_eq!(
        dev.hw.gpfifo_entries()[0].gpu_va(),
        shader_iova + GM20_HEADER_SIZE as u64
    );
    assert_eq!(dev.hw.gpfifo_entries()[0].length_dwords(), 8);

    // Reject bad magic
    let mut bad_magic = blob.clone();
    bad_magic[0..4].copy_from_slice(b"A810");
    assert_eq!(validate_gm20_code_object(&bad_magic), Err(HalError::Unsupported));

    // Reject truncated payload
    assert_eq!(
        validate_gm20_code_object(&blob[..GM20_HEADER_SIZE + 8]),
        Err(HalError::InvalidAlignment)
    );

    // Reject excessive register count (> 255)
    let mut bad_regs = hdr;
    bad_regs.reg_count = 300;
    let mut bad_reg_blob = Vec::new();
    bad_reg_blob.extend_from_slice(&bad_regs.encode());
    bad_reg_blob.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        validate_gm20_code_object(&bad_reg_blob),
        Err(HalError::InvalidAlignment)
    );

    // Reject non-GM20B MMIO NV_PMC_BOOT_0
    let mut bad_mmio = vec![0u32; 0x1000 / 4];
    bad_mmio[(NV_PMC_BOOT_0 / 4) as usize] = 0x1400_00A1; // Volta, not Maxwell
    let mut bad_dev: TegraGm20bDevice<CoherentDma> =
        open_tegra_gm20b(Some(bad_mmio.as_mut_ptr() as u64), SWITCH_4GB_LPDDR4);
    assert_eq!(
        bad_dev.hw.init_gpu(PhysAddr::new(0x8000_0000)),
        Err(HalError::Unsupported)
    );
}
