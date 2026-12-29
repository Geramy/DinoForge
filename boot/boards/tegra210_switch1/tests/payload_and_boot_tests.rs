use boot_board_tegra210_switch1::{
    ARMV4T_BRANCH_OVER_HEADER, PAYLOAD_FLAG_HEKATE_COMPAT, PAYLOAD_FLAG_STANDALONE_RCM,
    SWITCH1_HEADER_TOTAL_SIZE, SWITCH1_PAYLOAD_MAGIC, Switch1PayloadConfig, Tegra210Board,
    TegraAuxMmio, build_switch1_payload, parse_switch1_payload,
};
use boot_board_tegra210_switch1::bpmp_payload::stamp_compiled_bpmp_payload;
use boot_stage_core::config::{
    BootDisplayConfig, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig,
    BootStorageConfig, BootStorageKind, DramType, DramVendor, RamProfile, RegWrite32, SocRevision,
};
use boot_stage_core::core::{BootStageCore, BootStageOutcome, derive_hw_fingerprint};
use boot_stage_core::elf_load::{EM_AARCH64, PF_R, PF_X, PT_LOAD};
use boot_stage_core::pki_verify::{BOOT_VERIFY_HANDOFF_VADDR, BootVerifyStatus};
use runtime_abi::sysconfig::SysConfigBlob;
use runtime_abi::{EarlyUartKind, FirmwareTableKind};

fn build_synthetic_aarch64_elf(entry_va: u64, code: &[u8]) -> Vec<u8> {
    let ehdr_size = 64usize;
    let phdr_size = 56usize;
    let seg_off = 0x100usize;
    let mut elf = vec![0u8; seg_off + code.len()];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // LE
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry_va.to_le_bytes());
    elf[32..40].copy_from_slice(&(ehdr_size as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&(ehdr_size as u16).to_le_bytes());
    elf[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());

    let p = ehdr_size;
    elf[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[p + 4..p + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    elf[p + 8..p + 16].copy_from_slice(&(seg_off as u64).to_le_bytes());
    elf[p + 16..p + 24].copy_from_slice(&entry_va.to_le_bytes());
    elf[p + 24..p + 32].copy_from_slice(&entry_va.to_le_bytes());
    elf[p + 32..p + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[p + 40..p + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes());
    elf[seg_off..seg_off + code.len()].copy_from_slice(code);
    elf
}

fn write_sfn_entry(dir: &mut [u8], slot: usize, name83: &[u8; 11], attr: u8, cluster: u32, size: u32) {
    let e = &mut dir[slot * 32..(slot + 1) * 32];
    e[0..11].copy_from_slice(name83);
    e[11] = attr;
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
}

fn write_lfn_and_sfn(
    dir: &mut [u8],
    slot: &mut usize,
    long_name: &str,
    short11: &[u8; 11],
    attr: u8,
    cluster: u32,
    size: u32,
) {
    let chars: Vec<u16> = long_name.encode_utf16().collect();
    let chunks = chars.chunks(13).len();
    let mut cksum = 0u8;
    for &b in short11 {
        cksum = ((cksum & 1) << 7).wrapping_add(cksum >> 1).wrapping_add(b);
    }
    for rev in (0..chunks).rev() {
        let ord = (rev + 1) as u8 | if rev + 1 == chunks { 0x40 } else { 0 };
        let e = &mut dir[*slot * 32..(*slot + 1) * 32];
        e[0] = ord;
        e[11] = 0x0F;
        e[13] = cksum;
        let offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (k, &off) in offsets.iter().enumerate() {
            let idx = rev * 13 + k;
            let val = if idx < chars.len() {
                chars[idx]
            } else if idx == chars.len() {
                0x0000
            } else {
                0xFFFF
            };
            e[off..off + 2].copy_from_slice(&val.to_le_bytes());
        }
        *slot += 1;
    }
    write_sfn_entry(dir, *slot, short11, attr, cluster, size);
    *slot += 1;
}

/// Builds an in-memory MBR + FAT32 disk image with `/EFI/DINOFORGE/{KERNEL.ELF,BINFS.PACK,SYSCONFIG.BIN,MACHINE.TOML}`.
fn build_fat32_test_disk(kernel_elf: &[u8], binfs: &[u8], sysconfig: &[u8], machine_toml: &[u8]) -> Vec<u8> {
    const PART_LBA: usize = 2048;
    const RESERVED: usize = 32;
    const FAT_SECS: usize = 32;
    const SPC: usize = 8; // 4 KiB clusters
    const DATA_LBA: usize = PART_LBA + RESERVED + FAT_SECS;
    const TOTAL_SECS: usize = DATA_LBA + 128 * SPC;
    let mut img = vec![0u8; TOTAL_SECS * 512];

    // MBR partition 0 (type 0xEF EFI System Partition)
    img[510] = 0x55;
    img[511] = 0xAA;
    let p0 = &mut img[446..462];
    p0[4] = 0xEF;
    p0[8..12].copy_from_slice(&(PART_LBA as u32).to_le_bytes());
    p0[12..16].copy_from_slice(&((TOTAL_SECS - PART_LBA) as u32).to_le_bytes());

    // FAT32 BPB at PART_LBA
    let bpb = &mut img[PART_LBA * 512..(PART_LBA + 1) * 512];
    bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
    bpb[13] = SPC as u8;
    bpb[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    bpb[16] = 1; // 1 FAT
    bpb[32..36].copy_from_slice(&((TOTAL_SECS - PART_LBA) as u32).to_le_bytes());
    bpb[36..40].copy_from_slice(&(FAT_SECS as u32).to_le_bytes());
    bpb[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster = 2
    bpb[510] = 0x55;
    bpb[511] = 0xAA;

    let fat_off = (PART_LBA + RESERVED) * 512;
    let cluster_off = |c: usize| (DATA_LBA + (c - 2) * SPC) * 512;
    let set_fat = |disk: &mut [u8], c: usize, val: u32| {
        let o = fat_off + c * 4;
        disk[o..o + 4].copy_from_slice(&val.to_le_bytes());
    };
    set_fat(&mut img, 0, 0x0FFF_FFF8);
    set_fat(&mut img, 1, 0x0FFF_FFFF);
    set_fat(&mut img, 2, 0x0FFF_FFFF); // root dir
    set_fat(&mut img, 3, 0x0FFF_FFFF); // EFI dir
    set_fat(&mut img, 4, 0x0FFF_FFFF); // DINOFORGE dir

    // Cluster 2: root -> EFI (cluster 3)
    write_sfn_entry(&mut img[cluster_off(2)..cluster_off(2) + 4096], 0, b"EFI        ", 0x10, 3, 0);
    // Cluster 3: EFI -> DINOFORGE (cluster 4, requires LFN since 9 chars > 8.3)
    let mut slot3 = 0usize;
    write_lfn_and_sfn(&mut img[cluster_off(3)..cluster_off(3) + 4096], &mut slot3, "DINOFORGE", b"DINOFO~1   ", 0x10, 4, 0);

    // Helper to allocate contiguous clusters starting at `next_c`
    let mut next_c = 5usize;
    let mut write_file = |disk: &mut [u8], data: &[u8]| -> usize {
        let start = next_c;
        let csize = SPC * 512;
        let count = data.len().div_ceil(csize).max(1);
        for i in 0..count {
            let c = start + i;
            let dst = cluster_off(c);
            let s = i * csize;
            if s < data.len() {
                let take = (data.len() - s).min(csize);
                disk[dst..dst + take].copy_from_slice(&data[s..s + take]);
            }
            set_fat(disk, c, if i + 1 < count { (c + 1) as u32 } else { 0x0FFF_FFFF });
        }
        next_c += count;
        start
    };

    let c_kern = write_file(&mut img, kernel_elf);
    let c_bin = write_file(&mut img, binfs);
    let c_sys = write_file(&mut img, sysconfig);
    let c_mach = write_file(&mut img, machine_toml);

    let mut dir4 = vec![0u8; 4096];
    let mut slot = 0usize;
    write_lfn_and_sfn(&mut dir4, &mut slot, "KERNEL.ELF", b"KERNEL  ELF", 0x20, c_kern as u32, kernel_elf.len() as u32);
    write_lfn_and_sfn(&mut dir4, &mut slot, "BINFS.PACK", b"BINFS   PAC", 0x20, c_bin as u32, binfs.len() as u32);
    write_lfn_and_sfn(&mut dir4, &mut slot, "SYSCONFIG.BIN", b"SYSCONFI~1B", 0x20, c_sys as u32, sysconfig.len() as u32);
    write_lfn_and_sfn(&mut dir4, &mut slot, "MACHINE.TOML", b"MACHINE TOM", 0x20, c_mach as u32, machine_toml.len() as u32);
    img[cluster_off(4)..cluster_off(4) + 4096].copy_from_slice(&dir4);

    img
}

#[test]
fn switch1_bpmp_armv4t_payload_build_and_validate() {
    let stage1 = [0xAAu8; 256];
    let fdt = [0xD0, 0x0D, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x40];
    let cfg = Switch1PayloadConfig {
        iram_entry: 0x4001_0000,
        iram_stack_top: 0x4003_F000,
        ccplex_entry_phys: 0x8008_0000,
        sb_base: 0x6000_C200,
        car_base: 0x6000_6000,
        pmc_base: 0x7000_E400,
        flow_base: 0x6000_7000,
        stage1_aarch64: &stage1,
        fdt_blob: Some(&fdt),
        flags: PAYLOAD_FLAG_STANDALONE_RCM | PAYLOAD_FLAG_HEKATE_COMPAT,
    };
    let bin = build_switch1_payload(&cfg).unwrap();
    assert_eq!(&bin[0..4], &ARMV4T_BRANCH_OVER_HEADER.to_le_bytes());
    assert_eq!(&bin[4..12], &SWITCH1_PAYLOAD_MAGIC);
    assert!(bin.len() > SWITCH1_HEADER_TOTAL_SIZE + stage1.len());

    let (hdr, s1, parsed_fdt) = parse_switch1_payload(&bin).unwrap();
    assert_eq!(hdr.iram_entry, 0x4001_0000);
    assert_eq!(hdr.ccplex_entry_phys, 0x8008_0000);
    assert_eq!(s1, &stage1);
    assert_eq!(parsed_fdt.unwrap(), &fdt);

    // Tampering with payload must fail CRC32C check
    let mut corrupt = bin.clone();
    corrupt[SWITCH1_HEADER_TOTAL_SIZE + 8] ^= 0xFF;
    assert!(parse_switch1_payload(&corrupt).is_err());

    // The old release embedded a multi-megabyte Stage-1 inside its IRAM image.
    let old_stage1 = vec![0u8; 7_483_591];
    let oversized = Switch1PayloadConfig { stage1_aarch64: &old_stage1, fdt_blob: None, ..cfg };
    assert_eq!(build_switch1_payload(&oversized).unwrap_err(), "Switch1 BPMP payload exceeds 126 KiB IRAM limit");
    let mut oversized_compiled = vec![0u8; 126 * 1024 + 1];
    assert_eq!(stamp_compiled_bpmp_payload(&mut oversized_compiled, &cfg).unwrap_err(), "Switch1 BPMP payload exceeds 126 KiB IRAM limit");

    // The byte ceiling alone is insufficient when a caller chooses a later IRAM entry.
    let near_stack = Switch1PayloadConfig { iram_entry: 0x4003_DF00, ..cfg };
    assert_eq!(build_switch1_payload(&near_stack).unwrap_err(), "Switch1 BPMP payload overlaps IRAM end or reserved stack");
    let mut compiled = bin.clone();
    assert_eq!(stamp_compiled_bpmp_payload(&mut compiled, &near_stack).unwrap_err(), "Switch1 BPMP payload overlaps IRAM end or reserved stack");
    let outside_iram = Switch1PayloadConfig { iram_entry: 0x4000_FFFC, ..cfg };
    assert_eq!(stamp_compiled_bpmp_payload(&mut compiled, &outside_iram).unwrap_err(), "Switch1 BPMP entry is outside usable IRAM payload region");
}

#[test]
fn end_to_end_tegra210_boot_stage_core_pipeline() {
    static MC_T: &[RegWrite32] = &[RegWrite32 { offset: 0x54, value: 1 }];
    static EMC_T: &[RegWrite32] = &[RegWrite32 { offset: 0x0C, value: 0xF320_0000 }];
    static RAM_P: &[RamProfile] = &[RamProfile {
        strap_id: 0,
        soc_rev: SocRevision::T210,
        vendor: DramVendor::Samsung,
        dram_type: DramType::Lpddr4,
        init_khz: 204_000,
        target_khz: 1_600_000,
        size_mib: 4096,
        emc_timings: EMC_T,
        mc_timings: MC_T,
    }];

    let cfg = BootStageConfig {
        profile_id: "nintendo-switch-1",
        soc_rev: SocRevision::T210,
        car_base: 0,
        pmc_base: 0,
        emc_base: 0,
        mc_base: 0,
        sdmmc_base: 0,
        dc_base: 0,
        dsi_base: 0,
        pmic_i2c_base: 0,
        pmic_addr: 0x3C,
        memory_training: BootMemoryTrainingConfig {
            enabled: true,
            dram_base: 0x8000_0000,
            max_size_mib: 4096,
            strap_gpio_base: 0,
            strap_mask: 0x0F,
            init_khz: 204_000,
            target_khz: 1_600_000,
        },
        ram_profiles: RAM_P,
        display: BootDisplayConfig {
            enabled: true,
            width: 1280,
            height: 720,
            stride_pixels: 1280,
            bpp: 32,
            framebuffer_base: 0xC000_0000,
            backlight_pwm_base: 0,
            backlight_duty: 0,
            dsi_lanes: 4,
        },
        pmic: BootPmicConfig::disabled(),
        storage: BootStorageConfig {
            kind: BootStorageKind::Sdmmc,
            bus_width: 4,
            max_khz: 50_000,
            partition_index: 0,
            esp_subdir: "EFI/DINOFORGE",
        },
    };

    let kernel_elf = build_synthetic_aarch64_elf(0xffff_ffff_8000_1000, &[0x1F, 0x20, 0x03, 0xD5]);
    let mut sysconfig = SysConfigBlob::baseline_for_ram(4 * 1024 * 1024 * 1024);
    sysconfig.seal_payload_sha256();
    let sysconfig_bytes = unsafe {
        core::slice::from_raw_parts(
            (&sysconfig as *const SysConfigBlob) as *const u8,
            core::mem::size_of::<SysConfigBlob>(),
        )
    };
    let expected_fp = derive_hw_fingerprint("aarch64-tegra210", &[1, 0, 0x3C, 4]);
    let hex_fp: String = expected_fp.iter().map(|b| format!("{b:02x}")).collect();
    let machine_toml = format!("fingerprint_mode = \"strict\"\nfingerprint_blake3 = \"{hex_fp}\"\n");
    let disk = build_fat32_test_disk(&kernel_elf, b"DINO-BINFS", sysconfig_bytes, machine_toml.as_bytes());

    let mut pool = vec![0u8; 4 * 1024 * 1024];
    let mut aux = TegraAuxMmio::empty();
    aux.uart_base = 0x7000_6000;
    aux.fdt_phys = 0x8300_0000;
    aux.pool_phys_base = 0x8400_0000;
    aux.pool_host_ptr = pool.as_mut_ptr();
    aux.pool_bytes = pool.len();

    let mut board = Tegra210Board::new(&cfg, aux).with_storage_image(&disk);
    let report = board.attach_initialized_silicon().unwrap();
    assert_eq!(report.soc_rev, SocRevision::T210);
    assert!(report.sdmmc_ready);
    assert_eq!(report.framebuffer.unwrap().width, 1280);

    let mut stage = BootStageCore::new(board);
    let BootStageOutcome::JumpedToKernel(summary) = stage.boot().unwrap() else {
        panic!("expected JumpedToKernel");
    };
    summary.boot_info.validate().unwrap();
    assert_eq!(summary.boot_info.fingerprint_matched, 1);
    assert_eq!(summary.boot_info.firmware_table_kind, FirmwareTableKind::DeviceTree);
    assert_eq!(summary.boot_info.firmware_table_phys, 0x8300_0000);
    assert_eq!(summary.boot_info.early_uart_kind, EarlyUartKind::Ns16550Mmio);
    assert_eq!(summary.boot_info.binpack_size, 10);
    assert_eq!(summary.boot_info.framebuffer.width, 1280);
    assert_eq!(summary.verify_outcome.status, BootVerifyStatus::UnlockedDev);
    assert_eq!(summary.jump_args.entry_virt, 0xffff_ffff_8000_1000);
    assert_ne!(BOOT_VERIFY_HANDOFF_VADDR, 0);
}
