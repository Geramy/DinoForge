use std::collections::BTreeMap;

use boot_stage_core::{
    BOOT_VERIFY_HANDOFF_MAGIC, BOOT_VERIFY_HANDOFF_VADDR, BoardMemoryRegion, BootDisplayConfig,
    BootFileId, BootMemoryTrainingConfig, BootPmicConfig, BootStageConfig, BootStageCore,
    BootStageOutcome, BootStorageConfig, BootStorageKind, BootVerifyHandoff, BootVerifyOutcome,
    BootVerifyPolicy, BootVerifyStatus, DEFAULT_HHDM_OFFSET, DramType, DramVendor, EM_AARCH64,
    KernelJumpArgs, PF_R, PF_W, PF_X, PT_LOAD, PageTableBuilder, PageTableDialect, PhysSlice,
    PlatformBootBoard, RamProfile, RegWrite32, SocRevision, derive_boot_volume_guid,
    derive_hw_fingerprint,
};
use kernel_crypto_pki::ValidityClock;
use runtime_abi::{
    EarlyUartKind, FingerprintMode, FirmwareTableKind, FramebufferInfo, MemoryKind, PixelFormat,
};

static MOCK_EMC: [RegWrite32; 2] = [
    RegWrite32 {
        offset: 0x10,
        value: 0xDEAD_BEEF,
    },
    RegWrite32 {
        offset: 0x24,
        value: 0x0000_0001,
    },
];

static MOCK_RAM_PROFILES: [RamProfile; 1] = [RamProfile {
    strap_id: 3,
    soc_rev: SocRevision::T210B01,
    vendor: DramVendor::Samsung,
    dram_type: DramType::Lpddr4x,
    init_khz: 204_000,
    target_khz: 1_600_000,
    size_mib: 4096,
    emc_timings: &MOCK_EMC,
    mc_timings: &[],
}];

static MOCK_STAGE_CONFIG: BootStageConfig = BootStageConfig {
    profile_id: "mock-aarch64-board",
    soc_rev: SocRevision::T210B01,
    car_base: 0x6000_6000,
    pmc_base: 0x7000_E400,
    emc_base: 0x7001_B000,
    mc_base: 0x7001_9000,
    sdmmc_base: 0x700B_0000,
    dc_base: 0x5420_0000,
    dsi_base: 0x5430_0000,
    pinmux_base: 0x7000_3000,
    gpio_base: 0x6000_D000,
    pmic_i2c_base: 0x7000_D000,
    pmic_addr: 0x3C,
    pins: &[],
    gpios: &[],
    memory_training: BootMemoryTrainingConfig {
        enabled: true,
        dram_base: 0x8000_0000,
        max_size_mib: 4096,
        strap_gpio_base: 0x6000_D000,
        strap_mask: 0x0F,
        init_khz: 204_000,
        target_khz: 1_600_000,
    },
    ram_profiles: &MOCK_RAM_PROFILES,
    display: BootDisplayConfig::disabled(),
    pmic: BootPmicConfig::disabled(),
    storage: BootStorageConfig {
        kind: BootStorageKind::Sdmmc,
        bus_width: 4,
        max_khz: 200_000,
        partition_index: 0,
        esp_subdir: "EFI/DINOFORGE",
    },
};

fn build_test_elf64(machine: u16, entry: u64, text: &[u8], data: &[u8], bss_extra: usize) -> Vec<u8> {
    let ehdr_size = 64usize;
    let phdr_size = 56usize;
    let phnum = 2usize;
    let text_off = 4096usize;
    let data_off = 8192usize;
    let total = data_off + data.len();
    let mut elf = vec![0u8; total];

    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry.to_le_bytes());
    elf[32..40].copy_from_slice(&(ehdr_size as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&(ehdr_size as u16).to_le_bytes());
    elf[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes());
    elf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    let write_phdr = |buf: &mut [u8], idx: usize, flags: u32, off: u64, va: u64, fsz: u64, msz: u64| {
        let p = ehdr_size + idx * phdr_size;
        buf[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
        buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
        buf[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
        buf[p + 24..p + 32].copy_from_slice(&va.to_le_bytes());
        buf[p + 32..p + 40].copy_from_slice(&fsz.to_le_bytes());
        buf[p + 40..p + 48].copy_from_slice(&msz.to_le_bytes());
        buf[p + 48..p + 56].copy_from_slice(&4096u64.to_le_bytes());
    };

    write_phdr(
        &mut elf,
        0,
        PF_R | PF_X,
        text_off as u64,
        0xffff_ffff_8000_0000,
        text.len() as u64,
        text.len() as u64,
    );
    write_phdr(
        &mut elf,
        1,
        PF_R | PF_W,
        data_off as u64,
        0xffff_ffff_8000_4000,
        data.len() as u64,
        (data.len() + bss_extra) as u64,
    );

    elf[text_off..text_off + text.len()].copy_from_slice(text);
    elf[data_off..data_off + data.len()].copy_from_slice(data);
    elf
}

struct MockBoard {
    files: BTreeMap<&'static str, Vec<u8>>,
    allocations: Vec<Vec<u8>>,
    logs: Vec<String>,
    dcache_cleaned: usize,
    recovery_chainloaded: bool,
    trigger_recovery_on_mismatch: bool,
    extra_handoff_called: bool,
    last_jump: Option<KernelJumpArgs>,
    hw_fp: [u8; 32],
    dram_opp_phys: Option<u64>,
}

impl MockBoard {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            allocations: Vec::new(),
            logs: Vec::new(),
            dcache_cleaned: 0,
            recovery_chainloaded: false,
            trigger_recovery_on_mismatch: false,
            extra_handoff_called: false,
            last_jump: None,
            hw_fp: derive_hw_fingerprint("aarch64", b"mock-midr-el1"),
            dram_opp_phys: None,
        }
    }

    fn alloc_host_aligned(&mut self, pages: usize) -> u64 {
        // Allocate with extra 4096 padding so returned address is 4 KiB aligned.
        let mut buf = vec![0u8; pages * 4096 + 4096];
        let base = buf.as_mut_ptr() as usize;
        let aligned = (base + 4095) & !4095;
        self.allocations.push(buf);
        aligned as u64
    }
}

impl PlatformBootBoard for MockBoard {
    fn board_config(&self) -> &BootStageConfig {
        &MOCK_STAGE_CONFIG
    }

    fn elf_machine(&self) -> u16 {
        EM_AARCH64
    }

    fn paging_dialect(&self) -> PageTableDialect {
        PageTableDialect::AArch64
    }

    fn early_uart(&self) -> (u64, EarlyUartKind) {
        (0x0900_0000, EarlyUartKind::Pl011Mmio)
    }

    fn log_str(&mut self, msg: &str) {
        self.logs.push(msg.to_owned());
    }

    fn compute_hw_fingerprint(&mut self) -> [u8; 32] {
        self.hw_fp
    }

    fn boot_volume_guid(&mut self) -> [u8; 16] {
        derive_boot_volume_guid(&[b"mock-esp-volume"])
    }

    fn firmware_table(&mut self) -> (FirmwareTableKind, u64) {
        (FirmwareTableKind::DeviceTree, 0x4400_0000)
    }

    fn framebuffer(&mut self) -> Option<FramebufferInfo> {
        Some(FramebufferInfo {
            phys_base: 0x5000_0000,
            virt_base: DEFAULT_HHDM_OFFSET + 0x5000_0000,
            size_bytes: 1280 * 720 * 4,
            width: 1280,
            height: 720,
            stride_pixels: 1280,
            pixel_format: PixelFormat::Bgr888,
        })
    }

    fn validity_clock(&self) -> ValidityClock {
        ValidityClock::MonotonicFloor(1_735_689_600)
    }

    fn on_fingerprint_mismatch(&mut self) -> Result<bool, &'static str> {
        if self.trigger_recovery_on_mismatch {
            self.recovery_chainloaded = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn alloc_zeroed_pages(&mut self, num_pages: usize) -> Result<u64, &'static str> {
        Ok(self.alloc_host_aligned(num_pages))
    }

    fn clean_dcache_pou(&mut self, _phys: u64, len: usize) {
        self.dcache_cleaned += len;
    }

    fn load_boot_file(&mut self, file: BootFileId) -> Result<Option<PhysSlice>, &'static str> {
        let Some(bytes) = self.files.get(file.posix_path()).cloned() else {
            return Ok(None);
        };
        let pages = bytes.len().div_ceil(4096);
        let phys = self.alloc_host_aligned(pages);
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), phys as *mut u8, bytes.len());
        }
        Ok(Some(PhysSlice::new(phys, bytes.len())))
    }

    fn memory_map_snapshot(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str> {
        out[0] = BoardMemoryRegion {
            base: 0x0900_0000,
            len: 0x1000,
            kind: MemoryKind::Mmio,
            is_usable_ram: false,
            is_ram_backed: false,
            is_mmio: true,
        };
        out[1] = BoardMemoryRegion {
            base: 0x4000_0000,
            len: 0x8000_0000,
            kind: MemoryKind::Usable,
            is_usable_ram: true,
            is_ram_backed: true,
            is_mmio: false,
        };
        Ok(2)
    }

    fn exit_boot_services_and_final_map(
        &mut self,
        out: &mut [BoardMemoryRegion],
    ) -> Result<usize, &'static str> {
        self.memory_map_snapshot(out)
    }

    fn min_hhdm_phys_limit(&self) -> u64 {
        0x0040_0000
    }

    fn page_table_pool_pages(&self) -> usize {
        1024
    }

    fn dram_opp_handoff_phys(&self) -> Option<u64> {
        self.dram_opp_phys
    }

    fn stage_platform_handoffs(
        &mut self,
        _pt: &mut PageTableBuilder,
        usable_ram_bytes: u64,
        _verify_outcome: &BootVerifyOutcome,
    ) -> Result<(), &'static str> {
        assert_eq!(usable_ram_bytes, 0x8000_0000);
        self.extra_handoff_called = true;
        Ok(())
    }

    fn jump_to_kernel(&mut self, args: &KernelJumpArgs) -> Result<(), &'static str> {
        self.last_jump = Some(*args);
        Ok(())
    }
}

#[test]
fn boot_stage_core_executes_full_unlocked_dev_pipeline() {
    let mut board = MockBoard::new();
    let elf = build_test_elf64(
        EM_AARCH64,
        0xffff_ffff_8000_0040,
        b"\x1f\x20\x03\xd5", // aarch64 nop
        b"DINO_DATA",
        256,
    );
    board.files.insert(BootFileId::KernelImage.posix_path(), elf);
    board
        .files
        .insert(BootFileId::Initrd.posix_path(), b"INIT_PAYLOAD".to_vec());
    board
        .files
        .insert(BootFileId::Binpack.posix_path(), b"BINFS_PAYLOAD".to_vec());
    let dram_phys = board.alloc_host_aligned(runtime_abi::DRAM_OPP_HANDOFF_PAGES);
    board.dram_opp_phys = Some(dram_phys);

    let mut core = BootStageCore::new(board);
    assert_eq!(core.config().profile_id, "mock-aarch64-board");
    let ram = core
        .config()
        .select_ram_profile(3, SocRevision::T210B01)
        .expect("profile-driven RAM entry");
    assert_eq!(ram.size_mib, 4096);
    assert_eq!(ram.emc_timings.len(), 2);

    let outcome = core.boot().expect("boot stage core succeeds");
    let BootStageOutcome::JumpedToKernel(summary) = outcome else {
        panic!("expected JumpedToKernel");
    };

    assert_eq!(summary.verify_outcome.status, BootVerifyStatus::UnlockedDev);
    assert_eq!(summary.verify_outcome.policy, BootVerifyPolicy::UnlockedDev);
    assert_eq!(summary.jump_args.entry_virt, 0xffff_ffff_8000_0040);
    assert_ne!(summary.jump_args.high_root_phys, 0);
    assert!(core.board().extra_handoff_called);
    assert!(core.board().dcache_cleaned >= 8192);
    assert!(summary.boot_info.validate().is_ok());
    assert_eq!(summary.boot_info.has_framebuffer, 1);
    assert_eq!(summary.boot_info.initrd_size, 12);
    assert_eq!(summary.boot_info.binpack_size, 13);
    assert_eq!(summary.boot_info.early_uart_kind, EarlyUartKind::Pl011Mmio);
    assert_eq!(summary.boot_info._pad0, [0, 0, 0]);
    assert!(summary.boot_info.has_dram_opp_handoff());
    assert_ne!(BOOT_VERIFY_HANDOFF_VADDR, 0);
    let _ = size_of::<BootVerifyHandoff>();
    let _ = BOOT_VERIFY_HANDOFF_MAGIC;

    // Enforcing mode without signature must fail cleanly.
    let mut enforcing_board = MockBoard::new();
    enforcing_board.files.insert(
        BootFileId::KernelImage.posix_path(),
        build_test_elf64(EM_AARCH64, 0xffff_ffff_8000_0040, b"\x00\x00\x00\x00", b"X", 0),
    );
    enforcing_board
        .files
        .insert(BootFileId::BootPolicy.posix_path(), b"enforcing\n".to_vec());
    let mut enforcing_core = BootStageCore::new(enforcing_board);
    assert!(enforcing_core.boot().is_err());
    let logs = enforcing_core.board().logs.join("");
    assert!(logs.contains("policy=enforcing BOOT.POLICY=present KERNEL.SIG=absent"));
    assert!(logs.contains("rejection: Tier-0 verified boot enforcing mode"));
}

#[test]
fn boot_stage_core_reports_invalid_detached_signature_even_in_developer_mode() {
    let mut board = MockBoard::new();
    board.files.insert(
        BootFileId::KernelImage.posix_path(),
        build_test_elf64(EM_AARCH64, 0xffff_ffff_8000_0040, b"\x00\x00\x00\x00", b"X", 0),
    );
    board
        .files
        .insert(BootFileId::BootPolicy.posix_path(), b"unlocked_dev\n".to_vec());
    board
        .files
        .insert(BootFileId::KernelSignature.posix_path(), b"invalid".to_vec());
    let mut core = BootStageCore::new(board);
    assert!(core.boot().is_err());
    let logs = core.board().logs.join("");
    assert!(logs.contains("policy=unlocked_dev BOOT.POLICY=present KERNEL.SIG=present"));
    assert!(logs.contains("rejection: malformed .dinoforge.sig envelope"));
}

#[test]
fn boot_stage_core_handles_fingerprint_mismatch_recovery_hook() {
    let mut board = MockBoard::new();
    board.trigger_recovery_on_mismatch = true;
    board.files.insert(
        BootFileId::MachineManifest.posix_path(),
        b"fingerprint_mode = \"strict\"\nfingerprint_blake3 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n".to_vec(),
    );

    let mut core = BootStageCore::new(board);
    let outcome = core.boot().expect("recovery chainload succeeds");
    assert!(matches!(outcome, BootStageOutcome::ChainloadedRecovery));
    assert!(core.board().recovery_chainloaded);
    let _ = FingerprintMode::Strict;
}
