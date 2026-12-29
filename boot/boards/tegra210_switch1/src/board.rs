//! CRTP `PlatformBootBoard` implementation for NVIDIA Tegra X1 (`T210` / `T210B01` Switch 1).
//!
//! 100% profile/manifest-driven via `&BootStageConfig`: zero hardcoded RAM timing tables,
//! PMIC voltage tables, or board controller base constants.

use crate::devices::car_pmc::{CarPmcController, CarPmcMmioConfig};
use crate::devices::display::TegraDisplay;
use crate::devices::emc_mc::{DramInitResult, EmcMcController};
use crate::devices::pmic::{Max77620Pmic, Max77620RailState};
use crate::devices::regs::{UART_LSR, UART_LSR_THRE, UART_THR_RBR};
use crate::devices::sdmmc::TegraSdmmc1;
use crate::el3_psci::Gicv2Init;
use crate::sysconfig_handoff::stage_sysconfig_handoff;
use boot_stage_core::board::{
    BoardMemoryRegion, BootFileId, KernelJumpArgs, PhysSlice, PlatformBootBoard,
};
use boot_stage_core::config::{BootStageConfig, BootStorageKind, RegWrite32, SocRevision};
use boot_stage_core::core::derive_hw_fingerprint;
use boot_stage_core::elf_load::EM_AARCH64;
use boot_stage_core::fat32::{BlockSource, Fat32Volume};
use boot_stage_core::paging::{PageTableBuilder, PageTableDialect};
use boot_stage_core::pki_verify::BootVerifyOutcome;
use boot_stage_core::ramdisk::{SliceBlockSource, find_esp_partition};
use kernel_driver_kit::mmio::MmioRegion;
use runtime_abi::{EarlyUartKind, FirmwareTableKind, FramebufferInfo, MemoryKind, PixelFormat};

/// Auxiliary platform addresses & execution controls supplied by FDT / bare-metal entry / tests.
#[derive(Debug, Clone, Copy)]
pub struct TegraAuxMmio {
    pub flow_base: u64,
    pub sb_base: u64,
    pub apb_misc_base: u64,
    pub fuse_base: u64,
    pub gicd_base: u64,
    pub gicc_base: u64,
    pub uart_base: u64,
    pub fdt_phys: u64,
    pub pool_phys_base: u64,
    pub pool_host_ptr: *mut u8,
    pub pool_bytes: usize,
    pub live_uart: bool,
    pub execute_kernel_jump: bool,
}

impl TegraAuxMmio {
    pub const fn empty() -> Self {
        Self {
            flow_base: 0, sb_base: 0, apb_misc_base: 0, fuse_base: 0,
            gicd_base: 0, gicc_base: 0, uart_base: 0, fdt_phys: 0,
            pool_phys_base: 0, pool_host_ptr: core::ptr::null_mut(), pool_bytes: 0,
            live_uart: false, execute_kernel_jump: false,
        }
    }
}

/// Summary captured after `Tegra210Board::bringup_silicon`.
#[derive(Debug, Clone, Copy)]
pub struct TegraBringupReport {
    pub soc_rev: SocRevision,
    pub strap_id: u8,
    pub pmic: Max77620RailState,
    pub dram: DramInitResult,
    pub sdmmc_ready: bool,
    pub framebuffer: Option<FramebufferInfo>,
    pub gic_irqs: u32,
}

enum StorageSource<'a> {
    Sdmmc(TegraSdmmc1),
    Slice(SliceBlockSource<'a>),
    None,
}

impl BlockSource for StorageSource<'_> {
    fn sector_size(&self) -> usize {
        match self {
            Self::Sdmmc(s) => s.sector_size(),
            Self::Slice(s) => s.sector_size(),
            Self::None => 512,
        }
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        match self {
            Self::Sdmmc(s) => s.read_sector(lba, buf),
            Self::Slice(s) => s.read_sector(lba, buf),
            Self::None => Err("no storage source attached"),
        }
    }
}

/// Profile-driven `PlatformBootBoard` for NVIDIA Tegra X1 (`T210` / `T210B01`).
pub struct Tegra210Board<'a> {
    cfg: &'a BootStageConfig,
    aux: TegraAuxMmio,
    soc_rev: SocRevision,
    strap_id: u8,
    dram_base: u64,
    dram_size_bytes: u64,
    framebuffer: Option<FramebufferInfo>,
    sdmmc: TegraSdmmc1,
    slice_disk: Option<&'a [u8]>,
    dsi_init_seq: &'a [RegWrite32],
    dc_init_seq: &'a [RegWrite32],
    pool_offset: usize,
    log_bytes: usize,
    last_jump: Option<KernelJumpArgs>,
    bringup_report: Option<TegraBringupReport>,
}

impl<'a> Tegra210Board<'a> {
    pub fn new(cfg: &'a BootStageConfig, aux: TegraAuxMmio) -> Self {
        let dram_size = (cfg.memory_training.max_size_mib as u64).saturating_mul(1024 * 1024);
        Self {
            cfg,
            aux,
            soc_rev: cfg.soc_rev,
            strap_id: 0,
            dram_base: cfg.memory_training.dram_base,
            dram_size_bytes: dram_size,
            framebuffer: None,
            sdmmc: TegraSdmmc1::from_config(cfg),
            slice_disk: None,
            dsi_init_seq: &[],
            dc_init_seq: &[],
            pool_offset: 0,
            log_bytes: 0,
            last_jump: None,
            bringup_report: None,
        }
    }

    pub fn detached_default() -> Self {
        Self::new(&BootStageConfig::DEFAULT, TegraAuxMmio::empty())
    }

    pub fn with_storage_image(mut self, disk_image: &'a [u8]) -> Self {
        self.slice_disk = Some(disk_image);
        self
    }

    pub fn with_dsi_dc_sequences(
        mut self,
        dsi_seq: &'a [RegWrite32],
        dc_seq: &'a [RegWrite32],
    ) -> Self {
        self.dsi_init_seq = dsi_seq;
        self.dc_init_seq = dc_seq;
        self
    }

    pub const fn last_jump(&self) -> Option<KernelJumpArgs> {
        self.last_jump
    }

    pub const fn bringup_report(&self) -> Option<TegraBringupReport> {
        self.bringup_report
    }

    pub const fn log_bytes(&self) -> usize {
        self.log_bytes
    }

    /// Runs Tegra X1 silicon bring-up strictly from `self.cfg` (`BootStageConfig` + `RamProfile`).
    pub fn bringup_silicon(&mut self) -> Result<TegraBringupReport, &'static str> {
        let car_mmio = CarPmcMmioConfig::from_boot_config(
            self.cfg,
            self.aux.flow_base,
            self.aux.sb_base,
            self.aux.apb_misc_base,
            self.aux.fuse_base,
        );
        let mut car_pmc = CarPmcController::new(car_mmio);
        self.soc_rev = car_pmc.soc_rev();
        self.strap_id = car_pmc.strap_id();
        car_pmc.enable_peripheral_clocks();

        let mut pmic = Max77620Pmic::from_config(self.cfg);
        let pmic_state = pmic.bringup_rails(&self.cfg.pmic)?;

        let mut emc_mc = EmcMcController::from_config(self.cfg);
        let dram = emc_mc.init_from_config(self.cfg, self.strap_id, self.soc_rev)?;
        self.dram_base = dram.dram_base;
        self.dram_size_bytes = dram.dram_size_bytes;

        let sdmmc_ready = if self.cfg.storage.kind == BootStorageKind::Sdmmc {
            self.sdmmc.init_card(&self.cfg.storage)?;
            true
        } else {
            false
        };

        let mut disp = TegraDisplay::from_config(self.cfg);
        let fb = disp.init_from_config(
            &self.cfg.display,
            self.hhdm_offset(),
            PixelFormat::Bgr888,
            self.dsi_init_seq,
            self.dc_init_seq,
        )?;
        self.framebuffer = fb;

        let mut gic = Gicv2Init::new(
            (self.aux.gicd_base != 0).then_some(self.aux.gicd_base),
            (self.aux.gicc_base != 0).then_some(self.aux.gicc_base),
        );
        let gic_irqs = gic.init_distributor();
        gic.init_cpu_interface();

        let report = TegraBringupReport {
            soc_rev: self.soc_rev,
            strap_id: self.strap_id,
            pmic: pmic_state,
            dram,
            sdmmc_ready,
            framebuffer: fb,
            gic_irqs,
        };
        self.bringup_report = Some(report);
        Ok(report)
    }

    fn resolve_file_path<'b>(&self, file: BootFileId, buf: &'b mut [u8; 128]) -> &'b str {
        let subdir = self.cfg.storage.esp_subdir.trim_matches(['/', '\\']);
        let filename = file.posix_path().rsplit('/').next().unwrap_or("");
        if subdir.is_empty() || subdir.eq_ignore_ascii_case("EFI/DINOFORGE") {
            return file.posix_path();
        }
        let mut len = 0usize;
        for b in subdir.bytes().chain(core::iter::once(b'/')).chain(filename.bytes()) {
            if len < buf.len() {
                buf[len] = b;
                len += 1;
            }
        }
        core::str::from_utf8(&buf[..len]).unwrap_or(file.posix_path())
    }
}

impl PlatformBootBoard for Tegra210Board<'_> {
    fn board_config(&self) -> &BootStageConfig {
        self.cfg
    }

    fn elf_machine(&self) -> u16 {
        EM_AARCH64
    }

    fn paging_dialect(&self) -> PageTableDialect {
        PageTableDialect::AArch64
    }

    fn early_uart(&self) -> (u64, EarlyUartKind) {
        if self.aux.uart_base != 0 {
            (self.aux.uart_base, EarlyUartKind::Ns16550Mmio)
        } else {
            (0, EarlyUartKind::None)
        }
    }

    fn log_str(&mut self, msg: &str) {
        self.log_bytes = self.log_bytes.saturating_add(msg.len());
        if self.aux.live_uart && self.aux.uart_base != 0 {
            let uart = MmioRegion::new(self.aux.uart_base);
            for b in msg.bytes() {
                for _ in 0..10_000 {
                    if (uart.read32(UART_LSR) & UART_LSR_THRE) != 0 {
                        break;
                    }
                }
                uart.write32(UART_THR_RBR, b as u32);
            }
        }
    }

    fn compute_hw_fingerprint(&mut self) -> [u8; 32] {
        let rev_tag = match self.soc_rev {
            SocRevision::T210 => 1u8,
            SocRevision::T210B01 => 2u8,
            SocRevision::Generic => 0u8,
        };
        let id = [rev_tag, self.strap_id, self.cfg.pmic_addr, self.cfg.storage.bus_width];
        derive_hw_fingerprint("aarch64-tegra210", &id)
    }

    fn firmware_table(&mut self) -> (FirmwareTableKind, u64) {
        if self.aux.fdt_phys != 0 {
            (FirmwareTableKind::DeviceTree, self.aux.fdt_phys)
        } else {
            (FirmwareTableKind::None, 0)
        }
    }

    fn framebuffer(&mut self) -> Option<FramebufferInfo> {
        self.framebuffer
    }

    fn alloc_zeroed_pages(&mut self, num_pages: usize) -> Result<u64, &'static str> {
        let page_size = self.page_size() as usize;
        let bytes = num_pages.checked_mul(page_size).ok_or("page allocation overflow")?;
        let aligned = (self.pool_offset + page_size - 1) & !(page_size - 1);
        let next = aligned.checked_add(bytes).ok_or("page pool end overflow")?;
        if next > self.aux.pool_bytes {
            return Err("Tegra210Board page pool exhausted");
        }
        let phys = self.aux.pool_phys_base + aligned as u64;
        self.pool_offset = next;
        unsafe { core::ptr::write_bytes(self.phys_to_ptr(phys), 0, bytes) };
        Ok(phys)
    }

    unsafe fn phys_to_ptr(&self, phys: u64) -> *mut u8 {
        if !self.aux.pool_host_ptr.is_null() && phys >= self.aux.pool_phys_base {
            let rel = (phys - self.aux.pool_phys_base) as usize;
            if rel < self.aux.pool_bytes {
                return unsafe { self.aux.pool_host_ptr.add(rel) };
            }
        }
        phys as *mut u8
    }

    fn load_boot_file(&mut self, file: BootFileId) -> Result<Option<PhysSlice>, &'static str> {
        let mut path_buf = [0u8; 128];
        let path = self.resolve_file_path(file, &mut path_buf);

        let mut source = if let Some(img) = self.slice_disk {
            StorageSource::Slice(SliceBlockSource::new(img, 512))
        } else if self.sdmmc.is_initialized() {
            StorageSource::Sdmmc(self.sdmmc)
        } else {
            StorageSource::None
        };
        if matches!(source, StorageSource::None) {
            return Ok(None);
        }

        let part = find_esp_partition(&mut source)?;
        let mut vol = Fat32Volume::mount(source, part.first_lba)?;
        match vol.read_file_into_pages(self, path) {
            Ok(slice) => Ok(Some(slice)),
            Err("FAT32 path not found") => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn memory_map_snapshot(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str> {
        let (mut idx, push) = (0usize, |out: &mut [BoardMemoryRegion], i: &mut usize, base, len, kind, usable, ram, mmio| {
            if *i < out.len() {
                out[*i] = BoardMemoryRegion { base, len, kind, is_usable_ram: usable, is_ram_backed: ram, is_mmio: mmio };
                *i += 1;
            }
        });
        if self.dram_size_bytes > 0 {
            push(out, &mut idx, self.dram_base, self.dram_size_bytes, MemoryKind::Usable, true, true, false);
        }
        if let Some(fb) = self.framebuffer {
            push(out, &mut idx, fb.phys_base, fb.size_bytes.max(0x20_0000), MemoryKind::Framebuffer, false, true, false);
        }
        for base in [
            self.cfg.car_base, self.cfg.pmc_base, self.cfg.mc_base, self.cfg.emc_base,
            self.cfg.sdmmc_base, self.cfg.dc_base, self.cfg.dsi_base,
            self.aux.gicd_base, self.aux.gicc_base, self.aux.uart_base,
        ] {
            if base != 0 {
                push(out, &mut idx, base & !0xFFF, 0x1_0000, MemoryKind::Mmio, false, false, true);
            }
        }
        Ok(idx)
    }

    fn exit_boot_services_and_final_map(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str> {
        self.memory_map_snapshot(out)
    }

    fn stage_platform_handoffs(
        &mut self,
        pt: &mut PageTableBuilder,
        usable_ram_bytes: u64,
        verify_outcome: &BootVerifyOutcome,
    ) -> Result<(), &'static str> {
        stage_sysconfig_handoff(self, pt, usable_ram_bytes, verify_outcome)
    }

    fn jump_to_kernel(&mut self, args: &KernelJumpArgs) -> Result<(), &'static str> {
        self.last_jump = Some(*args);
        #[cfg(target_arch = "aarch64")]
        if self.aux.execute_kernel_jump {
            unsafe {
                crate::el3_psci::jump_el1_to_kernel(
                    args.root_phys, args.high_root_phys, args.stack_top_virt, args.boot_info_virt, args.entry_virt,
                );
            }
        }
        Ok(())
    }
}
