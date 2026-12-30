//! CRTP `PlatformBootBoard` implementation for NVIDIA Tegra X1 (`T210` / `T210B01` Switch 1).
//!
//! 100% profile/manifest-driven via `&BootStageConfig`: zero hardcoded RAM timing tables,
//! PMIC voltage tables, or board controller base constants.

use crate::devices::car_pmc::{CarPmcController, CarPmcMmioConfig};
use crate::devices::display::TegraDisplay;
use crate::devices::dram_train::{
    MmioDramTrainBus, TegraDramOppTrainer, format_dram_opp_summary,
};
use crate::devices::emc_mc::{DramInitResult, EmcMcController, MC_EMEM_CFG, dram_vendor_for_strap};
use crate::devices::pmic::{Max77620Pmic, Max77620RailState};
use crate::devices::regs::{
    CAR_CLK_ENB_H_SET, CAR_CLK_ENB_L_SET, CAR_DEV_H_DSI, CAR_DEV_L_DISP1, CAR_DEV_L_I2C1,
    CAR_DEV_L_SDMMC1, CAR_DEV_L_UARTA, CAR_RST_DEV_H_CLR, CAR_RST_DEV_L_CLR, PMC_PARTID_DISA,
    PMC_PARTID_SOR, UART_LSR, UART_LSR_THRE, UART_THR_RBR,
};
use crate::devices::sdmmc::TegraSdmmc1;
use crate::el3_psci::{Gicv2Init, RESIDENT_EL3_MONITOR_BASE, RESIDENT_EL3_RESERVED_SIZE};
use crate::sysconfig_handoff::stage_sysconfig_handoff;
use boot_stage_core::board::{BoardMemoryRegion, BootFileId, KernelJumpArgs, PhysSlice, PlatformBootBoard};
use boot_stage_core::config::{BootStageConfig, BootStorageKind, RamProfile, RegWrite32, SocRevision};
use boot_stage_core::core::derive_hw_fingerprint;
use boot_stage_core::elf_load::EM_AARCH64;
use boot_stage_core::fat32::{BlockSource, Fat32Volume};
use boot_stage_core::paging::{PageTableBuilder, PageTableDialect};
use boot_stage_core::pki_verify::BootVerifyOutcome;
use boot_stage_core::ramdisk::{SliceBlockSource, find_esp_partition};
use kernel_driver_kit::mmio::MmioRegion;
use runtime_abi::{
    DramOppTable, EarlyUartKind, FirmwareTableKind, FramebufferInfo, MemoryKind, PixelFormat,
    SWITCH1_BOOT_LOG_PHYS_BASE, SWITCH1_DRAM_OPP_PHYS_BASE, append_raw_boot_log_ring,
};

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

/// Summary captured after `Tegra210Board::bringup_silicon` or `Tegra210Board::attach_from_dram`.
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
}

impl BlockSource for StorageSource<'_> {
    fn sector_size(&self) -> usize {
        match self { Self::Sdmmc(s) => s.sector_size(), Self::Slice(s) => s.sector_size() }
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        match self { Self::Sdmmc(s) => s.read_sector(lba, buf), Self::Slice(s) => s.read_sector(lba, buf) }
    }
    fn read_sectors(&mut self, lba: u64, count: u16, buf: &mut [u8]) -> Result<(), &'static str> {
        match self { Self::Sdmmc(s) => s.read_sectors(lba, count, buf), Self::Slice(s) => s.read_sectors(lba, count, buf) }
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
    log_sink: Option<fn(&str)>,
    last_jump: Option<KernelJumpArgs>,
    bringup_report: Option<TegraBringupReport>,
    dram_opp_table: Option<DramOppTable>,
    dram_opp_phys: Option<u64>,
    uart_kind_override: Option<EarlyUartKind>,
}

impl<'a> Tegra210Board<'a> {
    pub fn new(cfg: &'a BootStageConfig, aux: TegraAuxMmio) -> Self {
        let dram_size = (cfg.memory_training.max_size_mib as u64).saturating_mul(1024 * 1024);
        Self {
            cfg, aux, soc_rev: cfg.soc_rev, strap_id: 0,
            dram_base: cfg.memory_training.dram_base, dram_size_bytes: dram_size,
            framebuffer: None, sdmmc: TegraSdmmc1::from_config(cfg), slice_disk: None,
            dsi_init_seq: &[], dc_init_seq: &[], pool_offset: 0, log_bytes: 0, log_sink: None,
            last_jump: None, bringup_report: None, dram_opp_table: None, dram_opp_phys: None,
            uart_kind_override: None,
        }
    }

    pub fn with_uart_kind(mut self, kind: EarlyUartKind) -> Self { self.uart_kind_override = Some(kind); self }
    pub fn detached_default() -> Self { Self::new(&BootStageConfig::DEFAULT, TegraAuxMmio::empty()) }
    pub fn with_storage_image(mut self, disk_image: &'a [u8]) -> Self { self.slice_disk = Some(disk_image); self }
    pub fn with_dsi_dc_sequences(mut self, dsi_seq: &'a [RegWrite32], dc_seq: &'a [RegWrite32]) -> Self {
        self.dsi_init_seq = dsi_seq; self.dc_init_seq = dc_seq; self
    }
    pub const fn last_jump(&self) -> Option<KernelJumpArgs> { self.last_jump }
    pub const fn bringup_report(&self) -> Option<TegraBringupReport> { self.bringup_report }
    pub const fn dram_opp_table(&self) -> Option<&DramOppTable> { self.dram_opp_table.as_ref() }
    pub const fn log_bytes(&self) -> usize { self.log_bytes }

    /// Routes later boot-stage logs to the caller's early console when available.
    /// The sink owns UART/ring output too, so a message is emitted only once.
    pub fn set_log_sink(&mut self, sink: Option<fn(&str)>) { self.log_sink = sink; }

    /// Runs full Tegra X1 cold-boot bring-up (IRAM/detached tests only; NEVER call from DRAM).
    pub fn bringup_silicon(&mut self) -> Result<TegraBringupReport, &'static str> {
        let mut car_pmc = CarPmcController::new(self.car_mmio_cfg());
        self.soc_rev = car_pmc.soc_rev();
        self.strap_id = car_pmc.strap_id();
        car_pmc.enable_peripheral_clocks();

        let mut pmic = Max77620Pmic::from_config(self.cfg);
        let pmic_state = pmic.bringup_rails(&self.cfg.pmic)?;
        let mut emc_mc = EmcMcController::from_config(self.cfg);
        let dram = emc_mc.init_from_config(self.cfg, self.strap_id, self.soc_rev)?;
        self.dram_base = dram.dram_base;
        self.dram_size_bytes = dram.dram_size_bytes;
        self.finish_peripherals(pmic_state, dram)
    }

    /// Safe Stage-1 bring-up when executing OUT OF DRAM (`0x8008_0000`): validates the existing
    /// `MC_EMEM_CFG` aperture established by BPMP Stage-0 and ONLY brings up display, SDMMC1,
    /// and GICv2 — NEVER touching MC/EMC timings, PLLMB, or DRAM PMIC rails.
    pub fn attach_from_dram(&mut self) -> Result<TegraBringupReport, &'static str> {
        let mut car_pmc = CarPmcController::new(self.car_mmio_cfg());
        self.soc_rev = car_pmc.soc_rev();
        self.strap_id = car_pmc.strap_id();
        if self.cfg.car_base != 0 {
            let car = MmioRegion::new(self.cfg.car_base);
            let dev_l = CAR_DEV_L_UARTA | CAR_DEV_L_I2C1 | CAR_DEV_L_SDMMC1 | CAR_DEV_L_DISP1;
            car.write32(CAR_CLK_ENB_L_SET, dev_l);
            car.write32(CAR_CLK_ENB_H_SET, CAR_DEV_H_DSI);
            car.write32(CAR_RST_DEV_L_CLR, dev_l);
            car.write32(CAR_RST_DEV_H_CLR, CAR_DEV_H_DSI);
        }
        let _ = car_pmc.ungate_partition(PMC_PARTID_DISA);
        let _ = car_pmc.ungate_partition(PMC_PARTID_SOR);

        let emem_mib = if self.cfg.mc_base != 0 {
            MmioRegion::new(self.cfg.mc_base).read32(MC_EMEM_CFG) & 0x3FFF
        } else { self.cfg.memory_training.max_size_mib };
        if !(256..=8192).contains(&emem_mib) {
            return Err("invalid MC_EMEM_CFG DRAM aperture (Stage-0 DRAM not initialized)");
        }
        let (vendor, dram_type) = dram_vendor_for_strap(self.soc_rev, self.strap_id);
        let profile = self.cfg.select_ram_profile(self.strap_id, self.soc_rev).copied().unwrap_or(RamProfile {
            strap_id: self.strap_id, soc_rev: self.soc_rev, vendor, dram_type,
            init_khz: self.cfg.memory_training.init_khz, target_khz: self.cfg.memory_training.target_khz,
            size_mib: emem_mib, ..RamProfile::empty()
        });
        let dram = DramInitResult {
            profile, dram_base: self.cfg.memory_training.dram_base,
            dram_size_bytes: (emem_mib as u64).saturating_mul(1024 * 1024), mc_writes: 0, emc_writes: 0,
        };
        self.dram_base = dram.dram_base;
        self.dram_size_bytes = dram.dram_size_bytes;
        self.train_stage1_dram_opps(emem_mib);
        let pmic_state = Max77620RailState {
            vdd_core_mv: self.cfg.pmic.vdd_core_mv, vdd_mem_mv: self.cfg.pmic.vdd_mem_mv,
            vddq_mv: self.cfg.pmic.vddq_mv, writes_applied: 0, initialized: true,
        };
        self.finish_peripherals(pmic_state, dram)
    }

    fn train_stage1_dram_opps(&mut self, emem_mib: u32) {
        let live_dram = self.aux.live_uart && self.dram_base == RESIDENT_EL3_MONITOR_BASE;
        let trainer = TegraDramOppTrainer::new(self.soc_rev, self.strap_id, emem_mib);
        let mut bus = MmioDramTrainBus::from_config(self.cfg, live_dram);
        let table = trainer.train_and_build_table(&mut bus);
        if live_dram {
            unsafe { TegraDramOppTrainer::write_handoff(SWITCH1_DRAM_OPP_PHYS_BASE, &table) };
            self.dram_opp_phys = Some(SWITCH1_DRAM_OPP_PHYS_BASE);
        }
        let mut buf = [0u8; 128];
        let line = format_dram_opp_summary(self.soc_rev, &table, &mut buf);
        self.log_str(line);
        self.dram_opp_table = Some(table);
    }

    fn car_mmio_cfg(&self) -> CarPmcMmioConfig {
        CarPmcMmioConfig::from_boot_config(self.cfg, self.aux.flow_base, self.aux.sb_base, self.aux.apb_misc_base, self.aux.fuse_base)
    }

    fn finish_peripherals(&mut self, pmic: Max77620RailState, dram: DramInitResult) -> Result<TegraBringupReport, &'static str> {
        let sdmmc_ready = if self.cfg.storage.kind == BootStorageKind::Sdmmc {
            self.sdmmc.set_soc_rev(self.soc_rev);
            self.sdmmc.init_card(&self.cfg.storage)?;
            true
        } else { false };
        let mut disp = TegraDisplay::from_config(self.cfg);
        let fb = disp.init_from_config(&self.cfg.display, self.hhdm_offset(), PixelFormat::Bgr888, self.dsi_init_seq, self.dc_init_seq)?;
        self.framebuffer = fb;
        let mut gic = Gicv2Init::new((self.aux.gicd_base != 0).then_some(self.aux.gicd_base), (self.aux.gicc_base != 0).then_some(self.aux.gicc_base));
        let gic_irqs = gic.init_distributor();
        gic.init_cpu_interface();
        let report = TegraBringupReport { soc_rev: self.soc_rev, strap_id: self.strap_id, pmic, dram, sdmmc_ready, framebuffer: fb, gic_irqs };
        self.bringup_report = Some(report);
        Ok(report)
    }

    fn resolve_file_path<'b>(&self, file: BootFileId, buf: &'b mut [u8; 128]) -> &'b str {
        let subdir = self.cfg.storage.esp_subdir.trim_matches(['/', '\\']);
        let filename = file.posix_path().rsplit('/').next().unwrap_or("");
        if subdir.is_empty() || subdir.eq_ignore_ascii_case("EFI/DINOFORGE") { return file.posix_path(); }
        let mut len = 0usize;
        for b in subdir.bytes().chain(core::iter::once(b'/')).chain(filename.bytes()) {
            if len < buf.len() { buf[len] = b; len += 1; }
        }
        core::str::from_utf8(&buf[..len]).unwrap_or(file.posix_path())
    }
}

impl PlatformBootBoard for Tegra210Board<'_> {
    fn board_config(&self) -> &BootStageConfig { self.cfg }
    fn elf_machine(&self) -> u16 { EM_AARCH64 }
    fn paging_dialect(&self) -> PageTableDialect { PageTableDialect::AArch64 }

    fn early_uart(&self) -> (u64, EarlyUartKind) {
        if self.aux.uart_base == 0 { return (0, EarlyUartKind::None); }
        if let Some(kind) = self.uart_kind_override { return (self.aux.uart_base, kind); }
        if self.cfg.soc_rev == SocRevision::Generic && self.aux.uart_base == 0x0900_0000 {
            (self.aux.uart_base, EarlyUartKind::Pl011Mmio)
        } else {
            (self.aux.uart_base, EarlyUartKind::Ns16550Mmio)
        }
    }

    fn log_str(&mut self, msg: &str) {
        self.log_bytes = self.log_bytes.saturating_add(msg.len());
        if let Some(sink) = self.log_sink {
            sink(msg);
            return;
        }
        if self.aux.live_uart && self.aux.uart_base != 0 {
            if self.dram_base == RESIDENT_EL3_MONITOR_BASE {
                unsafe { append_raw_boot_log_ring(SWITCH1_BOOT_LOG_PHYS_BASE as *mut u8, msg.as_bytes(), true) };
            }
            let uart = MmioRegion::new(self.aux.uart_base);
            for b in msg.bytes() {
                for _ in 0..10_000 { if (uart.read32(UART_LSR) & UART_LSR_THRE) != 0 { break; } }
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
        derive_hw_fingerprint("aarch64-tegra210", &[rev_tag, self.strap_id, self.cfg.pmic_addr, self.cfg.storage.bus_width])
    }

    fn firmware_table(&mut self) -> (FirmwareTableKind, u64) {
        if self.aux.fdt_phys != 0 { (FirmwareTableKind::DeviceTree, self.aux.fdt_phys) } else { (FirmwareTableKind::None, 0) }
    }
    fn framebuffer(&mut self) -> Option<FramebufferInfo> { self.framebuffer }

    fn alloc_zeroed_pages(&mut self, num_pages: usize) -> Result<u64, &'static str> {
        let page_size = self.page_size() as usize;
        let bytes = num_pages.checked_mul(page_size).ok_or("page allocation overflow")?;
        let aligned = (self.pool_offset + page_size - 1) & !(page_size - 1);
        let next = aligned.checked_add(bytes).ok_or("page pool end overflow")?;
        if next > self.aux.pool_bytes { return Err("Tegra210Board page pool exhausted"); }
        let phys = self.aux.pool_phys_base + aligned as u64;
        self.pool_offset = next;
        unsafe { core::ptr::write_bytes(self.phys_to_ptr(phys), 0, bytes) };
        Ok(phys)
    }

    unsafe fn phys_to_ptr(&self, phys: u64) -> *mut u8 {
        if !self.aux.pool_host_ptr.is_null() && phys >= self.aux.pool_phys_base {
            let rel = (phys - self.aux.pool_phys_base) as usize;
            if rel < self.aux.pool_bytes { return unsafe { self.aux.pool_host_ptr.add(rel) }; }
        }
        phys as *mut u8
    }

    fn load_boot_file(&mut self, file: BootFileId) -> Result<Option<PhysSlice>, &'static str> {
        let mut path_buf = [0u8; 128];
        let path = self.resolve_file_path(file, &mut path_buf);
        let mut source = if let Some(img) = self.slice_disk { StorageSource::Slice(SliceBlockSource::new(img, 512)) }
            else if self.sdmmc.is_initialized() { StorageSource::Sdmmc(self.sdmmc) }
            else { return Ok(None); };
        let part = find_esp_partition(&mut source)?;
        let mut vol = Fat32Volume::mount(source, part.first_lba)?;
        match vol.read_file_into_pages(self, path) {
            Ok(slice) => Ok(Some(slice)),
            Err("FAT32 path not found") => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn memory_map_snapshot(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str> {
        let mut idx = 0usize;
        let push = |out: &mut [BoardMemoryRegion], i: &mut usize, base, len, kind, usable, ram, mmio| {
            if len > 0 && *i < out.len() {
                out[*i] = BoardMemoryRegion { base, len, kind, is_usable_ram: usable, is_ram_backed: ram, is_mmio: mmio };
                *i += 1;
            }
        };
        let fb_span = self.framebuffer.map(|fb| {
            let start = fb.phys_base & !0x1F_FFFF;
            let end = (fb.phys_base.saturating_add(fb.size_bytes.max(0x20_0000)) + 0x1F_FFFF) & !0x1F_FFFF;
            (start, end)
        });
        let push_usable = |out: &mut [BoardMemoryRegion], i: &mut usize, base: u64, end: u64| {
            if let Some((fb_s, fb_e)) = fb_span && fb_s < end && fb_e > base {
                if fb_s > base { push(out, i, base, fb_s - base, MemoryKind::Usable, true, true, false); }
                if end > fb_e { push(out, i, fb_e, end - fb_e, MemoryKind::Usable, true, true, false); }
            } else if end > base {
                push(out, i, base, end - base, MemoryKind::Usable, true, true, false);
            }
        };

        const TEGRA_STAGE1_POOL_END_OFF: u64 = 0x0800_0000;
        const MIN_MONITOR_RESERVE: u64 = 0x0001_0000;
        if self.dram_size_bytes > 0 {
            let dram_end = self.dram_base.saturating_add(self.dram_size_bytes);
            if self.dram_base == RESIDENT_EL3_MONITOR_BASE && self.dram_size_bytes > TEGRA_STAGE1_POOL_END_OFF {
                push(out, &mut idx, self.dram_base, RESIDENT_EL3_RESERVED_SIZE, MemoryKind::Reserved, false, true, false);
                push(out, &mut idx, self.dram_base + RESIDENT_EL3_RESERVED_SIZE, TEGRA_STAGE1_POOL_END_OFF - RESIDENT_EL3_RESERVED_SIZE, MemoryKind::BootloaderReclaimable, false, true, false);
                push_usable(out, &mut idx, self.dram_base + TEGRA_STAGE1_POOL_END_OFF, dram_end);
            } else if self.dram_size_bytes > MIN_MONITOR_RESERVE {
                push(out, &mut idx, self.dram_base, MIN_MONITOR_RESERVE, MemoryKind::Reserved, false, true, false);
                push_usable(out, &mut idx, self.dram_base + MIN_MONITOR_RESERVE, dram_end);
            } else {
                push(out, &mut idx, self.dram_base, self.dram_size_bytes, MemoryKind::Reserved, false, true, false);
            }
        }
        if let Some((fb_s, fb_e)) = fb_span { push(out, &mut idx, fb_s, fb_e - fb_s, MemoryKind::Framebuffer, false, true, false); }
        for base in [
            self.cfg.car_base, self.cfg.pmc_base, self.cfg.mc_base, self.cfg.emc_base, self.cfg.sdmmc_base,
            self.cfg.dc_base, self.cfg.dsi_base, self.aux.gicd_base, self.aux.gicc_base, self.aux.uart_base,
        ] { if base != 0 { push(out, &mut idx, base & !0xFFF, 0x1_0000, MemoryKind::Mmio, false, false, true); } }
        for i in 1..idx {
            let (key, mut j) = (out[i], i);
            while j > 0 && out[j - 1].base > key.base { out[j] = out[j - 1]; j -= 1; }
            out[j] = key;
        }
        let mut w = 0usize;
        for r in 0..idx {
            let cur = out[r];
            if w > 0 && cur.is_mmio && out[w - 1].is_mmio && cur.base <= out[w - 1].base.saturating_add(out[w - 1].len) {
                let end = out[w - 1].base.saturating_add(out[w - 1].len).max(cur.base.saturating_add(cur.len));
                out[w - 1].len = end - out[w - 1].base;
                continue;
            }
            out[w] = cur;
            w += 1;
        }
        Ok(w)
    }

    fn exit_boot_services_and_final_map(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str> { self.memory_map_snapshot(out) }
    fn early_boot_log_phys(&self) -> Option<u64> { (self.aux.live_uart && self.dram_base == RESIDENT_EL3_MONITOR_BASE).then_some(SWITCH1_BOOT_LOG_PHYS_BASE) }
    fn dram_opp_handoff_phys(&self) -> Option<u64> { self.dram_opp_phys }
    fn stage_platform_handoffs(&mut self, pt: &mut PageTableBuilder, usable_ram_bytes: u64, verify_outcome: &BootVerifyOutcome) -> Result<(), &'static str> {
        stage_sysconfig_handoff(self, pt, usable_ram_bytes, verify_outcome)
    }
    fn jump_to_kernel(&mut self, args: &KernelJumpArgs) -> Result<(), &'static str> { self.last_jump = Some(*args); Ok(()) }
}
