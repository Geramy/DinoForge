//! Nintendo Switch 1 (`T210` / `T210B01`) Tegra SDMMC / SDHCI v3 CRTP Leaf Driver
//! (`TegraSdmmcHw`, `BlockEngine<TegraSdmmcHw, D>`).
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

mod block;
mod dvfs;
mod init;
mod io;
mod regs;
mod tuning;
pub use block::*;
pub use dvfs::*;
pub use regs::*;
pub use tuning::*;

use crate::rootfs_backing::{
    RootfsBacking, RootfsBackingKind, RootfsProbeTrace, resolve_rootfs_backing_traced,
};
use kernel_driver_kit::block_crtp::BlockEngine;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

pub(super) const MAX_SDHCI_MULTI_SECTORS: u16 = 128;

/// Generic CRTP Tegra210 SDHCI v3 / SDMMC leaf parameterized by zero-`dyn` register bus `B`.
pub struct TegraSdmmcCore<B: SdhciBus> {
    pub(super) slot: TegraSdmmcSlot,
    pub(super) bus: B,
    pub(super) total_blocks: u64,
    pub(super) dma_phys: u64,
    pub(super) dma_virt: u64,
    pub(super) initialized: bool,
    pub(super) live_card: bool,
    pub(super) sdhc: bool,
    pub(super) rca: u16,
    pub(super) init_diag: u64,
    pub(super) diag: SdmmcDiagState,
    pub(super) tuning: SdmmcTuningState,
    pub(super) clock: SdmmcClockState,
    pub(super) backing: RootfsBacking,
    last_cmd_opcode: u8,
    last_cmd_reg: u16,
    last_arg: u32,
    last_transfer_mode: u16,
    last_block_count: u16,
    last_response0: u32,
    commands_issued: u64,
    ram_cache: [SdmmcRamSlot; SDMMC_RAM_CACHE_SLOTS],
    ram_next_evict: usize,
}

/// Production Nintendo Switch 1 Tegra210 SDMMC CRTP leaf (`impl BlockHw`).
pub type TegraSdmmcHw = TegraSdmmcCore<MmioSdhciBus>;

/// Concrete CRTP Tegra210 SDMMC block device engine.
pub type TegraSdmmcDevice<D> = BlockEngine<TegraSdmmcHw, D>;

impl<B: SdhciBus> DriverMeta for TegraSdmmcCore<B> {
    const NAME: &'static str = "tegra-sdmmc";
    const KIND: DriverKind = DriverKind::Storage;
}

impl TegraSdmmcCore<MmioSdhciBus> {
    /// Creates a Tegra210 SDMMC leaf driver bound to `slot` and an optional mapped `mmio_base`.
    pub const fn new(slot: TegraSdmmcSlot, mmio_base: Option<u64>, total_blocks: u64) -> Self {
        Self::with_bus(slot, MmioSdhciBus::new(mmio_base), total_blocks)
    }
}

impl<B: SdhciBus> TegraSdmmcCore<B> {
    /// Creates a Tegra210 SDMMC leaf bound to any zero-`dyn` [`SdhciBus`] transport.
    pub const fn with_bus(slot: TegraSdmmcSlot, bus: B, total_blocks: u64) -> Self {
        Self {
            slot,
            bus,
            total_blocks,
            dma_phys: 0,
            dma_virt: 0,
            initialized: false,
            live_card: false,
            sdhc: true,
            rca: 0,
            init_diag: 0,
            diag: SdmmcDiagState::empty(),
            tuning: SdmmcTuningState::default_speed(),
            clock: SdmmcClockState::default_speed(),
            backing: RootfsBacking::unprobed(total_blocks),
            last_cmd_opcode: 0,
            last_cmd_reg: 0,
            last_arg: 0,
            last_transfer_mode: 0,
            last_block_count: 0,
            last_response0: 0,
            commands_issued: 0,
            ram_cache: [SdmmcRamSlot::empty(); SDMMC_RAM_CACHE_SLOTS],
            ram_next_evict: 0,
        }
    }

    pub const fn slot(&self) -> TegraSdmmcSlot { self.slot }
    pub fn is_mmio_attached(&self) -> bool { self.bus.is_attached() }
    pub const fn is_initialized(&self) -> bool { self.initialized }
    pub const fn is_live_card(&self) -> bool { self.live_card }
    pub const fn speed_mode(&self) -> SdmmcSpeedMode { self.tuning.mode }
    pub const fn tuned_tap(&self) -> u8 { self.tuning.tuned_tap }
    pub const fn tuning_state(&self) -> SdmmcTuningState { self.tuning }
    pub const fn backing_kind(&self) -> RootfsBackingKind { self.backing.kind() }
    pub const fn backing(&self) -> &RootfsBacking { &self.backing }
    pub const fn probe_trace(&self) -> RootfsProbeTrace { self.diag.probe }
    pub const fn diag_state(&self) -> SdmmcDiagState { self.diag }
    pub fn bus(&self) -> &B { &self.bus }
    pub fn bus_mut(&mut self) -> &mut B { &mut self.bus }
    pub const fn last_cmd_opcode(&self) -> u8 { self.last_cmd_opcode }
    pub const fn last_cmd_reg(&self) -> u16 { self.last_cmd_reg }
    pub const fn last_arg(&self) -> u32 { self.last_arg }
    pub const fn last_transfer_mode(&self) -> u16 { self.last_transfer_mode }
    pub const fn last_block_count(&self) -> u16 { self.last_block_count }
    pub const fn last_response0(&self) -> u32 { self.last_response0 }
    pub const fn commands_issued(&self) -> u64 { self.commands_issued }

    /// Configures a physically contiguous DMA bounce buffer `(phys, virt)` for live SDMA transfers.
    pub fn set_dma_buffer(&mut self, phys: u64, virt: u64) {
        self.dma_phys = phys;
        self.dma_virt = virt;
    }

    pub(super) fn record_cmd(
        &mut self,
        opcode: u8,
        cmd_reg: u16,
        arg: u32,
        transfer_mode: u16,
        block_count: u16,
        resp0: u32,
    ) {
        self.last_cmd_opcode = opcode;
        self.last_cmd_reg = cmd_reg;
        self.last_arg = arg;
        self.last_transfer_mode = transfer_mode;
        self.last_block_count = block_count;
        self.last_response0 = resp0;
        self.commands_issued = self.commands_issued.saturating_add(1);
    }

    /// Resolves the physical media layout (Raw DinoFS, MBR/GPT Partition 2, FAT32-hosted
    /// `/EFI/DINOFORGE/ROOTFS.IMG`, or protective `DetachedRam` fallback).
    pub fn probe_rootfs_backing(&mut self) -> RootfsBackingKind {
        if !self.live_card {
            if self.backing.kind() == RootfsBackingKind::Unprobed {
                self.backing = RootfsBacking::raw(self.total_blocks);
            }
            return self.backing.kind();
        }
        let total = self.total_blocks;
        let (mut resolved, mut trace) = resolve_rootfs_backing_traced(total, |phys_lba, out| {
            self.read_raw_blocks_live(phys_lba, 1, out)
        });
        if resolved.kind() == RootfsBackingKind::DetachedRam && trace.stage == 1 && self.sdhc {
            // If sector 0 hit a transient bus hiccup on the very first read after bootloader
            // handoff, `recover_cmd_dat_lines()` cleared CMD/DAT; retry once in SDHC mode
            // before falling back to byte-addressed SDSC.
            let (retry_resolved, retry_trace) = resolve_rootfs_backing_traced(total, |phys_lba, out| {
                self.read_raw_blocks_live(phys_lba, 1, out)
            });
            resolved = retry_resolved;
            trace = retry_trace;
        }
        if resolved.kind() == RootfsBackingKind::DetachedRam && self.sdhc {
            // Reused Stage-0/Stage-1 controller may hold a <= 2 GiB SDSC (byte-addressed) card;
            // retry partition/FAT32 resolution with byte addressing (`sdhc = false`).
            self.sdhc = false;
            let (sdsc_resolved, sdsc_trace) = resolve_rootfs_backing_traced(total, |phys_lba, out| {
                self.read_raw_blocks_live(phys_lba, 1, out)
            });
            if sdsc_resolved.kind() != RootfsBackingKind::DetachedRam {
                self.diag.probe = sdsc_trace;
                self.backing = sdsc_resolved;
                return self.backing.kind();
            }
            self.sdhc = true;
        }
        self.diag.probe = trace;
        self.backing = resolved;
        self.backing.kind()
    }

    fn ensure_probed(&mut self) {
        if self.backing.kind() == RootfsBackingKind::Unprobed {
            let _ = self.probe_rootfs_backing();
        }
    }

    /// Multi-block logical read using `CMD17` (1 block) or `CMD18` + `CMD12` (`count > 1`),
    /// translated through the resolved [`RootfsBacking`].
    pub fn read_blocks(&mut self, lba: u64, count: u16, buf: &mut [u8]) -> Result<(), HalError> {
        self.ensure_clock_ungated();
        self.ensure_probed();
        let ssz = SDMMC_SECTOR_SIZE as usize;
        let total = ssz
            .checked_mul(count as usize)
            .ok_or(HalError::InvalidAlignment)?;
        if count == 0
            || buf.len() < total
            || lba.saturating_add(count as u64) > self.backing.total_sectors()
        {
            return Err(HalError::InvalidAlignment);
        }

        if self.backing.kind() == RootfsBackingKind::DetachedRam {
            for i in 0..(count as usize) {
                self.read_ram_slot(lba + i as u64, &mut buf[i * ssz..(i + 1) * ssz]);
            }
            return Ok(());
        }
        if !self.live_card {
            return self.read_blocks_passive(lba, count, buf);
        }

        let mut remaining = count as u64;
        let mut cur_logical = lba;
        let mut byte_off = 0usize;
        while remaining > 0 {
            let (phys_lba, avail) = self
                .backing
                .translate(cur_logical)
                .ok_or(HalError::InvalidAlignment)?;
            let chunk = remaining.min(avail).min(MAX_SDHCI_MULTI_SECTORS as u64) as u16;
            let bytes = (chunk as usize) * ssz;
            self.read_raw_blocks_live(phys_lba, chunk, &mut buf[byte_off..byte_off + bytes])?;
            cur_logical += chunk as u64;
            remaining -= chunk as u64;
            byte_off += bytes;
        }
        Ok(())
    }

    /// Multi-block logical write using `CMD24` (1 block) or `CMD25` + `CMD12` (`count > 1`),
    /// translated through the resolved [`RootfsBacking`]. Never touches physical media in
    /// `DetachedRam` protective fallback mode.
    pub fn write_blocks(&mut self, lba: u64, count: u16, buf: &[u8]) -> Result<(), HalError> {
        self.ensure_clock_ungated();
        self.ensure_probed();
        let ssz = SDMMC_SECTOR_SIZE as usize;
        let total = ssz
            .checked_mul(count as usize)
            .ok_or(HalError::InvalidAlignment)?;
        if count == 0
            || buf.len() < total
            || lba.saturating_add(count as u64) > self.backing.total_sectors()
        {
            return Err(HalError::InvalidAlignment);
        }

        if self.backing.kind() == RootfsBackingKind::DetachedRam {
            for i in 0..(count as usize) {
                self.write_ram_slot(lba + i as u64, &buf[i * ssz..(i + 1) * ssz]);
            }
            return Ok(());
        }
        if !self.live_card {
            return self.write_blocks_passive(lba, count, buf);
        }

        let mut remaining = count as u64;
        let mut cur_logical = lba;
        let mut byte_off = 0usize;
        while remaining > 0 {
            let (phys_lba, avail) = self
                .backing
                .translate(cur_logical)
                .ok_or(HalError::InvalidAlignment)?;
            let chunk = remaining.min(avail).min(MAX_SDHCI_MULTI_SECTORS as u64) as u16;
            let bytes = (chunk as usize) * ssz;
            self.write_raw_blocks_live(phys_lba, chunk, &buf[byte_off..byte_off + bytes])?;
            cur_logical += chunk as u64;
            remaining -= chunk as u64;
            byte_off += bytes;
        }
        Ok(())
    }

    fn read_blocks_passive(&mut self, lba: u64, count: u16, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        let arg = u32::try_from(lba).map_err(|_| HalError::InvalidAlignment)?;
        let (opcode, trns) = if count == 1 {
            (CMD17_READ_SINGLE, SDHCI_TRNS_DMA | SDHCI_TRNS_READ)
        } else {
            (
                CMD18_READ_MULTI,
                SDHCI_TRNS_DMA | SDHCI_TRNS_BLK_CNT_EN | SDHCI_TRNS_MULTI | SDHCI_TRNS_READ,
            )
        };
        self.issue_passive_command(
            opcode,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX | SDHCI_CMD_DATA,
            arg,
            trns,
            count,
            self.dma_phys as u32,
        )?;
        if count > 1 {
            self.stop_transmission()?;
        }

        if self.dma_virt != 0 && count == 1 {
            unsafe {
                core::ptr::copy_nonoverlapping(self.dma_virt as *const u8, buf.as_mut_ptr(), ssz);
            }
        } else {
            for i in 0..(count as usize) {
                self.read_ram_slot(lba + i as u64, &mut buf[i * ssz..(i + 1) * ssz]);
            }
        }
        Ok(())
    }

    fn write_blocks_passive(&mut self, lba: u64, count: u16, buf: &[u8]) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        let arg = u32::try_from(lba).map_err(|_| HalError::InvalidAlignment)?;

        if self.dma_virt != 0 && count == 1 {
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), self.dma_virt as *mut u8, ssz);
            }
        } else {
            for i in 0..(count as usize) {
                self.write_ram_slot(lba + i as u64, &buf[i * ssz..(i + 1) * ssz]);
            }
        }

        let (opcode, trns) = if count == 1 {
            (CMD24_WRITE_SINGLE, SDHCI_TRNS_DMA)
        } else {
            (
                CMD25_WRITE_MULTI,
                SDHCI_TRNS_DMA | SDHCI_TRNS_BLK_CNT_EN | SDHCI_TRNS_MULTI,
            )
        };
        self.issue_passive_command(
            opcode,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX | SDHCI_CMD_DATA,
            arg,
            trns,
            count,
            self.dma_phys as u32,
        )?;
        if count > 1 {
            self.stop_transmission()?;
        }
        Ok(())
    }

    fn read_ram_slot(&self, lba: u64, out: &mut [u8]) {
        for slot in &self.ram_cache {
            if slot.lba == Some(lba) {
                out.copy_from_slice(&slot.data);
                return;
            }
        }
        out.fill(0);
    }

    fn write_ram_slot(&mut self, lba: u64, data: &[u8]) {
        // Sparse zero-sector optimization: empty/zero metadata sectors do not consume cache slots.
        if data.iter().all(|&b| b == 0) {
            for slot in &mut self.ram_cache {
                if slot.lba == Some(lba) {
                    slot.lba = None;
                    return;
                }
            }
            return;
        }
        for slot in &mut self.ram_cache {
            if slot.lba == Some(lba) {
                slot.data.copy_from_slice(data);
                return;
            }
        }
        for slot in &mut self.ram_cache {
            if slot.lba.is_none() {
                slot.lba = Some(lba);
                slot.data.copy_from_slice(data);
                return;
            }
        }
        let idx = self.ram_next_evict % SDMMC_RAM_CACHE_SLOTS;
        self.ram_next_evict = self.ram_next_evict.wrapping_add(1);
        self.ram_cache[idx].lba = Some(lba);
        self.ram_cache[idx].data.copy_from_slice(data);
    }
}
