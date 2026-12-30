//! `BlockHw` CRTP implementation and `open_tegra_sdmmc` constructors for Tegra210 SDMMC.

use super::regs::{MmioSdhciBus, SDMMC_SECTOR_SIZE, SdhciBus, TegraSdmmcSlot};
use super::{MAX_SDHCI_MULTI_SECTORS, TegraSdmmcCore, TegraSdmmcDevice};
use crate::rootfs_backing::RootfsProbeTrace;
use core::fmt::{self, Write as _};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

/// Compact `#![no_std]` live SDMMC1 hardware & probe diagnostic state for `/proc/bootdiag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdmmcDiagState {
    pub init_present: u32,
    pub init_pwr: u8,
    pub init_clk: u16,
    pub init_host_ctrl: u8,
    pub init_ctrl2: u16,
    pub last_err_stage: u8, // 0=none 1=inhibit 2=cmd_err 3=cmd_to 4=data_err 5=data_to
    pub last_err_op: u8,
    pub last_err_int_st: u32,
    pub last_err_present: u32,
    pub last_err_lba: u32,
    pub read_errs: u32,
    pub write_errs: u32,
    pub probe: RootfsProbeTrace,
}

impl SdmmcDiagState {
    pub const fn empty() -> Self {
        Self {
            init_present: 0, init_pwr: 0, init_clk: 0, init_host_ctrl: 0, init_ctrl2: 0,
            last_err_stage: 0, last_err_op: 0, last_err_int_st: 0, last_err_present: 0,
            last_err_lba: 0, read_errs: 0, write_errs: 0, probe: RootfsProbeTrace::empty(),
        }
    }
}

struct SliceBufWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl fmt::Write for SliceBufWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let avail = self.buf.len().saturating_sub(self.len);
        let take = s.len().min(avail);
        if take > 0 {
            self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
            self.len += take;
        }
        Ok(())
    }
}

impl<B: SdhciBus> BlockHw for TegraSdmmcCore<B> {
    fn hw_sector_size(&self) -> u32 {
        SDMMC_SECTOR_SIZE
    }

    fn hw_sector_count(&self) -> u64 {
        self.backing.total_sectors()
    }

    fn hw_dma_buf_virt(&self) -> Option<VirtAddr> {
        if self.dma_virt != 0 {
            Some(VirtAddr::new(self.dma_virt))
        } else {
            None
        }
    }

    fn hw_read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        self.read_blocks(lba, 1, buf)
    }

    fn hw_write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        self.write_blocks(lba, 1, buf)
    }

    fn hw_read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        if !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        let total = buf.len() / ssz;
        let mut off = 0usize;
        while off < total {
            let chunk = (total - off).min(MAX_SDHCI_MULTI_SECTORS as usize);
            self.read_blocks(
                lba + off as u64,
                chunk as u16,
                &mut buf[off * ssz..(off + chunk) * ssz],
            )?;
            off += chunk;
        }
        Ok(())
    }

    fn hw_write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        if !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        let total = buf.len() / ssz;
        let mut off = 0usize;
        while off < total {
            let chunk = (total - off).min(MAX_SDHCI_MULTI_SECTORS as usize);
            self.write_blocks(
                lba + off as u64,
                chunk as u16,
                &buf[off * ssz..(off + chunk) * ssz],
            )?;
            off += chunk;
        }
        Ok(())
    }

    fn hw_read_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(va, ssz);
        }
        self.hw_read_sector(lba, buf)?;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(va, ssz);
        }
        Ok(())
    }

    fn hw_write_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::clean_for_device(va, ssz);
        }
        self.hw_write_sector(lba, buf)
    }

    fn hw_read_sectors_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        if !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        if buf.len() == ssz {
            return self.hw_read_sector_with_dma::<D>(lba, buf);
        }
        self.hw_read_sectors(lba, buf)
    }

    fn hw_write_sectors_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        if !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        if buf.len() == ssz {
            return self.hw_write_sector_with_dma::<D>(lba, buf);
        }
        self.hw_write_sectors(lba, buf)
    }

    fn hw_flush(&mut self) -> Result<(), HalError> {
        fence(Ordering::SeqCst);
        Ok(())
    }

    fn hw_diag_bits(&self) -> u64 {
        let kind_id = self.backing.kind() as u64;
        let exts = (self.backing.extent_count() as u64).min(0xFFFF);
        let speed_bits = (self.tuning.mode as u64) & 0x3;
        let tuned_bit = (self.tuning.tuning_passed as u64) & 0x1;
        (self.init_diag & 0x00FF_FFFF_FFFF)
            | ((self.live_card as u64) << 40)
            | (speed_bits << 41)
            | (tuned_bit << 43)
            | ((kind_id & 0xF) << 44)
            | (exts << 48)
    }

    fn hw_format_diag(&self, out: &mut [u8]) -> usize {
        let d = &self.diag;
        let p = &d.probe;
        let mut w = SliceBufWriter { buf: out, len: 0 };
        let _ = write!(
            w,
            "sdmmc live={} sdhc={} kind={} probe={} part={} sig=0x{:04x} pt0=0x{:02x} spc={} \
             exts={} log={}@{} pwr=0x{:02x} clk=0x{:04x} hc=0x{:02x} hc2=0x{:04x} \
             pres=0x{:x} err={}:op{}:st=0x{:x}:pr=0x{:x}:lba={} rerr={} werr={}",
            self.live_card as u8,
            self.sdhc as u8,
            self.backing.kind() as u8,
            p.stage,
            p.part_lba,
            p.sec0_sig,
            p.mbr_ptype0,
            p.vbr_spc,
            self.backing.extent_count(),
            p.boot_log_secs,
            p.boot_log_lba,
            d.init_pwr,
            d.init_clk,
            d.init_host_ctrl,
            d.init_ctrl2,
            d.init_present,
            d.last_err_stage,
            d.last_err_op,
            d.last_err_int_st,
            d.last_err_present,
            d.last_err_lba,
            d.read_errs,
            d.write_errs,
        );
        w.len
    }

    fn hw_write_boot_log_mirror(&mut self, bytes: &[u8]) -> bool {
        self.ensure_clock_ungated();
        self.ensure_probed();
        if !self.live_card {
            return false;
        }
        let Some(ext) = self.backing.boot_log_extent() else {
            return false;
        };
        if ext.sector_count == 0 {
            return false;
        }
        let ssz = SDMMC_SECTOR_SIZE as usize;
        let max_bytes = (ext.sector_count as usize).saturating_mul(ssz);
        let payload = &bytes[..bytes.len().min(max_bytes)];
        let data_sectors = payload.len().div_ceil(ssz).max(1) as u64;
        // Write payload sectors + clear one trailing sector (if space remains) so stale lines
        // from a previous longer boot do not bleed into the tail.
        let clear_sectors = ext.sector_count.min(data_sectors + 1);
        let mut sec = [b' '; 512];
        for i in 0..clear_sectors {
            let start = (i as usize) * ssz;
            if start < payload.len() {
                let end = (start + ssz).min(payload.len());
                let take = end - start;
                sec[..take].copy_from_slice(&payload[start..end]);
                if take < ssz {
                    sec[take] = b'\n';
                    sec[take + 1..].fill(b' ');
                }
            } else {
                sec.fill(b' ');
                sec[ssz - 1] = b'\n';
            }
            if self.write_raw_blocks_live(ext.phys_lba + i, 1, &sec).is_err() {
                return false;
            }
        }
        true
    }

    fn hw_set_clock_khz(&mut self, target_khz: u32) -> Result<u32, HalError> {
        self.set_clock_khz(target_khz)
    }

    fn hw_set_clock_gated(&mut self, gated: bool) {
        self.set_clock_gated(gated);
    }

    fn hw_current_clock_khz(&self) -> u32 {
        self.current_clock_khz()
    }
}

/// Instantiates, initializes, and resolves rootfs backing for a Tegra210 SDMMC `BlockEngine`.
pub fn open_tegra_sdmmc<D: DmaCoherency>(
    slot: TegraSdmmcSlot,
    mmio_base: Option<u64>,
    total_blocks: u64,
) -> TegraSdmmcDevice<D> {
    open_tegra_sdmmc_with_bus(slot, MmioSdhciBus::new(mmio_base), total_blocks)
}

/// Instantiates, initializes, and resolves rootfs backing over a custom zero-`dyn` [`SdhciBus`].
pub fn open_tegra_sdmmc_with_bus<D: DmaCoherency, B: SdhciBus>(
    slot: TegraSdmmcSlot,
    bus: B,
    total_blocks: u64,
) -> BlockEngine<TegraSdmmcCore<B>, D> {
    let mut hw = TegraSdmmcCore::with_bus(slot, bus, total_blocks);
    let _ = hw.init_controller();
    if hw.is_live_card() {
        let _ = hw.probe_rootfs_backing();
    }
    BlockEngine::new(hw)
}
