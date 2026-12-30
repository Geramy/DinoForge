//! `BlockHw` CRTP implementation and `open_tegra_sdmmc` constructors for Tegra210 SDMMC.

use super::regs::{MmioSdhciBus, SDMMC_SECTOR_SIZE, SdhciBus, TegraSdmmcSlot};
use super::{MAX_SDHCI_MULTI_SECTORS, TegraSdmmcCore, TegraSdmmcDevice};
use crate::rootfs_backing::{BOOT_LOG_BYTES, BOOT_LOG_MARKER};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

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
        (self.init_diag & 0x00FF_FFFF_FFFF)
            | ((self.live_card as u64) << 40)
            | ((kind_id & 0xF) << 44)
            | (exts << 48)
    }

    fn hw_write_boot_log_mirror(&mut self, bytes: &[u8]) -> bool {
        self.ensure_probed();
        if !self.live_card {
            return false;
        }
        let Some(ext) = self.backing.boot_log_extent() else {
            return false;
        };
        let ssz = SDMMC_SECTOR_SIZE as usize;
        let max_bytes = BOOT_LOG_BYTES as usize;
        if ext.sector_count != BOOT_LOG_BYTES / ssz as u64
            || ext
                .phys_lba
                .checked_add(ext.sector_count)
                .is_none_or(|end| end > self.total_blocks)
            || bytes.len() > max_bytes - BOOT_LOG_MARKER.len()
        {
            return false;
        }
        let mut marker_sector = [0u8; 512];
        if self
            .read_raw_blocks_live(ext.phys_lba, 1, &mut marker_sector)
            .is_err()
            || !marker_sector.starts_with(BOOT_LOG_MARKER)
        {
            return false;
        }
        // Rewrite the entire fixed extent. Clearing only one sector leaves stale lines when a
        // previous boot's log was longer than the current one.
        for i in 0..ext.sector_count {
            let mut sec = [b' '; 512];
            let prefix = if i == 0 { BOOT_LOG_MARKER.len() } else { 0 };
            if i == 0 {
                sec[..prefix].copy_from_slice(BOOT_LOG_MARKER);
            }
            let start = (i as usize) * ssz - if i == 0 { 0 } else { BOOT_LOG_MARKER.len() };
            let take = bytes.len().saturating_sub(start).min(ssz - prefix);
            if take > 0 {
                sec[prefix..prefix + take].copy_from_slice(&bytes[start..start + take]);
            }
            if take > 0 && prefix + take < ssz {
                sec[prefix + take] = b'\n';
            }
            if self
                .write_raw_blocks_live(ext.phys_lba + i, 1, &sec)
                .is_err()
            {
                return false;
            }
            let mut verify = [0u8; 512];
            if self
                .read_raw_blocks_live(ext.phys_lba + i, 1, &mut verify)
                .is_err()
                || verify != sec
            {
                return false;
            }
        }
        true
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
