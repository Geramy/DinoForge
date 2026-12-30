use crate::DriverMeta;
use crate::power_crtp::{ClockDomain, record_driver_activity};
use core::marker::PhantomData;
use kernel_hal::{BlockDevice, DmaCoherency, HalError, VirtAddr};

/// CRTP leaf trait for block storage controllers (`virtio-blk`, `nvme`, `usb-mass-storage`).
pub trait BlockHw: DriverMeta {
    fn hw_sector_size(&self) -> u32;
    fn hw_sector_count(&self) -> u64;
    fn hw_read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError>;
    fn hw_write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError>;
    fn hw_read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = self.hw_sector_size() as usize;
        if ssz == 0 || !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        for (idx, chunk) in buf.chunks_exact_mut(ssz).enumerate() {
            self.hw_read_sector(lba + idx as u64, chunk)?;
        }
        Ok(())
    }
    fn hw_write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let ssz = self.hw_sector_size() as usize;
        if ssz == 0 || !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        for (idx, chunk) in buf.chunks_exact(ssz).enumerate() {
            self.hw_write_sector(lba + idx as u64, chunk)?;
        }
        Ok(())
    }
    fn hw_flush(&mut self) -> Result<(), HalError> {
        Ok(())
    }
    fn hw_diag_bits(&self) -> u64 {
        0
    }
    fn hw_format_diag(&self, _out: &mut [u8]) -> usize {
        0
    }
    fn hw_write_boot_log_mirror(&mut self, _bytes: &[u8]) -> bool {
        false
    }
    fn hw_set_clock_khz(&mut self, target_khz: u32) -> Result<u32, HalError> {
        Ok(target_khz)
    }
    fn hw_set_clock_gated(&mut self, _gated: bool) {}
    fn hw_current_clock_khz(&self) -> u32 {
        0
    }

    /// Optional virtual address of the controller's real DMA bounce buffer (if the leaf copies
    /// between caller buffers and an internal DMA frame).
    fn hw_dma_buf_virt(&self) -> Option<VirtAddr> {
        None
    }

    /// Sector read with compile-time zero-cost `DmaCoherency` maintenance applied to the real DMA
    /// buffer. Leaf drivers with internal DMA bounce buffers override this to invalidate their
    /// bounce buffer after DMA completion and before copying to `buf`.
    fn hw_read_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let ssz = self.hw_sector_size() as usize;
        if let Some(dma_va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(dma_va, ssz);
        }
        self.hw_read_sector(lba, buf)?;
        let target = self
            .hw_dma_buf_virt()
            .unwrap_or_else(|| VirtAddr::new(buf.as_ptr() as u64));
        D::invalidate_from_device(target, ssz);
        Ok(())
    }

    /// Sector write with compile-time zero-cost `DmaCoherency` maintenance applied to the real DMA
    /// buffer. Leaf drivers with internal DMA bounce buffers override this to clean their bounce
    /// buffer after copying from `buf` and before ringing the hardware doorbell.
    fn hw_write_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let ssz = self.hw_sector_size() as usize;
        let target = self
            .hw_dma_buf_virt()
            .unwrap_or_else(|| VirtAddr::new(buf.as_ptr() as u64));
        D::clean_for_device(target, ssz);
        self.hw_write_sector(lba, buf)
    }

    /// Multi-sector read with `DmaCoherency` maintenance.
    fn hw_read_sectors_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let ssz = self.hw_sector_size() as usize;
        if ssz == 0 || !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        if buf.len() == ssz {
            return self.hw_read_sector_with_dma::<D>(lba, buf);
        }
        for (idx, chunk) in buf.chunks_exact_mut(ssz).enumerate() {
            self.hw_read_sector_with_dma::<D>(lba + idx as u64, chunk)?;
        }
        Ok(())
    }

    /// Multi-sector write with `DmaCoherency` maintenance.
    fn hw_write_sectors_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let ssz = self.hw_sector_size() as usize;
        if ssz == 0 || !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        if buf.len() == ssz {
            return self.hw_write_sector_with_dma::<D>(lba, buf);
        }
        for (idx, chunk) in buf.chunks_exact(ssz).enumerate() {
            self.hw_write_sector_with_dma::<D>(lba + idx as u64, chunk)?;
        }
        Ok(())
    }
}

/// CRTP base engine providing bounds validation, compile-time zero-cost `DmaCoherency`,
/// flush barriers, and I/O counters for any `BlockHw` controller.
pub struct BlockEngine<H: BlockHw, D: DmaCoherency> {
    pub hw: H,
    reads: u64,
    writes: u64,
    flushes: u64,
    _dma: PhantomData<D>,
}

impl<H: BlockHw, D: DmaCoherency> BlockEngine<H, D> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            reads: 0,
            writes: 0,
            flushes: 0,
            _dma: PhantomData,
        }
    }

    pub fn stats(&self) -> (u64, u64) {
        (self.reads, self.writes)
    }

    pub fn flush_count(&self) -> u64 {
        self.flushes
    }

    pub fn flush(&mut self) -> Result<(), HalError> {
        self.hw.hw_flush()?;
        self.flushes = self.flushes.saturating_add(1);
        Ok(())
    }
}

impl<H: BlockHw, D: DmaCoherency> BlockDevice for BlockEngine<H, D> {
    fn sector_size(&self) -> u32 {
        self.hw.hw_sector_size()
    }

    fn sector_count(&self) -> u64 {
        self.hw.hw_sector_count()
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = self.hw.hw_sector_size() as usize;
        if ssz == 0 || buf.len() < ssz || lba >= self.hw.hw_sector_count() {
            return Err(HalError::InvalidAlignment);
        }
        record_driver_activity(ClockDomain::Storage, ssz as u32, 1);
        self.hw.hw_read_sector_with_dma::<D>(lba, buf)?;
        self.reads = self.reads.saturating_add(1);
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let ssz = self.hw.hw_sector_size() as usize;
        if ssz == 0 || buf.len() < ssz || lba >= self.hw.hw_sector_count() {
            return Err(HalError::InvalidAlignment);
        }
        record_driver_activity(ClockDomain::Storage, ssz as u32, 1);
        self.hw.hw_write_sector_with_dma::<D>(lba, buf)?;
        self.writes = self.writes.saturating_add(1);
        Ok(())
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = self.hw.hw_sector_size() as usize;
        if ssz == 0 || !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        let sectors = (buf.len() / ssz) as u64;
        if sectors == 0 {
            return Ok(());
        }
        if lba.saturating_add(sectors) > self.hw.hw_sector_count() {
            return Err(HalError::InvalidAlignment);
        }
        record_driver_activity(
            ClockDomain::Storage,
            buf.len().min(u32::MAX as usize) as u32,
            sectors.min(u16::MAX as u64) as u16,
        );
        self.hw.hw_read_sectors_with_dma::<D>(lba, buf)?;
        self.reads = self.reads.saturating_add(sectors);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let ssz = self.hw.hw_sector_size() as usize;
        if ssz == 0 || !buf.len().is_multiple_of(ssz) {
            return Err(HalError::InvalidAlignment);
        }
        let sectors = (buf.len() / ssz) as u64;
        if sectors == 0 {
            return Ok(());
        }
        if lba.saturating_add(sectors) > self.hw.hw_sector_count() {
            return Err(HalError::InvalidAlignment);
        }
        record_driver_activity(
            ClockDomain::Storage,
            buf.len().min(u32::MAX as usize) as u32,
            sectors.min(u16::MAX as u64) as u16,
        );
        self.hw.hw_write_sectors_with_dma::<D>(lba, buf)?;
        self.writes = self.writes.saturating_add(sectors);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), HalError> {
        BlockEngine::flush(self)
    }

    fn diag_bits(&self) -> u64 {
        self.hw.hw_diag_bits()
    }

    fn format_diag(&self, out: &mut [u8]) -> usize {
        self.hw.hw_format_diag(out)
    }

    fn write_boot_log_mirror(&mut self, bytes: &[u8]) -> bool {
        self.hw.hw_write_boot_log_mirror(bytes)
    }

    fn set_clock_khz(&mut self, target_khz: u32) -> Result<u32, HalError> {
        self.hw.hw_set_clock_khz(target_khz)
    }

    fn set_clock_gated(&mut self, gated: bool) {
        self.hw.hw_set_clock_gated(gated);
    }

    fn current_clock_khz(&self) -> u32 {
        self.hw.hw_current_clock_khz()
    }
}
