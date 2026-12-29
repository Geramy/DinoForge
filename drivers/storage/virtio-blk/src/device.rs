//! Modern VirtIO 1.0+ PCI MMIO block leaf implementing CRTP `PciDriverHw` + `BlockHw`.

use crate::multi::MULTI_FRAME_CAP;
use crate::regs::{
    QUEUE_SIZE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_RO, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE, VirtioBlkReqHeader, VirtqAvail,
    VirtqDesc, VirtqUsed,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw, VirtQueueMem, VirtioPciTransport};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PageTable, VirtAddr};

/// Modern VirtIO 1.0+ PCI MMIO block leaf implementing CRTP `PciDriverHw` + `BlockHw`.
pub struct VirtioBlkHw {
    pub(crate) q: VirtQueueMem,
    isr_cfg: Option<MmioRegion>,
    pub(crate) io_buf_phys: u64,
    pub(crate) io_buf_virt: u64,
    pub(crate) multi_buf_phys: [u64; MULTI_FRAME_CAP],
    pub(crate) multi_buf_virt: [u64; MULTI_FRAME_CAP],
    pub(crate) multi_buf_count: usize,
    next_desc: u16,
    pub(crate) avail_idx: u16,
    pub(crate) last_used_idx: u16,
    capacity_sectors: u64,
    flush_supported: bool,
    pub(crate) read_only: bool,
}

pub type VirtioBlkDevice<D> = BlockEngine<VirtioBlkHw, D>;

impl DriverMeta for VirtioBlkHw {
    const NAME: &'static str = "virtio-blk";
    const KIND: DriverKind = DriverKind::Storage;
}

impl PciDriverHw for VirtioBlkHw {
    const VENDOR_ID: u16 = 0x1AF4;
    const DEVICE_IDS: &'static [u16] = &[0x1042, 0x1001];

    fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let transport = VirtioPciTransport::probe(ctx)?;
        let negotiated = transport.reset_and_negotiate(VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_RO)?;
        let q = transport.setup_queue(0, QUEUE_SIZE, ctx.hhdm_offset, ctx.alloc)?;

        let io_buf_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let io_buf_virt = ctx.hhdm_offset + io_buf_phys;
        unsafe { core::ptr::write_bytes(io_buf_virt as *mut u8, 0, 4096) };

        let mut multi_buf_phys = [0u64; MULTI_FRAME_CAP];
        let mut multi_buf_virt = [0u64; MULTI_FRAME_CAP];
        let mut multi_buf_count = 0usize;
        while multi_buf_count < MULTI_FRAME_CAP {
            let Some(frame) = ctx.alloc.alloc_frame() else {
                break;
            };
            let phys = frame.as_u64();
            let virt = ctx.hhdm_offset + phys;
            unsafe { core::ptr::write_bytes(virt as *mut u8, 0, 4096) };
            multi_buf_phys[multi_buf_count] = phys;
            multi_buf_virt[multi_buf_count] = virt;
            multi_buf_count += 1;
        }

        transport.set_driver_ok();
        let capacity_sectors = transport.device_cfg.read64_lo_hi(0);

        Ok(Self {
            q,
            isr_cfg: None,
            io_buf_phys,
            io_buf_virt,
            multi_buf_phys,
            multi_buf_virt,
            multi_buf_count,
            next_desc: 0,
            avail_idx: 0,
            last_used_idx: 0,
            capacity_sectors,
            flush_supported: (negotiated & VIRTIO_BLK_F_FLUSH) != 0,
            read_only: (negotiated & VIRTIO_BLK_F_RO) != 0,
        })
    }
}

impl VirtioBlkHw {
    /// Constructs a `VirtioBlkHw` directly from pre-allocated virtqueue & I/O buffer memory.
    pub const fn from_queue_mem(
        q: VirtQueueMem,
        io_buf_phys: u64,
        io_buf_virt: u64,
        capacity_sectors: u64,
        flush_supported: bool,
        read_only: bool,
    ) -> Self {
        Self {
            q,
            isr_cfg: None,
            io_buf_phys,
            io_buf_virt,
            multi_buf_phys: [0; MULTI_FRAME_CAP],
            multi_buf_virt: [0; MULTI_FRAME_CAP],
            multi_buf_count: 0,
            next_desc: 0,
            avail_idx: 0,
            last_used_idx: 0,
            capacity_sectors,
            flush_supported,
            read_only,
        }
    }

    pub const fn io_buf_virt(&self) -> u64 {
        self.io_buf_virt
    }

    pub const fn vq(&self) -> VirtQueueMem {
        VirtQueueMem {
            desc_virt: self.q.desc_virt,
            avail_virt: self.q.avail_virt,
            used_virt: self.q.used_virt,
            notify_virt: self.q.notify_virt,
        }
    }

    pub const fn vq_ref(&self) -> &VirtQueueMem {
        &self.q
    }

    pub const fn notify_mmio_base(&self) -> u64 {
        self.q.notify_virt
    }

    pub const fn with_isr_region(mut self, isr_cfg: MmioRegion) -> Self {
        self.isr_cfg = Some(isr_cfg);
        self
    }

    pub fn set_isr_region(&mut self, isr_cfg: Option<MmioRegion>) {
        self.isr_cfg = isr_cfg;
    }

    pub const fn isr_cfg_base(&self) -> Option<u64> {
        match self.isr_cfg {
            Some(r) => Some(r.base()),
            None => None,
        }
    }

    pub const fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    pub const fn is_flush_supported(&self) -> bool {
        self.flush_supported
    }

    pub fn flush_supported(&self) -> bool {
        self.flush_supported
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn next_desc_slot(&self) -> u16 {
        self.next_desc
    }

    pub(crate) fn alloc_desc_slot(&mut self) -> u16 {
        let idx = self.next_desc;
        self.next_desc = (self.next_desc + 1) % QUEUE_SIZE;
        idx
    }

    pub(crate) fn read_sector_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        self.hw_read_sector_with_dma::<D>(lba, buf)
    }

    pub(crate) fn write_sector_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        self.hw_write_sector_with_dma::<D>(lba, buf)
    }

    fn submit_chain(
        &mut self,
        req_type: u32,
        lba: u64,
        data_flags: Option<u16>,
    ) -> Result<(), HalError> {
        let hdr_phys = self.io_buf_phys;
        let data_phys = self.io_buf_phys + 512;
        let status_phys = self.io_buf_phys + 1024;

        let d_hdr = self.alloc_desc_slot();
        let d_data = data_flags.map(|_| self.alloc_desc_slot());
        let d_status = self.alloc_desc_slot();

        unsafe {
            (self.io_buf_virt as *mut VirtioBlkReqHeader).write_volatile(VirtioBlkReqHeader {
                req_type,
                reserved: 0,
                sector: lba,
            });
            ((self.io_buf_virt + 1024) as *mut u8).write_volatile(0xFF);

            let descs = core::slice::from_raw_parts_mut(
                self.q.desc_virt as *mut VirtqDesc,
                QUEUE_SIZE as usize,
            );
            if let (Some(df), Some(dd)) = (data_flags, d_data) {
                descs[d_hdr as usize] = VirtqDesc {
                    addr: hdr_phys,
                    len: core::mem::size_of::<VirtioBlkReqHeader>() as u32,
                    flags: VIRTQ_DESC_F_NEXT,
                    next: dd,
                };
                descs[dd as usize] = VirtqDesc {
                    addr: data_phys,
                    len: 512,
                    flags: VIRTQ_DESC_F_NEXT | df,
                    next: d_status,
                };
            } else {
                // Flush requests have no data descriptor: header -> status directly
                descs[d_hdr as usize] = VirtqDesc {
                    addr: hdr_phys,
                    len: core::mem::size_of::<VirtioBlkReqHeader>() as u32,
                    flags: VIRTQ_DESC_F_NEXT,
                    next: d_status,
                };
            }
            descs[d_status as usize] = VirtqDesc {
                addr: status_phys,
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            };

            let avail = &mut *(self.q.avail_virt as *mut VirtqAvail);
            let slot = (self.avail_idx % QUEUE_SIZE) as usize;
            core::ptr::write_volatile(&mut avail.ring[slot], d_hdr);
            fence(Ordering::Release);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&mut avail.idx, self.avail_idx);
            fence(Ordering::SeqCst);

            MmioRegion::new(self.q.notify_virt).write16(0, 0);

            let used = &*(self.q.used_virt as *const VirtqUsed);
            let mut spins = 0u32;
            while core::ptr::read_volatile(&used.idx) == self.last_used_idx {
                core::hint::spin_loop();
                spins += 1;
                if spins > 50_000_000 {
                    return Err(HalError::Exhausted);
                }
            }
            fence(Ordering::Acquire);
            self.last_used_idx = self.last_used_idx.wrapping_add(1);

            if ((self.io_buf_virt + 1024) as *const u8).read_volatile() != 0 {
                return Err(HalError::Unsupported);
            }
        }
        Ok(())
    }
}

impl BlockHw for VirtioBlkHw {
    fn hw_sector_size(&self) -> u32 {
        512
    }

    fn hw_sector_count(&self) -> u64 {
        self.capacity_sectors
    }

    fn hw_dma_buf_virt(&self) -> Option<VirtAddr> {
        Some(VirtAddr::new(self.io_buf_virt + 512))
    }

    fn hw_read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        self.submit_chain(VIRTIO_BLK_T_IN, lba, Some(VIRTQ_DESC_F_WRITE))?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self.io_buf_virt + 512) as *const u8,
                buf.as_mut_ptr(),
                512,
            );
        }
        Ok(())
    }

    fn hw_write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        if self.read_only {
            return Err(HalError::Unsupported);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                (self.io_buf_virt + 512) as *mut u8,
                512,
            );
        }
        self.submit_chain(VIRTIO_BLK_T_OUT, lba, Some(0))
    }

    fn hw_read_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        D::clean_for_device(VirtAddr::new(self.io_buf_virt), 1025);
        self.submit_chain(VIRTIO_BLK_T_IN, lba, Some(VIRTQ_DESC_F_WRITE))?;
        D::invalidate_from_device(VirtAddr::new(self.io_buf_virt + 512), 513);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self.io_buf_virt + 512) as *const u8,
                buf.as_mut_ptr(),
                512,
            );
        }
        Ok(())
    }

    fn hw_write_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        if self.read_only {
            return Err(HalError::Unsupported);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                (self.io_buf_virt + 512) as *mut u8,
                512,
            );
        }
        D::clean_for_device(VirtAddr::new(self.io_buf_virt), 1025);
        self.submit_chain(VIRTIO_BLK_T_OUT, lba, Some(0))
    }

    fn hw_read_sectors_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        self.read_sectors_batched::<D>(lba, buf)
    }

    fn hw_write_sectors_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        self.write_sectors_batched::<D>(lba, buf)
    }

    fn hw_flush(&mut self) -> Result<(), HalError> {
        if !self.flush_supported {
            return Ok(());
        }
        self.submit_chain(VIRTIO_BLK_T_FLUSH, 0, None)
    }
}

pub fn bind_engine<D: DmaCoherency, PT: PageTable, FA: FrameAllocator>(
    ctx: &mut PciBindCtx<'_, PT, FA>,
) -> Result<VirtioBlkDevice<D>, HalError> {
    Ok(BlockEngine::new(VirtioBlkHw::bind(ctx)?))
}
