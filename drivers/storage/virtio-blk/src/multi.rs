//! Batched multi-sector (up to 32 KiB / 64 sectors per VirtIO chain) I/O helpers for `VirtioBlkHw`.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

use crate::device::VirtioBlkHw;
use crate::regs::{
    QUEUE_SIZE, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    VirtioBlkReqHeader, VirtqAvail, VirtqDesc, VirtqUsed,
};

pub(crate) const MULTI_FRAME_CAP: usize = 8;
pub(crate) const MULTI_FRAME_BYTES: usize = 4096;

impl VirtioBlkHw {
    /// Attaches pre-allocated 4 KiB physically-contiguous DMA frames for batched multi-sector
    /// VirtIO chains (up to [`MULTI_FRAME_CAP`] = 32 KiB per doorbell).
    pub fn with_multi_bufs(mut self, phys: &[u64], virt: &[u64]) -> Self {
        let n = phys.len().min(virt.len()).min(MULTI_FRAME_CAP);
        let mut i = 0usize;
        while i < n {
            self.multi_buf_phys[i] = phys[i];
            self.multi_buf_virt[i] = virt[i];
            i += 1;
        }
        self.multi_buf_count = n;
        self
    }

    pub(crate) fn submit_multi_chain(
        &mut self,
        req_type: u32,
        lba: u64,
        frame_count: usize,
        total_bytes: usize,
        data_flags: u16,
    ) -> Result<(), HalError> {
        if frame_count == 0 || frame_count > self.multi_buf_count {
            return Err(HalError::InvalidAlignment);
        }
        let hdr_phys = self.io_buf_phys;
        let status_phys = self.io_buf_phys + 1024;
        let d_hdr = self.alloc_desc_slot();
        let mut data_descs = [0u16; MULTI_FRAME_CAP];
        for slot in data_descs.iter_mut().take(frame_count) {
            *slot = self.alloc_desc_slot();
        }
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
            descs[d_hdr as usize] = VirtqDesc {
                addr: hdr_phys,
                len: core::mem::size_of::<VirtioBlkReqHeader>() as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: data_descs[0],
            };
            let mut rem = total_bytes;
            for (i, &dd) in data_descs.iter().take(frame_count).enumerate() {
                let chunk = rem.min(MULTI_FRAME_BYTES);
                rem -= chunk;
                let next_idx = if i + 1 < frame_count {
                    data_descs[i + 1]
                } else {
                    d_status
                };
                descs[dd as usize] = VirtqDesc {
                    addr: self.multi_buf_phys[i],
                    len: chunk as u32,
                    flags: VIRTQ_DESC_F_NEXT | data_flags,
                    next: next_idx,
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

    pub(crate) fn read_sectors_batched<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let max_bytes = self.multi_buf_count * MULTI_FRAME_BYTES;
        if max_bytes == 0 || buf.len() <= 512 {
            for (idx, chunk) in buf.chunks_exact_mut(512).enumerate() {
                self.read_sector_dma::<D>(lba + idx as u64, chunk)?;
            }
            return Ok(());
        }
        let mut off = 0usize;
        let mut cur_lba = lba;
        while off < buf.len() {
            let chunk_bytes = (buf.len() - off).min(max_bytes);
            let frames = chunk_bytes.div_ceil(MULTI_FRAME_BYTES);
            D::clean_for_device(VirtAddr::new(self.io_buf_virt), 1025);
            for i in 0..frames {
                let len = (chunk_bytes - i * MULTI_FRAME_BYTES).min(MULTI_FRAME_BYTES);
                D::invalidate_from_device(VirtAddr::new(self.multi_buf_virt[i]), len);
            }
            self.submit_multi_chain(VIRTIO_BLK_T_IN, cur_lba, frames, chunk_bytes, VIRTQ_DESC_F_WRITE)?;
            let mut copied = 0usize;
            for i in 0..frames {
                let len = (chunk_bytes - copied).min(MULTI_FRAME_BYTES);
                D::invalidate_from_device(VirtAddr::new(self.multi_buf_virt[i]), len);
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.multi_buf_virt[i] as *const u8,
                        buf.as_mut_ptr().add(off + copied),
                        len,
                    );
                }
                copied += len;
            }
            off += chunk_bytes;
            cur_lba += (chunk_bytes / 512) as u64;
        }
        Ok(())
    }

    pub(crate) fn write_sectors_batched<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        if self.read_only {
            return Err(HalError::Unsupported);
        }
        let max_bytes = self.multi_buf_count * MULTI_FRAME_BYTES;
        if max_bytes == 0 || buf.len() <= 512 {
            for (idx, chunk) in buf.chunks_exact(512).enumerate() {
                self.write_sector_dma::<D>(lba + idx as u64, chunk)?;
            }
            return Ok(());
        }
        let mut off = 0usize;
        let mut cur_lba = lba;
        while off < buf.len() {
            let chunk_bytes = (buf.len() - off).min(max_bytes);
            let frames = chunk_bytes.div_ceil(MULTI_FRAME_BYTES);
            let mut copied = 0usize;
            for i in 0..frames {
                let len = (chunk_bytes - copied).min(MULTI_FRAME_BYTES);
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        buf.as_ptr().add(off + copied),
                        self.multi_buf_virt[i] as *mut u8,
                        len,
                    );
                }
                D::clean_for_device(VirtAddr::new(self.multi_buf_virt[i]), len);
                copied += len;
            }
            D::clean_for_device(VirtAddr::new(self.io_buf_virt), 1025);
            self.submit_multi_chain(VIRTIO_BLK_T_OUT, cur_lba, frames, chunk_bytes, 0)?;
            off += chunk_bytes;
            cur_lba += (chunk_bytes / 512) as u64;
        }
        Ok(())
    }
}
