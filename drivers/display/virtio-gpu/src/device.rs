//! VirtIO GPU PCI MMIO hardware leaf (`controlq` queue 0, 16 descriptors).

use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw, VirtQueueMem, VirtioPciTransport};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable, PhysAddr};

use crate::protocol::{
    AttachBackingSingle, VIRTIO_GPU_CMD_GET_DISPLAY_INFO, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
    VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA, VirtioGpuCtrlHdr,
    VirtioGpuMemEntry, VirtioGpuRect, VirtioGpuResourceAttachBacking, VirtioGpuResourceCreate2d,
    VirtioGpuResourceFlush, VirtioGpuRespDisplayInfo, VirtioGpuSetScanout,
    VirtioGpuTransferToHost2d, select_display_dimensions,
};

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const QUEUE_SIZE: u16 = 16;
const CONTROLQ_INDEX: u16 = 0;
const RESP_BUF_OFFSET: u64 = 2048;

#[repr(C)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE as usize],
}

#[repr(C)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE as usize],
}

/// Modern VirtIO 1.0+ PCI MMIO GPU hardware leaf (`controlq` queue 0, 16 descriptors).
pub struct VirtioGpuHw {
    control_q: VirtQueueMem,
    cmd_buf_phys: u64,
    cmd_buf_virt: u64,
    avail_idx: u16,
    last_used_idx: u16,
    next_resource_id: u32,
    scanout_width: u32,
    scanout_height: u32,
}

impl DriverMeta for VirtioGpuHw {
    const NAME: &'static str = "virtio-gpu";
    const KIND: DriverKind = DriverKind::Display;
}

impl PciDriverHw for VirtioGpuHw {
    const VENDOR_ID: u16 = 0x1AF4;
    const DEVICE_IDS: &'static [u16] = &[0x1050];

    fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let transport = VirtioPciTransport::probe(ctx)?;
        let _neg = transport.reset_and_negotiate(0)?;

        // VirtIO-GPU queue 0 = controlq (16 descriptors)
        let control_q =
            transport.setup_queue(CONTROLQ_INDEX, QUEUE_SIZE, ctx.hhdm_offset, ctx.alloc)?;

        // Allocate one 4 KiB DMA page: [0..2048) request, [2048..4096) response
        let cmd_buf_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let cmd_buf_virt = ctx.hhdm_offset + cmd_buf_phys;
        unsafe { core::ptr::write_bytes(cmd_buf_virt as *mut u8, 0, 4096) };

        transport.set_driver_ok();

        Ok(Self {
            control_q,
            cmd_buf_phys,
            cmd_buf_virt,
            avail_idx: 0,
            last_used_idx: 0,
            next_resource_id: 1,
            scanout_width: 0,
            scanout_height: 0,
        })
    }
}

impl VirtioGpuHw {
    /// Submits a synchronous VirtIO GPU control command over `controlq` (queue 0) and returns the
    /// device's wire response struct.
    fn send_cmd<Req: Copy, Resp: Copy>(&mut self, req: Req) -> Result<Resp, HalError> {
        let req_len = size_of::<Req>();
        let resp_len = size_of::<Resp>();
        if req_len > (RESP_BUF_OFFSET as usize) || resp_len > (4096 - RESP_BUF_OFFSET as usize) {
            return Err(HalError::InvalidAlignment);
        }

        let req_phys = self.cmd_buf_phys;
        let resp_phys = self.cmd_buf_phys + RESP_BUF_OFFSET;
        let req_virt = self.cmd_buf_virt;
        let resp_virt = self.cmd_buf_virt + RESP_BUF_OFFSET;

        unsafe {
            core::ptr::write_bytes(resp_virt as *mut u8, 0, resp_len);
            core::ptr::write_volatile(req_virt as *mut Req, req);

            let descs = core::slice::from_raw_parts_mut(
                self.control_q.desc_virt as *mut VirtqDesc,
                QUEUE_SIZE as usize,
            );
            descs[0] = VirtqDesc {
                addr: req_phys,
                len: req_len as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: 1,
            };
            descs[1] = VirtqDesc {
                addr: resp_phys,
                len: resp_len as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            };

            let avail = &mut *(self.control_q.avail_virt as *mut VirtqAvail);
            let slot = (self.avail_idx % QUEUE_SIZE) as usize;
            core::ptr::write_volatile(&mut avail.ring[slot], 0);
            fence(Ordering::Release);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&mut avail.idx, self.avail_idx);
            fence(Ordering::SeqCst);

            MmioRegion::new(self.control_q.notify_virt).write16(0, CONTROLQ_INDEX);

            let used = &*(self.control_q.used_virt as *const VirtqUsed);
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

            Ok(core::ptr::read_volatile(resp_virt as *const Resp))
        }
    }

    /// Queries the active display dimensions via `VIRTIO_GPU_CMD_GET_DISPLAY_INFO`.
    /// Falls back cleanly to `(1280, 800)` if all pmodes are disabled.
    pub fn get_display_info(&mut self) -> Result<(u32, u32), HalError> {
        let req = VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_GET_DISPLAY_INFO);
        let resp: VirtioGpuRespDisplayInfo = self.send_cmd(req)?;
        if resp.hdr.hdr_type != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
            return Err(HalError::Unsupported);
        }
        Ok(select_display_dimensions(&resp))
    }

    /// Creates a 2D `B8G8R8X8_UNORM` resource, attaches `fb_phys` as backing DMA memory, and binds
    /// it to scanout 0 (`RESOURCE_CREATE_2D` -> `RESOURCE_ATTACH_BACKING` -> `SET_SCANOUT`).
    /// Returns the allocated `resource_id`.
    pub fn setup_scanout_2d(
        &mut self,
        fb_phys: PhysAddr,
        width: u32,
        height: u32,
    ) -> Result<u32, HalError> {
        if width == 0 || height == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let fb_bytes_u64 = (width as u64)
            .checked_mul(height as u64)
            .and_then(|px| px.checked_mul(4))
            .ok_or(HalError::InvalidAlignment)?;
        let fb_bytes = u32::try_from(fb_bytes_u64).map_err(|_| HalError::InvalidAlignment)?;

        let resource_id = self.next_resource_id;
        self.next_resource_id = self.next_resource_id.checked_add(1).unwrap_or(1);

        // 1. RESOURCE_CREATE_2D
        let create = VirtioGpuResourceCreate2d::new(
            resource_id,
            VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            width,
            height,
        );
        let resp: VirtioGpuCtrlHdr = self.send_cmd(create)?;
        if resp.hdr_type != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(HalError::Unsupported);
        }

        // 2. RESOURCE_ATTACH_BACKING (header + 1 contiguous VirtioGpuMemEntry)
        let attach = AttachBackingSingle {
            attach: VirtioGpuResourceAttachBacking::new(resource_id, 1),
            entry: VirtioGpuMemEntry::new(fb_phys, fb_bytes),
        };
        let resp: VirtioGpuCtrlHdr = self.send_cmd(attach)?;
        if resp.hdr_type != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(HalError::Unsupported);
        }

        // 3. SET_SCANOUT (scanout 0)
        let scanout = VirtioGpuSetScanout::new(
            0,
            resource_id,
            VirtioGpuRect::new(0, 0, width, height),
        );
        let resp: VirtioGpuCtrlHdr = self.send_cmd(scanout)?;
        if resp.hdr_type != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(HalError::Unsupported);
        }

        self.scanout_width = width;
        self.scanout_height = height;
        Ok(resource_id)
    }

    /// Transfers a dirty 2D rectangle from guest backing RAM to the host resource and flushes it
    /// to the active scanout (`TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH`).
    pub fn flush_2d(
        &mut self,
        resource_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), HalError> {
        if resource_id == 0 || w == 0 || h == 0 {
            return Err(HalError::InvalidAlignment);
        }

        let rect = VirtioGpuRect::new(x, y, w, h);
        let stride_px = if self.scanout_width > 0 {
            self.scanout_width
        } else {
            w
        };
        let offset = ((y as u64) * (stride_px as u64) + (x as u64)) * 4;

        // 1. TRANSFER_TO_HOST_2D
        let xfer = VirtioGpuTransferToHost2d::new(resource_id, rect, offset);
        let resp: VirtioGpuCtrlHdr = self.send_cmd(xfer)?;
        if resp.hdr_type != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(HalError::Unsupported);
        }

        // 2. RESOURCE_FLUSH
        let flush = VirtioGpuResourceFlush::new(resource_id, rect);
        let resp: VirtioGpuCtrlHdr = self.send_cmd(flush)?;
        if resp.hdr_type != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(HalError::Unsupported);
        }

        Ok(())
    }

    /// Returns the `(width, height)` currently bound to scanout 0.
    pub const fn scanout_dimensions(&self) -> (u32, u32) {
        (self.scanout_width, self.scanout_height)
    }
}
