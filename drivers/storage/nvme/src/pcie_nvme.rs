//! PCIe NVMe 1.4/2.0 CRTP leaf driver (`NvmeHw`, `NvmeDevice`, `BlockHw` implementation).

use crate::cmds::{
    NVME_CSTS_CFS, NVME_CSTS_RDY, NVME_MAX_TRANSFER_BYTES, NVME_NVM_READ, NVME_NVM_WRITE,
    NVME_PAGE_SIZE, NVME_REG_ACQ, NVME_REG_AQA, NVME_REG_ASQ, NVME_REG_CAP, NVME_REG_CC,
    NVME_REG_CSTS, NVME_REG_VS, NvmeCmd, NvmeCqe, QUEUE_DEPTH, encode_prp_pair,
};
use core::sync::atomic::{Ordering, fence};
use drv_pci::PciDevice;
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::PciBindCtx;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PageTable, VirtAddr};

pub struct NvmeQueue {
    sq_phys: u64,
    cq_phys: u64,
    sq_virt: u64,
    cq_virt: u64,
    sq_tail: u16,
    cq_head: u16,
    cq_phase: u16,
    next_cid: u16,
    qid: u16,
}

impl NvmeQueue {
    fn new(sq_phys: u64, cq_phys: u64, hhdm_offset: u64, qid: u16, initial_cid: u16) -> Self {
        Self {
            sq_phys,
            cq_phys,
            sq_virt: hhdm_offset + sq_phys,
            cq_virt: hhdm_offset + cq_phys,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: 1,
            next_cid: initial_cid,
            qid,
        }
    }

    /// Constructs a queue directly backed by caller-mapped SQ/CQ virtual buffers.
    pub const fn from_virt(sq_virt: u64, cq_virt: u64, qid: u16, initial_cid: u16) -> Self {
        Self {
            sq_phys: 0,
            cq_phys: 0,
            sq_virt,
            cq_virt,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: 1,
            next_cid: initial_cid,
            qid,
        }
    }

    fn reset_rings(&mut self) {
        unsafe {
            core::ptr::write_bytes(self.sq_virt as *mut u8, 0, NVME_PAGE_SIZE);
            core::ptr::write_bytes(self.cq_virt as *mut u8, 0, NVME_PAGE_SIZE);
        }
        self.sq_tail = 0;
        self.cq_head = 0;
        self.cq_phase = 1;
    }

    pub fn submit_and_wait(
        &mut self,
        regs: &MmioRegion,
        stride: u64,
        cmd: NvmeCmd,
    ) -> Result<NvmeCqe, HalError> {
        if (regs.read32(NVME_REG_CSTS) & NVME_CSTS_CFS) != 0 {
            return Err(HalError::Unsupported);
        }

        let expected_cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);
        if self.next_cid == 0 {
            self.next_cid = 1;
        }
        let cmd = cmd.with_cid(expected_cid);

        let sq =
            unsafe { core::slice::from_raw_parts_mut(self.sq_virt as *mut NvmeCmd, QUEUE_DEPTH) };
        unsafe { core::ptr::write_volatile(&mut sq[self.sq_tail as usize], cmd) };
        fence(Ordering::Release);

        self.sq_tail = (self.sq_tail + 1) % (QUEUE_DEPTH as u16);
        let sq_db = 0x1000 + (2 * self.qid as u64) * stride;
        regs.write32(sq_db, self.sq_tail as u32);

        let cq = unsafe { core::slice::from_raw_parts(self.cq_virt as *const NvmeCqe, QUEUE_DEPTH) };
        let mut spins = 0u32;
        let cqe = loop {
            let entry = unsafe { core::ptr::read_volatile(&cq[self.cq_head as usize]) };
            if entry.phase() == self.cq_phase {
                break entry;
            }
            if (spins & 0xFFF) == 0 && (regs.read32(NVME_REG_CSTS) & NVME_CSTS_CFS) != 0 {
                return Err(HalError::Unsupported);
            }
            core::hint::spin_loop();
            spins += 1;
            if spins > 50_000_000 {
                return Err(HalError::Exhausted);
            }
        };
        fence(Ordering::Acquire);

        self.cq_head += 1;
        if self.cq_head >= QUEUE_DEPTH as u16 {
            self.cq_head = 0;
            self.cq_phase ^= 1;
        }
        let cq_db = 0x1000 + (2 * self.qid as u64 + 1) * stride;
        regs.write32(cq_db, self.cq_head as u32);

        if cqe.cid() != expected_cid {
            return Err(HalError::Unsupported);
        }
        if !cqe.is_ok() {
            return Err(HalError::Unsupported);
        }
        Ok(cqe)
    }
}

pub struct NvmeHw {
    regs: MmioRegion,
    stride: u64,
    version: u32,
    ctrl_vid: u16,
    admin_q: NvmeQueue,
    io_q: NvmeQueue,
    data_phys: u64,
    data_virt: u64,
    sector_size: u32,
    sector_count: u64,
}

pub type NvmeDevice<D> = BlockEngine<NvmeHw, D>;

impl DriverMeta for NvmeHw {
    const NAME: &'static str = "nvme";
    const KIND: DriverKind = DriverKind::Storage;
}

fn wait_csts_ready(regs: &MmioRegion, want_ready: bool) -> Result<(), HalError> {
    let mut spins = 0u32;
    loop {
        let csts = regs.read32(NVME_REG_CSTS);
        if (csts & NVME_CSTS_CFS) != 0 {
            return Err(HalError::Unsupported);
        }
        let is_ready = (csts & NVME_CSTS_RDY) != 0;
        if is_ready == want_ready {
            return Ok(());
        }
        core::hint::spin_loop();
        spins += 1;
        if spins > 50_000_000 {
            return Err(HalError::Exhausted);
        }
    }
}

impl NvmeHw {
    pub fn matches_pci(dev: &PciDevice) -> bool {
        dev.class_code == 0x01 && dev.subclass == 0x08 && dev.prog_if == 0x02
    }

    pub fn version(&self) -> (u16, u8) {
        (
            ((self.version >> 16) & 0xFFFF) as u16,
            ((self.version >> 8) & 0xFF) as u8,
        )
    }

    pub fn controller_vid(&self) -> u16 {
        self.ctrl_vid
    }

    pub fn is_faulted(&self) -> bool {
        (self.regs.read32(NVME_REG_CSTS) & NVME_CSTS_CFS) != 0
    }

    /// Issues an arbitrary Admin command on the retained Admin Queue.
    pub fn submit_admin(&mut self, cmd: NvmeCmd) -> Result<NvmeCqe, HalError> {
        self.admin_q.submit_and_wait(&self.regs, self.stride, cmd)
    }

    pub fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let bar0 = ctx.dev.bars[0].ok_or(HalError::NotMapped)?;
        if !bar0.is_mmio || bar0.base == 0 {
            return Err(HalError::NotMapped);
        }
        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let regs_va = ctx
            .mmio_bridge
            .map_aperture(bar0.base, 0x4000, false, ctx.pt, ctx.alloc)?;
        let regs = MmioRegion::new(regs_va.as_u64());

        let cap = regs.read64_lo_hi(NVME_REG_CAP);
        let dstrd = (cap >> 32) & 0xF;
        let stride = 4u64 << dstrd;
        let version = regs.read32(NVME_REG_VS);

        let asq_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let acq_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let iosq_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let iocq_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let data_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let data_virt = ctx.hhdm_offset + data_phys;

        let admin_q = NvmeQueue::new(asq_phys, acq_phys, ctx.hhdm_offset, 0, 1);
        let io_q = NvmeQueue::new(iosq_phys, iocq_phys, ctx.hhdm_offset, 1, 100);

        let mut hw = Self {
            regs,
            stride,
            version,
            ctrl_vid: 0,
            admin_q,
            io_q,
            data_phys,
            data_virt,
            sector_size: 512,
            sector_count: 0,
        };
        hw.reset_and_recover()?;
        Ok(hw)
    }

    /// Performs a full NVMe controller disable/reset, Admin queue programming, Identify Controller
    /// (CNS=1), Identify Namespace 1 (CNS=0), Set Features (Number of Queues FID=0x07), and I/O
    /// CQ/SQ recreation. Safe to call both during initial `bind()` and after a `CSTS.CFS` fault.
    pub fn reset_and_recover(&mut self) -> Result<(), HalError> {
        // 1. Disable controller (CC.EN = 0) and wait for CSTS.RDY == 0
        let cc = self.regs.read32(NVME_REG_CC);
        self.regs.write32(NVME_REG_CC, cc & !1);
        wait_csts_ready(&self.regs, false)?;

        // 2. Zero ring memory & reset software tail/head/phase state
        self.admin_q.reset_rings();
        self.io_q.reset_rings();

        // 3. Configure Admin Queue Attributes + Base Addresses
        let aqa = (((QUEUE_DEPTH - 1) as u32) << 16) | ((QUEUE_DEPTH - 1) as u32);
        self.regs.write32(NVME_REG_AQA, aqa);
        self.regs.write64_lo_hi(NVME_REG_ASQ, self.admin_q.sq_phys);
        self.regs.write64_lo_hi(NVME_REG_ACQ, self.admin_q.cq_phys);

        // 4. Enable controller: IOSQES=6 (64B), IOCQES=4 (16B), EN=1; wait for CSTS.RDY == 1
        self.regs.write32(NVME_REG_CC, (4 << 20) | (6 << 16) | 1);
        wait_csts_ready(&self.regs, true)?;

        // 5. Identify Controller (CNS = 1) — required before queue setup on real NVMe silicon
        unsafe { core::ptr::write_bytes(self.data_virt as *mut u8, 0, NVME_PAGE_SIZE) };
        self.admin_q.submit_and_wait(
            &self.regs,
            self.stride,
            NvmeCmd::identify_controller(self.data_phys),
        )?;
        self.ctrl_vid = unsafe { core::ptr::read_unaligned(self.data_virt as *const u16) };

        // 6. Set Features (opcode 0x09, FID = 0x07 Number of Queues) — request 1 I/O SQ + 1 I/O CQ
        self.admin_q.submit_and_wait(
            &self.regs,
            self.stride,
            NvmeCmd::set_features_num_queues(1, 1),
        )?;

        // 7. Identify Namespace 1 (CNS = 0)
        unsafe { core::ptr::write_bytes(self.data_virt as *mut u8, 0, NVME_PAGE_SIZE) };
        self.admin_q.submit_and_wait(
            &self.regs,
            self.stride,
            NvmeCmd::identify_namespace(1, self.data_phys),
        )?;
        let nsze = unsafe { core::ptr::read_unaligned(self.data_virt as *const u64) };
        let flbas = unsafe { *((self.data_virt + 26) as *const u8) } & 0x0F;
        let lbaf = unsafe {
            core::ptr::read_unaligned((self.data_virt + 128 + (flbas as u64) * 4) as *const u32)
        };
        let lbads = ((lbaf >> 16) & 0xFF) as u32;
        self.sector_size = if (9..=12).contains(&lbads) {
            1u32 << lbads
        } else {
            512
        };
        self.sector_count = nsze;

        // 8. Create I/O Completion Queue (QID 1) and I/O Submission Queue (QID 1 -> CQID 1)
        self.admin_q.submit_and_wait(
            &self.regs,
            self.stride,
            NvmeCmd::create_iocq(1, QUEUE_DEPTH as u16, self.io_q.cq_phys),
        )?;
        self.admin_q.submit_and_wait(
            &self.regs,
            self.stride,
            NvmeCmd::create_iosq(1, 1, QUEUE_DEPTH as u16, self.io_q.sq_phys),
        )?;
        Ok(())
    }

    /// Multi-sector NVMe read (up to 4 KiB / 8 sectors of 512 B per transfer) using PRP1 + PRP2.
    pub fn read_sectors<D: DmaCoherency>(
        &mut self,
        lba: u64,
        sector_count: u16,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        let total = ssz
            .checked_mul(sector_count as usize)
            .ok_or(HalError::InvalidAlignment)?;
        if sector_count == 0
            || total > NVME_MAX_TRANSFER_BYTES
            || buf.len() < total
            || lba.saturating_add(sector_count as u64) > self.sector_count
        {
            return Err(HalError::InvalidAlignment);
        }
        let (prp1, prp2) = encode_prp_pair(self.data_phys, total)?;
        D::invalidate_from_device(VirtAddr::new(self.data_virt), total);
        let cmd = NvmeCmd::nvm_rw(NVME_NVM_READ, 1, lba, sector_count, prp1, prp2);
        self.io_q.submit_and_wait(&self.regs, self.stride, cmd)?;
        D::invalidate_from_device(VirtAddr::new(self.data_virt), total);
        unsafe {
            core::ptr::copy_nonoverlapping(self.data_virt as *const u8, buf.as_mut_ptr(), total);
        }
        Ok(())
    }

    /// Multi-sector NVMe write (up to 4 KiB / 8 sectors of 512 B per transfer) using PRP1 + PRP2.
    pub fn write_sectors<D: DmaCoherency>(
        &mut self,
        lba: u64,
        sector_count: u16,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        let total = ssz
            .checked_mul(sector_count as usize)
            .ok_or(HalError::InvalidAlignment)?;
        if sector_count == 0
            || total > NVME_MAX_TRANSFER_BYTES
            || buf.len() < total
            || lba.saturating_add(sector_count as u64) > self.sector_count
        {
            return Err(HalError::InvalidAlignment);
        }
        let (prp1, prp2) = encode_prp_pair(self.data_phys, total)?;
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), self.data_virt as *mut u8, total);
        }
        D::clean_for_device(VirtAddr::new(self.data_virt), total);
        let cmd = NvmeCmd::nvm_rw(NVME_NVM_WRITE, 1, lba, sector_count, prp1, prp2);
        self.io_q.submit_and_wait(&self.regs, self.stride, cmd)?;
        Ok(())
    }
}

impl BlockHw for NvmeHw {
    fn hw_sector_size(&self) -> u32 {
        self.sector_size
    }

    fn hw_sector_count(&self) -> u64 {
        self.sector_count
    }

    fn hw_dma_buf_virt(&self) -> Option<VirtAddr> {
        Some(VirtAddr::new(self.data_virt))
    }

    fn hw_read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        let (prp1, prp2) = encode_prp_pair(self.data_phys, ssz)?;
        let cmd = NvmeCmd::nvm_rw(NVME_NVM_READ, 1, lba, 1, prp1, prp2);
        self.io_q.submit_and_wait(&self.regs, self.stride, cmd)?;
        unsafe {
            core::ptr::copy_nonoverlapping(self.data_virt as *const u8, buf.as_mut_ptr(), ssz);
        }
        Ok(())
    }

    fn hw_write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        let (prp1, prp2) = encode_prp_pair(self.data_phys, ssz)?;
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), self.data_virt as *mut u8, ssz);
        }
        let cmd = NvmeCmd::nvm_rw(NVME_NVM_WRITE, 1, lba, 1, prp1, prp2);
        self.io_q.submit_and_wait(&self.regs, self.stride, cmd)?;
        Ok(())
    }

    fn hw_read_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        self.read_sectors::<D>(lba, 1, buf)
    }

    fn hw_write_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        self.write_sectors::<D>(lba, 1, buf)
    }

    fn hw_flush(&mut self) -> Result<(), HalError> {
        let cmd = NvmeCmd::nvm_flush(1);
        self.io_q.submit_and_wait(&self.regs, self.stride, cmd)?;
        Ok(())
    }
}

fn alloc_zero_frame<FA: FrameAllocator>(hhdm_offset: u64, alloc: &mut FA) -> Result<u64, HalError> {
    let phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
    unsafe { core::ptr::write_bytes((hhdm_offset + phys) as *mut u8, 0, NVME_PAGE_SIZE) };
    Ok(phys)
}

pub fn bind_engine<D: DmaCoherency, PT: PageTable, FA: FrameAllocator>(
    ctx: &mut PciBindCtx<'_, PT, FA>,
) -> Result<NvmeDevice<D>, HalError> {
    Ok(BlockEngine::new(NvmeHw::bind(ctx)?))
}
