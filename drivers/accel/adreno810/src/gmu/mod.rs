//! Qualcomm Adreno 810 GMU (Graphics Management Unit) boot, `GX`/`CX` power
//! rails, 300–1050 MHz OPP frequency table, HFI queue initialization, and
//! `kgsl-3d0` (`0x03D0_0000`) register map.


mod regs;
pub use regs::*;

use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

/// Adreno 8xx GMU power, clock OPP, and HFI controller.
pub struct AdrenoGmu {
    mmio: MmioRegion,
    mmio_size: usize,
    opp_table: &'static [AdrenoOppLevel],
    state: GmuState,
    cx_powered: bool,
    gx_powered: bool,
    hfi_qtbl_phys: u64,
    hfi_qtbl_va: u64,
    active_opp_idx: usize,
    hfi_msgs_sent: u64,
}

impl AdrenoGmu {
    pub const fn new(mmio_va: u64, mmio_size: usize) -> Self {
        Self::new_with_opp_table(mmio_va, mmio_size, &ADRENO_810_OPP_TABLE)
    }

    pub const fn new_with_opp_table(
        mmio_va: u64,
        mmio_size: usize,
        opp_table: &'static [AdrenoOppLevel],
    ) -> Self {
        Self {
            mmio: MmioRegion::new(mmio_va),
            mmio_size,
            opp_table,
            state: GmuState::Off,
            cx_powered: false,
            gx_powered: false,
            hfi_qtbl_phys: 0,
            hfi_qtbl_va: 0,
            active_opp_idx: 0,
            hfi_msgs_sent: 0,
        }
    }

    pub const fn opp_table(&self) -> &'static [AdrenoOppLevel] {
        self.opp_table
    }

    pub const fn max_opp_index(&self) -> usize {
        self.opp_table.len().saturating_sub(1)
    }

    pub const fn state(&self) -> GmuState {
        self.state
    }

    pub const fn cx_powered(&self) -> bool {
        self.cx_powered
    }

    pub const fn gx_powered(&self) -> bool {
        self.gx_powered
    }

    pub const fn active_opp(&self) -> AdrenoOppLevel {
        self.opp_table[self.active_opp_idx]
    }

    pub const fn hfi_qtbl_phys(&self) -> PhysAddr {
        PhysAddr::new(self.hfi_qtbl_phys)
    }

    pub const fn hfi_msgs_sent(&self) -> u64 {
        self.hfi_msgs_sent
    }

    fn mmio_write32(&self, off: u64, val: u32) -> bool {
        if self.mmio.base() != 0 && (off as usize) + 4 <= self.mmio_size {
            self.mmio.write32(off, val);
            true
        } else {
            false
        }
    }

    fn mmio_read32(&self, off: u64) -> Option<u32> {
        if self.mmio.base() != 0 && (off as usize) + 4 <= self.mmio_size {
            Some(self.mmio.read32(off))
        } else {
            None
        }
    }

    fn poll_mask(&self, off: u64, mask: u32, expected: u32, poll_limit: u32) -> Result<u32, HalError> {
        if self.mmio.base() == 0 || (off as usize) + 4 > self.mmio_size {
            return Ok(expected);
        }
        for _ in 0..poll_limit.max(1) {
            if let Some(v) = self.mmio_read32(off)
                && (v & mask) == expected
            {
                return Ok(v);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    /// Powers on the `CX` (GMU/MMU logic) and `GX` (shader core) power rails in order.
    pub fn power_on_rails(&mut self, poll_limit: u32) -> Result<(), HalError> {
        // 1. Enable CX rail first (required for GMU + SMMU access).
        self.mmio_write32(REG_GMU_CX_RAIL_CTRL, GMU_RAIL_ENABLE);
        fence(Ordering::Release);
        self.poll_mask(
            REG_GMU_CX_RAIL_STATUS,
            GMU_RAIL_POWERED_ON,
            GMU_RAIL_POWERED_ON,
            poll_limit,
        )?;
        self.cx_powered = true;

        // 2. Enable GX rail (Adreno 810 256-ALU shader processor core).
        self.mmio_write32(REG_GMU_GX_RAIL_CTRL, GMU_RAIL_ENABLE);
        fence(Ordering::Release);
        self.poll_mask(
            REG_GMU_GX_RAIL_STATUS,
            GMU_RAIL_POWERED_ON,
            GMU_RAIL_POWERED_ON,
            poll_limit,
        )?;
        self.gx_powered = true;
        self.state = GmuState::RailsOn;
        Ok(())
    }

    /// Allocates a 4 KiB DMA page for the GMU HFI queue table (Header + CMDQ + MSGQ)
    /// and programs `GMU_HFI_QTBL_ADDR` / `GMU_HFI_QTBL_INFO`.
    pub fn init_hfi_queues<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
    ) -> Result<PhysAddr, HalError> {
        let qtbl_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let qtbl_va = hhdm_offset.wrapping_add(qtbl_pa.as_u64());
        unsafe {
            core::ptr::write_bytes(qtbl_va as *mut u8, 0, 4096);
        }

        let hdr_size = size_of::<HfiQueueTableHeader>() as u32;
        let qhdr_size = size_of::<HfiQueueHeader>() as u32;
        let table_hdr = HfiQueueTableHeader {
            version: HFI_QTBL_VERSION,
            size_bytes: hdr_size + (HFI_QUEUE_COUNT as u32) * qhdr_size,
            qhdr0_offset: hdr_size,
            qhdr_size,
            num_queues: HFI_QUEUE_COUNT as u32,
            active_queues: HFI_QUEUE_COUNT as u32,
        };

        let cmdq_ring_pa = (qtbl_pa.as_u64() + 0x400) as u32;
        let msgq_ring_pa = (qtbl_pa.as_u64() + 0x800) as u32;

        let cmdq_hdr = HfiQueueHeader {
            status: 1, // active
            start_addr: cmdq_ring_pa,
            queue_type: 0, // CMDQ (Host -> GMU)
            queue_size_dwords: HFI_QUEUE_SIZE_DWORDS,
            pkt_size: 0,
            unused0: 0,
            unused1: 0,
            unused2: 0,
            read_index: 0,
            write_index: 0,
        };
        let msgq_hdr = HfiQueueHeader {
            status: 1, // active
            start_addr: msgq_ring_pa,
            queue_type: 1, // MSGQ (GMU -> Host)
            queue_size_dwords: HFI_QUEUE_SIZE_DWORDS,
            pkt_size: 0,
            unused0: 0,
            unused1: 0,
            unused2: 0,
            read_index: 0,
            write_index: 0,
        };

        unsafe {
            core::ptr::write_volatile(qtbl_va as *mut HfiQueueTableHeader, table_hdr);
            let qhdr_base = (qtbl_va + hdr_size as u64) as *mut HfiQueueHeader;
            core::ptr::write_volatile(qhdr_base, cmdq_hdr);
            core::ptr::write_volatile(qhdr_base.add(1), msgq_hdr);
        }
        fence(Ordering::Release);

        self.hfi_qtbl_phys = qtbl_pa.as_u64();
        self.hfi_qtbl_va = qtbl_va;

        self.mmio_write32(REG_GMU_HFI_QTBL_ADDR, qtbl_pa.as_u64() as u32);
        self.mmio_write32(
            REG_GMU_HFI_QTBL_INFO,
            (HFI_QUEUE_COUNT as u32) << 16 | table_hdr.size_bytes,
        );
        self.mmio_write32(REG_GMU_HFI_CTRL_INIT, 1);
        fence(Ordering::Release);
        self.state = GmuState::HfiInitialized;
        Ok(qtbl_pa)
    }

    /// Selects an Adreno 8xx OPP frequency level via GMU.
    pub fn set_opp_level(
        &mut self,
        opp_index: usize,
        poll_limit: u32,
    ) -> Result<AdrenoOppLevel, HalError> {
        if opp_index >= self.opp_table.len() {
            return Err(HalError::InvalidAlignment);
        }
        let opp = self.opp_table[opp_index];
        let req_word = ((opp.index as u32) << 16) | (opp.freq_mhz & 0xFFFF);
        self.mmio_write32(REG_GMU_PERF_LEVEL_REQ, req_word);
        self.mmio_write32(REG_GMU_HOST2GMU_INTR_SET, GMU_HOST2GMU_MSGQ_INTR);
        fence(Ordering::Release);

        self.poll_mask(REG_GMU_PERF_LEVEL_ACK, 0xFFFF_FFFF, req_word, poll_limit)?;
        self.active_opp_idx = opp_index;
        self.hfi_msgs_sent = self.hfi_msgs_sent.saturating_add(1);
        Ok(opp)
    }

    /// Executes full Adreno 810 GMU bring-up:
    /// 1. Power on `CX` and `GX` rails
    /// 2. Initialize DMA-backed HFI queue table
    /// 3. Release Cortex-M3 GMU reset & wait for `GMU_CM3_FW_INIT_RESULT == 0xBAA` + HFI ready
    /// 4. Program initial OPP frequency level (`target_opp_idx`, e.g., 5 = 1050 MHz).
    pub fn boot_and_init_hfi<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
        target_opp_idx: usize,
        poll_limit: u32,
    ) -> Result<GmuBootReport, HalError> {
        self.power_on_rails(poll_limit)?;
        let qtbl_pa = self.init_hfi_queues(alloc, hhdm_offset)?;

        // Warm-boot GMU Cortex-M3 firmware and wait for init completion + HFI ready.
        self.mmio_write32(REG_GMU_CM3_BOOT_CONFIG, 0x0000_0002);
        self.mmio_write32(REG_GMU_CM3_SYSRESET, 0);
        fence(Ordering::Release);

        let fw_res = self.poll_mask(
            REG_GMU_CM3_FW_INIT_RESULT,
            0xFFFF_FFFF,
            GMU_FW_INIT_SUCCESS,
            poll_limit,
        )?;
        self.poll_mask(
            REG_GMU_HFI_CTRL_STATUS,
            GMU_HFI_CTRL_STATUS_READY,
            GMU_HFI_CTRL_STATUS_READY,
            poll_limit,
        )?;

        let opp = self.set_opp_level(target_opp_idx, poll_limit)?;
        self.state = GmuState::Running;
        Ok(GmuBootReport {
            cx_on: self.cx_powered,
            gx_on: self.gx_powered,
            hfi_qtbl_phys: qtbl_pa,
            active_opp: opp,
            fw_init_result: fw_res,
        })
    }

    /// Reads the `HfiQueueTableHeader` back from DMA RAM (if initialized).
    pub fn read_hfi_header(&self) -> Option<HfiQueueTableHeader> {
        if self.hfi_qtbl_va == 0 {
            return None;
        }
        Some(unsafe { core::ptr::read_volatile(self.hfi_qtbl_va as *const HfiQueueTableHeader) })
    }
}
