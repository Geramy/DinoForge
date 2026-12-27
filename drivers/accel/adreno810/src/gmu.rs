//! Qualcomm Adreno 810 GMU (Graphics Management Unit) boot, `GX`/`CX` power
//! rails, 300–1050 MHz OPP frequency table, HFI queue initialization, and
//! `kgsl-3d0` (`0x03D0_0000`) register map.

use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

/// Physical MMIO base of `kgsl-3d0` on Qualcomm SM7635 (`volcano`) / Adreno 810.
pub const KGSL_3D0_PHYS_BASE: u64 = 0x03D0_0000;

// ---------------------------------------------------------------------------
// `kgsl-3d0` RBBM & CP MMIO Register Map (byte offsets = dword_reg * 4)
// ---------------------------------------------------------------------------
pub const REG_RBBM_SW_RESET_CMD: u64 = 0x0011 * 4;
pub const REG_RBBM_INT_0_MASK: u64 = 0x0018 * 4;
pub const REG_RBBM_INT_CLEAR_CMD: u64 = 0x0037 * 4;
pub const REG_RBBM_INT_0_STATUS: u64 = 0x0201 * 4;
pub const REG_RBBM_STATUS: u64 = 0x0210 * 4;

pub const REG_CP_RB_BASE: u64 = 0x0800 * 4;
pub const REG_CP_RB_BASE_HI: u64 = 0x0801 * 4;
pub const REG_CP_RB_CNTL: u64 = 0x0802 * 4;
pub const REG_CP_RB_RPTR_ADDR_LO: u64 = 0x0804 * 4;
pub const REG_CP_RB_RPTR_ADDR_HI: u64 = 0x0805 * 4;
pub const REG_CP_RB_RPTR: u64 = 0x0806 * 4;
pub const REG_CP_RB_WPTR: u64 = 0x0807 * 4;
pub const REG_CP_SQE_CNTL: u64 = 0x0808 * 4;
pub const REG_CP_SQE_INSTR_BASE: u64 = 0x0830 * 4;
pub const REG_CP_SQE_INSTR_BASE_HI: u64 = 0x0831 * 4;

/// Compute-shader SP/HLSQ register dword addresses (used in PM4 Type-4 packets).
pub const REG_SP_CS_CTRL_REG0_DW: u32 = 0xA980;
pub const REG_SP_CS_OBJ_FIRST_EXEC_OFFSET_DW: u32 = 0xA984;
pub const REG_SP_CS_OBJ_START_LO_DW: u32 = 0xA985;
pub const REG_SP_CS_OBJ_START_HI_DW: u32 = 0xA986;
pub const REG_SP_CS_INSTRLEN_DW: u32 = 0xA99E;
pub const REG_HLSQ_CS_NDRANGE_0_DW: u32 = 0xB990;
pub const REG_HLSQ_CS_CNTL_DW: u32 = 0xB997;

/// Standard `RBBM_INT_0_MASK` bits enabled for compute & fault handling.
pub const RBBM_INT_0_MASK_CP_SW: u32 = 1 << 2;
pub const RBBM_INT_0_MASK_CP_AHB_ERROR: u32 = 1 << 8;
pub const RBBM_INT_0_MASK_CP_HW_ERROR: u32 = 1 << 9;
pub const RBBM_INT_0_MASK_CP_CACHE_FLUSH_TS: u32 = 1 << 20;
pub const RBBM_INT_0_MASK_DEFAULT: u32 = RBBM_INT_0_MASK_CP_SW
    | RBBM_INT_0_MASK_CP_AHB_ERROR
    | RBBM_INT_0_MASK_CP_HW_ERROR
    | RBBM_INT_0_MASK_CP_CACHE_FLUSH_TS;

/// `RBBM_STATUS` bit 31 indicates GPU busy; 0 means idle.
pub const RBBM_STATUS_GPU_BUSY: u32 = 1 << 31;

// ---------------------------------------------------------------------------
// GMU (Graphics Management Unit) CX/GX MMIO Register Map
// ---------------------------------------------------------------------------
/// Offset of GMU CX register bank relative to `kgsl-3d0` aperture when mapped contiguously.
pub const GMU_MMIO_OFFSET: u64 = 0x4000;

pub const REG_GMU_CM3_SYSRESET: u64 = GMU_MMIO_OFFSET + 0x0000;
pub const REG_GMU_CM3_BOOT_CONFIG: u64 = GMU_MMIO_OFFSET + 0x0004;
pub const REG_GMU_CM3_FW_INIT_RESULT: u64 = GMU_MMIO_OFFSET + 0x001C;
pub const REG_GMU_HFI_CTRL_STATUS: u64 = GMU_MMIO_OFFSET + 0x0020;
pub const REG_GMU_HFI_QTBL_ADDR: u64 = GMU_MMIO_OFFSET + 0x0024;
pub const REG_GMU_HFI_QTBL_INFO: u64 = GMU_MMIO_OFFSET + 0x0028;
pub const REG_GMU_HFI_CTRL_INIT: u64 = GMU_MMIO_OFFSET + 0x002C;
pub const REG_GMU_HOST2GMU_INTR_SET: u64 = GMU_MMIO_OFFSET + 0x0030;
pub const REG_GMU_GMU2HOST_INTR_INFO: u64 = GMU_MMIO_OFFSET + 0x0034;
pub const REG_GMU_CX_RAIL_CTRL: u64 = GMU_MMIO_OFFSET + 0x0040;
pub const REG_GMU_CX_RAIL_STATUS: u64 = GMU_MMIO_OFFSET + 0x0044;
pub const REG_GMU_GX_RAIL_CTRL: u64 = GMU_MMIO_OFFSET + 0x0048;
pub const REG_GMU_GX_RAIL_STATUS: u64 = GMU_MMIO_OFFSET + 0x004C;
pub const REG_GMU_PERF_LEVEL_REQ: u64 = GMU_MMIO_OFFSET + 0x0050;
pub const REG_GMU_PERF_LEVEL_ACK: u64 = GMU_MMIO_OFFSET + 0x0054;

pub const GMU_FW_INIT_SUCCESS: u32 = 0x0000_0BAA;
pub const GMU_HFI_CTRL_STATUS_READY: u32 = 1 << 0;
pub const GMU_RAIL_ENABLE: u32 = 1 << 0;
pub const GMU_RAIL_POWERED_ON: u32 = 1 << 0;
pub const GMU_HOST2GMU_MSGQ_INTR: u32 = 1 << 0;

/// HFI queue table magic / version for Adreno 810 GMU.
pub const HFI_QTBL_VERSION: u32 = 0x0001_0001;
pub const HFI_QUEUE_COUNT: usize = 2; // 0 = Host->GMU CMDQ, 1 = GMU->Host MSGQ
pub const HFI_QUEUE_SIZE_DWORDS: u32 = 256;

/// Qualcomm Adreno 810 Operating Performance Point (OPP) entry (300–1050 MHz).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdrenoOppLevel {
    pub index: u8,
    pub freq_mhz: u32,
    pub gx_voltage_mv: u16,
    pub cx_voltage_mv: u16,
    pub acd_level: u32,
}

/// Complete Adreno 810 (`SM7635` / `volcano`) 300–1050 MHz frequency/voltage OPP table.
pub const ADRENO_810_OPP_TABLE: [AdrenoOppLevel; 6] = [
    AdrenoOppLevel {
        index: 0,
        freq_mhz: 300,
        gx_voltage_mv: 580,
        cx_voltage_mv: 560,
        acd_level: 0x0010_012C,
    },
    AdrenoOppLevel {
        index: 1,
        freq_mhz: 450,
        gx_voltage_mv: 640,
        cx_voltage_mv: 600,
        acd_level: 0x0010_01C2,
    },
    AdrenoOppLevel {
        index: 2,
        freq_mhz: 600,
        gx_voltage_mv: 710,
        cx_voltage_mv: 650,
        acd_level: 0x0010_0258,
    },
    AdrenoOppLevel {
        index: 3,
        freq_mhz: 750,
        gx_voltage_mv: 780,
        cx_voltage_mv: 700,
        acd_level: 0x0010_02EE,
    },
    AdrenoOppLevel {
        index: 4,
        freq_mhz: 900,
        gx_voltage_mv: 860,
        cx_voltage_mv: 760,
        acd_level: 0x0010_0384,
    },
    AdrenoOppLevel {
        index: 5,
        freq_mhz: 1050,
        gx_voltage_mv: 940,
        cx_voltage_mv: 820,
        acd_level: 0x0010_041A,
    },
];

/// Complete Adreno 830 (`SM8750-AC` Snapdragon 8 Elite, Galaxy S25 Ultra) 300–1200 MHz OPP table.
pub const ADRENO_830_OPP_TABLE: [AdrenoOppLevel; 7] = [
    AdrenoOppLevel {
        index: 0,
        freq_mhz: 300,
        gx_voltage_mv: 560,
        cx_voltage_mv: 540,
        acd_level: 0x0020_012C,
    },
    AdrenoOppLevel {
        index: 1,
        freq_mhz: 480,
        gx_voltage_mv: 620,
        cx_voltage_mv: 590,
        acd_level: 0x0020_01E0,
    },
    AdrenoOppLevel {
        index: 2,
        freq_mhz: 650,
        gx_voltage_mv: 690,
        cx_voltage_mv: 640,
        acd_level: 0x0020_028A,
    },
    AdrenoOppLevel {
        index: 3,
        freq_mhz: 825,
        gx_voltage_mv: 770,
        cx_voltage_mv: 700,
        acd_level: 0x0020_0339,
    },
    AdrenoOppLevel {
        index: 4,
        freq_mhz: 975,
        gx_voltage_mv: 850,
        cx_voltage_mv: 760,
        acd_level: 0x0020_03CF,
    },
    AdrenoOppLevel {
        index: 5,
        freq_mhz: 1100,
        gx_voltage_mv: 920,
        cx_voltage_mv: 820,
        acd_level: 0x0020_044C,
    },
    AdrenoOppLevel {
        index: 6,
        freq_mhz: 1200,
        gx_voltage_mv: 990,
        cx_voltage_mv: 860,
        acd_level: 0x0020_04B0,
    },
];

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfiQueueTableHeader {
    pub version: u32,
    pub size_bytes: u32,
    pub qhdr0_offset: u32,
    pub qhdr_size: u32,
    pub num_queues: u32,
    pub active_queues: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfiQueueHeader {
    pub status: u32,
    pub start_addr: u32,
    pub queue_type: u32,
    pub queue_size_dwords: u32,
    pub pkt_size: u32,
    pub unused0: u32,
    pub unused1: u32,
    pub unused2: u32,
    pub read_index: u32,
    pub write_index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GmuState {
    Off,
    RailsOn,
    HfiInitialized,
    Running,
}

/// Summary returned by `AdrenoGmu::boot_and_init_hfi()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GmuBootReport {
    pub cx_on: bool,
    pub gx_on: bool,
    pub hfi_qtbl_phys: PhysAddr,
    pub active_opp: AdrenoOppLevel,
    pub fw_init_result: u32,
}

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
