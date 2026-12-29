use super::AmdGpuHw;
use crate::firmware::{
    AmdFwKind, 
    
    PspBootSequence, PspGfxCmd,
};
use crate::ip_discovery::{
    HW_ID_IH, HW_ID_MES, HW_ID_SDMA0, parse_ip_discovery,
    read_discovery_from_vram,
};
use crate::mes::{
    AmdLineage,
    DEFAULT_IH_MMIO_BASE, DEFAULT_SDMA0_MMIO_BASE, HwPipelineConfig,
    HwPipelineReport, IH_DOORBELL_RPTR_REL, IH_RB_BASE_HI_REL, IH_RB_BASE_REL, IH_RB_CNTL_REL,
    IH_RB_RPTR_REL, IH_RB_WPTR_ADDR_HI_REL, IH_RB_WPTR_ADDR_LO_REL, IH_RB_WPTR_REL,
    MES_DOORBELL_SLOT, 
    QueueScheduler, SDMA_QUEUE0_DOORBELL_REL, SDMA_QUEUE0_RB_BASE_HI_REL, SDMA_QUEUE0_RB_BASE_REL,
    SDMA_QUEUE0_RB_CNTL_REL, SDMA_QUEUE0_RB_RPTR_ADDR_HI_REL, SDMA_QUEUE0_RB_RPTR_ADDR_LO_REL,
};
use crate::queues::{Gfx9ComputeMqd, MesAddQueuePacket, V11ComputeMqd};
use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

impl AmdGpuHw {
    /// Executes the full real staged bare-metal AMD GPU bringup pipeline:
    ///
    /// 1. **IP Discovery**: reads IP Discovery from VRAM (`vram_size - 64 KiB`) or supplied blob.
    /// 2. **PSP Firmware Upload**: verifies IEEE 802.3 CRC32 for each blob, copies ucode into
    ///    physical DMA frames, and submits `LOAD_TOC` -> `SETUP_TMR` -> `LOAD_IP_FW` via
    ///    `MP0_C2PMSG_35/36/37` polling for PSP completion.
    /// 3. **IH Ring Setup**: allocates 4 KiB IH DMA ring and programs IH MMIO registers.
    /// 4. **SDMA Ring Setup**: allocates 4 KiB SDMA0 DMA ring and programs SDMA0 MMIO registers.
    /// 5. **GPUVM Root Programming**: binds physical 4-level GMC v11/v12 page tables via
    ///    `FrameAllocator`, seeds PT frame reserve, writes `MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32/HI32`,
    ///    and polls `VM_INVALIDATE_ENG17_ACK`.
    /// 6. **MQD + MES `ADD_QUEUE`**: allocates 4 KiB AQL ring, MQD (`V11ComputeMqd` or `Gfx9ComputeMqd`),
    ///    WPTR/RPTR/Fence completion DMA page, and MES submission ring; submits 256-byte
    ///    `MesAddQueuePacket::new_compute_aql`, rings MES doorbell, and polls `MES_API_STATUS`
    ///    completion fence in DMA RAM.
    pub fn init_hardware_pipeline<FA: FrameAllocator>(
        &mut self,
        cfg: &HwPipelineConfig<'_>,
        alloc: &mut FA,
    ) -> Result<HwPipelineReport, HalError> {
        let hhdm = cfg.hhdm_offset;
        self.hhdm_offset = hhdm;
        let poll_limit = cfg.poll_limit.max(1);

        // Stage 1: IP Discovery (VRAM top-of-memory or explicit blob)
        let table = if let Some(vram_mmio) = cfg.vram_mmio {
            read_discovery_from_vram(vram_mmio, self.vram_bar_size).ok_or(HalError::NotMapped)?
        } else if let Some(blob) = cfg.discovery_blob {
            parse_ip_discovery(blob).ok_or(HalError::InvalidAlignment)?
        } else if let Some(existing) = self.ip_table {
            existing
        } else {
            return Err(HalError::NotMapped);
        };
        let ip_count = table.len();
        self.apply_discovered_table(table);

        // Stage 2: PSP TOC / TMR / IP firmware DMA upload via MP0_C2PMSG_35/36/37
        let mut psp_seq = PspBootSequence::new();
        let mut toc_staged = false;
        let mut ip_fw_entries: [(AmdFwKind, PhysAddr, u32); 8] =
            [(AmdFwKind::GcPfp, PhysAddr::new(0), 0); 8];
        let mut ip_fw_count = 0usize;

        for &(kind, blob) in cfg.firmware_blobs {
            let parsed = self.load_firmware_blob(kind, blob)?;
            let pages = parsed.ucode.len().div_ceil(4096).max(1);
            let fw_phys = if pages == 1 {
                alloc.alloc_frame()
            } else {
                alloc.alloc_contiguous(pages)
            }
            .ok_or(HalError::OutOfMemory)?;
            let fw_va = hhdm.wrapping_add(fw_phys.as_u64()) as *mut u8;
            unsafe {
                core::ptr::write_bytes(fw_va, 0, pages * 4096);
                core::ptr::copy_nonoverlapping(parsed.ucode.as_ptr(), fw_va, parsed.ucode.len());
            }
            if matches!(kind, AmdFwKind::PspToc) {
                psp_seq.push_load_toc(fw_phys, parsed.ucode.len() as u32)?;
                toc_staged = true;
            } else if ip_fw_count < ip_fw_entries.len() {
                ip_fw_entries[ip_fw_count] = (kind, fw_phys, parsed.ucode.len() as u32);
                ip_fw_count += 1;
            }
        }
        if !toc_staged {
            // Allocate minimal TOC descriptor page if caller didn't pass an explicit TOC blob
            let toc_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
            psp_seq.push_load_toc(toc_phys, 4096)?;
        }
        psp_seq.push_setup_tmr(cfg.tmr_phys, cfg.tmr_size)?;
        for &(kind, phys, sz) in &ip_fw_entries[..ip_fw_count] {
            psp_seq.push_load_ip_fw(kind, phys, sz)?;
        }

        // Write PspGfxCmd descriptors to a DMA page and trigger MP0_C2PMSG_35/36/37
        let psp_cmd_page = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let psp_cmd_va = hhdm.wrapping_add(psp_cmd_page.as_u64()) as *mut PspGfxCmd;
        let psp_cmds_executed = psp_seq.len();
        for (idx, cmd) in psp_seq.commands().iter().enumerate() {
            let entry_phys =
                PhysAddr::new(psp_cmd_page.as_u64() + (idx * size_of::<PspGfxCmd>()) as u64);
            unsafe {
                core::ptr::write_volatile(psp_cmd_va.add(idx), *cmd);
            }
            fence(Ordering::Release);
            self.submit_psp_c2p_cmd(entry_phys, cmd.cmd_id, poll_limit)?;
        }

        // Stage 3: IH Ring Setup
        let ih_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let ih_wptr_phys = PhysAddr::new(ih_ring_phys.as_u64() + 3072);
        unsafe {
            core::ptr::write_bytes(hhdm.wrapping_add(ih_ring_phys.as_u64()) as *mut u8, 0, 4096);
        }
        let ih_base = self
            .ip_table
            .as_ref()
            .and_then(|t| t.mmio_base_bytes(HW_ID_IH, 0, 0))
            .unwrap_or(DEFAULT_IH_MMIO_BASE);
        self.mmio_write_checked(ih_base + IH_RB_BASE_REL, (ih_ring_phys.as_u64() >> 8) as u32);
        self.mmio_write_checked(
            ih_base + IH_RB_BASE_HI_REL,
            (ih_ring_phys.as_u64() >> 40) as u32,
        );
        self.mmio_write_checked(ih_base + IH_RB_WPTR_ADDR_LO_REL, ih_wptr_phys.as_u64() as u32);
        self.mmio_write_checked(
            ih_base + IH_RB_WPTR_ADDR_HI_REL,
            (ih_wptr_phys.as_u64() >> 32) as u32,
        );
        self.mmio_write_checked(ih_base + IH_RB_RPTR_REL, 0);
        self.mmio_write_checked(ih_base + IH_RB_WPTR_REL, 0);
        self.mmio_write_checked(ih_base + IH_DOORBELL_RPTR_REL, (1 << 28) | (60 << 2));
        // Enable IH ring (RB_ENABLE | WPTR_WRITEBACK_ENABLE | RB_SIZE = 4 KiB)
        self.mmio_write_checked(ih_base + IH_RB_CNTL_REL, (1 << 0) | (1 << 4) | (9 << 1));
        self.ih_ring_phys = ih_ring_phys.as_u64();

        // Stage 4: SDMA0 Ring Setup
        let sdma_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let sdma_rptr_phys = PhysAddr::new(sdma_ring_phys.as_u64() + 3072);
        unsafe {
            core::ptr::write_bytes(
                hhdm.wrapping_add(sdma_ring_phys.as_u64()) as *mut u8,
                0,
                4096,
            );
        }
        let sdma_base = self
            .ip_table
            .as_ref()
            .and_then(|t| t.mmio_base_bytes(HW_ID_SDMA0, 0, 0))
            .unwrap_or(DEFAULT_SDMA0_MMIO_BASE);
        self.mmio_write_checked(
            sdma_base + SDMA_QUEUE0_RB_BASE_REL,
            (sdma_ring_phys.as_u64() >> 8) as u32,
        );
        self.mmio_write_checked(
            sdma_base + SDMA_QUEUE0_RB_BASE_HI_REL,
            (sdma_ring_phys.as_u64() >> 40) as u32,
        );
        self.mmio_write_checked(
            sdma_base + SDMA_QUEUE0_RB_RPTR_ADDR_LO_REL,
            sdma_rptr_phys.as_u64() as u32,
        );
        self.mmio_write_checked(
            sdma_base + SDMA_QUEUE0_RB_RPTR_ADDR_HI_REL,
            (sdma_rptr_phys.as_u64() >> 32) as u32,
        );
        self.mmio_write_checked(sdma_base + SDMA_QUEUE0_DOORBELL_REL, (1 << 28) | (61 << 2));
        self.mmio_write_checked(sdma_base + SDMA_QUEUE0_RB_CNTL_REL, (1 << 0) | (9 << 1));
        self.sdma_ring_phys = sdma_ring_phys.as_u64();

        // Stage 5: GPUVM 4-level Physical Page-Table Root Programming + TLB Invalidate Poll
        let gpuvm_root_phys = self.gpuvm.bind_physical_tables(alloc, hhdm)?;
        let _ = self.gpuvm.seed_physical_pt_frames(alloc, 8)?;
        self.gpuvm
            .program_and_invalidate_mmio(self.mmio, self.mmio_size, 0, poll_limit)?;

        // Stage 6: AQL Ring + MQD + Completion Fence DMA Page + MES ADD_QUEUE
        let aql_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let mqd_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let eop_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let ctrl_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let mes_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;

        for pa in [aql_ring_phys, mqd_phys, eop_phys, ctrl_phys, mes_ring_phys] {
            unsafe {
                core::ptr::write_bytes(hhdm.wrapping_add(pa.as_u64()) as *mut u8, 0, 4096);
            }
        }

        // Layout inside `ctrl_phys` (4 KiB):
        //   +0x00: u64 wptr
        //   +0x08: u64 rptr
        //   +0x10: u64 completion_fence (written by GPU EOP/completion signal)
        //   +0x18: u64 mes_api_status_fence (written by MES firmware on ADD_QUEUE completion)
        let wptr_phys = ctrl_phys.as_u64();
        let rptr_phys = ctrl_phys.as_u64() + 0x08;
        let fence_phys = ctrl_phys.as_u64() + 0x10;
        let api_status_phys = ctrl_phys.as_u64() + 0x18;
        let api_status_va = hhdm.wrapping_add(api_status_phys) as *const u64;
        let api_status_expected: u64 = 0x55AA_0001;

        // Initialize real architecture-appropriate Compute MQD in DMA RAM
        match self.arch_caps().lineage {
            AmdLineage::Rdna => {
                let mqd = V11ComputeMqd::init_aql_compute(
                    aql_ring_phys.as_u64(),
                    4096,
                    rptr_phys,
                    wptr_phys,
                    eop_phys.as_u64(),
                    0,
                    0,
                );
                unsafe {
                    core::ptr::write_volatile(
                        hhdm.wrapping_add(mqd_phys.as_u64()) as *mut V11ComputeMqd,
                        mqd,
                    );
                }
            }
            AmdLineage::Cdna => {
                let mqd = Gfx9ComputeMqd::init_aql_compute(
                    aql_ring_phys.as_u64(),
                    4096,
                    rptr_phys,
                    wptr_phys,
                    eop_phys.as_u64(),
                    0,
                    0,
                );
                unsafe {
                    core::ptr::write_volatile(
                        hhdm.wrapping_add(mqd_phys.as_u64()) as *mut Gfx9ComputeMqd,
                        mqd,
                    );
                }
            }
        }

        // Build 256-byte (64-dword) MES ADD_QUEUE packet and write to MES DMA ring
        let mes_pkt = MesAddQueuePacket::new_compute_aql(
            1,
            gpuvm_root_phys.as_u64(),
            0,
            mqd_phys.as_u64(),
            wptr_phys,
            0,
            api_status_phys,
            api_status_expected,
        );
        let mes_dwords = mes_pkt.to_dwords();
        let mes_ring_va = hhdm.wrapping_add(mes_ring_phys.as_u64()) as *mut u32;
        for (i, &dw) in mes_dwords.iter().enumerate() {
            unsafe { core::ptr::write_volatile(mes_ring_va.add(i), dw) };
        }
        fence(Ordering::Release);

        // Ring MES doorbell (or notify MES MMIO base if present) and poll MES_API_STATUS fence
        let mes_queue_added = if matches!(
            self.arch_caps().scheduler,
            QueueScheduler::MesV11 | QueueScheduler::MesV12
        ) {
            let mes_db_off = (MES_DOORBELL_SLOT as u64) * 8;
            if self.doorbell.base() != 0 && (mes_db_off as usize) + 8 <= self.doorbell_size {
                self.doorbell.write64_lo_hi(mes_db_off, 1);
            } else if let Some(mes_base) = self
                .ip_table
                .as_ref()
                .and_then(|t| t.mmio_base_bytes(HW_ID_MES, 0, 0))
            {
                self.mmio_write_checked(mes_base, 1);
            }
            let mut acked = false;
            for _ in 0..poll_limit {
                let cur = unsafe { core::ptr::read_volatile(api_status_va) };
                if cur == api_status_expected {
                    fence(Ordering::Acquire);
                    acked = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !acked {
                return Err(HalError::Exhausted);
            }
            true
        } else {
            false
        };

        self.mqd_phys = mqd_phys.as_u64();
        self.aql_ring_phys = aql_ring_phys.as_u64();
        self.aql_ring_va = hhdm.wrapping_add(aql_ring_phys.as_u64());
        self.aql_wptr = 0;
        self.wptr_va = hhdm.wrapping_add(wptr_phys);
        self.fence_phys = fence_phys;
        self.fence_va = hhdm.wrapping_add(fence_phys);
        self.mes_ring_phys = mes_ring_phys.as_u64();
        self.pipeline_ready = true;
        self.completed_fence = 0;

        Ok(HwPipelineReport {
            ip_count,
            psp_cmds_executed,
            ih_ring_phys,
            sdma_ring_phys,
            gpuvm_root_phys,
            mqd_phys,
            aql_ring_phys,
            fence_phys: PhysAddr::new(fence_phys),
            mes_ring_phys,
            mes_queue_added,
        })
    }

    /// Returns metadata from the most recent submitted packet:
    /// `(queue_id, cmd_iova, cmd_len, completed_fence)`.
    #[inline]
    pub const fn last_submission(&self) -> (u16, u64, u32, u64) {
        (
            self.last_queue_id,
            self.last_cmd_iova,
            self.last_cmd_len,
            self.completed_fence,
        )
    }
}

