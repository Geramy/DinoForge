//! Qualcomm Adreno 8xx (810 & 830) CRTP hardware device leaf (`Adreno810Hw`, `Adreno830Hw`,
//! `Adreno810Device`, `Adreno830Device`, `Adreno810InitReport`, `DriverMeta`, `AccelHw`,
//! `new_adreno_810_engine`, and `new_adreno830`).

use crate::code_object::{
    A810KernelDescriptor, parse_a810_code_object, parse_adreno8xx_code_object,
};
use crate::gmu::{
    AdrenoGmu, GmuBootReport, RBBM_INT_0_MASK_DEFAULT, RBBM_STATUS_GPU_BUSY, REG_CP_RB_BASE,
    REG_CP_RB_BASE_HI, REG_CP_RB_CNTL, REG_CP_RB_RPTR, REG_CP_RB_RPTR_ADDR_HI,
    REG_CP_RB_RPTR_ADDR_LO, REG_CP_RB_WPTR, REG_CP_SQE_CNTL, REG_CP_SQE_INSTR_BASE,
    REG_CP_SQE_INSTR_BASE_HI, REG_HLSQ_CS_NDRANGE_0_DW, REG_RBBM_INT_0_MASK,
    REG_RBBM_INT_CLEAR_CMD, REG_RBBM_STATUS, REG_RBBM_SW_RESET_CMD, REG_SP_CS_CTRL_REG0_DW,
    REG_SP_CS_INSTRLEN_DW, REG_SP_CS_OBJ_START_LO_DW,
};
use crate::pm4::{AdrenoRingBuffer, PM4_RING_DWORDS, RM6_COMPUTE, SB6_CS_SHADER, ST6_SHADER};
use crate::profiles::{ADRENO_810_DESC, ADRENO_830_DESC, Adreno8xxDescriptor};
use crate::smmu::{AdrenoSmmu, SMMU_PAGE_SIZE};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo, AccelKind};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PhysAddr};

/// Summary returned by `Adreno810Hw::init_hardware()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adreno810InitReport {
    pub kgsl_phys_base: PhysAddr,
    pub smmu_phys_base: PhysAddr,
    pub smmu_ttbr0_phys: PhysAddr,
    pub rb_base_phys: PhysAddr,
    pub fence_dma_phys: PhysAddr,
    pub gmu: GmuBootReport,
}

/// Native Qualcomm Adreno 8xx (810 / 830) CRTP Hardware Leaf (`AccelHw` + `DriverMeta`).
pub struct Adreno810Hw {
    desc: &'static Adreno8xxDescriptor,
    pub kgsl_mmio: MmioRegion,
    kgsl_mmio_size: usize,
    pub smmu: AdrenoSmmu,
    pub gmu: AdrenoGmu,
    pub ring: AdrenoRingBuffer,
    info: AccelInfo,
    // Physical DMA memory for hardware fence writeback & RPTR shadow
    fence_phys: u64,
    fence_va: u64,
    fence_gpuva: u64,
    rptr_shadow_phys: u64,
    rptr_shadow_va: u64,
    sqe_fw_phys: u64,
    initialized: bool,
    last_submitted_fence: u64,
    offline_completed_fence: u64,
}

pub type Adreno810Device<D> = AccelEngine<Adreno810Hw, D>;
/// Descriptor-driven Qualcomm Adreno 830 hardware leaf sharing 100% of the Adreno 8xx core.
pub type Adreno830Hw = Adreno810Hw;
/// Qualcomm Adreno 830 `AccelEngine` type alias.
pub type Adreno830Device<D> = AccelEngine<Adreno830Hw, D>;

impl Adreno810Hw {
    /// Creates an Adreno 8xx hardware instance from a static `Adreno8xxDescriptor`
    /// (`ADRENO_810_DESC` or `ADRENO_830_DESC`) and mapped `kgsl-3d0`/`kgsl-smmu` MMIO bases.
    pub const fn from_descriptor(
        desc: &'static Adreno8xxDescriptor,
        kgsl_mmio_va: u64,
        kgsl_mmio_size: usize,
        smmu_mmio_va: u64,
        smmu_mmio_size: usize,
        unified_ram_bytes: u64,
    ) -> Self {
        Self {
            desc,
            kgsl_mmio: MmioRegion::new(kgsl_mmio_va),
            kgsl_mmio_size,
            smmu: AdrenoSmmu::new(smmu_mmio_va, smmu_mmio_size, 0, 1),
            gmu: AdrenoGmu::new_with_opp_table(kgsl_mmio_va, kgsl_mmio_size, desc.opp_table),
            ring: AdrenoRingBuffer::new(),
            info: AccelInfo {
                vendor: desc.vendor,
                isa_name: desc.isa_name,
                kind: AccelKind::Gpu,
                vram_bytes: unified_ram_bytes,
                unified_memory: true,
                compute_units: desc.alu_count,
                max_queues: desc.max_queues,
                rebar_supported: false,
            },
            fence_phys: 0,
            fence_va: 0,
            fence_gpuva: 0x0000_8000_0000,
            rptr_shadow_phys: 0,
            rptr_shadow_va: 0,
            sqe_fw_phys: 0,
            initialized: false,
            last_submitted_fence: 0,
            offline_completed_fence: 0,
        }
    }

    /// Creates an Adreno 810 hardware instance from mapped `kgsl-3d0` and `kgsl-smmu`
    /// MMIO virtual addresses (pass `0` for offline/shadow mode).
    pub const fn new(
        kgsl_mmio_va: u64,
        kgsl_mmio_size: usize,
        smmu_mmio_va: u64,
        smmu_mmio_size: usize,
        unified_ram_bytes: u64,
    ) -> Self {
        Self::from_descriptor(
            &ADRENO_810_DESC,
            kgsl_mmio_va,
            kgsl_mmio_size,
            smmu_mmio_va,
            smmu_mmio_size,
            unified_ram_bytes,
        )
    }

    /// Creates an Adreno 830 hardware instance (`SM8750-AC`, Galaxy S25 Ultra).
    pub const fn new_adreno830_hw(
        kgsl_mmio_va: u64,
        kgsl_mmio_size: usize,
        smmu_mmio_va: u64,
        smmu_mmio_size: usize,
        unified_ram_bytes: u64,
    ) -> Adreno830Hw {
        Self::from_descriptor(
            &ADRENO_830_DESC,
            kgsl_mmio_va,
            kgsl_mmio_size,
            smmu_mmio_va,
            smmu_mmio_size,
            unified_ram_bytes,
        )
    }

    pub const fn descriptor(&self) -> &'static Adreno8xxDescriptor {
        self.desc
    }

    pub const fn supports_ray_tracing(&self) -> bool {
        self.desc.hw_ray_tracing
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn fence_phys(&self) -> PhysAddr {
        PhysAddr::new(self.fence_phys)
    }

    pub const fn fence_gpuva(&self) -> u64 {
        self.fence_gpuva
    }

    fn kgsl_write32(&self, off: u64, val: u32) -> bool {
        if self.kgsl_mmio.base() != 0 && (off as usize) + 4 <= self.kgsl_mmio_size {
            self.kgsl_mmio.write32(off, val);
            true
        } else {
            false
        }
    }

    fn kgsl_read32(&self, off: u64) -> Option<u32> {
        if self.kgsl_mmio.base() != 0 && (off as usize) + 4 <= self.kgsl_mmio_size {
            Some(self.kgsl_mmio.read32(off))
        } else {
            None
        }
    }

    pub fn rbbm_status(&self) -> u32 {
        self.kgsl_read32(REG_RBBM_STATUS).unwrap_or(0)
    }

    pub fn is_gpu_idle(&self) -> bool {
        (self.rbbm_status() & RBBM_STATUS_GPU_BUSY) == 0
    }

    /// Reads the live 64-bit hardware fence timestamp from DMA memory (or offline counter).
    pub fn completed_fence(&self) -> u64 {
        if self.fence_va != 0 {
            fence(Ordering::Acquire);
            unsafe { core::ptr::read_volatile(self.fence_va as *const u64) }
        } else {
            self.offline_completed_fence
        }
    }

    /// Brings up bare-metal Qualcomm Adreno 810 hardware:
    /// 1. Initializes `kgsl-smmu` context bank 0 with physical 4 KiB page tables (`FrameAllocator`)
    /// 2. Boots Adreno 810 GMU (`CX`/`GX` rails, HFI queue table, target OPP 300–1050 MHz)
    /// 3. Allocates 64B-aligned 4 KiB CP ring buffer + DMA fence/RPTR shadow page + SQE firmware base
    /// 4. Maps fence DMA page into `AdrenoSmmu` and flushes TLB
    /// 5. Programs `RBBM_INT_0_MASK`, `CP_RB_BASE`, `CP_RB_RPTR_ADDR`, `CP_RB_CNTL`,
    ///    `CP_SQE_INSTR_BASE`, and releases CP SQE!
    pub fn init_hardware<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
        sqe_fw_phys: PhysAddr,
        target_opp_idx: usize,
        poll_limit: u32,
    ) -> Result<Adreno810InitReport, HalError> {
        // 1. SMMU Stage-1 context bank & root page table.
        let ttbr0_pa = self.smmu.init_context_bank(alloc, hhdm_offset)?;

        // 2. GMU power rails (CX + GX), HFI queues, Cortex-M3 boot, and OPP frequency selection.
        let gmu_report =
            self.gmu
                .boot_and_init_hfi(alloc, hhdm_offset, target_opp_idx, poll_limit)?;

        // 3. Allocate 4 KiB (64B-aligned) PM4 ring buffer + 4 KiB fence/RPTR DMA page.
        let rb_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let rb_va = hhdm_offset.wrapping_add(rb_pa.as_u64());
        self.ring.bind_dma(rb_pa, rb_va, PM4_RING_DWORDS as u32)?;

        let fence_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let fence_va = hhdm_offset.wrapping_add(fence_pa.as_u64());
        unsafe {
            core::ptr::write_bytes(fence_va as *mut u8, 0, SMMU_PAGE_SIZE);
        }
        fence(Ordering::Release);
        self.fence_phys = fence_pa.as_u64();
        self.fence_va = fence_va;
        // RPTR hardware writeback sits at offset +64 bytes inside the same DMA page.
        self.rptr_shadow_phys = fence_pa.as_u64() + 64;
        self.rptr_shadow_va = fence_va + 64;
        self.sqe_fw_phys = sqe_fw_phys.as_u64();

        // Map the fence DMA page into GPUVA via SMMU and flush TLB.
        self.smmu.map_range_phys(
            self.fence_gpuva,
            fence_pa,
            SMMU_PAGE_SIZE,
            true,
            false,
            true,
            alloc,
        )?;
        self.smmu.invalidate_tlb(poll_limit)?;

        // 4. Reset RBBM, unmask interrupts, program CP ring buffer & SQE firmware base.
        self.kgsl_write32(REG_RBBM_SW_RESET_CMD, 1);
        self.kgsl_write32(REG_RBBM_SW_RESET_CMD, 0);
        self.kgsl_write32(REG_RBBM_INT_CLEAR_CMD, 0xFFFF_FFFF);
        self.kgsl_write32(REG_RBBM_INT_0_MASK, RBBM_INT_0_MASK_DEFAULT);

        self.kgsl_write32(REG_CP_RB_BASE, rb_pa.as_u64() as u32);
        self.kgsl_write32(REG_CP_RB_BASE_HI, (rb_pa.as_u64() >> 32) as u32);
        // RB_BUFSZ = log2(PM4_RING_DWORDS) - 1 (10 - 1 = 9)
        self.kgsl_write32(REG_CP_RB_CNTL, 9);
        self.kgsl_write32(REG_CP_RB_RPTR_ADDR_LO, self.rptr_shadow_phys as u32);
        self.kgsl_write32(REG_CP_RB_RPTR_ADDR_HI, (self.rptr_shadow_phys >> 32) as u32);
        self.kgsl_write32(REG_CP_RB_RPTR, 0);
        self.kgsl_write32(REG_CP_RB_WPTR, 0);
        self.kgsl_write32(REG_CP_SQE_INSTR_BASE, sqe_fw_phys.as_u64() as u32);
        self.kgsl_write32(REG_CP_SQE_INSTR_BASE_HI, (sqe_fw_phys.as_u64() >> 32) as u32);
        self.kgsl_write32(REG_CP_SQE_CNTL, 1); // Start SQE command processor
        fence(Ordering::Release);

        self.initialized = true;
        Ok(Adreno810InitReport {
            kgsl_phys_base: PhysAddr::new(self.desc.kgsl_phys_base),
            smmu_phys_base: PhysAddr::new(self.desc.smmu_phys_base),
            smmu_ttbr0_phys: ttbr0_pa,
            rb_base_phys: rb_pa,
            fence_dma_phys: fence_pa,
            gmu: gmu_report,
        })
    }

    /// Parses an `A810` compute shader code object, encodes the full Adreno 810 compute
    /// dispatch sequence (`CP_SET_MARKER`, `SP_CS_CTRL_REG0`, `SP_CS_OBJ_START`,
    /// `SP_CS_INSTRLEN`, `HLSQ_CS_NDRANGE_0`, `CP_LOAD_STATE6_COMPUTE`, `CP_EXEC_CS`,
    /// `CP_WAIT_FOR_IDLE`, `CP_EVENT_WRITE(CACHE_FLUSH_TS)`) into the PM4 ring buffer,
    /// rings `CP_RB_WPTR`, and returns the submitted fence seqno.
    pub fn submit_a810_compute(
        &mut self,
        a810_binary: &[u8],
        shader_gpuva: u64,
        grid_dim: [u32; 3],
    ) -> Result<(A810KernelDescriptor, u64), HalError> {
        let parsed = parse_a810_code_object(a810_binary)?;
        self.submit_parsed_compute(parsed.primary_kernel, shader_gpuva, grid_dim)
    }

    /// Parses either an `A810` or `A830` compute shader code object and submits it through the
    /// shared Adreno 8xx PM4 ring buffer.
    pub fn submit_adreno8xx_compute(
        &mut self,
        code_binary: &[u8],
        shader_gpuva: u64,
        grid_dim: [u32; 3],
    ) -> Result<(A810KernelDescriptor, u64), HalError> {
        let parsed = parse_adreno8xx_code_object(code_binary)?;
        self.submit_parsed_compute(parsed.primary_kernel, shader_gpuva, grid_dim)
    }

    fn submit_parsed_compute(
        &mut self,
        kernel: A810KernelDescriptor,
        shader_gpuva: u64,
        grid_dim: [u32; 3],
    ) -> Result<(A810KernelDescriptor, u64), HalError> {
        let entry_gpuva = shader_gpuva.wrapping_add(kernel.entry_offset as u64);

        let next_fence = self.last_submitted_fence.saturating_add(1);
        let fence_addr = if self.fence_phys != 0 {
            self.fence_gpuva
        } else {
            0x0000_8000_0000
        };

        // 1. Set compute pipeline marker.
        self.ring.emit_set_marker(RM6_COMPUTE)?;

        // 2. Program SP compute shader control, entry GPUVA, and instruction cache length.
        self.ring
            .emit_type4_reg_write(REG_SP_CS_CTRL_REG0_DW, &[kernel.sp_cs_ctrl_reg0])?;
        self.ring.emit_type4_reg_write(
            REG_SP_CS_OBJ_START_LO_DW,
            &[entry_gpuva as u32, (entry_gpuva >> 32) as u32],
        )?;
        self.ring
            .emit_type4_reg_write(REG_SP_CS_INSTRLEN_DW, &[kernel.sp_cs_instrlen])?;

        // 3. Program HLSQ local workgroup dimensions (`NDRANGE_0`).
        let ndrange0 = 3u32 // 3D dispatch
            | (((kernel.workgroup_size[0].saturating_sub(1)) as u32 & 0x3FF) << 2)
            | (((kernel.workgroup_size[1].saturating_sub(1)) as u32 & 0x3FF) << 12)
            | (((kernel.workgroup_size[2].saturating_sub(1)) as u32 & 0x3FF) << 22);
        self.ring
            .emit_type4_reg_write(REG_HLSQ_CS_NDRANGE_0_DW, &[ndrange0])?;

        // 4. Preload compute shader instructions into SP instruction cache via CP_LOAD_STATE6_COMPUTE.
        self.ring.emit_load_state6_compute(
            SB6_CS_SHADER,
            ST6_SHADER,
            0,
            kernel.sp_cs_instrlen.max(1),
            entry_gpuva,
        )?;

        // 5. Launch 3D compute grid (`CP_EXEC_CS`), wait idle, flush caches & write fence timestamp.
        self.ring.emit_exec_cs(grid_dim)?;
        self.ring.emit_wait_for_idle()?;
        self.ring
            .emit_event_write_cache_flush_ts(fence_addr, next_fence)?;

        // 6. Publish updated ring write pointer to hardware `CP_RB_WPTR`.
        let wptr = self.ring.wptr();
        let wrote_mmio = self.kgsl_write32(REG_CP_RB_WPTR, wptr);
        fence(Ordering::Release);
        self.last_submitted_fence = next_fence;
        if !wrote_mmio && self.fence_va == 0 {
            self.offline_completed_fence = next_fence;
        }
        Ok((kernel, next_fence))
    }

    /// Maps a DMA buffer into physical `kgsl-smmu` 4 KiB page tables using `alloc`
    /// and invalidates the SMMU TLB.
    pub fn map_vmo_phys<FA: FrameAllocator>(
        &mut self,
        gpuva: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
        executable: bool,
        alloc: &mut FA,
        poll_limit: u32,
    ) -> Result<u64, HalError> {
        let pte = self.smmu.map_range_phys(
            gpuva, phys_base, len_bytes, writable, executable, true, alloc,
        )?;
        self.smmu.invalidate_tlb(poll_limit)?;
        Ok(pte)
    }
}

impl DriverMeta for Adreno810Hw {
    const NAME: &'static str = "adreno-810";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AccelHw for Adreno810Hw {
    fn hw_info(&self) -> AccelInfo {
        self.info
    }

    fn hw_map_vmo(
        &mut self,
        dev_iova: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let aligned_len = (len_bytes + (SMMU_PAGE_SIZE - 1)) & !(SMMU_PAGE_SIZE - 1);
        self.smmu
            .record_mapping(dev_iova, phys_base, aligned_len, writable, true)?;
        self.smmu.invalidate_tlb(10_000)?;
        Ok(())
    }

    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError> {
        if queue_id >= self.info.max_queues || cmd_len == 0 {
            return Err(HalError::InvalidAlignment);
        }
        // Sync RPTR from DMA shadow if available so ring space stays accurate.
        if self.rptr_shadow_va != 0 {
            let hw_rptr = unsafe { core::ptr::read_volatile(self.rptr_shadow_va as *const u32) };
            self.ring.set_rptr(hw_rptr);
        }
        let ib_dwords = cmd_len.div_ceil(4);
        self.ring.emit_indirect_buffer(cmd_iova, ib_dwords)?;
        self.ring.emit_wait_mem_writes()?;
        let fence_addr = if self.fence_phys != 0 {
            self.fence_gpuva
        } else {
            0x0000_8000_0000
        };
        self.ring
            .emit_event_write_cache_flush_ts(fence_addr, signal_fence)?;

        let wptr = self.ring.wptr();
        let wrote_mmio = self.kgsl_write32(REG_CP_RB_WPTR, wptr);
        fence(Ordering::Release);
        self.last_submitted_fence = signal_fence;

        // In offline mode (no live MMIO / DMA fence memory), auto-retire fence.
        if !wrote_mmio && self.fence_va == 0 {
            self.offline_completed_fence = signal_fence;
        }
        Ok(())
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        self.completed_fence() >= fence_val
    }
}

/// Constructs an Adreno 810 `AccelEngine` configured for SM7635 (`volcano`) unified memory.
pub const fn new_adreno_810_engine<D: DmaCoherency>(
    kgsl_mmio_va: u64,
    kgsl_mmio_size: usize,
    smmu_mmio_va: u64,
    smmu_mmio_size: usize,
    unified_ram_bytes: u64,
) -> Adreno810Device<D> {
    AccelEngine::new(Adreno810Hw::new(
        kgsl_mmio_va,
        kgsl_mmio_size,
        smmu_mmio_va,
        smmu_mmio_size,
        unified_ram_bytes,
    ))
}

/// Constructs an Adreno 830 `AccelEngine` configured for Samsung Galaxy S25 Ultra
/// (`SM-S938W` / `SM-S938B`, Snapdragon 8 Elite `SM8750-AC`) unified memory.
pub const fn new_adreno830<D: DmaCoherency>(
    kgsl_mmio_va: u64,
    kgsl_mmio_size: usize,
    smmu_mmio_va: u64,
    smmu_mmio_size: usize,
    unified_ram_bytes: u64,
) -> Adreno830Device<D> {
    AccelEngine::new(Adreno810Hw::from_descriptor(
        &ADRENO_830_DESC,
        kgsl_mmio_va,
        kgsl_mmio_size,
        smmu_mmio_va,
        smmu_mmio_size,
        unified_ram_bytes,
    ))
}

/// Constructs an Adreno 8xx `AccelEngine` from any static `Adreno8xxDescriptor`.
pub const fn new_adreno8xx_engine<D: DmaCoherency>(
    desc: &'static Adreno8xxDescriptor,
    kgsl_mmio_va: u64,
    kgsl_mmio_size: usize,
    smmu_mmio_va: u64,
    smmu_mmio_size: usize,
    unified_ram_bytes: u64,
) -> Adreno810Device<D> {
    AccelEngine::new(Adreno810Hw::from_descriptor(
        desc,
        kgsl_mmio_va,
        kgsl_mmio_size,
        smmu_mmio_va,
        smmu_mmio_size,
        unified_ram_bytes,
    ))
}
