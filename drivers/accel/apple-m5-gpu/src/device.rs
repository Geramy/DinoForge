//! `AppleM5GpuHw` CRTP `AccelHw` hardware driver & factory constructors.

use crate::isa::{AgxCdmCommandStream, AppleM5DispatchPacket, M5_SIMDGROUP_WIDTH};
use crate::rtkit::{AgxInitData, AgxWorkQueueKind, AscRtkitChannel};
use crate::sku::AppleGpuSkuDescriptor;
use crate::uat::{self, AgxUatContext, UatTtbatEntry};
use core::mem::size_of;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo, AccelKind};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PhysAddr};

pub struct AppleM5GpuHw {
    pub uat: AgxUatContext,
    pub asc: AscRtkitChannel,
    sku: AppleGpuSkuDescriptor,
    ttbat_phys: u64,
    cdm_buf_phys: u64,
    cdm_buf_va: u64,
    last_cdm_packet: Option<AppleM5DispatchPacket>,
    last_cdm_stream: Option<AgxCdmCommandStream>,
    info: AccelInfo,
}

pub type AppleM5GpuDevice<D> = AccelEngine<AppleM5GpuHw, D>;

impl AppleM5GpuHw {
    pub const fn new(
        asc_mailbox_virt: Option<u64>,
        unified_ram_bytes: u64,
        gpu_cores: u32,
    ) -> Self {
        let sku = match AppleGpuSkuDescriptor::from_gpu_cores(gpu_cores) {
            Some(s) => s,
            None => AppleGpuSkuDescriptor::M5_MAX_40CORE,
        };
        Self {
            uat: AgxUatContext::new(0, 0x0000_0001_0000_0000, 0x0000_0001_0000_4000),
            asc: AscRtkitChannel::new(asc_mailbox_virt),
            sku,
            ttbat_phys: 0,
            cdm_buf_phys: 0,
            cdm_buf_va: 0,
            last_cdm_packet: None,
            last_cdm_stream: None,
            info: AccelInfo {
                vendor: "Apple",
                isa_name: "apple-m5-max-gpu",
                kind: AccelKind::Gpu,
                vram_bytes: unified_ram_bytes,
                unified_memory: true,
                compute_units: gpu_cores,
                max_queues: 16,
                rebar_supported: false, // Unified LPDDR5X fabric — zero BAR copy needed
            },
        }
    }

    /// Constructs `AppleM5GpuHw` directly from a declarative `AppleGpuSkuDescriptor`.
    pub const fn from_sku(
        asc_mailbox_virt: Option<u64>,
        unified_ram_bytes: u64,
        sku: AppleGpuSkuDescriptor,
    ) -> Self {
        Self {
            uat: AgxUatContext::new(0, 0x0000_0001_0000_0000, 0x0000_0001_0000_4000),
            asc: AscRtkitChannel::new(asc_mailbox_virt),
            sku,
            ttbat_phys: 0,
            cdm_buf_phys: 0,
            cdm_buf_va: 0,
            last_cdm_packet: None,
            last_cdm_stream: None,
            info: sku.to_accel_info(unified_ram_bytes),
        }
    }

    pub const fn sku(&self) -> AppleGpuSkuDescriptor {
        self.sku
    }

    /// Initializes bare-metal Apple Silicon AGX hardware:
    /// 1. Allocates real 16 KiB `TTB0`/`TTB1` UAT page tables from `alloc`
    /// 2. Writes real `UatTtbatEntry` into a physical TTBAT DMA page
    /// 3. Allocates a CDM command-stream staging page
    /// 4. Executes the full bidirectional ASC RTKit v12 boot (`HELLO`/`EPMAP`/`BUFFER_REQUEST`/
    ///    `STARTEP`/`IOP_PWR_STATE`/`AgxInitData` + TTBAT physical pointer).
    pub fn init_hardware<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
        poll_limit: u32,
    ) -> Result<AgxInitData, HalError> {
        let ttbat_entry = self.uat.bind_physical_tables(alloc, hhdm_offset)?;

        // Write hardware TTBAT table page into physical DMA RAM.
        let ttbat_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let ttbat_va = hhdm_offset.wrapping_add(ttbat_pa.as_u64()) as *mut UatTtbatEntry;
        unsafe {
            core::ptr::write_bytes(ttbat_va as *mut u8, 0, 4096);
            core::ptr::write_volatile(ttbat_va, ttbat_entry);
        }
        self.ttbat_phys = ttbat_pa.as_u64();

        // Allocate DMA staging page for 128-byte AGX CDM command streams.
        let cdm_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let cdm_va = hhdm_offset.wrapping_add(cdm_pa.as_u64());
        unsafe {
            core::ptr::write_bytes(cdm_va as *mut u8, 0, 4096);
        }
        self.cdm_buf_phys = cdm_pa.as_u64();
        self.cdm_buf_va = cdm_va;
        fence(Ordering::Release);

        self.asc
            .boot_rtkit_full(ttbat_pa, alloc, hhdm_offset, poll_limit)
    }

    /// Negotiates Apple ASC RTKit v12 and starts the AGX GPU firmware endpoint (`0x20`).
    pub fn boot_rtkit_handshake(&mut self) -> Result<u16, HalError> {
        self.asc.boot_rtkit_handshake()
    }

    pub const fn ttbat_phys(&self) -> PhysAddr {
        PhysAddr::new(self.ttbat_phys)
    }

    /// Builds a 64-byte `AppleM5DispatchPacket` AND hardware 128-byte `AgxCdmCommandStream`
    /// (writing the CDM stream into DMA RAM when initialized), submits it onto the Compute Data
    /// Master (`AgxWorkQueueKind::ComputeCdm`) AGX firmware ring, rings the ASC doorbell, and
    /// waits for real hardware stamp completion via `poll_stamp()`.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_compute_cdm(
        &mut self,
        queue_id: u16,
        usc_shader_iova: u64,
        uniform_buf_iova: u64,
        grid_dim: [u32; 3],
        threadgroup_dim: [u16; 3],
        threadgroup_mem_bytes: u32,
        register_count: u16,
    ) -> Result<AppleM5DispatchPacket, HalError> {
        if queue_id >= self.info.max_queues
            || grid_dim[0] == 0
            || grid_dim[1] == 0
            || grid_dim[2] == 0
            || threadgroup_dim[0] == 0
            || threadgroup_dim[1] == 0
            || threadgroup_dim[2] == 0
        {
            return Err(HalError::InvalidAlignment);
        }

        if !self.asc.is_booted() {
            self.asc.boot_rtkit_handshake()?;
        }

        let stamp_value = self.asc.alloc_stamp();
        let stamp_iova = if self.asc.stamp_phys().as_u64() != 0 {
            self.asc.stamp_phys().as_u64()
        } else {
            AscRtkitChannel::stamp_gpuva_for_queue(queue_id)
        };
        let packet = AppleM5DispatchPacket {
            usc_shader_iova,
            uniform_buf_iova,
            grid_dim,
            threadgroup_dim,
            simdgroup_size: M5_SIMDGROUP_WIDTH,
            threadgroup_mem_bytes,
            register_count,
            flags: AgxWorkQueueKind::ComputeCdm.as_u16(),
            reserved0: 0,
            stamp_iova,
            stamp_value,
        };
        let cdm_stream = packet.to_cdm_stream();

        let (cmd_addr, cmd_len) = if self.cdm_buf_va != 0 {
            unsafe {
                core::ptr::write_volatile(self.cdm_buf_va as *mut AgxCdmCommandStream, cdm_stream);
            }
            fence(Ordering::Release);
            (self.cdm_buf_phys, size_of::<AgxCdmCommandStream>() as u32)
        } else {
            (usc_shader_iova, size_of::<AppleM5DispatchPacket>() as u32)
        };

        self.asc.enqueue_work_typed(
            queue_id,
            AgxWorkQueueKind::ComputeCdm,
            cmd_addr,
            cmd_len,
            stamp_value,
        )?;

        let mut spins = 0u32;
        while !self.asc.poll_stamp(stamp_value) {
            core::hint::spin_loop();
            spins += 1;
            if spins > 10_000_000 {
                return Err(HalError::Exhausted);
            }
        }

        self.last_cdm_packet = Some(packet);
        self.last_cdm_stream = Some(cdm_stream);
        Ok(packet)
    }

    pub const fn last_cdm_packet(&self) -> Option<&AppleM5DispatchPacket> {
        self.last_cdm_packet.as_ref()
    }

    pub const fn last_cdm_stream(&self) -> Option<&AgxCdmCommandStream> {
        self.last_cdm_stream.as_ref()
    }
}

impl DriverMeta for AppleM5GpuHw {
    const NAME: &'static str = "apple-m5-gpu";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AccelHw for AppleM5GpuHw {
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
        // Align GPUVA up to Apple Silicon's 16 KiB UAT granule
        let aligned_iova =
            (dev_iova + (uat::UAT_PAGE_SIZE as u64 - 1)) & !((uat::UAT_PAGE_SIZE as u64) - 1);
        self.uat
            .map_range(aligned_iova, phys_base, len_bytes, writable, true)?;
        Ok(())
    }

    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError> {
        self.asc
            .enqueue_work(queue_id, cmd_iova, cmd_len, signal_fence)
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        self.asc.poll_stamp(fence_val)
    }
}

pub const fn new_m5_max_engine<D: DmaCoherency>(
    asc_mailbox_virt: Option<u64>,
) -> AppleM5GpuDevice<D> {
    AccelEngine::new(AppleM5GpuHw::from_sku(
        asc_mailbox_virt,
        128 * 1024 * 1024 * 1024, // 128 GiB unified memory
        AppleGpuSkuDescriptor::M5_MAX_40CORE,
    ))
}

pub const fn new_m5_max_32core_engine<D: DmaCoherency>(
    asc_mailbox_virt: Option<u64>,
    unified_ram_bytes: u64,
) -> AppleM5GpuDevice<D> {
    AccelEngine::new(AppleM5GpuHw::from_sku(
        asc_mailbox_virt,
        unified_ram_bytes,
        AppleGpuSkuDescriptor::M5_MAX_32CORE,
    ))
}

pub const fn new_m5_max_40core_engine<D: DmaCoherency>(
    asc_mailbox_virt: Option<u64>,
    unified_ram_bytes: u64,
) -> AppleM5GpuDevice<D> {
    AccelEngine::new(AppleM5GpuHw::from_sku(
        asc_mailbox_virt,
        unified_ram_bytes,
        AppleGpuSkuDescriptor::M5_MAX_40CORE,
    ))
}
