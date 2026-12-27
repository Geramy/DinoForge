//! AMD RDNA 3.5 / RDNA 4 & CDNA Queue, Packet, MQD & Interrupt Codec (`#![no_std]`).
//!
//! Provides bit-exact hardware packet structures and encoders/decoders for:
//! - **HSA AQL 64-byte Kernel Dispatch Packets** (`HsaAqlDispatchPacket`)
//! - **MES (Micro Engine Scheduler) v11/v12 256-byte (64-dword) `ADD_QUEUE` packets** (`MesAddQueuePacket`)
//! - **Real Compute MQDs (`V11ComputeMqd` for GFX11/GFX12 & `Gfx9ComputeMqd` for CDNA 1–4)**
//! - **SDMA v6/v7 DMA engine packets** (`COPY_LINEAR`, `FENCE`, `CONST_FILL`)
//! - **IH (Interrupt Handler) v6/v7 32-byte IV entries** (`IhIvEntry::decode`)

use core::mem::size_of;
use kernel_hal::HalError;

// ---------------------------------------------------------------------------
// 1. Exact 64-byte HSA AQL Kernel Dispatch Packet
// ---------------------------------------------------------------------------

pub const HSA_PACKET_TYPE_VENDOR_SPECIFIC: u16 = 0;
pub const HSA_PACKET_TYPE_INVALID: u16 = 1;
pub const HSA_PACKET_TYPE_KERNEL_DISPATCH: u16 = 2;
pub const HSA_PACKET_TYPE_BARRIER_AND: u16 = 3;
pub const HSA_PACKET_TYPE_AGENT_DISPATCH: u16 = 4;
pub const HSA_PACKET_TYPE_BARRIER_OR: u16 = 5;

pub const HSA_FENCE_SCOPE_NONE: u16 = 0;
pub const HSA_FENCE_SCOPE_AGENT: u16 = 1;
pub const HSA_FENCE_SCOPE_SYSTEM: u16 = 2;

/// Encodes an HSA AQL 16-bit packet header word.
#[inline]
pub const fn encode_aql_header(
    packet_type: u16,
    barrier: bool,
    acquire_fence_scope: u16,
    release_fence_scope: u16,
) -> u16 {
    (packet_type & 0x00FF)
        | ((barrier as u16) << 8)
        | ((acquire_fence_scope & 0x0003) << 9)
        | ((release_fence_scope & 0x0003) << 11)
}

/// Exact 64-byte HSA Architecture v1.2 AQL Kernel Dispatch Packet.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HsaAqlDispatchPacket {
    pub header: u16,
    pub setup: u16,
    pub workgroup_size_x: u16,
    pub workgroup_size_y: u16,
    pub workgroup_size_z: u16,
    pub reserved0: u16,
    pub grid_size_x: u32,
    pub grid_size_y: u32,
    pub grid_size_z: u32,
    pub private_segment_size: u32,
    pub group_segment_size: u32,
    pub kernel_object: u64,
    pub kernarg_address: u64,
    pub reserved2: u64,
    pub completion_signal: u64,
}

const _: () = assert!(size_of::<HsaAqlDispatchPacket>() == 64);

impl HsaAqlDispatchPacket {
    /// Constructs a ready-to-submit 64-byte HSA AQL kernel dispatch packet.
    #[allow(clippy::too_many_arguments)]
    pub const fn new_dispatch(
        dimensions: u16,
        workgroup: [u16; 3],
        grid: [u32; 3],
        private_segment_size: u32,
        group_segment_size: u32,
        kernel_object: u64,
        kernarg_address: u64,
        completion_signal: u64,
        barrier: bool,
    ) -> Self {
        Self {
            header: encode_aql_header(
                HSA_PACKET_TYPE_KERNEL_DISPATCH,
                barrier,
                HSA_FENCE_SCOPE_SYSTEM,
                HSA_FENCE_SCOPE_SYSTEM,
            ),
            setup: dimensions & 0x0003,
            workgroup_size_x: workgroup[0],
            workgroup_size_y: workgroup[1],
            workgroup_size_z: workgroup[2],
            reserved0: 0,
            grid_size_x: grid[0],
            grid_size_y: grid[1],
            grid_size_z: grid[2],
            private_segment_size,
            group_segment_size,
            kernel_object,
            kernarg_address,
            reserved2: 0,
            completion_signal,
        }
    }

    #[inline]
    pub const fn packet_type(&self) -> u16 {
        self.header & 0x00FF
    }

    #[inline]
    pub const fn dimensions(&self) -> u16 {
        self.setup & 0x0003
    }
}

// ---------------------------------------------------------------------------
// 2. Real MES (Micro Engine Scheduler) v11/v12 256-byte (64-dword) ADD_QUEUE Packet
// ---------------------------------------------------------------------------

pub const MES_API_FRAME_DWORDS: usize = 64;
pub const MES_API_FRAME_BYTES: usize = 256;

pub const MES_API_TYPE_SCH: u32 = 1;
pub const MES_SCH_API_SET_HW_RSRC: u32 = 0;
pub const MES_SCH_API_ADD_QUEUE: u32 = 2;
pub const MES_SCH_API_REMOVE_QUEUE: u32 = 3;

pub const MES_QUEUE_TYPE_GFX: u32 = 0;
pub const MES_QUEUE_TYPE_COMPUTE: u32 = 1;
pub const MES_QUEUE_TYPE_SDMA: u32 = 2;

pub const MES_ADD_QUEUE_FLAG_IS_KFD_PROCESS: u32 = 1 << 0;
pub const MES_ADD_QUEUE_FLAG_IS_AQL_QUEUE: u32 = 1 << 1;

/// Hardware MES API header word (`union MES_API_HEADER`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MesApiHeader {
    pub raw: u32,
}

impl MesApiHeader {
    #[inline]
    pub const fn new(api_type: u32, opcode: u32, dwsize: u32) -> Self {
        Self {
            raw: (api_type & 0xF) | ((opcode & 0xFF) << 4) | ((dwsize & 0xFF) << 12),
        }
    }

    #[inline]
    pub const fn api_type(&self) -> u32 {
        self.raw & 0xF
    }

    #[inline]
    pub const fn opcode(&self) -> u32 {
        (self.raw >> 4) & 0xFF
    }

    #[inline]
    pub const fn dwsize(&self) -> u32 {
        (self.raw >> 12) & 0xFF
    }
}

/// Hardware 16-byte `struct MES_API_STATUS` completion fence descriptor (`mes_v11_api_def.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MesApiStatus {
    pub api_completion_fence_addr: u64,
    pub api_completion_fence_value: u64,
}

const _: () = assert!(size_of::<MesApiStatus>() == 16);

/// Exact 256-byte (64-dword) AMD `MESAPI__ADD_QUEUE` scheduler submission frame
/// matching `drivers/gpu/drm/amd/include/mes_v11_api_def.h` (`MAX_API_FRAME_SIZE_IN_DWORDS = 64`).
///
/// `api_status` (`MES_API_STATUS`) sits at byte offset 128 (`DW32..DW35`), followed by
/// reserved padding dwords up to 256 bytes (`64` dwords).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MesAddQueuePacket {
    pub header: MesApiHeader,           // DW0   (0..4)
    pub process_id: u32,                // DW1   (4..8)
    pub page_table_base_addr: u64,      // DW2..3 (8..16)
    pub process_va_start: u64,          // DW4..5 (16..24)
    pub process_va_end: u64,            // DW6..7 (24..32)
    pub process_quantum: u64,           // DW8..9 (32..40)
    pub process_context_addr: u64,      // DW10..11 (40..48)
    pub gang_quantum: u64,              // DW12..13 (48..56)
    pub gang_context_addr: u64,         // DW14..15 (56..64)
    pub inprocess_gang_priority: u32,   // DW16  (64..68)
    pub gang_global_priority_level: u32,// DW17  (68..72)
    pub doorbell_offset: u32,           // DW18  (72..76)
    pub queue_type: u32,                // DW19  (76..80)
    pub mqd_addr: u64,                  // DW20..21 (80..88)
    pub wptr_addr: u64,                 // DW22..23 (88..96)
    pub wptr_mc_addr: u64,              // DW24..25 (96..104)
    pub paging_vmid: u32,               // DW26  (104..108)
    pub flags: u32,                     // DW27  (108..112)
    pub tma_addr: u64,                  // DW28..29 (112..120)
    pub sch_id: u32,                    // DW30  (120..124)
    pub trap_en: u32,                   // DW31  (124..128)
    pub api_status: MesApiStatus,       // DW32..35 (128..144)
    pub reserved: [u32; 28],            // DW36..63 (144..256)
}

const _: () = assert!(size_of::<MesAddQueuePacket>() == MES_API_FRAME_BYTES);
const _: () = assert!(core::mem::offset_of!(MesAddQueuePacket, api_status) == 128);

impl Default for MesAddQueuePacket {
    fn default() -> Self {
        Self {
            header: MesApiHeader::default(),
            process_id: 0,
            page_table_base_addr: 0,
            process_va_start: 0,
            process_va_end: 0,
            process_quantum: 0,
            process_context_addr: 0,
            gang_quantum: 0,
            gang_context_addr: 0,
            inprocess_gang_priority: 0,
            gang_global_priority_level: 0,
            doorbell_offset: 0,
            queue_type: 0,
            mqd_addr: 0,
            wptr_addr: 0,
            wptr_mc_addr: 0,
            paging_vmid: 0,
            flags: 0,
            tma_addr: 0,
            sch_id: 0,
            trap_en: 0,
            api_status: MesApiStatus::default(),
            reserved: [0u32; 28],
        }
    }
}

impl MesAddQueuePacket {
    /// Builds a 256-byte (64-dword) `MES_SCH_API_ADD_QUEUE` packet registering a compute AQL user queue.
    #[allow(clippy::too_many_arguments)]
    pub const fn new_compute_aql(
        process_id: u32,
        page_table_base_addr: u64,
        doorbell_offset: u32,
        mqd_addr: u64,
        wptr_addr: u64,
        paging_vmid: u32,
        api_status_addr: u64,
        api_status_data: u64,
    ) -> Self {
        let dwsize = MES_API_FRAME_DWORDS as u32;
        Self {
            header: MesApiHeader::new(MES_API_TYPE_SCH, MES_SCH_API_ADD_QUEUE, dwsize),
            process_id,
            page_table_base_addr,
            process_va_start: 0,
            process_va_end: (1u64 << 48) - 1,
            process_quantum: 100_000, // 100 ms default scheduler quantum
            process_context_addr: 0,
            gang_quantum: 10_000,
            gang_context_addr: 0,
            inprocess_gang_priority: 0,
            gang_global_priority_level: 1, // normal priority
            doorbell_offset,
            queue_type: MES_QUEUE_TYPE_COMPUTE,
            mqd_addr,
            wptr_addr,
            wptr_mc_addr: wptr_addr,
            paging_vmid,
            flags: MES_ADD_QUEUE_FLAG_IS_KFD_PROCESS | MES_ADD_QUEUE_FLAG_IS_AQL_QUEUE,
            tma_addr: 0,
            sch_id: 0,
            trap_en: 0,
            api_status: MesApiStatus {
                api_completion_fence_addr: api_status_addr,
                api_completion_fence_value: api_status_data,
            },
            reserved: [0u32; 28],
        }
    }

    /// Serializes the full 256-byte packet into 64 little-endian dwords for MES ring submission.
    pub const fn to_dwords(&self) -> [u32; MES_API_FRAME_DWORDS] {
        let mut out = [0u32; MES_API_FRAME_DWORDS];
        out[0] = self.header.raw;
        out[1] = self.process_id;
        out[2] = self.page_table_base_addr as u32;
        out[3] = (self.page_table_base_addr >> 32) as u32;
        out[4] = self.process_va_start as u32;
        out[5] = (self.process_va_start >> 32) as u32;
        out[6] = self.process_va_end as u32;
        out[7] = (self.process_va_end >> 32) as u32;
        out[8] = self.process_quantum as u32;
        out[9] = (self.process_quantum >> 32) as u32;
        out[10] = self.process_context_addr as u32;
        out[11] = (self.process_context_addr >> 32) as u32;
        out[12] = self.gang_quantum as u32;
        out[13] = (self.gang_quantum >> 32) as u32;
        out[14] = self.gang_context_addr as u32;
        out[15] = (self.gang_context_addr >> 32) as u32;
        out[16] = self.inprocess_gang_priority;
        out[17] = self.gang_global_priority_level;
        out[18] = self.doorbell_offset;
        out[19] = self.queue_type;
        out[20] = self.mqd_addr as u32;
        out[21] = (self.mqd_addr >> 32) as u32;
        out[22] = self.wptr_addr as u32;
        out[23] = (self.wptr_addr >> 32) as u32;
        out[24] = self.wptr_mc_addr as u32;
        out[25] = (self.wptr_mc_addr >> 32) as u32;
        out[26] = self.paging_vmid;
        out[27] = self.flags;
        out[28] = self.tma_addr as u32;
        out[29] = (self.tma_addr >> 32) as u32;
        out[30] = self.sch_id;
        out[31] = self.trap_en;
        out[32] = self.api_status.api_completion_fence_addr as u32;
        out[33] = (self.api_status.api_completion_fence_addr >> 32) as u32;
        out[34] = self.api_status.api_completion_fence_value as u32;
        out[35] = (self.api_status.api_completion_fence_value >> 32) as u32;
        let mut i = 0;
        while i < 28 {
            out[36 + i] = self.reserved[i];
            i += 1;
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 2b. Real Compute MQDs (V11ComputeMqd for RDNA 3/3.5/4 & Gfx9ComputeMqd for CDNA)
// ---------------------------------------------------------------------------

/// Standard AMD compute MQD header signature (`0xC031_0800`).
pub const MQD_HEADER_MAGIC: u32 = 0xC031_0800;
/// `CP_HQD_PQ_DOORBELL_CONTROL`: doorbell enable bit (bit 28) + offset shift (bits 2..27).
pub const CP_HQD_DOORBELL_EN: u32 = 1 << 28;
/// `CP_HQD_AQL_CONTROL`: enables HSA AQL packet parsing on the compute HQD.
pub const CP_HQD_AQL_CONTROL_EN: u32 = 1 << 0;

/// Hardware 512-byte AMD RDNA 3 / 3.5 / 4 Compute Memory Queue Descriptor (`struct v11_compute_mqd`).
#[repr(C, align(256))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V11ComputeMqd {
    pub header: u32,
    pub compute_dispatch_initiator: u32,
    pub compute_dim_x: u32,
    pub compute_dim_y: u32,
    pub compute_dim_z: u32,
    pub compute_start_x: u32,
    pub compute_start_y: u32,
    pub compute_start_z: u32,
    pub compute_num_thread_x: u32,
    pub compute_num_thread_y: u32,
    pub compute_num_thread_z: u32,
    pub compute_pipelinestat_enable: u32,
    pub compute_static_thread_mgmt_se0: u32,
    pub compute_static_thread_mgmt_se1: u32,
    pub compute_static_thread_mgmt_se2: u32,
    pub compute_static_thread_mgmt_se3: u32,
    pub cp_hqd_vmid: u32,
    pub cp_hqd_persistent_state: u32,
    pub cp_hqd_pipe_priority: u32,
    pub cp_hqd_queue_priority: u32,
    pub cp_hqd_quantum: u32,
    pub cp_hqd_pq_base_lo: u32,
    pub cp_hqd_pq_base_hi: u32,
    pub cp_hqd_pq_rptr: u32,
    pub cp_hqd_pq_rptr_report_addr_lo: u32,
    pub cp_hqd_pq_rptr_report_addr_hi: u32,
    pub cp_hqd_pq_wptr_poll_addr_lo: u32,
    pub cp_hqd_pq_wptr_poll_addr_hi: u32,
    pub cp_hqd_pq_doorbell_control: u32,
    pub cp_hqd_pq_control: u32,
    pub cp_hqd_ib_control: u32,
    pub cp_hqd_eop_base_addr_lo: u32,
    pub cp_hqd_eop_base_addr_hi: u32,
    pub cp_hqd_eop_control: u32,
    pub cp_hqd_active: u32,
    pub cp_hqd_aql_control: u32,
    pub cp_hqd_pq_wptr_lo: u32,
    pub cp_hqd_pq_wptr_hi: u32,
    pub reserved: [u32; 90],
}

const _: () = assert!(size_of::<V11ComputeMqd>() == 512);

impl V11ComputeMqd {
    /// Initializes a hardware-valid `V11ComputeMqd` for an HSA AQL compute ring.
    ///
    /// - `ring_base`: 256B-aligned physical/GPUVA base of the AQL ring (`CP_HQD_PQ_BASE = base >> 8`)
    /// - `ring_size_bytes`: power-of-2 ring size in bytes (minimum 4096)
    /// - `rptr_report_addr`: DMA address where CP writes read pointer progress
    /// - `wptr_poll_addr`: DMA address where CP polls 64-bit write pointer
    /// - `eop_base_addr`: DMA address of the End-of-Pipe (EOP) ring buffer
    /// - `doorbell_offset_dwords`: BAR2 doorbell dword offset
    /// - `vmid`: GPUVM VMID (`0..15`)
    #[allow(clippy::too_many_arguments)]
    pub const fn init_aql_compute(
        ring_base: u64,
        ring_size_bytes: u32,
        rptr_report_addr: u64,
        wptr_poll_addr: u64,
        eop_base_addr: u64,
        doorbell_offset_dwords: u32,
        vmid: u8,
    ) -> Self {
        // Queue size encoded as log2(ring_size_bytes / 4) - 1 in bits [5:0].
        let dwords = if ring_size_bytes >= 8 { ring_size_bytes / 4 } else { 2 };
        let queue_size_field = (dwords.trailing_zeros().saturating_sub(1)) & 0x3F;
        // RPTR_BLOCK_SIZE = 5 (32 dwords) in bits [13:8], UNORD_DISPATCH = 1 (bit 28), NO_UPDATE_RPTR = 0.
        let pq_control = queue_size_field | (5u32 << 8) | (1u32 << 28);
        let pq_base_shifted = ring_base >> 8;
        let eop_base_shifted = eop_base_addr >> 8;
        let doorbell_cntl = CP_HQD_DOORBELL_EN | ((doorbell_offset_dwords & 0x03FF_FFFF) << 2);

        Self {
            header: MQD_HEADER_MAGIC,
            compute_dispatch_initiator: 0,
            compute_dim_x: 0,
            compute_dim_y: 0,
            compute_dim_z: 0,
            compute_start_x: 0,
            compute_start_y: 0,
            compute_start_z: 0,
            compute_num_thread_x: 0,
            compute_num_thread_y: 0,
            compute_num_thread_z: 0,
            compute_pipelinestat_enable: 1,
            compute_static_thread_mgmt_se0: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se1: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se2: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se3: 0xFFFF_FFFF,
            cp_hqd_vmid: (vmid & 0x0F) as u32,
            cp_hqd_persistent_state: (1 << 0) | (1 << 8), // PRELOAD_REQ | DEFAULT_QOS
            cp_hqd_pipe_priority: 2,
            cp_hqd_queue_priority: 7,
            cp_hqd_quantum: (1 << 0) | (1 << 8),
            cp_hqd_pq_base_lo: pq_base_shifted as u32,
            cp_hqd_pq_base_hi: (pq_base_shifted >> 32) as u32,
            cp_hqd_pq_rptr: 0,
            cp_hqd_pq_rptr_report_addr_lo: rptr_report_addr as u32,
            cp_hqd_pq_rptr_report_addr_hi: (rptr_report_addr >> 32) as u32,
            cp_hqd_pq_wptr_poll_addr_lo: wptr_poll_addr as u32,
            cp_hqd_pq_wptr_poll_addr_hi: (wptr_poll_addr >> 32) as u32,
            cp_hqd_pq_doorbell_control: doorbell_cntl,
            cp_hqd_pq_control: pq_control,
            cp_hqd_ib_control: 0x0010_0000,
            cp_hqd_eop_base_addr_lo: eop_base_shifted as u32,
            cp_hqd_eop_base_addr_hi: (eop_base_shifted >> 32) as u32,
            cp_hqd_eop_control: 9, // 4 KiB EOP ring (log2(1024 dwords) - 1 = 9)
            cp_hqd_active: 1,
            cp_hqd_aql_control: CP_HQD_AQL_CONTROL_EN,
            cp_hqd_pq_wptr_lo: 0,
            cp_hqd_pq_wptr_hi: 0,
            reserved: [0u32; 90],
        }
    }
}

/// Hardware 512-byte AMD CDNA 1–4 (`gfx908`/`gfx90a`/`gfx942`/`gfx950`) Compute MQD (`struct v9_mqd`).
#[repr(C, align(256))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gfx9ComputeMqd {
    pub header: u32,
    pub compute_pipelinestat_enable: u32,
    pub compute_static_thread_mgmt_se0: u32,
    pub compute_static_thread_mgmt_se1: u32,
    pub compute_static_thread_mgmt_se2: u32,
    pub compute_static_thread_mgmt_se3: u32,
    pub compute_static_thread_mgmt_se4: u32,
    pub compute_static_thread_mgmt_se5: u32,
    pub compute_static_thread_mgmt_se6: u32,
    pub compute_static_thread_mgmt_se7: u32,
    pub cp_hqd_vmid: u32,
    pub cp_hqd_persistent_state: u32,
    pub cp_hqd_pipe_priority: u32,
    pub cp_hqd_queue_priority: u32,
    pub cp_hqd_quantum: u32,
    pub cp_hqd_pq_base_lo: u32,
    pub cp_hqd_pq_base_hi: u32,
    pub cp_hqd_pq_rptr: u32,
    pub cp_hqd_pq_rptr_report_addr_lo: u32,
    pub cp_hqd_pq_rptr_report_addr_hi: u32,
    pub cp_hqd_pq_wptr_poll_addr_lo: u32,
    pub cp_hqd_pq_wptr_poll_addr_hi: u32,
    pub cp_hqd_pq_doorbell_control: u32,
    pub cp_hqd_pq_control: u32,
    pub cp_hqd_eop_base_addr_lo: u32,
    pub cp_hqd_eop_base_addr_hi: u32,
    pub cp_hqd_eop_control: u32,
    pub cp_hqd_active: u32,
    pub cp_hqd_aql_control: u32,
    pub cp_hqd_pq_wptr_lo: u32,
    pub cp_hqd_pq_wptr_hi: u32,
    pub reserved: [u32; 97],
}

const _: () = assert!(size_of::<Gfx9ComputeMqd>() == 512);

impl Gfx9ComputeMqd {
    /// Initializes a hardware-valid CDNA (`gfx9xx`) compute MQD for an HSA AQL ring.
    #[allow(clippy::too_many_arguments)]
    pub const fn init_aql_compute(
        ring_base: u64,
        ring_size_bytes: u32,
        rptr_report_addr: u64,
        wptr_poll_addr: u64,
        eop_base_addr: u64,
        doorbell_offset_dwords: u32,
        vmid: u8,
    ) -> Self {
        let dwords = if ring_size_bytes >= 8 { ring_size_bytes / 4 } else { 2 };
        let queue_size_field = (dwords.trailing_zeros().saturating_sub(1)) & 0x3F;
        let pq_control = queue_size_field | (5u32 << 8) | (1u32 << 28);
        let pq_base_shifted = ring_base >> 8;
        let eop_base_shifted = eop_base_addr >> 8;
        let doorbell_cntl = CP_HQD_DOORBELL_EN | ((doorbell_offset_dwords & 0x03FF_FFFF) << 2);

        Self {
            header: MQD_HEADER_MAGIC,
            compute_pipelinestat_enable: 1,
            compute_static_thread_mgmt_se0: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se1: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se2: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se3: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se4: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se5: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se6: 0xFFFF_FFFF,
            compute_static_thread_mgmt_se7: 0xFFFF_FFFF,
            cp_hqd_vmid: (vmid & 0x0F) as u32,
            cp_hqd_persistent_state: (1 << 0) | (1 << 8),
            cp_hqd_pipe_priority: 2,
            cp_hqd_queue_priority: 7,
            cp_hqd_quantum: (1 << 0) | (1 << 8),
            cp_hqd_pq_base_lo: pq_base_shifted as u32,
            cp_hqd_pq_base_hi: (pq_base_shifted >> 32) as u32,
            cp_hqd_pq_rptr: 0,
            cp_hqd_pq_rptr_report_addr_lo: rptr_report_addr as u32,
            cp_hqd_pq_rptr_report_addr_hi: (rptr_report_addr >> 32) as u32,
            cp_hqd_pq_wptr_poll_addr_lo: wptr_poll_addr as u32,
            cp_hqd_pq_wptr_poll_addr_hi: (wptr_poll_addr >> 32) as u32,
            cp_hqd_pq_doorbell_control: doorbell_cntl,
            cp_hqd_pq_control: pq_control,
            cp_hqd_eop_base_addr_lo: eop_base_shifted as u32,
            cp_hqd_eop_base_addr_hi: (eop_base_shifted >> 32) as u32,
            cp_hqd_eop_control: 9,
            cp_hqd_active: 1,
            cp_hqd_aql_control: CP_HQD_AQL_CONTROL_EN,
            cp_hqd_pq_wptr_lo: 0,
            cp_hqd_pq_wptr_hi: 0,
            reserved: [0u32; 97],
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Real SDMA v6/v7 Packet Encoders
// ---------------------------------------------------------------------------

pub const SDMA_OP_NOP: u32 = 0;
pub const SDMA_OP_COPY: u32 = 1;
pub const SDMA_SUBOP_COPY_LINEAR: u32 = 0;
pub const SDMA_OP_FENCE: u32 = 5;
pub const SDMA_OP_TRAP: u32 = 6;
pub const SDMA_OP_CONST_FILL: u32 = 11;

/// Maximum single SDMA v6/v7 linear transfer byte count (2^30 bytes; encoded as `count - 1`).
pub const SDMA_MAX_COPY_BYTES: u32 = 1 << 30;

/// Encodes an SDMA v6/v7 7-dword `COPY_LINEAR` packet.
///
/// On SDMA v6/v7, `DW1` encodes `byte_count - 1` in bits `[29:0]`.
pub fn encode_sdma_copy_linear(
    src_addr: u64,
    dst_addr: u64,
    byte_count: u32,
) -> Result<[u32; 7], HalError> {
    if byte_count == 0 || byte_count > SDMA_MAX_COPY_BYTES {
        return Err(HalError::InvalidAlignment);
    }
    let header = (SDMA_OP_COPY & 0xFF) | ((SDMA_SUBOP_COPY_LINEAR & 0xFF) << 8);
    Ok([
        header,
        (byte_count - 1) & 0x3FFF_FFFF,
        0, // parameter (linear, default MTYPE)
        src_addr as u32,
        (src_addr >> 32) as u32,
        dst_addr as u32,
        (dst_addr >> 32) as u32,
    ])
}

/// Encodes an SDMA v6/v7 4-dword `FENCE` packet.
#[inline]
pub const fn encode_sdma_fence(fence_addr: u64, fence_value: u32, mtype_uc: bool) -> [u32; 4] {
    let mtype_bits = if mtype_uc { 3u32 << 20 } else { 0u32 };
    let header = (SDMA_OP_FENCE & 0xFF) | mtype_bits;
    [
        header,
        fence_addr as u32,
        (fence_addr >> 32) as u32,
        fence_value,
    ]
}

/// Encodes an SDMA v6/v7 5-dword `CONST_FILL` packet (32-bit dword fill pattern).
///
/// `byte_count` must be non-zero, 4-byte aligned, and `<= SDMA_MAX_COPY_BYTES`.
pub fn encode_sdma_const_fill(
    dst_addr: u64,
    fill_value: u32,
    byte_count: u32,
) -> Result<[u32; 5], HalError> {
    if byte_count == 0 || (byte_count & 3) != 0 || byte_count > SDMA_MAX_COPY_BYTES {
        return Err(HalError::InvalidAlignment);
    }
    // Bits [31:30] = fillsize (`2` = 32-bit dword fill).
    let header = (SDMA_OP_CONST_FILL & 0xFF) | (2u32 << 30);
    Ok([
        header,
        dst_addr as u32,
        (dst_addr >> 32) as u32,
        fill_value,
        (byte_count - 1) & 0x3FFF_FFFF,
    ])
}

// ---------------------------------------------------------------------------
// 4. Real IH (Interrupt Handler) v6/v7 32-byte IV Entry Decoder
// ---------------------------------------------------------------------------

/// Hardware IH source IDs (`ivsrcid` for GFX11/GFX12).
pub const IV_SRCID_GFX_EOP: u8 = 181;
pub const IV_SRCID_SDMA_TRAP: u8 = 224;

/// Common IH client IDs (`soc15_ih_clientid.h`).
pub const IV_CLIENTID_SDMA0: u8 = 0x10;
pub const IV_CLIENTID_GRBM_CP: u8 = 0x14;

/// Decoded 32-byte (8-dword) AMD IH v6/v7 Interrupt Vector entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IhIvEntry {
    pub client_id: u8,
    pub src_id: u8,
    pub ring_id: u8,
    pub vmid: u8,
    pub vmid_src: bool,
    pub timestamp: u64,
    pub timestamp_src: bool,
    pub pasid: u16,
    pub node_id: u8,
    pub src_data: [u32; 4],
}

impl IhIvEntry {
    /// Decodes an 8-dword (32-byte) raw hardware IH ring entry.
    #[inline]
    pub const fn decode(raw: &[u32; 8]) -> Self {
        let dw0 = raw[0];
        let dw1 = raw[1];
        let dw2 = raw[2];
        let dw3 = raw[3];

        Self {
            client_id: (dw0 & 0xFF) as u8,
            src_id: ((dw0 >> 8) & 0xFF) as u8,
            ring_id: ((dw0 >> 16) & 0xFF) as u8,
            vmid: ((dw0 >> 24) & 0x0F) as u8,
            vmid_src: (dw0 & (1 << 31)) != 0,
            timestamp: (dw1 as u64) | (((dw2 & 0xFFFF) as u64) << 32),
            timestamp_src: (dw2 & (1 << 31)) != 0,
            pasid: (dw3 & 0xFFFF) as u16,
            node_id: ((dw3 >> 16) & 0xFF) as u8,
            src_data: [raw[4], raw[5], raw[6], raw[7]],
        }
    }

    /// Decodes a 32-byte little-endian byte slice directly from an IH ring buffer.
    pub fn decode_bytes(bytes: &[u8; 32]) -> Self {
        let mut dwords = [0u32; 8];
        for (i, slot) in dwords.iter_mut().enumerate() {
            let off = i * 4;
            *slot = u32::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
            ]);
        }
        Self::decode(&dwords)
    }

    /// Encodes this IV entry back into 8 hardware dwords (32 bytes).
    #[inline]
    pub const fn encode(&self) -> [u32; 8] {
        let dw0 = (self.client_id as u32)
            | ((self.src_id as u32) << 8)
            | ((self.ring_id as u32) << 16)
            | (((self.vmid & 0x0F) as u32) << 24)
            | ((self.vmid_src as u32) << 31);
        let dw1 = self.timestamp as u32;
        let dw2 = (((self.timestamp >> 32) & 0xFFFF) as u32) | ((self.timestamp_src as u32) << 31);
        let dw3 = (self.pasid as u32) | ((self.node_id as u32) << 16);
        [
            dw0,
            dw1,
            dw2,
            dw3,
            self.src_data[0],
            self.src_data[1],
            self.src_data[2],
            self.src_data[3],
        ]
    }

    #[inline]
    pub const fn is_gfx_eop(&self) -> bool {
        self.src_id == IV_SRCID_GFX_EOP
    }

    #[inline]
    pub const fn is_sdma_trap(&self) -> bool {
        self.src_id == IV_SRCID_SDMA_TRAP
    }
}
