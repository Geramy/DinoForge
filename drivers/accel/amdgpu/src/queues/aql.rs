use core::mem::size_of;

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

