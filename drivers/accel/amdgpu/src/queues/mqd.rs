use core::mem::size_of;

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

