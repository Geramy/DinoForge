use kernel_driver_kit::mmio::MmioRegion;

/// Number of TX and RX descriptor slots managed per `EthPciDevice` DMA ring.
pub const DMA_RING_LEN: usize = 16;
/// Per-descriptor packet DMA buffer size (2 KiB, 2 buffers per 4 KiB page).
pub const DMA_BUF_SIZE: usize = 2048;
/// Number of AdminQ / CMDQ / HWRM descriptor slots (16 × 64B = 1024B).
pub const ADMINQ_RING_LEN: usize = 16;
/// Stride of each AdminQ / CMDQ DMA ring slot in bytes (matches 64B `mlx5` CMDQ slot).
pub const ADMINQ_SLOT_BYTES: usize = 64;

// ---------------------------------------------------------------------------
// Real Silicon-Formatted DMA Descriptor Layouts (All 8 Vendor Families)
// ---------------------------------------------------------------------------

/// NVIDIA / Mellanox ConnectX-4..7 64-byte Big-Endian Send WQE (`mlx5_wqe_ctrl_seg` +
/// `mlx5_wqe_eth_seg` + `mlx5_wqe_data_seg`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Mlx5Wqe64B {
    // Control Segment (16B, big-endian)
    pub opmod_idx_opcode: u32, // [31:24]=opmod, [23:8]=wqe_idx, [7:0]=opcode (0x0A=SEND)
    pub qpn_ds: u32,           // [31:8]=sqn, [5:0]=ds (3 = 48B)
    pub signature_fm: u32,
    pub imm_or_tis: u32,
    // Ethernet Segment (16B, big-endian)
    pub eth_rsvd0: u32,
    pub cs_flags_mss: u32, // L3/L4 checksum offload flags
    pub eth_rsvd1: u32,
    pub inline_hdr_sz_and_start: u32,
    // Data Segment (16B, big-endian)
    pub byte_count: u32, // BE payload byte length
    pub lkey: u32,       // BE DMA mkey
    pub addr_hi: u32,    // BE physical address [63:32]
    pub addr_lo: u32,    // BE physical address [31:0]
    // Padding to 64B WQEBB alignment (16B)
    pub pad: [u32; 4],
}

/// Mellanox ConnectX 32-byte Big-Endian RX WQE / CQE completion slot.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Mlx5RxSlot32B {
    pub byte_count: u32,   // BE buffer capacity (posted) or received bytes (completed)
    pub lkey: u32,         // BE DMA mkey
    pub addr_hi: u32,      // BE buffer phys [63:32]
    pub addr_lo: u32,      // BE buffer phys [31:0]
    pub cqe_byte_cnt: u32, // BE hardware-written received byte count
    pub cqe_wqe_counter: u16,
    pub cqe_sig: u8,
    pub cqe_op_own: u8, // [7:4]=opcode (0xF=invalid/posted, 0x0/0x2=RX valid), [0]=owner
    pub rsvd: [u32; 2],
}

/// Mellanox ConnectX 64-byte Big-Endian CMDQ slot (`mlx5_cmd_layout`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Mlx5CmdSlot64B {
    pub cmd_type: u8, // 0x07 = PCIe transport
    pub rsvd0: [u8; 3],
    pub inlen: u32,           // BE input length (inline + mailbox)
    pub in_ptr_hi: u32,       // BE mailbox phys [63:32]
    pub in_ptr_lo: u32,       // BE mailbox phys [31:0]
    pub in_inline: [u8; 16],  // 16B inline command header (opcode BE, opmod, seq, ...)
    pub out_inline: [u8; 16], // 16B inline command output
    pub out_ptr_hi: u32,      // BE output mailbox phys [63:32]
    pub out_ptr_lo: u32,      // BE output mailbox phys [31:0]
    pub outlen: u32,          // BE output length
    pub token: u8,
    pub sig: u8,
    pub rsvd1: u8,
    pub status_own: u8, // bit 0 = 1 (HW owns)
}

/// Intel E810 (`ice`) / X710 (`i40e`) / I225 (`igc`) / I350 16-byte Little-Endian TX descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IntelIceTxDesc16B {
    pub buf_addr: u64,
    /// `[3:0]=DTYPE(0=DATA)`, `[13:4]=CMD (EOP=1<<4 | ICRC=1<<5 | RS=1<<6)`, `[47:34]=TX_BUF_SZ`.
    pub cmd_type_offset_bsz: u64,
}

/// Intel E810 / X710 / I225 16-byte Little-Endian RX descriptor (read & writeback union).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IntelIceRxDesc16B {
    pub pkt_addr: u64,
    /// Posted: 0. Writeback: bit 0 = DD, bit 1 = EOP, bits `[51:38]` = packet length.
    pub status_error_len: u64,
}

/// Intel `ice` / `i40e` 32-byte Little-Endian Admin Queue descriptor (`ice_aq_desc`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IntelIceAqDesc32B {
    pub flags: u16, // 0x1400 = AQ_FLAG_BUF | AQ_FLAG_RD
    pub opcode: u16,
    pub datalen: u16,
    pub retval: u16,
    pub cookie_high: u32,
    pub cookie_low: u32,
    pub param0: u32,
    pub param1: u32,
    pub addr_high: u32,
    pub addr_low: u32,
}

/// Realtek RTL8168 / RTL8125 / RTL8126 16-byte Little-Endian TX/RX descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RealtekDesc16B {
    /// TX: `OWN(1<<31) | EOR(1<<30) | FS(1<<29) | LS(1<<28) | len(15:0)`.
    /// RX: Posted `OWN(1<<31) | EOR(1<<30) | 2048`; Completed `OWN=0`, len in `[13:0]`.
    pub opts1: u32,
    pub opts2: u32,
    pub addr: u64,
}

/// Broadcom NetXtreme-E (`bnxt`) 16-byte Little-Endian TX/RX Buffer Descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BnxtBd16B {
    pub len_flags_type: u32,
    pub opaque: u32,
    pub addr: u64,
}

/// Broadcom NetXtreme-E 32-byte Little-Endian HWRM request descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BnxtHwrmReq32B {
    pub req_type: u16,
    pub cmpl_ring: u16,
    pub seq_id: u16,
    pub target_id: u16,
    pub resp_addr: u64,
    pub payload_addr: u64,
    pub payload_len: u32,
    pub flags: u32,
}

/// QLogic FastlinQ (`qede`) 16-byte Little-Endian TX/RX BD.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QedeBd16B {
    pub addr: u64,
    pub nbytes: u16,
    pub bitfields: u16,
    pub reserved: u32,
}

/// Marvell / Aquantia (`atlantic`) 16-byte Little-Endian TX/RX descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AqcDesc16B {
    pub addr: u64,
    pub ctl: u32,
    pub ctl2: u32,
}

/// Chelsio Terminator (`cxgb4`) 16-byte Big-Endian SGE TX/RX descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CxgbDesc16B {
    pub flags_len: u32, // BE
    pub reserved: u32,
    pub addr: u64, // BE
}

/// AMD / Solarflare (`sfc` / EF100) 16-byte Little-Endian TX/RX descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SfcDesc16B {
    pub addr: u64,
    pub len_flags: u64,
}

/// Host-RAM DMA backing bundle allowing `EthPciDevice` to execute full silicon descriptor-ring
/// TX, RX, and AdminQ/CMDQ commits in detached/emulated environments and unit tests.
#[derive(Debug, Clone, Copy)]
pub struct EthDmaBacking {
    pub mmio_regs: Option<MmioRegion>,
    pub hhdm_offset: u64,
    pub tx_ring_phys: u64,
    pub rx_ring_phys: u64,
    pub adminq_phys: u64,
    pub admin_mbox_phys: u64,
    pub tx_bufs_phys: [u64; DMA_RING_LEN],
    pub rx_bufs_phys: [u64; DMA_RING_LEN],
}

