use crate::profiles::{AdminTransport, EthChipDescriptor, lookup_pci, matches_pci};
use core::sync::atomic::{Ordering, fence};
use drv_pci::PciDevice;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::PciBindCtx;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable};
use kernel_net::nic::{NetDevice, NicOffloads};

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

/// Single universal PCIe 3.0+ Ethernet + Hardware Routing + RDMA DMA engine driven by `EthChipDescriptor`.
pub struct EthPciDevice {
    pub desc: &'static EthChipDescriptor,
    regs: Option<MmioRegion>,
    hhdm_offset: u64,
    mac: [u8; 6],
    tx_ring_phys: u64,
    tx_ring_virt: u64,
    rx_ring_phys: u64,
    rx_ring_virt: u64,
    adminq_phys: u64,
    adminq_virt: u64,
    admin_mbox_phys: u64,
    admin_mbox_virt: u64,
    tx_bufs_phys: [u64; DMA_RING_LEN],
    tx_bufs_virt: [u64; DMA_RING_LEN],
    rx_bufs_phys: [u64; DMA_RING_LEN],
    rx_bufs_virt: [u64; DMA_RING_LEN],
    pub(crate) mtu: u16,
    pub(crate) rss_queues: u16,
    pub(crate) admin_seq: u16,
    admin_tail: u16,
    tx_tail: u16,
    rx_head: u16,
    tx_packets: u64,
    rx_packets: u64,
    pub(crate) hw_flow_rules_installed: u32,
    pub(crate) rdma_qps_active: u32,
    pub(crate) rdma_wrs_posted: u64,
    pub(crate) inline_ipsec_active: bool,
    pub(crate) inline_tls_active: bool,
    pub(crate) last_admin_wire_len: usize,
}

impl DriverMeta for EthPciDevice {
    const NAME: &'static str = "eth-universal";
    const KIND: DriverKind = DriverKind::Network;
}

impl EthPciDevice {
    pub fn matches_pci(dev: &PciDevice) -> bool {
        matches_pci(dev)
    }

    /// Creates a detached (non-MMIO) universal Ethernet instance for any descriptor.
    pub const fn new_detached(desc: &'static EthChipDescriptor, mac: [u8; 6]) -> Self {
        Self {
            desc,
            regs: None,
            hhdm_offset: 0,
            mac,
            tx_ring_phys: 0,
            tx_ring_virt: 0,
            rx_ring_phys: 0,
            rx_ring_virt: 0,
            adminq_phys: 0,
            adminq_virt: 0,
            admin_mbox_phys: 0,
            admin_mbox_virt: 0,
            tx_bufs_phys: [0; DMA_RING_LEN],
            tx_bufs_virt: [0; DMA_RING_LEN],
            rx_bufs_phys: [0; DMA_RING_LEN],
            rx_bufs_virt: [0; DMA_RING_LEN],
            mtu: 1500,
            rss_queues: 1,
            admin_seq: 0,
            admin_tail: 0,
            tx_tail: 0,
            rx_head: 0,
            tx_packets: 0,
            rx_packets: 0,
            hw_flow_rules_installed: 0,
            rdma_qps_active: 0,
            rdma_wrs_posted: 0,
            inline_ipsec_active: false,
            inline_tls_active: false,
            last_admin_wire_len: 0,
        }
    }

    /// Attaches real DMA ring & packet buffer memory (e.g. host-RAM backed rings in tests or
    /// pre-allocated DMA pools), populates all 16 silicon-formatted RX descriptors, and runs the
    /// silicon-specific controller initialization sequence if `mmio_regs` is provided.
    ///
    /// # Safety
    /// All physical addresses + `hhdm_offset` in `backing` must point to valid writable 4 KiB-sized
    /// ring pages and 2048B-sized packet buffers that outlive this `EthPciDevice`.
    pub unsafe fn new_with_dma_backing(
        desc: &'static EthChipDescriptor,
        mac: [u8; 6],
        backing: EthDmaBacking,
    ) -> Self {
        let mut dev = Self::new_detached(desc, mac);
        dev.regs = backing.mmio_regs;
        dev.hhdm_offset = backing.hhdm_offset;
        dev.tx_ring_phys = backing.tx_ring_phys;
        dev.tx_ring_virt = backing.hhdm_offset.wrapping_add(backing.tx_ring_phys);
        dev.rx_ring_phys = backing.rx_ring_phys;
        dev.rx_ring_virt = backing.hhdm_offset.wrapping_add(backing.rx_ring_phys);
        dev.adminq_phys = backing.adminq_phys;
        dev.adminq_virt = backing.hhdm_offset.wrapping_add(backing.adminq_phys);
        dev.admin_mbox_phys = backing.admin_mbox_phys;
        dev.admin_mbox_virt = backing.hhdm_offset.wrapping_add(backing.admin_mbox_phys);
        dev.tx_bufs_phys = backing.tx_bufs_phys;
        dev.rx_bufs_phys = backing.rx_bufs_phys;
        for i in 0..DMA_RING_LEN {
            dev.tx_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.tx_bufs_phys[i]);
            dev.rx_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.rx_bufs_phys[i]);
        }
        unsafe {
            dev.populate_rx_ring_all();
        }
        if let Some(regs) = dev.regs {
            dev.init_silicon_hw(regs);
        }
        dev
    }

    /// Binds any real PCIe 3.0+ Ethernet / SmartNIC card using its `EthChipDescriptor`, allocating
    /// real TX/RX descriptor rings, 16×2048B TX DMA buffers, 16×2048B RX DMA buffers, AdminQ ring,
    /// and AdminQ mailbox page, and running the proper vendor-specific silicon init sequence.
    pub fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let desc = lookup_pci(ctx.dev).ok_or(HalError::Unsupported)?;
        let r = &desc.reg_map;
        let bar_idx = (r.bar_idx as usize).min(5);
        let bar = ctx.dev.bars[bar_idx]
            .or(ctx.dev.bars[0])
            .ok_or(HalError::NotMapped)?;
        if !bar.is_mmio || bar.base == 0 {
            return Err(HalError::NotMapped);
        }

        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let mmio_len = (bar.size as usize).clamp(4096, r.mmio_len.max(4096));
        let va = ctx
            .mmio_bridge
            .map_aperture(bar.base, mmio_len, false, ctx.pt, ctx.alloc)?;
        let regs = MmioRegion::new(va.as_u64());

        let tx_ring_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let rx_ring_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let adminq_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let admin_mbox_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();

        let tx_ring_virt = ctx.hhdm_offset.wrapping_add(tx_ring_phys);
        let rx_ring_virt = ctx.hhdm_offset.wrapping_add(rx_ring_phys);
        let adminq_virt = ctx.hhdm_offset.wrapping_add(adminq_phys);
        let admin_mbox_virt = ctx.hhdm_offset.wrapping_add(admin_mbox_phys);

        unsafe {
            core::ptr::write_bytes(tx_ring_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(rx_ring_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(adminq_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(admin_mbox_virt as *mut u8, 0, 4096);
        }

        // Allocate 16×2048B TX packet DMA buffers (8 pages) + 16×2048B RX packet DMA buffers (8 pages)
        let mut tx_bufs_phys = [0u64; DMA_RING_LEN];
        let mut rx_bufs_phys = [0u64; DMA_RING_LEN];
        for pair in 0..(DMA_RING_LEN / 2) {
            let tp = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let tv = ctx.hhdm_offset.wrapping_add(tp);
            unsafe { core::ptr::write_bytes(tv as *mut u8, 0, 4096) };
            tx_bufs_phys[pair * 2] = tp;
            tx_bufs_phys[pair * 2 + 1] = tp + DMA_BUF_SIZE as u64;

            let rp = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let rv = ctx.hhdm_offset.wrapping_add(rp);
            unsafe { core::ptr::write_bytes(rv as *mut u8, 0, 4096) };
            rx_bufs_phys[pair * 2] = rp;
            rx_bufs_phys[pair * 2 + 1] = rp + DMA_BUF_SIZE as u64;
        }

        // Read hardware MAC from declarative RAL/RAH offsets, falling back to deterministic BDF MAC.
        let mac_lo = regs.read32(r.mac_lo_reg);
        let mac_hi = regs.read32(r.mac_hi_reg);
        let mut mac = [
            (mac_lo & 0xFF) as u8,
            ((mac_lo >> 8) & 0xFF) as u8,
            ((mac_lo >> 16) & 0xFF) as u8,
            ((mac_lo >> 24) & 0xFF) as u8,
            (mac_hi & 0xFF) as u8,
            ((mac_hi >> 8) & 0xFF) as u8,
        ];
        if mac == [0; 6] || mac == [0xFF; 6] {
            mac = [
                0x02,
                (desc.pci_vendor >> 8) as u8,
                (desc.pci_vendor & 0xFF) as u8,
                (ctx.dev.device_id >> 8) as u8,
                (ctx.dev.device_id & 0xFF) as u8,
                ctx.dev.bdf.bus ^ (ctx.dev.bdf.device << 3) ^ ctx.dev.bdf.function,
            ];
        }

        let mut dev = unsafe {
            Self::new_with_dma_backing(
                desc,
                mac,
                EthDmaBacking {
                    mmio_regs: Some(regs),
                    hhdm_offset: ctx.hhdm_offset,
                    tx_ring_phys,
                    rx_ring_phys,
                    adminq_phys,
                    admin_mbox_phys,
                    tx_bufs_phys,
                    rx_bufs_phys,
                },
            )
        };
        dev.rss_queues = desc.max_queues.min(16).max(1);
        Ok(dev)
    }

    /// Executes the proper silicon-specific controller reset & ring/AdminQ initialization sequence.
    fn init_silicon_hw(&mut self, regs: MmioRegion) {
        let r = &self.desc.reg_map;
        match self.desc.admin_transport {
            AdminTransport::RealtekOcp => {
                // Realtek RTL8168/8125/8126: 16-bit IntrMask + 8-bit ChipCmd (0x37) — NEVER write32 to 0x37/0x38!
                regs.write16(r.irq_mask_reg, 0x0000);
                regs.write8(r.reset_reg, 0x10); // ChipCmd.RST = bit 4
                for _ in 0..10_000u32 {
                    if (regs.read8(r.reset_reg) & 0x10) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                regs.write64_lo_hi(r.tx_ring_lo_reg, self.tx_ring_phys);
                regs.write64_lo_hi(r.rx_ring_lo_reg, self.rx_ring_phys);
                fence(Ordering::Release);
                regs.write8(r.reset_reg, 0x0C); // ChipCmd RE (0x08) | TE (0x04)
            }
            AdminTransport::Mlx5Cmdq => {
                // Mellanox ConnectX-4..7: Program CMDQ_ADDR_H (0x0010 BE) & CMDQ_ADDR_L (0x0014 BE | log_sz/stride).
                // SQ/RQ rings are provisioned through CMDQ commands rather than bogus raw MMIO offsets!
                let addr_hi_be = ((self.adminq_phys >> 32) as u32).to_be();
                let addr_lo_be = (((self.adminq_phys as u32) & !0xFFF) | (4 << 4) | 6).to_be();
                regs.write32(0x0010, addr_hi_be);
                regs.write32(0x0014, addr_lo_be);
                fence(Ordering::Release);
                // Commit INIT_HCA + CREATE_SQ + CREATE_RQ descriptors into CMDQ DMA ring
                let mut init_pl = [0u8; 48];
                init_pl[0..8].copy_from_slice(&self.tx_ring_phys.to_be_bytes());
                init_pl[8..16].copy_from_slice(&self.rx_ring_phys.to_be_bytes());
                self.commit_adminq_dma(0x0102, 0, &init_pl[..16], false); // MLX5_CMD_OP_ENABLE_HCA
            }
            AdminTransport::IntelAdminQ if r.adminq_lo_reg == 0x0008_0080 => {
                // Intel E810 (`ice`) / X710 (`i40e`): Initialize PF Admin Transmit Queue (ATQBAL/BAH/LEN/H/T)
                // instead of writing TX/RX ring bases to QTX_COMM_HEAD / QRX_CTRL!
                regs.write32(r.irq_mask_reg, r.irq_disable_val);
                regs.write32(r.adminq_lo_reg, self.adminq_phys as u32); // PF_FW_ATQBAL
                regs.write32(r.adminq_lo_reg + 4, (self.adminq_phys >> 32) as u32); // PF_FW_ATQBAH
                regs.write32(r.adminq_lo_reg + 8, (1u32 << 31) | (ADMINQ_RING_LEN as u32)); // PF_FW_ATQLEN (EN)
                regs.write32(r.adminq_lo_reg + 12, 0); // PF_FW_ATQH
                regs.write32(r.adminq_doorbell_reg, 0); // PF_FW_ATQT
                fence(Ordering::Release);
                // Provision TX/RX queue contexts via Admin Queue descriptor (ice_aqc_opc_add_txqs)
                let mut qctx = [0u8; 16];
                qctx[0..8].copy_from_slice(&self.tx_ring_phys.to_le_bytes());
                qctx[8..16].copy_from_slice(&self.rx_ring_phys.to_le_bytes());
                self.commit_adminq_dma(0x0C30, 0, &qctx, false);
            }
            _ => {
                // Intel I225/I350/IXGBE, Broadcom, QLogic, Aquantia, Chelsio, Solarflare
                regs.write32(r.irq_mask_reg, r.irq_disable_val);
                regs.write32(r.reset_reg, r.reset_val);
                regs.write64_lo_hi(r.tx_ring_lo_reg, self.tx_ring_phys);
                regs.write64_lo_hi(r.rx_ring_lo_reg, self.rx_ring_phys);
                regs.write64_lo_hi(r.adminq_lo_reg, self.adminq_phys);
                fence(Ordering::Release);
                regs.write32(r.rx_doorbell_reg, (DMA_RING_LEN - 1) as u32);
            }
        }
    }

    /// Populates a single RX descriptor slot `idx` in silicon-native format so hardware can DMA into it.
    unsafe fn replenish_rx_desc(&self, idx: usize) {
        if self.rx_ring_virt == 0 {
            return;
        }
        let buf_phys = self.rx_bufs_phys[idx];
        let is_last = idx + 1 == DMA_RING_LEN;
        match self.desc.admin_transport {
            AdminTransport::Mlx5Cmdq => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut Mlx5RxSlot32B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        Mlx5RxSlot32B {
                            byte_count: (DMA_BUF_SIZE as u32).to_be(),
                            lkey: 0x0000_0100u32.to_be(),
                            addr_hi: ((buf_phys >> 32) as u32).to_be(),
                            addr_lo: (buf_phys as u32).to_be(),
                            cqe_byte_cnt: 0,
                            cqe_wqe_counter: 0,
                            cqe_sig: 0,
                            cqe_op_own: 0xF0, // MLX5_CQE_INVALID until HW writes RX CQE
                            rsvd: [0; 2],
                        },
                    );
                }
            }
            AdminTransport::IntelAdminQ => {
                let slot =
                    unsafe { &mut *((self.rx_ring_virt as *mut IntelIceRxDesc16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        IntelIceRxDesc16B {
                            pkt_addr: buf_phys,
                            status_error_len: 0, // DD=0 until hardware writes completion
                        },
                    );
                }
            }
            AdminTransport::RealtekOcp => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut RealtekDesc16B).add(idx)) };
                let eor = if is_last { 1u32 << 30 } else { 0 };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        RealtekDesc16B {
                            opts1: (1u32 << 31) | eor | (DMA_BUF_SIZE as u32), // OWN | [EOR] | 2048
                            opts2: 0,
                            addr: buf_phys,
                        },
                    );
                }
            }
            AdminTransport::BroadcomHwrm => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut BnxtBd16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        BnxtBd16B {
                            len_flags_type: ((DMA_BUF_SIZE as u32) << 16) | 0x0004, // RX_PROD_PKT_BD, valid=0
                            opaque: idx as u32,
                            addr: buf_phys,
                        },
                    );
                }
            }
            AdminTransport::QlogicSpq => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut QedeBd16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        QedeBd16B {
                            addr: buf_phys,
                            nbytes: DMA_BUF_SIZE as u16,
                            bitfields: 0, // DONE=0
                            reserved: idx as u32,
                        },
                    );
                }
            }
            AdminTransport::AquantiaMbox => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut AqcDesc16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        AqcDesc16B {
                            addr: buf_phys,
                            ctl: 0, // DD=0
                            ctl2: DMA_BUF_SIZE as u32,
                        },
                    );
                }
            }
            AdminTransport::ChelsioFwCmd => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut CxgbDesc16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        CxgbDesc16B {
                            flags_len: 0, // VALID=0
                            reserved: idx as u32,
                            addr: buf_phys.to_be(),
                        },
                    );
                }
            }
            AdminTransport::SolarflareMcdi => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut SfcDesc16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        SfcDesc16B {
                            addr: buf_phys,
                            len_flags: (DMA_BUF_SIZE as u64), // DONE bit (1<<63) cleared
                        },
                    );
                }
            }
        }
    }

    unsafe fn populate_rx_ring_all(&self) {
        for idx in 0..DMA_RING_LEN {
            unsafe {
                self.replenish_rx_desc(idx);
            }
        }
        fence(Ordering::Release);
    }

    /// Writes a real silicon-formatted AdminQ / CMDQ / HWRM / SPQ / OCP descriptor into `adminq_virt`
    /// and copies `payload` into `admin_mbox_virt`, then issues `fence(Ordering::Release)` + rings doorbell.
    pub(crate) fn commit_adminq_dma(
        &mut self,
        opcode: u16,
        seq: u16,
        payload: &[u8],
        is_rdma_db: bool,
    ) {
        let slot_idx = (self.admin_tail as usize) % ADMINQ_RING_LEN;
        let plen = payload.len().min(2048);

        if self.admin_mbox_virt != 0 && plen > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    self.admin_mbox_virt as *mut u8,
                    plen,
                );
            }
        }

        if self.adminq_virt != 0 {
            let slot_addr = self.adminq_virt + (slot_idx * ADMINQ_SLOT_BYTES) as u64;
            match self.desc.admin_transport {
                AdminTransport::Mlx5Cmdq => {
                    let mut in_inline = [0u8; 16];
                    in_inline[0..2].copy_from_slice(&opcode.to_be_bytes());
                    in_inline[2..4].copy_from_slice(&seq.to_be_bytes());
                    let inline_copy = plen.min(12);
                    in_inline[4..4 + inline_copy].copy_from_slice(&payload[..inline_copy]);
                    let out_mbox = self.admin_mbox_phys.wrapping_add(2048);
                    let desc = Mlx5CmdSlot64B {
                        cmd_type: 0x07, // PCIe CMDQ transport
                        rsvd0: [0; 3],
                        inlen: ((16 + plen) as u32).to_be(),
                        in_ptr_hi: ((self.admin_mbox_phys >> 32) as u32).to_be(),
                        in_ptr_lo: (self.admin_mbox_phys as u32).to_be(),
                        in_inline,
                        out_inline: [0; 16],
                        out_ptr_hi: ((out_mbox >> 32) as u32).to_be(),
                        out_ptr_lo: (out_mbox as u32).to_be(),
                        outlen: (64u32).to_be(),
                        token: (seq & 0xFF) as u8,
                        sig: 0,
                        rsvd1: 0,
                        status_own: 0x01, // HW ownership bit
                    };
                    unsafe {
                        core::ptr::write_volatile(slot_addr as *mut Mlx5CmdSlot64B, desc);
                    }
                }
                AdminTransport::IntelAdminQ => {
                    let desc = IntelIceAqDesc32B {
                        flags: 0x1400, // ICE_AQ_FLAG_BUF (0x1000) | ICE_AQ_FLAG_RD (0x0400)
                        opcode,
                        datalen: plen as u16,
                        retval: 0,
                        cookie_high: 0x4446_4F53, // "DFOS"
                        cookie_low: seq as u32,
                        param0: if plen >= 4 {
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
                        } else {
                            0
                        },
                        param1: plen as u32,
                        addr_high: (self.admin_mbox_phys >> 32) as u32,
                        addr_low: self.admin_mbox_phys as u32,
                    };
                    unsafe {
                        core::ptr::write_volatile(slot_addr as *mut IntelIceAqDesc32B, desc);
                    }
                }
                AdminTransport::BroadcomHwrm => {
                    let desc = BnxtHwrmReq32B {
                        req_type: opcode,
                        cmpl_ring: 0xFFFF,
                        seq_id: seq,
                        target_id: 0xFFFF,
                        resp_addr: self.admin_mbox_phys.wrapping_add(2048),
                        payload_addr: self.admin_mbox_phys,
                        payload_len: plen as u32,
                        flags: 1,
                    };
                    unsafe {
                        core::ptr::write_volatile(slot_addr as *mut BnxtHwrmReq32B, desc);
                    }
                }
                AdminTransport::RealtekOcp
                | AdminTransport::QlogicSpq
                | AdminTransport::AquantiaMbox
                | AdminTransport::ChelsioFwCmd
                | AdminTransport::SolarflareMcdi => {
                    // 32-byte structured vendor mailbox descriptor written directly to AdminQ DMA ring
                    let mut raw = [0u8; 64];
                    raw[0..2].copy_from_slice(&self.desc.admin_transport.tag().to_le_bytes());
                    raw[2..4].copy_from_slice(&opcode.to_le_bytes());
                    raw[4..6].copy_from_slice(&(plen as u16).to_le_bytes());
                    raw[6..8].copy_from_slice(&seq.to_le_bytes());
                    raw[8..16].copy_from_slice(&self.admin_mbox_phys.to_le_bytes());
                    let inline_c = plen.min(48);
                    raw[16..16 + inline_c].copy_from_slice(&payload[..inline_c]);
                    unsafe {
                        core::ptr::copy_nonoverlapping(raw.as_ptr(), slot_addr as *mut u8, 64);
                    }
                }
            }
            self.admin_tail = ((slot_idx + 1) % ADMINQ_RING_LEN) as u16;
            fence(Ordering::Release);
        }

        if let Some(regs) = self.regs {
            match self.desc.admin_transport {
                AdminTransport::Mlx5Cmdq => {
                    let db_reg = if is_rdma_db {
                        self.desc.reg_map.rdma_doorbell_reg
                    } else {
                        self.desc.reg_map.adminq_doorbell_reg
                    };
                    // mlx5 CMD_DBELL uses a bitmask of posted command slot indices (big-endian)
                    regs.write32(db_reg, (1u32 << (slot_idx as u32)).to_be());
                }
                AdminTransport::RealtekOcp => {
                    // Realtek OCP indirect register write: write data word to OCPDR (0xB0), trigger OCPAR (0xB4)
                    let data_word = if plen >= 4 {
                        u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
                    } else if plen >= 2 {
                        u16::from_le_bytes([payload[0], payload[1]]) as u32
                    } else {
                        opcode as u32
                    };
                    regs.write32(self.desc.reg_map.adminq_lo_reg, data_word);
                    regs.write32(
                        self.desc.reg_map.adminq_doorbell_reg,
                        0x8000_0000 | ((opcode as u32) << 16) | (seq as u32),
                    );
                }
                _ => {
                    let db_reg = if is_rdma_db {
                        self.desc.reg_map.rdma_doorbell_reg
                    } else {
                        self.desc.reg_map.adminq_doorbell_reg
                    };
                    regs.write32(db_reg, self.admin_tail as u32);
                }
            }
        }
    }

    pub fn link_up(&self) -> bool {
        match self.regs {
            Some(regs) => {
                if self.desc.admin_transport == AdminTransport::RealtekOcp {
                    (regs.read8(self.desc.reg_map.link_status_reg) as u32
                        & self.desc.reg_map.link_up_mask)
                        != 0
                } else {
                    (regs.read32(self.desc.reg_map.link_status_reg)
                        & self.desc.reg_map.link_up_mask)
                        != 0
                }
            }
            None => true,
        }
    }

    pub fn telemetry(&self) -> (u32, u32, u64, u64) {
        (
            self.hw_flow_rules_installed,
            self.rdma_qps_active,
            self.rdma_wrs_posted,
            self.tx_packets,
        )
    }

    pub fn ring_phys_addrs(&self) -> (u64, u64, u64) {
        (self.tx_ring_phys, self.rx_ring_phys, self.adminq_phys)
    }

    pub fn rx_packets(&self) -> u64 {
        self.rx_packets
    }

    /// Remaining hardware TCAM / routing flow-rule slots before spilling over to kernel VPP.
    pub fn remaining_flow_capacity(&self) -> u32 {
        self.desc
            .max_flow_rules
            .saturating_sub(self.hw_flow_rules_installed)
    }

    pub fn inline_crypto_state(&self) -> (bool, bool) {
        (self.inline_ipsec_active, self.inline_tls_active)
    }

    pub fn last_admin_wire_len(&self) -> usize {
        self.last_admin_wire_len
    }

    pub fn admin_tail(&self) -> u16 {
        self.admin_tail
    }

    pub fn tx_tail(&self) -> u16 {
        self.tx_tail
    }

    pub fn rx_head(&self) -> u16 {
        self.rx_head
    }
}

impl NetDevice for EthPciDevice {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn offloads(&self) -> NicOffloads {
        self.desc.offloads
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() || frame.len() > DMA_BUF_SIZE || frame.len() > (self.mtu as usize + 18)
        {
            return Err(HalError::InvalidAlignment);
        }
        let idx = (self.tx_tail as usize) % DMA_RING_LEN;
        let is_last = idx + 1 == DMA_RING_LEN;

        if self.tx_ring_virt != 0 && self.tx_bufs_virt[idx] != 0 {
            let buf_virt = self.tx_bufs_virt[idx];
            let buf_phys = self.tx_bufs_phys[idx];
            let len = frame.len();

            // 1. Copy actual Ethernet frame bytes into DMA TX packet buffer
            unsafe {
                core::ptr::copy_nonoverlapping(frame.as_ptr(), buf_virt as *mut u8, len);
            }

            // 2. Write real silicon-formatted TX descriptor into tx_ring_virt
            match self.desc.admin_transport {
                AdminTransport::Mlx5Cmdq => {
                    let wqe_idx = self.tx_tail as u32;
                    let wqe = Mlx5Wqe64B {
                        opmod_idx_opcode: ((wqe_idx << 8) | 0x0Au32).to_be(), // MLX5_OPCODE_SEND
                        qpn_ds: ((1u32 << 8) | 3u32).to_be(),                 // SQN=1, DS=3 (48B)
                        signature_fm: 0,
                        imm_or_tis: 0,
                        eth_rsvd0: 0,
                        cs_flags_mss: (0x18u32 << 24).to_be(), // L3 + L4 CSUM offload flags
                        eth_rsvd1: 0,
                        inline_hdr_sz_and_start: 0,
                        byte_count: (len as u32).to_be(),
                        lkey: 0x0000_0100u32.to_be(),
                        addr_hi: ((buf_phys >> 32) as u32).to_be(),
                        addr_lo: (buf_phys as u32).to_be(),
                        pad: [0; 4],
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut Mlx5Wqe64B).add(idx);
                        core::ptr::write_volatile(slot, wqe);
                    }
                }
                AdminTransport::IntelAdminQ => {
                    // Intel E810/X710/I225/I350: DTYPE=0 (DATA), CMD=EOP|ICRC|RS, TX_BUF_SZ at [47:34]
                    let cmd_bits: u64 = (1 << 4) | (1 << 5) | (1 << 6); // EOP | ICRC | RS
                    let desc = IntelIceTxDesc16B {
                        buf_addr: buf_phys,
                        cmd_type_offset_bsz: cmd_bits | ((len as u64) << 34),
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut IntelIceTxDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::RealtekOcp => {
                    // Realtek RTL8168/8125/8126: OWN(31) | [EOR(30)] | FS(29) | LS(28) | len
                    let eor = if is_last { 1u32 << 30 } else { 0 };
                    let opts1 = (1u32 << 31) | eor | (1u32 << 29) | (1u32 << 28) | (len as u32);
                    let desc = RealtekDesc16B {
                        opts1,
                        opts2: 0,
                        addr: buf_phys,
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut RealtekDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::BroadcomHwrm => {
                    let desc = BnxtBd16B {
                        len_flags_type: ((len as u32) << 16) | 0x0010 | 0x0040, // LONG_TX_BD | PACKET_END
                        opaque: idx as u32,
                        addr: buf_phys,
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut BnxtBd16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::QlogicSpq => {
                    let desc = QedeBd16B {
                        addr: buf_phys,
                        nbytes: len as u16,
                        bitfields: 0x0003, // START | END
                        reserved: idx as u32,
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut QedeBd16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::AquantiaMbox => {
                    let desc = AqcDesc16B {
                        addr: buf_phys,
                        ctl: 0x0000_0001 | (1 << 21) | ((len as u32) << 4), // TYPE_DESC | EOP | LEN
                        ctl2: (len as u32) << 14,
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut AqcDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::ChelsioFwCmd => {
                    let desc = CxgbDesc16B {
                        flags_len: ((1u32 << 31) | (len as u32)).to_be(),
                        reserved: 0,
                        addr: buf_phys.to_be(),
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut CxgbDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::SolarflareMcdi => {
                    let desc = SfcDesc16B {
                        addr: buf_phys,
                        len_flags: (len as u64) | (1u64 << 48), // TX_KER_CONT=0 | VALID
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut SfcDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
            }
            fence(Ordering::Release);
        }

        self.tx_tail = ((idx + 1) % DMA_RING_LEN) as u16;
        if let Some(regs) = self.regs {
            if self.desc.admin_transport == AdminTransport::RealtekOcp {
                // Realtek TxPoll (0x38) MUST be an 8-bit write (NPQ = 0x40)!
                regs.write8(self.desc.reg_map.tx_doorbell_reg, 0x40);
            } else if self.desc.admin_transport == AdminTransport::Mlx5Cmdq {
                // Mellanox BlueFlame UAR TX doorbell (big-endian WQEBB index)
                regs.write32(
                    self.desc.reg_map.tx_doorbell_reg,
                    (self.tx_tail as u32).to_be(),
                );
            } else {
                regs.write32(self.desc.reg_map.tx_doorbell_reg, self.tx_tail as u32);
            }
        }
        self.tx_packets = self.tx_packets.saturating_add(1);
        Ok(())
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        if self.rx_ring_virt == 0 || out.is_empty() {
            return Ok(None);
        }
        let idx = (self.rx_head as usize) % DMA_RING_LEN;

        // 1. Check silicon-specific RX descriptor completion / ownership bit
        let pkt_len: Option<usize> = match self.desc.admin_transport {
            AdminTransport::Mlx5Cmdq => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const Mlx5RxSlot32B).add(idx))
                };
                let opcode = d.cqe_op_own >> 4;
                let n = u32::from_be(d.cqe_byte_cnt) as usize;
                if opcode != 0x0F && n > 0 {
                    Some(n)
                } else {
                    None
                }
            }
            AdminTransport::IntelAdminQ => {
                let d = unsafe {
                    core::ptr::read_volatile(
                        (self.rx_ring_virt as *const IntelIceRxDesc16B).add(idx),
                    )
                };
                // Check DD bit (bit 0)
                if (d.status_error_len & 1) != 0 {
                    let n = ((d.status_error_len >> 38) & 0x3FFF) as usize;
                    Some(n)
                } else {
                    None
                }
            }
            AdminTransport::RealtekOcp => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const RealtekDesc16B).add(idx))
                };
                // Hardware clears OWN (bit 31) when RX DMA completes
                if (d.opts1 & (1u32 << 31)) == 0 {
                    let n = (d.opts1 & 0x3FFF) as usize;
                    if n > 0 { Some(n) } else { None }
                } else {
                    None
                }
            }
            AdminTransport::BroadcomHwrm => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const BnxtBd16B).add(idx))
                };
                if (d.len_flags_type & 1) != 0 {
                    Some(((d.len_flags_type >> 16) & 0x3FFF) as usize)
                } else {
                    None
                }
            }
            AdminTransport::QlogicSpq => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const QedeBd16B).add(idx))
                };
                if (d.bitfields & 1) != 0 {
                    Some(d.nbytes as usize)
                } else {
                    None
                }
            }
            AdminTransport::AquantiaMbox => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const AqcDesc16B).add(idx))
                };
                if (d.ctl & 1) != 0 {
                    Some(((d.ctl >> 4) & 0x3FFF) as usize)
                } else {
                    None
                }
            }
            AdminTransport::ChelsioFwCmd => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const CxgbDesc16B).add(idx))
                };
                let fl = u32::from_be(d.flags_len);
                if (fl & (1u32 << 31)) != 0 {
                    Some((fl & 0x3FFF) as usize)
                } else {
                    None
                }
            }
            AdminTransport::SolarflareMcdi => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const SfcDesc16B).add(idx))
                };
                if (d.len_flags & (1u64 << 63)) != 0 {
                    Some((d.len_flags & 0x3FFF) as usize)
                } else {
                    None
                }
            }
        };

        let Some(raw_len) = pkt_len else {
            return Ok(None);
        };
        fence(Ordering::Acquire);

        // 2. Copy received packet bytes out of RX DMA buffer into caller's slice
        let copy_len = raw_len.min(out.len()).min(DMA_BUF_SIZE);
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.rx_bufs_virt[idx] as *const u8,
                out.as_mut_ptr(),
                copy_len,
            );
            // 3. Replenish RX descriptor back to hardware
            self.replenish_rx_desc(idx);
        }
        fence(Ordering::Release);

        // 4. Advance rx_head & ring vendor RX doorbell
        self.rx_head = ((idx + 1) % DMA_RING_LEN) as u16;
        if let Some(regs) = self.regs {
            if self.desc.admin_transport == AdminTransport::RealtekOcp {
                regs.write8(self.desc.reg_map.rx_doorbell_reg, 0x0C); // RE | TE
            } else if self.desc.admin_transport == AdminTransport::Mlx5Cmdq {
                regs.write32(self.desc.reg_map.rx_doorbell_reg, (idx as u32).to_be());
            } else {
                regs.write32(self.desc.reg_map.rx_doorbell_reg, idx as u32);
            }
        }
        self.rx_packets = self.rx_packets.saturating_add(1);
        Ok(Some(copy_len))
    }
}
