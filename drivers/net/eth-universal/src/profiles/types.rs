use kernel_net::nic::NicOffloads;

/// PCI Vendor IDs for the 8 major PCIe 3.0+ Ethernet & SmartNIC silicon families.
pub const PCI_VENDOR_MELLANOX: u16 = 0x15B3;
pub const PCI_VENDOR_INTEL: u16 = 0x8086;
pub const PCI_VENDOR_REALTEK: u16 = 0x10EC;
pub const PCI_VENDOR_BROADCOM: u16 = 0x14E4;
pub const PCI_VENDOR_QLOGIC: u16 = 0x1077;
pub const PCI_VENDOR_AQUANTIA: u16 = 0x1D6A;
pub const PCI_VENDOR_CHELSIO: u16 = 0x1425;
pub const PCI_VENDOR_SOLARFLARE: u16 = 0x1924;
pub const PCI_VENDOR_AMD_XILINX: u16 = 0x10EE;

/// Number of distinct Ethernet vendor families supported by `ETH_CHIP_REGISTRY`.
pub const SUPPORTED_ETH_VENDOR_COUNT: usize = 8;

/// Hardware Admin/Control-Queue wire protocol for programming offloads, HW routing, and RDMA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminTransport {
    /// Mellanox/NVIDIA ConnectX `mlx5` CMDQ (16B inline + mailbox for ASAP² eSwitch & Verbs/RDMA)
    Mlx5Cmdq,
    /// Intel `i40e`/`ice`/`igc`/`ixgbe` Admin Queue (DDP flow tables, RDMA `irdma`, RSS)
    IntelAdminQ,
    /// Realtek `r8168`/`r8125`/`r8126` OCP / ERI register mailbox
    RealtekOcp,
    /// Broadcom NetXtreme-E `bnxt` HWRM (Hardware Resource Manager: TruFlow & RoCEv2)
    BroadcomHwrm,
    /// QLogic / Marvell FastlinQ `qede` Slowpath Queue (SPQ: RoCEv2, iWARP, L3/Switchdev)
    QlogicSpq,
    /// Marvell / Aquantia `atlantic` Firmware Mailbox
    AquantiaMbox,
    /// Chelsio `cxgb4` Firmware Command Channel (TCAM routing, TOE, iWARP/RoCEv2, IPsec/TLS)
    ChelsioFwCmd,
    /// AMD / Solarflare `sfc` MCDI (Management Controller Driver Interface)
    SolarflareMcdi,
}

impl AdminTransport {
    pub const fn tag(&self) -> u16 {
        match self {
            AdminTransport::Mlx5Cmdq => 0x15B3,
            AdminTransport::IntelAdminQ => 0x8086,
            AdminTransport::RealtekOcp => 0x10EC,
            AdminTransport::BroadcomHwrm => 0x14E4,
            AdminTransport::QlogicSpq => 0x1077,
            AdminTransport::AquantiaMbox => 0x1D6A,
            AdminTransport::ChelsioFwCmd => 0x1425,
            AdminTransport::SolarflareMcdi => 0x1924,
        }
    }
}

/// Declarative MMIO register offsets & bitmasks — the ONLY hardware addresses needed per family.
#[derive(Debug, Clone, Copy)]
pub struct EthRegKnobs {
    pub bar_idx: u8,
    pub mmio_len: usize,
    pub reset_reg: u64,
    pub reset_val: u32,
    pub irq_mask_reg: u64,
    pub irq_disable_val: u32,
    pub mac_lo_reg: u64,
    pub mac_hi_reg: u64,
    pub tx_ring_lo_reg: u64,
    pub tx_doorbell_reg: u64,
    pub rx_ring_lo_reg: u64,
    pub rx_doorbell_reg: u64,
    pub adminq_lo_reg: u64,
    pub adminq_doorbell_reg: u64,
    pub rdma_doorbell_reg: u64,
    pub link_status_reg: u64,
    pub link_up_mask: u32,
}

/// Declarative Ethernet chip family profile (~25 lines to add any 1G–400G NIC).
#[derive(Debug, Clone, Copy)]
pub struct EthChipDescriptor {
    pub vendor_name: &'static str,
    pub chip_name: &'static str,
    pub pci_vendor: u16,
    pub pci_devices: &'static [u16],
    pub max_speed_mbps: u32,
    pub max_queues: u16,
    pub max_flow_rules: u32,
    pub max_rdma_qps: u32,
    pub offloads: NicOffloads,
    pub admin_transport: AdminTransport,
    pub reg_map: EthRegKnobs,
}

// ---------------------------------------------------------------------------
// Composed Offload Capability Presets
// ---------------------------------------------------------------------------

pub(super) const OFFLOAD_BASIC_1G: NicOffloads = NicOffloads(
    NicOffloads::CSUM_RX.0 | NicOffloads::CSUM_TX.0 | NicOffloads::TSO_V4.0 | NicOffloads::TSO_V6.0,
);

pub(super) const OFFLOAD_2_5G_5G: NicOffloads = NicOffloads(
    OFFLOAD_BASIC_1G.0
        | NicOffloads::RSS.0
        | NicOffloads::LRO_GRO.0
        | NicOffloads::PTP_HW_TIMESTAMP.0
        | NicOffloads::XDP_ZERO_COPY.0,
);

pub(super) const OFFLOAD_10G_FLOW: NicOffloads = NicOffloads(
    OFFLOAD_2_5G_5G.0
        | NicOffloads::VXLAN_GENEVE.0
        | NicOffloads::HW_FLOW_OFFLOAD.0
        | NicOffloads::SR_IOV_ESWITCH.0,
);

pub(super) const OFFLOAD_SMARTNIC_ROCE: NicOffloads = NicOffloads(
    OFFLOAD_10G_FLOW.0
        | NicOffloads::RDMA_ROCEV2.0
        | NicOffloads::INLINE_IPSEC.0
        | NicOffloads::INLINE_TLS.0
        | NicOffloads::GPUDIRECT_P2P.0,
);

pub(super) const OFFLOAD_SMARTNIC_DUAL_RDMA: NicOffloads =
    NicOffloads(OFFLOAD_SMARTNIC_ROCE.0 | NicOffloads::RDMA_IWARP.0);

// ---------------------------------------------------------------------------
// Shared Per-Vendor MMIO Register Templates
// ---------------------------------------------------------------------------

pub(super) const MLX5_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 0,
    mmio_len: 0x100000,
    reset_reg: 0x0010,           // INIT_SEG cmd_if_rev / health
    reset_val: 0x0000_0001,
    irq_mask_reg: 0x0024,
    irq_disable_val: 0x0000_0000,
    mac_lo_reg: 0x0040,
    mac_hi_reg: 0x0044,
    tx_ring_lo_reg: 0x0100,      // SQ base
    tx_doorbell_reg: 0x0800,     // UAR BlueFlame TX doorbell
    rx_ring_lo_reg: 0x0120,      // RQ base
    rx_doorbell_reg: 0x0808,     // UAR RX doorbell
    adminq_lo_reg: 0x0014,       // CMDQ_ADDR_H/L
    adminq_doorbell_reg: 0x0018, // CMD_DBELL
    rdma_doorbell_reg: 0x0810,   // UAR RDMA QP BlueFlame doorbell
    link_status_reg: 0x0000,
    link_up_mask: 0x0000_0001,
};

pub(super) const INTEL_IGC_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 0,
    mmio_len: 0x20000,
    reset_reg: 0x0000,           // CTRL
    reset_val: 0x0400_0000,      // CTRL.RST
    irq_mask_reg: 0x1524,        // EIMC
    irq_disable_val: 0xFFFF_FFFF,
    mac_lo_reg: 0x5400,          // RAL0
    mac_hi_reg: 0x5404,          // RAH0
    tx_ring_lo_reg: 0xE000,      // TDBAL0
    tx_doorbell_reg: 0xE018,     // TDT0
    rx_ring_lo_reg: 0xC000,      // RDBAL0
    rx_doorbell_reg: 0xC018,     // RDT0
    adminq_lo_reg: 0x5B00,       // FWSM / Admin mailbox
    adminq_doorbell_reg: 0x5B08,
    rdma_doorbell_reg: 0xE018,
    link_status_reg: 0x0008,     // STATUS
    link_up_mask: 0x0000_0002,   // STATUS.LU
};

pub(super) const INTEL_ICE_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 0,
    mmio_len: 0x100000,
    reset_reg: 0x000B_8180,           // GLGEN_RTRIG
    reset_val: 0x0000_0001,
    irq_mask_reg: 0x0001_0000,        // PFINT_DYN_CTL0
    irq_disable_val: 0x0000_0000,
    mac_lo_reg: 0x0008_0000,
    mac_hi_reg: 0x0008_0004,
    tx_ring_lo_reg: 0x0010_0000,      // QTX_COMM_HEAD
    tx_doorbell_reg: 0x0010_0018,     // QTX_COMM_DBELL
    rx_ring_lo_reg: 0x0012_0000,      // QRX_CTRL
    rx_doorbell_reg: 0x0012_0018,     // QRX_TAIL
    adminq_lo_reg: 0x0008_0080,       // PF_FW_ATQBAL
    adminq_doorbell_reg: 0x0008_0090, // PF_FW_ATQT
    rdma_doorbell_reg: 0x0050_0000,   // GLPE_CPUSTATUS / irdma WQE doorbell
    link_status_reg: 0x0008_0008,
    link_up_mask: 0x0000_0001,
};

pub(super) const REALTEK_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 2,
    mmio_len: 0x4000,
    reset_reg: 0x0037,           // ChipCmd (RST = bit 4)
    reset_val: 0x0000_0010,
    irq_mask_reg: 0x003C,        // IntrMask (r8168) / 0x00A0 (r8125)
    irq_disable_val: 0x0000_0000,
    mac_lo_reg: 0x0000,          // MAC0..3
    mac_hi_reg: 0x0004,          // MAC4..5
    tx_ring_lo_reg: 0x0020,      // TxDescStartAddrLow
    tx_doorbell_reg: 0x0038,     // TxPoll (NPQ = 0x40)
    rx_ring_lo_reg: 0x00E4,      // RxDescAddrLow
    rx_doorbell_reg: 0x0037,     // ChipCmd RE|TE
    adminq_lo_reg: 0x00B0,       // OCPDR / ERI
    adminq_doorbell_reg: 0x00B4, // OCPAR
    rdma_doorbell_reg: 0x0038,
    link_status_reg: 0x006C,     // PHYstatus
    link_up_mask: 0x0000_0002,   // LinkStatus
};

pub(super) const BROADCOM_BNXT_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 0,
    mmio_len: 0x10000,
    reset_reg: 0x0000,
    reset_val: 0x0000_0001,
    irq_mask_reg: 0x0008,
    irq_disable_val: 0x0000_0000,
    mac_lo_reg: 0x0040,
    mac_hi_reg: 0x0044,
    tx_ring_lo_reg: 0x0100,
    tx_doorbell_reg: 0x0200,     // DB_KEY_TX
    rx_ring_lo_reg: 0x0120,
    rx_doorbell_reg: 0x0208,     // DB_KEY_RX
    adminq_lo_reg: 0x0000,       // HWRM_COMM_TRIGGER / req buffer
    adminq_doorbell_reg: 0x0100, // HWRM_REG_COMM_TRIGGER
    rdma_doorbell_reg: 0x0210,   // DB_KEY_RDMA_SQ
    link_status_reg: 0x0048,
    link_up_mask: 0x0000_0001,
};

pub(super) const QLOGIC_QEDE_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 0,
    mmio_len: 0x80000,
    reset_reg: 0x0000,
    reset_val: 0x0000_0001,
    irq_mask_reg: 0x0040,
    irq_disable_val: 0x0000_0000,
    mac_lo_reg: 0x0080,
    mac_hi_reg: 0x0084,
    tx_ring_lo_reg: 0x0100,
    tx_doorbell_reg: 0x1000,     // DORQ TX doorbell
    rx_ring_lo_reg: 0x0120,
    rx_doorbell_reg: 0x1008,     // DORQ RX doorbell
    adminq_lo_reg: 0x0200,       // SPQ (Slowpath Queue)
    adminq_doorbell_reg: 0x1010, // SPQ doorbell
    rdma_doorbell_reg: 0x1020,   // RoCEv2/iWARP DORQ doorbell
    link_status_reg: 0x0088,
    link_up_mask: 0x0000_0001,
};

pub(super) const AQUANTIA_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 0,
    mmio_len: 0x40000,
    reset_reg: 0x0000,           // GLB_STD_CTL
    reset_val: 0x0000_8000,
    irq_mask_reg: 0x2070,        // ITR_IMC
    irq_disable_val: 0xFFFF_FFFF,
    mac_lo_reg: 0x0368,          // MBOX_MAC_LO
    mac_hi_reg: 0x036C,          // MBOX_MAC_HI
    tx_ring_lo_reg: 0x7C00,      // TDM_DESC_BASE_LSW
    tx_doorbell_reg: 0x7C10,     // TDM_DESC_TAIL
    rx_ring_lo_reg: 0x5B00,      // RDM_DESC_BASE_LSW
    rx_doorbell_reg: 0x5B10,     // RDM_DESC_TAIL
    adminq_lo_reg: 0x0328,       // FW_MBOX_ADDR
    adminq_doorbell_reg: 0x032C, // FW_MBOX_TRIG
    rdma_doorbell_reg: 0x7C10,
    link_status_reg: 0x036C,
    link_up_mask: 0x0000_0001,
};

pub(super) const CHELSIO_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 0,
    mmio_len: 0x40000,
    reset_reg: 0x1004,           // PL_RST
    reset_val: 0x0000_0001,
    irq_mask_reg: 0x1008,        // PL_INT_ENABLE
    irq_disable_val: 0x0000_0000,
    mac_lo_reg: 0x0040,
    mac_hi_reg: 0x0044,
    tx_ring_lo_reg: 0x0200,      // SGE_EGRESS_BASE
    tx_doorbell_reg: 0x0208,     // SGE_KDOORBELL
    rx_ring_lo_reg: 0x0220,      // SGE_INGRESS_BASE
    rx_doorbell_reg: 0x0228,     // SGE_GTS
    adminq_lo_reg: 0x0240,       // CIM_PF_MAILBOX_DATA
    adminq_doorbell_reg: 0x0248, // CIM_PF_MAILBOX_CTRL
    rdma_doorbell_reg: 0x020C,   // SGE_RDMA_DBELL
    link_status_reg: 0x0048,
    link_up_mask: 0x0000_0001,
};

pub(super) const SOLARFLARE_REGS: EthRegKnobs = EthRegKnobs {
    bar_idx: 0,
    mmio_len: 0x40000,
    reset_reg: 0x0000,
    reset_val: 0x0000_0001,
    irq_mask_reg: 0x0010,
    irq_disable_val: 0x0000_0000,
    mac_lo_reg: 0x0040,
    mac_hi_reg: 0x0044,
    tx_ring_lo_reg: 0x0100,
    tx_doorbell_reg: 0x0800,     // ER_DZ_TX_DESC_UPD
    rx_ring_lo_reg: 0x0120,
    rx_doorbell_reg: 0x0840,     // ER_DZ_RX_DESC_UPD
    adminq_lo_reg: 0x0200,       // MCDI_BUFF
    adminq_doorbell_reg: 0x0208, // MCDI_DBELL
    rdma_doorbell_reg: 0x0880,   // EF100 RDMA/VI doorbell
    link_status_reg: 0x0048,
    link_up_mask: 0x0000_0001,
};

// ---------------------------------------------------------------------------
// Complete PCIe 3.0+ Ethernet & SmartNIC Registry (8 Vendors, 22 Families, 1G–400G)
// ---------------------------------------------------------------------------

