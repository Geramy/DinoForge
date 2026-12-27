use drv_pci::PciDevice;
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

const OFFLOAD_BASIC_1G: NicOffloads = NicOffloads(
    NicOffloads::CSUM_RX.0 | NicOffloads::CSUM_TX.0 | NicOffloads::TSO_V4.0 | NicOffloads::TSO_V6.0,
);

const OFFLOAD_2_5G_5G: NicOffloads = NicOffloads(
    OFFLOAD_BASIC_1G.0
        | NicOffloads::RSS.0
        | NicOffloads::LRO_GRO.0
        | NicOffloads::PTP_HW_TIMESTAMP.0
        | NicOffloads::XDP_ZERO_COPY.0,
);

const OFFLOAD_10G_FLOW: NicOffloads = NicOffloads(
    OFFLOAD_2_5G_5G.0
        | NicOffloads::VXLAN_GENEVE.0
        | NicOffloads::HW_FLOW_OFFLOAD.0
        | NicOffloads::SR_IOV_ESWITCH.0,
);

const OFFLOAD_SMARTNIC_ROCE: NicOffloads = NicOffloads(
    OFFLOAD_10G_FLOW.0
        | NicOffloads::RDMA_ROCEV2.0
        | NicOffloads::INLINE_IPSEC.0
        | NicOffloads::INLINE_TLS.0
        | NicOffloads::GPUDIRECT_P2P.0,
);

const OFFLOAD_SMARTNIC_DUAL_RDMA: NicOffloads =
    NicOffloads(OFFLOAD_SMARTNIC_ROCE.0 | NicOffloads::RDMA_IWARP.0);

// ---------------------------------------------------------------------------
// Shared Per-Vendor MMIO Register Templates
// ---------------------------------------------------------------------------

const MLX5_REGS: EthRegKnobs = EthRegKnobs {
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

const INTEL_IGC_REGS: EthRegKnobs = EthRegKnobs {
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

const INTEL_ICE_REGS: EthRegKnobs = EthRegKnobs {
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

const REALTEK_REGS: EthRegKnobs = EthRegKnobs {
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

const BROADCOM_BNXT_REGS: EthRegKnobs = EthRegKnobs {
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

const QLOGIC_QEDE_REGS: EthRegKnobs = EthRegKnobs {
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

const AQUANTIA_REGS: EthRegKnobs = EthRegKnobs {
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

const CHELSIO_REGS: EthRegKnobs = EthRegKnobs {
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

const SOLARFLARE_REGS: EthRegKnobs = EthRegKnobs {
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

pub const ETH_CHIP_REGISTRY: &[EthChipDescriptor] = &[
    // ==================== 1. NVIDIA / MELLANOX (0x15B3) ====================
    EthChipDescriptor {
        vendor_name: "NVIDIA/Mellanox",
        chip_name: "mlx5-connectx4/lx-100g",
        pci_vendor: PCI_VENDOR_MELLANOX,
        pci_devices: &[0x1013, 0x1014, 0x1015, 0x1016],
        max_speed_mbps: 100_000,
        max_queues: 128,
        max_flow_rules: 65_536,
        max_rdma_qps: 65_536,
        offloads: OFFLOAD_SMARTNIC_ROCE,
        admin_transport: AdminTransport::Mlx5Cmdq,
        reg_map: MLX5_REGS,
    },
    EthChipDescriptor {
        vendor_name: "NVIDIA/Mellanox",
        chip_name: "mlx5-connectx5/ex-100g",
        pci_vendor: PCI_VENDOR_MELLANOX,
        pci_devices: &[0x1017, 0x1018, 0x1019, 0x101A],
        max_speed_mbps: 100_000,
        max_queues: 256,
        max_flow_rules: 262_144,
        max_rdma_qps: 131_072,
        offloads: OFFLOAD_SMARTNIC_ROCE,
        admin_transport: AdminTransport::Mlx5Cmdq,
        reg_map: MLX5_REGS,
    },
    EthChipDescriptor {
        vendor_name: "NVIDIA/Mellanox",
        chip_name: "mlx5-connectx6/dx/lx-200g",
        pci_vendor: PCI_VENDOR_MELLANOX,
        pci_devices: &[0x101B, 0x101C, 0x101D, 0x101E, 0x101F],
        max_speed_mbps: 200_000,
        max_queues: 512,
        max_flow_rules: 1_048_576,
        max_rdma_qps: 262_144,
        offloads: OFFLOAD_SMARTNIC_ROCE,
        admin_transport: AdminTransport::Mlx5Cmdq,
        reg_map: MLX5_REGS,
    },
    EthChipDescriptor {
        vendor_name: "NVIDIA/Mellanox",
        chip_name: "mlx5-connectx7/bluefield3-400g",
        pci_vendor: PCI_VENDOR_MELLANOX,
        pci_devices: &[0x1021, 0x1022, 0xA2DC, 0xA2D6],
        max_speed_mbps: 400_000,
        max_queues: 1024,
        max_flow_rules: 4_194_304,
        max_rdma_qps: 524_288,
        offloads: OFFLOAD_SMARTNIC_ROCE,
        admin_transport: AdminTransport::Mlx5Cmdq,
        reg_map: MLX5_REGS,
    },
    // ==================== 2. INTEL (0x8086) ====================
    EthChipDescriptor {
        vendor_name: "Intel",
        chip_name: "intel-i210/i211/i219/i350-1g",
        pci_vendor: PCI_VENDOR_INTEL,
        pci_devices: &[
            0x1521, 0x1522, 0x1523, 0x1533, 0x1539, 0x15B7, 0x15B8, 0x0D4F, 0x1A1C, 0x15FB,
        ],
        max_speed_mbps: 1_000,
        max_queues: 8,
        max_flow_rules: 32,
        max_rdma_qps: 0,
        offloads: OFFLOAD_BASIC_1G
            .union(NicOffloads::RSS)
            .union(NicOffloads::PTP_HW_TIMESTAMP),
        admin_transport: AdminTransport::IntelAdminQ,
        reg_map: INTEL_IGC_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Intel",
        chip_name: "intel-iavf-700/800-sriov-vf",
        pci_vendor: PCI_VENDOR_INTEL,
        pci_devices: &[0x154C, 0x1889, 0x37CD],
        max_speed_mbps: 100_000,
        max_queues: 16,
        max_flow_rules: 4_096,
        max_rdma_qps: 4_096,
        offloads: OFFLOAD_10G_FLOW.union(NicOffloads::RDMA_ROCEV2),
        admin_transport: AdminTransport::IntelAdminQ,
        reg_map: INTEL_ICE_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Intel",
        chip_name: "intel-igc-i225/i226-2.5g",
        pci_vendor: PCI_VENDOR_INTEL,
        pci_devices: &[0x15F2, 0x15F3, 0x125B, 0x125C, 0x125D, 0x5502],
        max_speed_mbps: 2_500,
        max_queues: 4,
        max_flow_rules: 64,
        max_rdma_qps: 0,
        offloads: OFFLOAD_2_5G_5G,
        admin_transport: AdminTransport::IntelAdminQ,
        reg_map: INTEL_IGC_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Intel",
        chip_name: "intel-ixgbe-82599/x540/x550-10g",
        pci_vendor: PCI_VENDOR_INTEL,
        pci_devices: &[0x10FB, 0x1528, 0x1563, 0x15D1, 0x15C8],
        max_speed_mbps: 10_000,
        max_queues: 64,
        max_flow_rules: 8_192,
        max_rdma_qps: 0,
        offloads: OFFLOAD_10G_FLOW.union(NicOffloads::INLINE_IPSEC),
        admin_transport: AdminTransport::IntelAdminQ,
        reg_map: INTEL_IGC_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Intel",
        chip_name: "intel-i40e-x710/xl710/xxv710-40g",
        pci_vendor: PCI_VENDOR_INTEL,
        pci_devices: &[0x1572, 0x1583, 0x1584, 0x158B, 0x15FF, 0x37D2],
        max_speed_mbps: 40_000,
        max_queues: 128,
        max_flow_rules: 32_768,
        max_rdma_qps: 16_384,
        offloads: OFFLOAD_10G_FLOW.union(NicOffloads::RDMA_IWARP),
        admin_transport: AdminTransport::IntelAdminQ,
        reg_map: INTEL_ICE_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Intel",
        chip_name: "intel-ice-e810/e823-100g",
        pci_vendor: PCI_VENDOR_INTEL,
        pci_devices: &[0x1591, 0x1592, 0x1593, 0x1599, 0x159B, 0x188A],
        max_speed_mbps: 100_000,
        max_queues: 256,
        max_flow_rules: 262_144,
        max_rdma_qps: 262_144,
        offloads: OFFLOAD_SMARTNIC_DUAL_RDMA,
        admin_transport: AdminTransport::IntelAdminQ,
        reg_map: INTEL_ICE_REGS,
    },
    // ==================== 3. REALTEK (0x10EC) ====================
    EthChipDescriptor {
        vendor_name: "Realtek",
        chip_name: "realtek-r8168/r8111-1g",
        pci_vendor: PCI_VENDOR_REALTEK,
        pci_devices: &[0x8168, 0x8161, 0x8167, 0x8136, 0x2600],
        max_speed_mbps: 1_000,
        max_queues: 1,
        max_flow_rules: 0,
        max_rdma_qps: 0,
        offloads: OFFLOAD_BASIC_1G,
        admin_transport: AdminTransport::RealtekOcp,
        reg_map: REALTEK_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Realtek",
        chip_name: "realtek-r8125-2.5g",
        pci_vendor: PCI_VENDOR_REALTEK,
        pci_devices: &[0x8125, 0x3000],
        max_speed_mbps: 2_500,
        max_queues: 4,
        max_flow_rules: 0,
        max_rdma_qps: 0,
        offloads: OFFLOAD_2_5G_5G,
        admin_transport: AdminTransport::RealtekOcp,
        reg_map: REALTEK_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Realtek",
        chip_name: "realtek-r8126-5g",
        pci_vendor: PCI_VENDOR_REALTEK,
        pci_devices: &[0x8126, 0x5000],
        max_speed_mbps: 5_000,
        max_queues: 4,
        max_flow_rules: 0,
        max_rdma_qps: 0,
        offloads: OFFLOAD_2_5G_5G,
        admin_transport: AdminTransport::RealtekOcp,
        reg_map: REALTEK_REGS,
    },
    // ==================== 4. BROADCOM (0x14E4) ====================
    EthChipDescriptor {
        vendor_name: "Broadcom",
        chip_name: "broadcom-tg3-bcm5720/5762-1g",
        pci_vendor: PCI_VENDOR_BROADCOM,
        pci_devices: &[0x165F, 0x1687, 0x1657, 0x1682],
        max_speed_mbps: 1_000,
        max_queues: 4,
        max_flow_rules: 0,
        max_rdma_qps: 0,
        offloads: OFFLOAD_BASIC_1G.union(NicOffloads::RSS),
        admin_transport: AdminTransport::BroadcomHwrm,
        reg_map: BROADCOM_BNXT_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Broadcom",
        chip_name: "broadcom-bnxt-bcm57414/57416-25g",
        pci_vendor: PCI_VENDOR_BROADCOM,
        pci_devices: &[0x16D7, 0x16D8, 0x16D1, 0x16D2, 0x16F0],
        max_speed_mbps: 25_000,
        max_queues: 128,
        max_flow_rules: 65_536,
        max_rdma_qps: 65_536,
        offloads: OFFLOAD_SMARTNIC_ROCE,
        admin_transport: AdminTransport::BroadcomHwrm,
        reg_map: BROADCOM_BNXT_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Broadcom",
        chip_name: "broadcom-bnxt-bcm57508/57608-thor2-400g",
        pci_vendor: PCI_VENDOR_BROADCOM,
        pci_devices: &[0x1750, 0x1751, 0x1752, 0x1760],
        max_speed_mbps: 400_000,
        max_queues: 512,
        max_flow_rules: 1_048_576,
        max_rdma_qps: 262_144,
        offloads: OFFLOAD_SMARTNIC_ROCE,
        admin_transport: AdminTransport::BroadcomHwrm,
        reg_map: BROADCOM_BNXT_REGS,
    },
    // ==================== 5. QLOGIC / MARVELL FASTLINQ (0x1077) ====================
    EthChipDescriptor {
        vendor_name: "QLogic/Marvell",
        chip_name: "qlogic-qede-fastlinq-41000-25g",
        pci_vendor: PCI_VENDOR_QLOGIC,
        pci_devices: &[0x8070, 0x8071, 0x8090],
        max_speed_mbps: 25_000,
        max_queues: 128,
        max_flow_rules: 32_768,
        max_rdma_qps: 32_768,
        offloads: OFFLOAD_SMARTNIC_DUAL_RDMA,
        admin_transport: AdminTransport::QlogicSpq,
        reg_map: QLOGIC_QEDE_REGS,
    },
    EthChipDescriptor {
        vendor_name: "QLogic/Marvell",
        chip_name: "qlogic-qede-fastlinq-45000-100g",
        pci_vendor: PCI_VENDOR_QLOGIC,
        pci_devices: &[0x1654, 0x1656, 0x1644, 0x1666],
        max_speed_mbps: 100_000,
        max_queues: 256,
        max_flow_rules: 65_536,
        max_rdma_qps: 65_536,
        offloads: OFFLOAD_SMARTNIC_DUAL_RDMA,
        admin_transport: AdminTransport::QlogicSpq,
        reg_map: QLOGIC_QEDE_REGS,
    },
    // ==================== 6. MARVELL / AQUANTIA (0x1D6A) ====================
    EthChipDescriptor {
        vendor_name: "Marvell/Aquantia",
        chip_name: "aquantia-aqc107/aqc113-10g",
        pci_vendor: PCI_VENDOR_AQUANTIA,
        pci_devices: &[0x07B1, 0x87B1, 0x04C0, 0x14C0, 0x94C0, 0x00B1],
        max_speed_mbps: 10_000,
        max_queues: 32,
        max_flow_rules: 128,
        max_rdma_qps: 0,
        offloads: OFFLOAD_10G_FLOW,
        admin_transport: AdminTransport::AquantiaMbox,
        reg_map: AQUANTIA_REGS,
    },
    // ==================== 7. CHELSIO (0x1425) ====================
    EthChipDescriptor {
        vendor_name: "Chelsio",
        chip_name: "chelsio-cxgb4-t5/t6-100g",
        pci_vendor: PCI_VENDOR_CHELSIO,
        pci_devices: &[0x5401, 0x5403, 0x6401, 0x6407, 0x6482],
        max_speed_mbps: 100_000,
        max_queues: 128,
        max_flow_rules: 65_536,
        max_rdma_qps: 65_536,
        offloads: OFFLOAD_SMARTNIC_DUAL_RDMA,
        admin_transport: AdminTransport::ChelsioFwCmd,
        reg_map: CHELSIO_REGS,
    },
    EthChipDescriptor {
        vendor_name: "Chelsio",
        chip_name: "chelsio-cxgb4-t7-400g",
        pci_vendor: PCI_VENDOR_CHELSIO,
        pci_devices: &[0x7401, 0x7402, 0x7403],
        max_speed_mbps: 400_000,
        max_queues: 512,
        max_flow_rules: 262_144,
        max_rdma_qps: 262_144,
        offloads: OFFLOAD_SMARTNIC_DUAL_RDMA,
        admin_transport: AdminTransport::ChelsioFwCmd,
        reg_map: CHELSIO_REGS,
    },
    // ==================== 8. AMD / SOLARFLARE (0x1924 / 0x10EE) ====================
    EthChipDescriptor {
        vendor_name: "AMD/Solarflare",
        chip_name: "solarflare-sfc-x2522-25g",
        pci_vendor: PCI_VENDOR_SOLARFLARE,
        pci_devices: &[0x0B03, 0x0A03, 0x0903],
        max_speed_mbps: 25_000,
        max_queues: 128,
        max_flow_rules: 32_768,
        max_rdma_qps: 0,
        offloads: OFFLOAD_10G_FLOW,
        admin_transport: AdminTransport::SolarflareMcdi,
        reg_map: SOLARFLARE_REGS,
    },
    EthChipDescriptor {
        vendor_name: "AMD/Solarflare",
        chip_name: "solarflare-ef100-alveo-100g",
        pci_vendor: PCI_VENDOR_AMD_XILINX,
        pci_devices: &[0x5084, 0x5085],
        max_speed_mbps: 100_000,
        max_queues: 256,
        max_flow_rules: 131_072,
        max_rdma_qps: 65_536,
        offloads: OFFLOAD_SMARTNIC_ROCE,
        admin_transport: AdminTransport::SolarflareMcdi,
        reg_map: SOLARFLARE_REGS,
    },
];

/// Returns the full static PCIe 3.0+ Ethernet & SmartNIC descriptor table.
pub const fn registry() -> &'static [EthChipDescriptor] {
    ETH_CHIP_REGISTRY
}

/// Returns the number of supported Ethernet silicon vendor families (8).
pub const fn vendor_count() -> usize {
    SUPPORTED_ETH_VENDOR_COUNT
}

/// Looks up a PCIe Ethernet NIC in `ETH_CHIP_REGISTRY`.
///
/// 1. Exact `(pci_vendor, pci_device)` match first.
/// 2. If PCI Class `0x02` (Network), Subclass `0x00` (Ethernet) from one of our 8 supported
///    vendors (excluding Intel e1000e legacy IDs `0x10D3/0x100E/0x153A` handled by `drv-intel-e1000e`),
///    falls back to a matching vendor descriptor so brand-new SKUs still bind cleanly.
pub fn lookup_pci(dev: &PciDevice) -> Option<&'static EthChipDescriptor> {
    for desc in ETH_CHIP_REGISTRY {
        if desc.pci_vendor == dev.vendor_id && desc.pci_devices.contains(&dev.device_id) {
            return Some(desc);
        }
    }
    if dev.class_code == 0x02 && dev.subclass == 0x00 {
        if dev.vendor_id == PCI_VENDOR_INTEL && matches!(dev.device_id, 0x10D3 | 0x100E | 0x153A) {
            return None;
        }
        let mut fallback: Option<&'static EthChipDescriptor> = None;
        for desc in ETH_CHIP_REGISTRY {
            if desc.pci_vendor == dev.vendor_id {
                fallback = Some(desc);
            }
        }
        return fallback;
    }
    None
}

/// Returns `true` if `dev` is any supported 1G–400G PCIe Ethernet NIC.
pub fn matches_pci(dev: &PciDevice) -> bool {
    lookup_pci(dev).is_some()
}
