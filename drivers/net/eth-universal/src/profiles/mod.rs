
mod types;
pub use types::*;

use drv_pci::PciDevice;
use kernel_net::nic::NicOffloads;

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
