use kernel_net::wifi::{BAND_2_4GHZ, BAND_5GHZ, BAND_6GHZ, ChannelWidth, WifiGen};
use super::types::*;

// ==================== 1. INTEL (0x8086) ====================

pub(super) const WIFI_CHIP_01: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Intel",
    chip_name: "iwlwifi-ac-8260/9260/9560",
    pci_vendor: PCI_VENDOR_INTEL,
    pci_devices: &[0x24F3, 0x24FD, 0x2526, 0x9DF0, 0xA370, 0x31DC],
    max_gen: WifiGen::Wifi5Ac,
    max_width: ChannelWidth::Mhz160,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ,
    mlo_links: 1,
    firmware_path: "firmware/wifi/intel/iwlwifi-9260-th-b0-jf-b0-46.ucode",
    reg_map: INTEL_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 24,
        rx_hdr_len: 16,
        desc_align: 64,
        cmd_transport: CmdTransport::IntelHcmd,
    },
    companion_radios: COMPANION_NONE,
};

pub(super) const WIFI_CHIP_02: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Intel",
    chip_name: "iwlwifi-ax200/ax201",
    pci_vendor: PCI_VENDOR_INTEL,
    pci_devices: &[0x2723, 0x06F0, 0xA0F0, 0x43F0, 0x02F0],
    max_gen: WifiGen::Wifi6Ax,
    max_width: ChannelWidth::Mhz160,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ,
    mlo_links: 1,
    firmware_path: "firmware/wifi/intel/iwlwifi-cc-a0-77.ucode",
    reg_map: INTEL_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 24,
        rx_hdr_len: 20,
        desc_align: 64,
        cmd_transport: CmdTransport::IntelHcmd,
    },
    companion_radios: COMPANION_NONE,
};

pub(super) const WIFI_CHIP_03: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Intel",
    chip_name: "iwlwifi-ax210/ax211/ax411",
    pci_vendor: PCI_VENDOR_INTEL,
    pci_devices: &[0x2725, 0x51F0, 0x51F1, 0x54F0, 0x7AF0, 0x7F70],
    max_gen: WifiGen::Wifi6eAx,
    max_width: ChannelWidth::Mhz160,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 1,
    firmware_path: "firmware/wifi/intel/iwlwifi-ty-a0-gf-a0-89.ucode",
    reg_map: INTEL_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 24,
        rx_hdr_len: 20,
        desc_align: 64,
        cmd_transport: CmdTransport::IntelHcmd,
    },
    companion_radios: COMPANION_NONE,
};

pub(super) const WIFI_CHIP_04: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Intel",
    chip_name: "iwlwifi-be200/be201/be202",
    pci_vendor: PCI_VENDOR_INTEL,
    pci_devices: &[0x272B, 0xA840, 0xE440, 0x7E40, 0xE340],
    max_gen: WifiGen::Wifi7Be,
    max_width: ChannelWidth::Mhz320,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 2,
    firmware_path: "firmware/wifi/intel/iwlwifi-gl-c0-fm-c0-92.ucode",
    reg_map: INTEL_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 28,
        rx_hdr_len: 24,
        desc_align: 64,
        cmd_transport: CmdTransport::IntelHcmd,
    },
    companion_radios: COMPANION_NONE,
};

pub(super) const WIFI_CHIP_05: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Intel",
    chip_name: "iwlwifi-uhr-wifi8",
    pci_vendor: PCI_VENDOR_INTEL,
    pci_devices: &[0x272D, 0xE442],
    max_gen: WifiGen::Wifi8Bn,
    max_width: ChannelWidth::Mhz320,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 3,
    firmware_path: "firmware/wifi/intel/iwlwifi-uhr-a0-100.ucode",
    reg_map: INTEL_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 512,
        tx_hdr_len: 32,
        rx_hdr_len: 24,
        desc_align: 64,
        cmd_transport: CmdTransport::IntelHcmd,
    },
    companion_radios: COMPANION_NONE,
};
// ==================== 2. QUALCOMM ATHEROS (0x168C / 0x17CB) ====================

pub(super) const WIFI_CHIP_06: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Qualcomm Atheros",
    chip_name: "ath10k-qca6174/9377/9984",
    pci_vendor: PCI_VENDOR_QCA_LEGACY,
    pci_devices: &[0x003E, 0x0041, 0x0042, 0x0046, 0x003C],
    max_gen: WifiGen::Wifi5Ac,
    max_width: ChannelWidth::Mhz80,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ,
    mlo_links: 1,
    firmware_path: "firmware/wifi/qcom/ath10k-qca6174-hw3.0-firmware-6.bin",
    reg_map: QCOM_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 128,
        tx_hdr_len: 20,
        rx_hdr_len: 20,
        desc_align: 64,
        cmd_transport: CmdTransport::QcomWmiHtc,
    },
    companion_radios: COMPANION_NONE,
};

pub(super) const WIFI_CHIP_07: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Qualcomm Atheros",
    chip_name: "ath11k-qca6390/wcn6855",
    pci_vendor: PCI_VENDOR_QUALCOMM,
    pci_devices: &[0x1101, 0x1102, 0x1103, 0x1104],
    max_gen: WifiGen::Wifi6eAx,
    max_width: ChannelWidth::Mhz160,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 1,
    firmware_path: "firmware/wifi/qcom/ath11k-wcn6855-hw2.0-amss.bin",
    reg_map: QCOM_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 24,
        rx_hdr_len: 24,
        desc_align: 64,
        cmd_transport: CmdTransport::QcomWmiHtc,
    },
    companion_radios: COMPANION_NONE,
};

pub(super) const WIFI_CHIP_08: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Qualcomm Atheros",
    chip_name: "wcn6450-sm7635-integrated",
    pci_vendor: PCI_VENDOR_QUALCOMM,
    pci_devices: &[PCI_DEVICE_QCOM_WCN6450],
    max_gen: WifiGen::Wifi6eAx,
    max_width: ChannelWidth::Mhz160,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 1,
    firmware_path: "firmware/wifi/qcom/wcn6450-amss.bin",
    reg_map: QCOM_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 24,
        rx_hdr_len: 24,
        desc_align: 64,
        cmd_transport: CmdTransport::QcomWmiHtc,
    },
    companion_radios: COMPANION_NONE,
};

pub(super) const WIFI_CHIP_09: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Qualcomm Atheros",
    chip_name: "ath12k-wcn7850/fastconnect-7800",
    pci_vendor: PCI_VENDOR_QUALCOMM,
    pci_devices: &[0x1107, 0x1109],
    max_gen: WifiGen::Wifi7Be,
    max_width: ChannelWidth::Mhz320,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 2,
    firmware_path: "firmware/wifi/qcom/ath12k-wcn7850-hw2.0-amss.bin",
    reg_map: QCOM_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 28,
        rx_hdr_len: 28,
        desc_align: 64,
        cmd_transport: CmdTransport::QcomWmiHtc,
    },
    companion_radios: COMPANION_NONE,
};

pub(super) const WIFI_CHIP_10: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Qualcomm Atheros",
    chip_name: "qcom-wcn7851-wifi7",
    pci_vendor: PCI_VENDOR_QUALCOMM,
    pci_devices: &[0x1107, PCI_DEVICE_QCOM_WCN7851],
    max_gen: WifiGen::Wifi7Be,
    max_width: ChannelWidth::Mhz320,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 2, // 2 HBS MLO links (FastConnect 7900 / WCN7851 on Samsung Galaxy S25 Ultra SM-S938W / SM8750-AC)
    firmware_path: "firmware/wifi/qcom/wcn7851/amss.bin",
    reg_map: QCOM_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 28,
        rx_hdr_len: 28,
        desc_align: 64,
        cmd_transport: CmdTransport::QcomWmiHtc,
    },
    companion_radios: COMPANION_BT54,
};

pub(super) const WIFI_CHIP_11: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "Qualcomm Atheros",
    chip_name: "ath12k-fastconnect-7900/wifi8-uhr",
    pci_vendor: PCI_VENDOR_QUALCOMM,
    pci_devices: &[0x110B, 0x110D],
    max_gen: WifiGen::Wifi8Bn,
    max_width: ChannelWidth::Mhz320,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 3,
    firmware_path: "firmware/wifi/qcom/ath12k-fc7900-amss.bin",
    reg_map: QCOM_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 512,
        tx_hdr_len: 32,
        rx_hdr_len: 28,
        desc_align: 64,
        cmd_transport: CmdTransport::QcomWmiHtc,
    },
    companion_radios: COMPANION_NONE,
};
// ==================== 3. MEDIATEK (0x14C3) ====================

pub(super) const WIFI_CHIP_12: WifiChipDescriptor = WifiChipDescriptor {
    vendor_name: "MediaTek",
    chip_name: "mt7921/mt7922-rz608/rz616",
    pci_vendor: PCI_VENDOR_MEDIATEK,
    pci_devices: &[0x7961, 0x0608, 0x0616, 0x7922],
    max_gen: WifiGen::Wifi6eAx,
    max_width: ChannelWidth::Mhz160,
    bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
    mlo_links: 1,
    firmware_path: "firmware/wifi/mediatek/WIFI_RAM_CODE_MT7922_1.bin",
    reg_map: MEDIATEK_REGS,
    dma_knobs: WifiDmaKnobs {
        ring_depth: 256,
        tx_hdr_len: 32,
        rx_hdr_len: 24,
        desc_align: 64,
        cmd_transport: CmdTransport::MediatekWfsysMcu,
    },
    companion_radios: COMPANION_NONE,
};
