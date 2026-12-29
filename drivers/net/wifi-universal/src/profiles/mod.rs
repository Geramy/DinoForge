
mod chips_ext;
use chips_ext::*;
mod types;
pub use types::*;

use drv_pci::PciDevice;
use kernel_net::wifi::{BAND_2_4GHZ, BAND_5GHZ, BAND_6GHZ, ChannelWidth, WifiGen};


pub const WIFI_CHIP_REGISTRY: &[WifiChipDescriptor] = &[
    WIFI_CHIP_01,
    WIFI_CHIP_02,
    WIFI_CHIP_03,
    WIFI_CHIP_04,
    WIFI_CHIP_05,
    WIFI_CHIP_06,
    WIFI_CHIP_07,
    WIFI_CHIP_08,
    WIFI_CHIP_09,
    WIFI_CHIP_10,
    WIFI_CHIP_11,
    WIFI_CHIP_12,
    WifiChipDescriptor {
        vendor_name: "MediaTek",
        chip_name: "mt7925-rz717/filogic-360-380",
        pci_vendor: PCI_VENDOR_MEDIATEK,
        pci_devices: &[0x7925, 0x0717, 0x7927],
        max_gen: WifiGen::Wifi7Be,
        max_width: ChannelWidth::Mhz320,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 2,
        firmware_path: "firmware/wifi/mediatek/WIFI_RAM_CODE_MT7925_1_1.bin",
        reg_map: MEDIATEK_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 256,
            tx_hdr_len: 32,
            rx_hdr_len: 24,
            desc_align: 64,
            cmd_transport: CmdTransport::MediatekWfsysMcu,
        },
        companion_radios: COMPANION_NONE,
    },
    WifiChipDescriptor {
        vendor_name: "MediaTek",
        chip_name: "mt7996-filogic-8000-wifi8",
        pci_vendor: PCI_VENDOR_MEDIATEK,
        pci_devices: &[0x7990, 0x7992, 0x7996],
        max_gen: WifiGen::Wifi8Bn,
        max_width: ChannelWidth::Mhz320,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 3,
        firmware_path: "firmware/wifi/mediatek/WIFI_RAM_CODE_MT7996_1.bin",
        reg_map: MEDIATEK_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 512,
            tx_hdr_len: 32,
            rx_hdr_len: 28,
            desc_align: 64,
            cmd_transport: CmdTransport::MediatekWfsysMcu,
        },
        companion_radios: COMPANION_NONE,
    },
    // ==================== 4. REALTEK (0x10EC) ====================
    WifiChipDescriptor {
        vendor_name: "Realtek",
        chip_name: "rtw88-rtl8822be/ce",
        pci_vendor: PCI_VENDOR_REALTEK,
        pci_devices: &[0xB822, 0xC822, 0xC821, 0xD723],
        max_gen: WifiGen::Wifi5Ac,
        max_width: ChannelWidth::Mhz80,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ,
        mlo_links: 1,
        firmware_path: "firmware/wifi/realtek/rtw8822c_fw.bin",
        reg_map: REALTEK_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 128,
            tx_hdr_len: 40,
            rx_hdr_len: 24,
            desc_align: 64,
            cmd_transport: CmdTransport::RealtekH2c,
        },
        companion_radios: COMPANION_NONE,
    },
    WifiChipDescriptor {
        vendor_name: "Realtek",
        chip_name: "rtw89-rtl8852ae/be/ce",
        pci_vendor: PCI_VENDOR_REALTEK,
        pci_devices: &[0x8852, 0xB852, 0xC852, 0x8851],
        max_gen: WifiGen::Wifi6eAx,
        max_width: ChannelWidth::Mhz160,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 1,
        firmware_path: "firmware/wifi/realtek/rtw8852c_fw.bin",
        reg_map: REALTEK_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 256,
            tx_hdr_len: 32,
            rx_hdr_len: 32,
            desc_align: 64,
            cmd_transport: CmdTransport::RealtekH2c,
        },
        companion_radios: COMPANION_NONE,
    },
    WifiChipDescriptor {
        vendor_name: "Realtek",
        chip_name: "rtw89-rtl8922ae-wifi7",
        pci_vendor: PCI_VENDOR_REALTEK,
        pci_devices: &[0x8922],
        max_gen: WifiGen::Wifi7Be,
        max_width: ChannelWidth::Mhz320,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 2,
        firmware_path: "firmware/wifi/realtek/rtw8922a_fw.bin",
        reg_map: REALTEK_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 256,
            tx_hdr_len: 32,
            rx_hdr_len: 32,
            desc_align: 64,
            cmd_transport: CmdTransport::RealtekH2c,
        },
        companion_radios: COMPANION_NONE,
    },
    // ==================== 5. BROADCOM (0x14E4) ====================
    WifiChipDescriptor {
        vendor_name: "Broadcom",
        chip_name: "brcmfmac-bcm4356-switch",
        pci_vendor: PCI_VENDOR_BROADCOM,
        pci_devices: &[PCI_DEVICE_BRCM_BCM4356],
        max_gen: WifiGen::Wifi5Ac,
        max_width: ChannelWidth::Mhz80,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ,
        mlo_links: 1,
        firmware_path: "firmware/wifi/broadcom/brcmfmac4356-sdio.bin",
        reg_map: BROADCOM_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 128,
            tx_hdr_len: 20,
            rx_hdr_len: 16,
            desc_align: 64,
            cmd_transport: CmdTransport::BroadcomDcmd,
        },
        companion_radios: COMPANION_BT41,
    },
    WifiChipDescriptor {
        vendor_name: "Broadcom",
        chip_name: "brcmfmac-bcm4350/4360/4377",
        pci_vendor: PCI_VENDOR_BROADCOM,
        pci_devices: &[0x43A0, 0x43A3, 0x43BA, 0x4464, 0x4488],
        max_gen: WifiGen::Wifi5Ac,
        max_width: ChannelWidth::Mhz80,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ,
        mlo_links: 1,
        firmware_path: "firmware/wifi/broadcom/brcmfmac4350-pcie.bin",
        reg_map: BROADCOM_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 128,
            tx_hdr_len: 20,
            rx_hdr_len: 16,
            desc_align: 64,
            cmd_transport: CmdTransport::BroadcomDcmd,
        },
        companion_radios: COMPANION_NONE,
    },
    WifiChipDescriptor {
        vendor_name: "Broadcom",
        chip_name: "brcmfmac-bcm4387/4388-apple-silicon",
        pci_vendor: PCI_VENDOR_BROADCOM,
        pci_devices: &[0x4425, 0x4433, 0x4434],
        max_gen: WifiGen::Wifi6eAx,
        max_width: ChannelWidth::Mhz160,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 1,
        firmware_path: "firmware/wifi/broadcom/brcmfmac4388-pcie.bin",
        reg_map: BROADCOM_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 256,
            tx_hdr_len: 24,
            rx_hdr_len: 20,
            desc_align: 64,
            cmd_transport: CmdTransport::BroadcomDcmd,
        },
        companion_radios: COMPANION_NONE,
    },
    WifiChipDescriptor {
        vendor_name: "Broadcom",
        chip_name: "brcmfmac-bcm4389-wifi7",
        pci_vendor: PCI_VENDOR_BROADCOM,
        pci_devices: &[0x4435, 0x4438],
        max_gen: WifiGen::Wifi7Be,
        max_width: ChannelWidth::Mhz320,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 2,
        firmware_path: "firmware/wifi/broadcom/brcmfmac4389-pcie.bin",
        reg_map: BROADCOM_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 256,
            tx_hdr_len: 24,
            rx_hdr_len: 24,
            desc_align: 64,
            cmd_transport: CmdTransport::BroadcomDcmd,
        },
        companion_radios: COMPANION_NONE,
    },
    // ==================== 6. MARVELL / NXP (0x11AB / 0x1B4B / 0x1131) ====================
    WifiChipDescriptor {
        vendor_name: "Marvell/NXP",
        chip_name: "mwifiex-88w8897/88w8997",
        pci_vendor: PCI_VENDOR_MARVELL,
        pci_devices: &[0x2B38, 0x2B42],
        max_gen: WifiGen::Wifi5Ac,
        max_width: ChannelWidth::Mhz80,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ,
        mlo_links: 1,
        firmware_path: "firmware/wifi/marvell/pcie8997_combo_v4.bin",
        reg_map: MARVELL_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 128,
            tx_hdr_len: 20,
            rx_hdr_len: 20,
            desc_align: 64,
            cmd_transport: CmdTransport::MarvellHostCmd,
        },
        companion_radios: COMPANION_NONE,
    },
    WifiChipDescriptor {
        vendor_name: "Marvell/NXP",
        chip_name: "nxpwifi-88w9098/iw612",
        pci_vendor: PCI_VENDOR_MARVELL_NXP,
        pci_devices: &[0x2B43, 0x2B44],
        max_gen: WifiGen::Wifi6eAx,
        max_width: ChannelWidth::Mhz160,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 1,
        firmware_path: "firmware/wifi/marvell/pcieuart9098_combo_v1.bin",
        reg_map: MARVELL_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 256,
            tx_hdr_len: 24,
            rx_hdr_len: 24,
            desc_align: 64,
            cmd_transport: CmdTransport::MarvellHostCmd,
        },
        companion_radios: COMPANION_NONE,
    },
    WifiChipDescriptor {
        vendor_name: "Marvell/NXP",
        chip_name: "nxpwifi-iw624-wifi7",
        pci_vendor: PCI_VENDOR_NXP,
        pci_devices: &[0x6240],
        max_gen: WifiGen::Wifi7Be,
        max_width: ChannelWidth::Mhz320,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 2,
        firmware_path: "firmware/wifi/marvell/pcieiw624_combo_v1.bin",
        reg_map: MARVELL_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 256,
            tx_hdr_len: 28,
            rx_hdr_len: 24,
            desc_align: 64,
            cmd_transport: CmdTransport::MarvellHostCmd,
        },
        companion_radios: COMPANION_NONE,
    },
    // ==================== 7. APPLE SILICON (0x106B) ====================
    WifiChipDescriptor {
        vendor_name: "Apple",
        chip_name: "apple-n1-wifi7",
        pci_vendor: PCI_VENDOR_APPLE,
        pci_devices: &[0x0045, 0x0046],
        max_gen: WifiGen::Wifi7Be,
        max_width: ChannelWidth::Mhz320,
        bands_mask: BAND_2_4GHZ | BAND_5GHZ | BAND_6GHZ,
        mlo_links: 2,
        firmware_path: "firmware/wifi/apple/n1_wifi7_bt6.bin",
        reg_map: APPLE_N1_REGS,
        dma_knobs: WifiDmaKnobs {
            ring_depth: 256,
            tx_hdr_len: 28,
            rx_hdr_len: 24,
            desc_align: 64,
            cmd_transport: CmdTransport::AppleN1MsgBuf,
        },
        companion_radios: COMPANION_BT60 | COMPANION_THREAD,
    },
];

/// Returns the full static Wi-Fi 5/6/6E/7/8 chip descriptor table.
pub const fn registry() -> &'static [WifiChipDescriptor] {
    WIFI_CHIP_REGISTRY
}

/// Returns the number of supported silicon vendor families (7).
pub const fn vendor_count() -> usize {
    SUPPORTED_VENDOR_COUNT
}

/// Looks up a PCIe device in `WIFI_CHIP_REGISTRY`.
///
/// 1. Exact `(pci_vendor, pci_device)` match first.
/// 2. If the device is PCI Class `0x02` (Network), Subclass `0x80` (Other / Wireless Controller)
///    from one of our 6 known silicon vendors (e.g. a brand-new SKU or Wi-Fi 8 revision),
///    automatically selects that vendor's newest descriptor so it still binds cleanly!
pub fn lookup_pci(dev: &PciDevice) -> Option<&'static WifiChipDescriptor> {
    for desc in WIFI_CHIP_REGISTRY {
        if desc.pci_vendor == dev.vendor_id && desc.pci_devices.contains(&dev.device_id) {
            return Some(desc);
        }
    }
    if dev.class_code == 0x02 && dev.subclass == 0x80 {
        let mut fallback: Option<&'static WifiChipDescriptor> = None;
        for desc in WIFI_CHIP_REGISTRY {
            if desc.pci_vendor == dev.vendor_id {
                fallback = Some(desc);
            }
        }
        return fallback;
    }
    None
}

/// Returns `true` if `dev` is any supported Wi-Fi 5/6/6E/7/8 PCIe card.
pub fn matches_pci(dev: &PciDevice) -> bool {
    lookup_pci(dev).is_some()
}

/// Looks up a chip descriptor by exact or substring match on `chip_name` (useful for
/// non-PCI integrated platform Wi-Fi SoCs such as `"wcn6450"`).
pub fn lookup_by_name(name: &str) -> Option<&'static WifiChipDescriptor> {
    for desc in WIFI_CHIP_REGISTRY {
        if desc.chip_name.contains(name) {
            return Some(desc);
        }
    }
    None
}

/// Returns the static descriptor for the Qualcomm WCN6450 integrated Wi-Fi 6E SoC (`0x1711_0040`).
pub fn qcom_wcn6450_descriptor() -> &'static WifiChipDescriptor {
    lookup_by_name("wcn6450").expect("WCN6450 descriptor must exist in WIFI_CHIP_REGISTRY")
}

/// Returns the static descriptor for the Apple Silicon N1 custom Wi-Fi 7 + BT 6 + Thread wireless chip.
pub fn apple_n1_descriptor() -> &'static WifiChipDescriptor {
    lookup_by_name("apple-n1-wifi7").expect("Apple N1 descriptor must exist in WIFI_CHIP_REGISTRY")
}

/// Returns the static descriptor for the Qualcomm FastConnect 7900 / WCN7851 integrated Wi-Fi 7
/// SoC on Samsung Galaxy S25 Ultra (`SM-S938W` / `SM8750-AC`).
pub fn qcom_wcn7851_descriptor() -> &'static WifiChipDescriptor {
    lookup_by_name("qcom-wcn7851-wifi7")
        .expect("WCN7851 descriptor must exist in WIFI_CHIP_REGISTRY")
}

/// Returns the static descriptor for the Broadcom BCM4356 Wi-Fi 5 (802.11ac 2x2 80 MHz) + BT 4.1
/// SDIO combo chip on Nintendo Switch 1 (`T210` / `T210B01` SDMMC2 `0x700B_0200`).
pub fn brcm_bcm4356_switch_descriptor() -> &'static WifiChipDescriptor {
    lookup_by_name("brcmfmac-bcm4356-switch")
        .expect("BCM4356 Switch descriptor must exist in WIFI_CHIP_REGISTRY")
}
