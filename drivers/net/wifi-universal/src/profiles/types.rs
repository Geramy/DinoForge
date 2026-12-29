use kernel_net::wifi::{ChannelWidth, WifiGen};

/// PCI Vendor IDs for the 7 major 2015–2026+ Wi-Fi 5/6/6E/7/8 silicon vendors.
pub const PCI_VENDOR_INTEL: u16 = 0x8086;
pub const PCI_VENDOR_QCA_LEGACY: u16 = 0x168C; // Qualcomm Atheros (ath10k)
pub const PCI_VENDOR_QUALCOMM: u16 = 0x17CB; // Qualcomm (ath11k / ath12k)
pub const PCI_VENDOR_MEDIATEK: u16 = 0x14C3; // MediaTek (mt7921 / mt7922 / mt7925 / Filogic)
pub const PCI_VENDOR_REALTEK: u16 = 0x10EC; // Realtek (rtw88 / rtw89)
pub const PCI_VENDOR_BROADCOM: u16 = 0x14E4; // Broadcom (brcmfmac / Apple Silicon)
pub const PCI_VENDOR_MARVELL: u16 = 0x11AB; // Marvell (mwifiex 88W8897 / 88W8997)
pub const PCI_VENDOR_MARVELL_NXP: u16 = 0x1B4B; // Marvell/NXP (88W9098 / IW612)
pub const PCI_VENDOR_NXP: u16 = 0x1131; // NXP Semiconductors (IW624 Wi-Fi 7)
pub const PCI_VENDOR_APPLE: u16 = 0x106B; // Apple Silicon custom wireless (N1 Wi-Fi 7 / BT 6 / Thread)

/// Probed platform MMIO base address of Qualcomm WCN6450 integrated Wi-Fi 6E SoC on SM7635
/// (Motorola Edge 70 Fusion `marvel`).
pub const QCOM_WCN6450_MMIO_BASE: u64 = 0x1711_0040;
/// Synthetic platform device ID used to identify Qualcomm WCN6450 in `WIFI_CHIP_REGISTRY`.
pub const PCI_DEVICE_QCOM_WCN6450: u16 = 0x6450;
/// Device ID for Qualcomm FastConnect 7900 / WCN7851 integrated Wi-Fi 7 SoC on Samsung Galaxy
/// S25 Ultra (`SM-S938W` / `SM8750-AC`).
pub const PCI_DEVICE_QCOM_WCN7851: u16 = 0x7851;
/// Nintendo Switch 1 (`HAC-001` / `T210` & `T210B01`) Broadcom BCM4356 SDIO Wi-Fi 5 + BT 4.1
/// attached to Tegra210 SDMMC2 (`0x700B_0200`).
pub const TEGRA_SWITCH_WIFI_SDMMC2_BASE: u64 = 0x700B_0200;
pub const PCI_DEVICE_BRCM_BCM4356: u16 = 0x4356;

/// Companion wireless radio capability bitmask (`WifiChipDescriptor::companion_radios`).
pub const COMPANION_NONE: u8 = 0;
pub const COMPANION_BT54: u8 = 1 << 0;
pub const COMPANION_BT60: u8 = 1 << 1;
pub const COMPANION_THREAD: u8 = 1 << 2;
pub const COMPANION_BT41: u8 = 1 << 3;

/// Number of distinct Wi-Fi silicon vendor families supported by `WIFI_CHIP_REGISTRY`.
pub const SUPPORTED_VENDOR_COUNT: usize = 7;

/// Vendor firmware control-plane wire framing style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdTransport {
    /// Intel `iwlwifi` Host Command (HCMD: group_id, cmd_id, flags, seq, len)
    IntelHcmd,
    /// Qualcomm `ath10k`/`ath11k`/`ath12k` WMI over HTC/CE (service_id, wmi_cmd_id, len)
    QcomWmiHtc,
    /// MediaTek `mt76` WFSYS MCU command (txd_len, pkt_type=MCU, cid, ext_cid, seq)
    MediatekWfsysMcu,
    /// Realtek `rtw88`/`rtw89` Host-to-Chip (H2C: class, func, len, seq)
    RealtekH2c,
    /// Broadcom `brcmfmac` MsgBuf DCMD (cmd_id, len, flags, req_id)
    BroadcomDcmd,
    /// Marvell / NXP `mwifiex`/`nxpwifi` HostCmd (cmd_code, size, seq, result)
    MarvellHostCmd,
    /// Apple Silicon N1 custom wireless MsgBuf / RTKit command framing (Wi-Fi 7 + BT 6 + Thread)
    AppleN1MsgBuf,
}

impl CmdTransport {
    pub const fn tag(&self) -> u16 {
        match self {
            CmdTransport::IntelHcmd => 0x8086,
            CmdTransport::QcomWmiHtc => 0x17CB,
            CmdTransport::MediatekWfsysMcu => 0x14C3,
            CmdTransport::RealtekH2c => 0x10EC,
            CmdTransport::BroadcomDcmd => 0x14E4,
            CmdTransport::MarvellHostCmd => 0x11AB,
            CmdTransport::AppleN1MsgBuf => 0x106B,
        }
    }
}

/// Declarative MMIO register offsets & bitmasks — the ONLY hardware addresses needed per family.
#[derive(Debug, Clone, Copy)]
pub struct WifiRegKnobs {
    pub bar_idx: u8,
    pub mmio_len: usize,
    pub reset_reg: u64,
    pub reset_val: u32,
    pub fw_dma_lo_reg: u64,
    pub fw_dma_hi_reg: u64,
    pub fw_len_reg: u64,
    pub fw_boot_reg: u64,
    pub fw_boot_val: u32,
    pub irq_mask_reg: u64,
    pub irq_disable_val: u32,
    pub cmd_ring_lo_reg: u64,
    pub cmd_doorbell_reg: u64,
    pub tx_ring_lo_reg: u64,
    pub tx_doorbell_reg: u64,
    pub rx_ring_lo_reg: u64,
    pub rx_doorbell_reg: u64,
    pub status_reg: u64,
    pub ready_mask: u32,
}

/// Declarative DMA ring & TX/RX vendor header geometry.
#[derive(Debug, Clone, Copy)]
pub struct WifiDmaKnobs {
    pub ring_depth: u16,
    pub tx_hdr_len: u8,
    pub rx_hdr_len: u8,
    pub desc_align: u16,
    pub cmd_transport: CmdTransport,
}

/// Declarative per-chip-family hardware profile (~25 lines to add any new Wi-Fi 5/6/6E/7/8 card).
#[derive(Debug, Clone, Copy)]
pub struct WifiChipDescriptor {
    pub vendor_name: &'static str,
    pub chip_name: &'static str,
    pub pci_vendor: u16,
    pub pci_devices: &'static [u16],
    pub max_gen: WifiGen,
    pub max_width: ChannelWidth,
    pub bands_mask: u8,
    pub mlo_links: u8,
    pub firmware_path: &'static str,
    pub reg_map: WifiRegKnobs,
    pub dma_knobs: WifiDmaKnobs,
    /// Companion co-packaged radio capabilities (`COMPANION_BT54`, `COMPANION_BT60`, `COMPANION_THREAD`).
    pub companion_radios: u8,
}

impl WifiChipDescriptor {
    #[inline]
    pub const fn supports_bt6(&self) -> bool {
        (self.companion_radios & COMPANION_BT60) != 0
    }

    #[inline]
    pub const fn supports_thread(&self) -> bool {
        (self.companion_radios & COMPANION_THREAD) != 0
    }
}

// ---------------------------------------------------------------------------
// Shared per-vendor MMIO register knob templates
// ---------------------------------------------------------------------------

pub(super) const INTEL_REGS: WifiRegKnobs = WifiRegKnobs {
    bar_idx: 0,
    mmio_len: 0x2000,
    reset_reg: 0x0020,        // CSR_RESET
    reset_val: 0x0000_0080,   // CSR_RESET_REG_FLAG_SW_RESET
    fw_dma_lo_reg: 0x0400,    // FH_TCSR_CHNL_TX_BUF_STS_REG
    fw_dma_hi_reg: 0x0404,
    fw_len_reg: 0x0408,
    fw_boot_reg: 0x0020,      // CSR_RESET release uCode
    fw_boot_val: 0x0000_0000,
    irq_mask_reg: 0x000C,     // CSR_INT_MASK
    irq_disable_val: 0x0000_0000,
    cmd_ring_lo_reg: 0x1C00,  // TFH_CBBC_QUEUE0
    cmd_doorbell_reg: 0x1F00, // HBUS_TARG_WRPTR (Q0)
    tx_ring_lo_reg: 0x1C08,   // TFH_CBBC_QUEUE1
    tx_doorbell_reg: 0x1F04,  // HBUS_TARG_WRPTR (Q1)
    rx_ring_lo_reg: 0x1D00,   // RFH_Q0_FRBDCB_BA_LSB
    rx_doorbell_reg: 0x1D80,  // RFH_Q0_FRBDCB_WIDX
    status_reg: 0x0024,       // CSR_GP_CNTRL
    ready_mask: 0x0000_0008,  // CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY
};

pub(super) const QCOM_REGS: WifiRegKnobs = WifiRegKnobs {
    bar_idx: 0,
    mmio_len: 0x40000,
    reset_reg: 0x0080,        // SOC_GLOBAL_RESET
    reset_val: 0x0000_0001,
    fw_dma_lo_reg: 0x0B00,    // MHI_BHI_IMGADDR_LOW
    fw_dma_hi_reg: 0x0B04,    // MHI_BHI_IMGADDR_HIGH
    fw_len_reg: 0x0B08,       // MHI_BHI_IMGSIZE
    fw_boot_reg: 0x0B10,      // MHI_BHI_IMGTXDB
    fw_boot_val: 0x0000_0001,
    irq_mask_reg: 0x0040,     // PCIE_INTR_ENABLE
    irq_disable_val: 0x0000_0000,
    cmd_ring_lo_reg: 0x1000,  // CE0 SRC_RING_BASE_LSB (WMI)
    cmd_doorbell_reg: 0x1018, // CE0 SRC_RING_HP
    tx_ring_lo_reg: 0x1400,   // HAL_TCL1_RING_BASE_LSB
    tx_doorbell_reg: 0x1418,  // HAL_TCL1_RING_HP
    rx_ring_lo_reg: 0x1800,   // HAL_REO2SW1_RING_BASE_LSB
    rx_doorbell_reg: 0x1818,  // HAL_REO2SW1_RING_TP
    status_reg: 0x0B14,       // MHI_BHI_EXECENV
    ready_mask: 0x0000_0002,  // AMSS mission mode ready
};

pub(super) const MEDIATEK_REGS: WifiRegKnobs = WifiRegKnobs {
    bar_idx: 0,
    mmio_len: 0x100000,
    reset_reg: 0x0208,        // WFDMA_GLO_CFG
    reset_val: 0x0000_0000,
    fw_dma_lo_reg: 0x0300,    // WFDMA_TX_RING15_BASE (FWDL)
    fw_dma_hi_reg: 0x0304,
    fw_len_reg: 0x0308,
    fw_boot_reg: 0x030C,      // WFDMA_TX_RING15_CIDX
    fw_boot_val: 0x0000_0001,
    irq_mask_reg: 0x0204,     // WFDMA_HOST_INT_ENA
    irq_disable_val: 0x0000_0000,
    cmd_ring_lo_reg: 0x0310,  // WFDMA_TX_RING16_BASE (MCU WM)
    cmd_doorbell_reg: 0x031C, // WFDMA_TX_RING16_CIDX
    tx_ring_lo_reg: 0x0320,   // WFDMA_TX_RING0_BASE (Data)
    tx_doorbell_reg: 0x032C,  // WFDMA_TX_RING0_CIDX
    rx_ring_lo_reg: 0x0500,   // WFDMA_RX_RING0_BASE
    rx_doorbell_reg: 0x050C,  // WFDMA_RX_RING0_CIDX
    status_reg: 0x0208,       // WFDMA_GLO_CFG
    ready_mask: 0x0000_0005,  // TX_DMA_EN | RX_DMA_EN
};

pub(super) const REALTEK_REGS: WifiRegKnobs = WifiRegKnobs {
    bar_idx: 2,
    mmio_len: 0x10000,
    reset_reg: 0x0004,        // R_AX_SYS_FUNC_EN
    reset_val: 0x0000_0000,
    fw_dma_lo_reg: 0x1000,    // R_AX_FWDL_BD_DESA_L
    fw_dma_hi_reg: 0x1004,
    fw_len_reg: 0x1008,
    fw_boot_reg: 0x0080,      // R_AX_WCPU_FW_CTRL
    fw_boot_val: 0x0000_0001,
    irq_mask_reg: 0x0108,     // R_AX_PCIE_HIMR00
    irq_disable_val: 0x0000_0000,
    cmd_ring_lo_reg: 0x1040,  // R_AX_H2C_TXBD_DESA_L
    cmd_doorbell_reg: 0x104C, // R_AX_H2C_TXBD_IDX
    tx_ring_lo_reg: 0x1080,   // R_AX_ACH0_TXBD_DESA_L
    tx_doorbell_reg: 0x108C,  // R_AX_ACH0_TXBD_IDX
    rx_ring_lo_reg: 0x1100,   // R_AX_RXQ_RXBD_DESA_L
    rx_doorbell_reg: 0x110C,  // R_AX_RXQ_RXBD_IDX
    status_reg: 0x0080,       // R_AX_WCPU_FW_CTRL
    ready_mask: 0x0000_0040,  // B_AX_WCPU_FWDL_EN
};

pub(super) const BROADCOM_REGS: WifiRegKnobs = WifiRegKnobs {
    bar_idx: 0,
    mmio_len: 0x8000,
    reset_reg: 0x0800,        // AI_RESETCTRL
    reset_val: 0x0000_0001,
    fw_dma_lo_reg: 0x0040,    // PCIE_SHARED_RAM_ADDR_LO
    fw_dma_hi_reg: 0x0044,
    fw_len_reg: 0x0048,
    fw_boot_reg: 0x0050,      // H2D_MAILBOX_DATA
    fw_boot_val: 0x0000_0001,
    irq_mask_reg: 0x0024,     // PCIE_MB_INTMASK
    irq_disable_val: 0x0000_0000,
    cmd_ring_lo_reg: 0x0100,  // MSGBUF_H2D_CTRL_RING_BASE
    cmd_doorbell_reg: 0x0108, // MSGBUF_H2D_CTRL_WR_IDX
    tx_ring_lo_reg: 0x0120,   // MSGBUF_H2D_TXFLOW_RING_BASE
    tx_doorbell_reg: 0x0128,  // MSGBUF_H2D_TXFLOW_WR_IDX
    rx_ring_lo_reg: 0x0140,   // MSGBUF_D2H_RXCPL_RING_BASE
    rx_doorbell_reg: 0x0148,  // MSGBUF_D2H_RXCPL_RD_IDX
    status_reg: 0x0054,       // D2H_MAILBOX_DATA
    ready_mask: 0x0000_0001,  // FW_READY
};

pub(super) const MARVELL_REGS: WifiRegKnobs = WifiRegKnobs {
    bar_idx: 0,
    mmio_len: 0x10000,
    reset_reg: 0x0C34,        // PCIE_CPU_INT_EVENT (FLR/reset)
    reset_val: 0x0000_0008,
    fw_dma_lo_reg: 0x0D00,    // PCIE_SCRATCH_0 / FWDL DMA
    fw_dma_hi_reg: 0x0D04,
    fw_len_reg: 0x0D08,
    fw_boot_reg: 0x0C34,      // PCIE_CPU_INT_EVENT (FW_DNLD)
    fw_boot_val: 0x0000_0001,
    irq_mask_reg: 0x0C3C,     // PCIE_HOST_INT_MASK
    irq_disable_val: 0x0000_0000,
    cmd_ring_lo_reg: 0x0D10,  // CMD_BD_ADDR_LO
    cmd_doorbell_reg: 0x0C34, // PCIE_CPU_INT_EVENT
    tx_ring_lo_reg: 0x0D20,   // TXBD_RING_BASE_LO
    tx_doorbell_reg: 0x0D28,  // TXBD_WRPTR
    rx_ring_lo_reg: 0x0D30,   // RXBD_RING_BASE_LO
    rx_doorbell_reg: 0x0D38,  // RXBD_RDPTR
    status_reg: 0x0CF0,       // PCIE_SCRATCH_2 (FW_READY signature)
    ready_mask: 0x0000_FEDC,
};

pub(super) const APPLE_N1_REGS: WifiRegKnobs = WifiRegKnobs {
    bar_idx: 0,
    mmio_len: 0x10000,
    reset_reg: 0x0800,        // N1_RESET_CTRL
    reset_val: 0x0000_0001,
    fw_dma_lo_reg: 0x0040,    // N1_FW_IMG_ADDR_LO
    fw_dma_hi_reg: 0x0044,    // N1_FW_IMG_ADDR_HI
    fw_len_reg: 0x0048,       // N1_FW_IMG_LEN
    fw_boot_reg: 0x0050,      // N1_H2D_BOOT_DOORBELL
    fw_boot_val: 0x0000_0001,
    irq_mask_reg: 0x0024,     // N1_IRQ_MASK
    irq_disable_val: 0x0000_0000,
    cmd_ring_lo_reg: 0x0200,  // N1_H2D_CTRL_RING_BASE
    cmd_doorbell_reg: 0x0208, // N1_H2D_CTRL_WR_IDX
    tx_ring_lo_reg: 0x0220,   // N1_H2D_TX_RING_BASE
    tx_doorbell_reg: 0x0228,  // N1_H2D_TX_WR_IDX
    rx_ring_lo_reg: 0x0240,   // N1_D2H_RX_RING_BASE
    rx_doorbell_reg: 0x0248,  // N1_D2H_RX_RD_IDX
    status_reg: 0x0054,       // N1_D2H_STATUS
    ready_mask: 0x0000_0001,  // N1_FW_READY
};

// ---------------------------------------------------------------------------
// Complete 2015–2026+ Wi-Fi 5 / 6 / 6E / 7 / 8 Chip Registry (7 Vendors, 23 Families)
// ---------------------------------------------------------------------------

