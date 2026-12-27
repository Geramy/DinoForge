//! USB4 NHI BAR0 MMIO register offsets, ring descriptors, config-space selectors, and PDF opcodes.

use kernel_driver_kit::usb4_crtp::Usb4LinkSpeed;

pub const NHI_RING_SIZE: usize = 16;
pub(crate) const NHI_PAGE_SIZE: usize = 4096;

// USB4 NHI BAR0 MMIO register offsets (USB4 Host Interface Specification)
pub const NHI_REG_TX_RING_BASE: u64 = 0x00000;
pub const NHI_REG_RX_RING_BASE: u64 = 0x08000;
pub const NHI_REG_TX_OPTIONS_BASE: u64 = 0x19800;
pub const NHI_REG_RX_OPTIONS_BASE: u64 = 0x29800;

pub const NHI_RING_OPT_RAW: u32 = 1 << 30;
pub const NHI_RING_OPT_VALID: u32 = 1 << 31;

// USB4 Control-Channel Protocol Defined Field (PDF) values
pub const USB4_PDF_READ_REQ: u8 = 1;
pub const USB4_PDF_WRITE_REQ: u8 = 2;
pub const USB4_PDF_NOTIFY: u8 = 3;
pub const USB4_PDF_NOTIFY_ACK: u8 = 4;
pub const USB4_PDF_HOT_PLUG: u8 = 5;

/// Apple Silicon DART IOMMU page granule (16 KiB) and stream count limit.
pub const APPLE_DART_PAGE_SIZE: usize = 16384;
pub const APPLE_DART_MAX_STREAMS: u16 = 16;

/// USB4 Adapter Configuration Space DWORD offset for Gen4 / TB5 lane asymmetry control
/// (`LANE_ADP_CS_1` / `ROUTER_CS_26` asymmetric transition request).
pub const USB4_LANE_ASYM_CTRL_DW: u16 = 0x1A;

/// Active USB4 / Thunderbolt 5 lane link bandwidth mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usb4LaneMode {
    /// USB4 v1 / Thunderbolt 4 symmetric 40 Gb/s (2 TX + 2 RX @ 20 Gb/s).
    Gen3Symmetric40Gbps,
    /// USB4 v2 / Thunderbolt 5 symmetric 80 Gb/s (2 TX + 2 RX @ 40 Gb/s PAM3).
    Gen4Symmetric80Gbps,
    /// Thunderbolt 5 Bandwidth Boost asymmetric 120 Gb/s TX / 40 Gb/s RX (3 TX + 1 RX @ 40 Gb/s).
    Tb5Asymmetric120Tx40Rx,
    /// Thunderbolt 5 Reverse Boost asymmetric 40 Gb/s TX / 120 Gb/s RX (1 TX + 3 RX @ 40 Gb/s).
    Tb5Asymmetric40Tx120Rx,
}

impl Usb4LaneMode {
    pub const fn tx_gbps(self) -> u16 {
        match self {
            Self::Gen3Symmetric40Gbps => 40,
            Self::Gen4Symmetric80Gbps => 80,
            Self::Tb5Asymmetric120Tx40Rx => 120,
            Self::Tb5Asymmetric40Tx120Rx => 40,
        }
    }

    pub const fn rx_gbps(self) -> u16 {
        match self {
            Self::Gen3Symmetric40Gbps => 40,
            Self::Gen4Symmetric80Gbps => 80,
            Self::Tb5Asymmetric120Tx40Rx => 40,
            Self::Tb5Asymmetric40Tx120Rx => 120,
        }
    }

    pub const fn is_asymmetric(self) -> bool {
        matches!(
            self,
            Self::Tb5Asymmetric120Tx40Rx | Self::Tb5Asymmetric40Tx120Rx
        )
    }

    pub const fn link_speed(self) -> Usb4LinkSpeed {
        match self {
            Self::Gen3Symmetric40Gbps => Usb4LinkSpeed::Gen3_40Gbps,
            Self::Gen4Symmetric80Gbps => Usb4LinkSpeed::Gen4_80Gbps,
            Self::Tb5Asymmetric120Tx40Rx | Self::Tb5Asymmetric40Tx120Rx => {
                Usb4LinkSpeed::Tb5Asym120Gbps
            }
        }
    }

    /// Encodes the USB4 v2 lane transition control DWORD for Configuration Space programming.
    pub const fn encode_cs_ctrl_word(self) -> u32 {
        match self {
            Self::Gen3Symmetric40Gbps => 0x0000_0001,
            Self::Gen4Symmetric80Gbps => 0x0000_0002,
            Self::Tb5Asymmetric120Tx40Rx => 0x8003_0001, // bit 31 = asym boost enable, 3 TX / 1 RX
            Self::Tb5Asymmetric40Tx120Rx => 0x8001_0003, // bit 31 = asym boost enable, 1 TX / 3 RX
        }
    }
}

/// USB4 Router Configuration Space selector (2-bit `CS` field in Config Packet header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Usb4ConfigSpace {
    Path = 0,
    Adapter = 1,
    Router = 2,
    Counters = 3,
}

impl Usb4ConfigSpace {
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x3 {
            0 => Self::Path,
            1 => Self::Adapter,
            2 => Self::Router,
            _ => Self::Counters,
        }
    }
}

/// 16-byte USB4 NHI Hardware Ring Descriptor (USB4 Host Interface Spec Section 4.1).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NhiRingDesc {
    pub phys_lo: u32,
    pub phys_hi: u32,
    pub attributes: u32, // len[11:0], eof[15:12], sof[19:16], flags[31:20]
    pub time: u32,
}

const _: () = assert!(core::mem::size_of::<NhiRingDesc>() == 16);

impl NhiRingDesc {
    pub const fn new(phys: u64, byte_len: u16, pdf: u8) -> Self {
        let attr = ((byte_len as u32) & 0xFFF)
            | (((pdf as u32) & 0xF) << 12)
            | (((pdf as u32) & 0xF) << 16)
            | (1u32 << 21); // DESC_REQ_STS
        Self {
            phys_lo: phys as u32,
            phys_hi: (phys >> 32) as u32,
            attributes: attr,
            time: 0,
        }
    }
}
