use super::cpas_phy::*;
use kernel_hal::HalError;

/// Physical TFE CSID front-end index on SM7635 (`tfe_csid0..2`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TfeCsidIndex {
    Csid0 = 0,
    Csid1 = 1,
    Csid2 = 2,
}

impl TfeCsidIndex {
    pub const fn phys_base(self) -> u64 {
        match self {
            TfeCsidIndex::Csid0 => CAM_TFE_CSID0_BASE,
            TfeCsidIndex::Csid1 => CAM_TFE_CSID1_BASE,
            TfeCsidIndex::Csid2 => CAM_TFE_CSID2_BASE,
        }
    }
}

/// MIPI CSI-2 RAW Bayer pixel packing formats supported by TFE CSID RDI + Bus Write Master.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawPixelFormat {
    /// MIPI CSI-2 packed RAW10 (DT=0x2B, 5 bytes per 4 pixels)
    Raw10MipiPacked,
    /// MIPI CSI-2 packed RAW12 (DT=0x2C, 3 bytes per 2 pixels)
    Raw12MipiPacked,
    /// Unpacked 16-bit container RAW10 (DT=0x2B, 2 bytes per pixel)
    Raw10Plain16,
    /// Unpacked 16-bit container RAW12 (DT=0x2C, 2 bytes per pixel)
    Raw12Plain16,
}

impl RawPixelFormat {
    /// MIPI CSI-2 Data Type (DT) byte for packet header filtering.
    pub const fn mipi_data_type(self) -> u8 {
        match self {
            RawPixelFormat::Raw10MipiPacked | RawPixelFormat::Raw10Plain16 => 0x2B,
            RawPixelFormat::Raw12MipiPacked | RawPixelFormat::Raw12Plain16 => 0x2C,
        }
    }

    /// TFE CSID RDI decode format code (`DECODE_FORMAT`).
    pub const fn decode_format_code(self) -> u32 {
        match self {
            RawPixelFormat::Raw10MipiPacked => 0x1,
            RawPixelFormat::Raw12MipiPacked => 0x2,
            RawPixelFormat::Raw10Plain16 => 0x1,
            RawPixelFormat::Raw12Plain16 => 0x2,
        }
    }

    /// TFE Bus Write Master packer format code (`PACKER_CFG`).
    pub const fn packer_cfg(self) -> u32 {
        match self {
            RawPixelFormat::Raw10MipiPacked => 0x1,
            RawPixelFormat::Raw12MipiPacked => 0x2,
            RawPixelFormat::Raw10Plain16 => 0x6,
            RawPixelFormat::Raw12Plain16 => 0x6,
        }
    }

    /// Exact active row payload bytes (before 16-byte DMA stride alignment).
    pub const fn raw_row_bytes(self, width: u16) -> u32 {
        let w = width as u32;
        match self {
            RawPixelFormat::Raw10MipiPacked => (w * 5).div_ceil(4),
            RawPixelFormat::Raw12MipiPacked => (w * 3).div_ceil(2),
            RawPixelFormat::Raw10Plain16 | RawPixelFormat::Raw12Plain16 => w * 2,
        }
    }

    /// 16-byte aligned DMA row stride in bytes for TFE Bus Write Master.
    pub const fn dma_stride_bytes(self, width: u16) -> u32 {
        let b = self.raw_row_bytes(width);
        (b + 15) & !15
    }

    /// Total DMA frame buffer size in bytes.
    pub const fn frame_bytes(self, width: u16, height: u16) -> usize {
        (self.dma_stride_bytes(width) as usize) * (height as usize)
    }
}

// --- TFE CSID Register Offsets ---
pub const CSID_HW_VERSION: u64 = 0x0000;
pub const CSID_CFG0: u64 = 0x0004;
pub const CSID_RST_STROBES: u64 = 0x0010;
pub const CSID_IRQ_CMD: u64 = 0x0014;
pub const CSID_TOP_IRQ_STATUS: u64 = 0x007C;
pub const CSID_TOP_IRQ_MASK: u64 = 0x0080;
pub const CSID_TOP_IRQ_CLEAR: u64 = 0x0084;

pub const CSID_CSI2_RX_CFG0: u64 = 0x0100;
pub const CSID_CSI2_RX_CFG1: u64 = 0x0104;
pub const CSID_CSI2_RX_IRQ_STATUS: u64 = 0x0108;
pub const CSID_CSI2_RX_IRQ_MASK: u64 = 0x010C;
pub const CSID_CSI2_RX_IRQ_CLEAR: u64 = 0x0110;

pub const CSID_RDI0_CFG0: u64 = 0x0300;
pub const CSID_RDI0_CFG1: u64 = 0x0304;
pub const CSID_RDI0_CTRL: u64 = 0x0308;
pub const CSID_RDI0_FRM_DROP_PATTERN: u64 = 0x030C;
pub const CSID_RDI0_FRM_DROP_PERIOD: u64 = 0x0310;
pub const CSID_RDI0_H_CROP: u64 = 0x0318;
pub const CSID_RDI0_V_CROP: u64 = 0x031C;
pub const CSID_RDI0_TS_CURR0_SOF: u64 = 0x0320;
pub const CSID_RDI0_TS_CURR1_SOF: u64 = 0x0324;
pub const CSID_RDI0_TS_PREV0_EOF: u64 = 0x0328;
pub const CSID_RDI0_TS_PREV1_EOF: u64 = 0x032C;
pub const CSID_RDI0_IRQ_STATUS: u64 = 0x0330;
pub const CSID_RDI0_IRQ_MASK: u64 = 0x0334;
pub const CSID_RDI0_IRQ_CLEAR: u64 = 0x0338;

// --- TFE Bus Write Master (WM0) Ping-Pong DMA Registers ---
pub const TFE_BUS_WR_IRQ_STATUS: u64 = 0x0818;
pub const TFE_BUS_WR_IRQ_MASK: u64 = 0x081C;
pub const TFE_BUS_WR_IRQ_CLEAR: u64 = 0x0820;
pub const TFE_BUS_WR_WM0_CFG: u64 = 0x0900;
pub const TFE_BUS_WR_WM0_IMAGE_ADDR: u64 = 0x0904;
pub const TFE_BUS_WR_WM0_IMAGE_ADDR_HI: u64 = 0x0908;
pub const TFE_BUS_WR_WM0_FRAME_INCR: u64 = 0x090C;
pub const TFE_BUS_WR_WM0_IMAGE_CFG_0: u64 = 0x0910;
pub const TFE_BUS_WR_WM0_IMAGE_CFG_1: u64 = 0x0914;
pub const TFE_BUS_WR_WM0_IMAGE_CFG_2: u64 = 0x0918;
pub const TFE_BUS_WR_WM0_PACKER_CFG: u64 = 0x091C;
pub const TFE_BUS_WR_WM0_PING_ADDR: u64 = 0x0920;
pub const TFE_BUS_WR_WM0_PONG_ADDR: u64 = 0x0924;
pub const TFE_BUS_WR_WM0_PING_PONG_STATUS: u64 = 0x0928;

// --- Bitmasks ---
pub const CSID_TOP_IRQ_RST_DONE: u32 = 1 << 0;
pub const CSID_RDI_IRQ_SOF: u32 = 1 << 2;
pub const CSID_RDI_IRQ_EOF: u32 = 1 << 3;
pub const CSID_RDI_IRQ_OVERFLOW: u32 = 1 << 6;
pub const TFE_BUS_WR_IRQ_COMP_BUF_DONE: u32 = 1 << 0;
pub const TFE_BUS_WR_IRQ_WM0_EOF: u32 = 1 << 4;

pub const CSID_RDI_CTRL_HALT_IMMEDIATE: u32 = 0x0;
pub const CSID_RDI_CTRL_RESUME_FRAME_BOUNDARY: u32 = 0x3;
pub const TFE_WM0_CFG_ENABLE_PING_PONG: u32 = (1 << 0) | (1 << 1); // EN | PING_PONG_MODE

/// Number of DMA frame buffer slots in a zero-alloc `PingPongFrameRing`.
pub const PING_PONG_RING_SLOTS: usize = 4;

/// Configuration for one TFE CSID RAW Bayer capture pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TfeCsidConfig {
    pub phy_idx: CsiPhyIndex,
    pub phy_mode: MipiPhyMode,
    pub num_lanes: u8,
    pub virtual_channel: u8,
    pub width: u16,
    pub height: u16,
    pub format: RawPixelFormat,
}

/// Completed DMA frame metadata emitted on each TFE CSID / Bus Write Master EOF interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletedFrame {
    pub csid: TfeCsidIndex,
    pub slot: u8,
    pub phys_addr: u64,
    pub frame_seq: u64,
    pub sof_timestamp_ns: u64,
    pub eof_timestamp_ns: u64,
    pub width: u16,
    pub height: u16,
    pub stride_bytes: u32,
    pub format: RawPixelFormat,
}

/// Static function pointer hook invoked on EOF IRQ (zero `dyn`, `#![no_std]`).
pub type EofCallback = fn(TfeCsidIndex, &CompletedFrame);

/// Fixed-capacity DMA Write Master Ping-Pong Frame Buffer Ring.
#[derive(Debug, Clone, Copy)]
pub struct PingPongFrameRing {
    pub addrs: [u64; PING_PONG_RING_SLOTS],
    pub count: usize,
    pub ping_slot: usize,
    pub pong_slot: usize,
    pub next_slot: usize,
    pub active_is_pong: bool,
    pub frame_seq: u64,
    pub overflow_drops: u64,
}

impl PingPongFrameRing {
    pub const fn empty() -> Self {
        Self {
            addrs: [0; PING_PONG_RING_SLOTS],
            count: 0,
            ping_slot: 0,
            pong_slot: 1,
            next_slot: 0,
            active_is_pong: false,
            frame_seq: 0,
            overflow_drops: 0,
        }
    }

    /// Initializes the ring with 2..=4 16-byte-aligned physical DMA buffer addresses.
    pub fn init(&mut self, addrs: &[u64]) -> Result<(u64, u64), HalError> {
        if addrs.len() < 2 || addrs.len() > PING_PONG_RING_SLOTS {
            return Err(HalError::InvalidAlignment);
        }
        for &a in addrs {
            if a == 0 || (a & 0xF) != 0 {
                return Err(HalError::InvalidAlignment);
            }
        }
        self.addrs = [0; PING_PONG_RING_SLOTS];
        for (i, &a) in addrs.iter().enumerate() {
            self.addrs[i] = a;
        }
        self.count = addrs.len();
        self.ping_slot = 0;
        self.pong_slot = 1;
        self.next_slot = 2 % self.count;
        self.active_is_pong = false;
        self.frame_seq = 0;
        self.overflow_drops = 0;
        Ok((self.addrs[0], self.addrs[1]))
    }

    /// Advances the ping-pong ring on EOF, returning `(completed_slot, completed_addr, reloaded_is_pong, reload_addr)`.
    pub fn advance_on_eof(&mut self) -> Option<(u8, u64, bool, u64)> {
        if self.count < 2 {
            return None;
        }
        let completed_is_pong = self.active_is_pong;
        let completed_slot = if completed_is_pong {
            self.pong_slot
        } else {
            self.ping_slot
        };
        let completed_addr = self.addrs[completed_slot];

        // Queue next free ring slot into the just-completed ping or pong register
        let reload_slot = self.next_slot;
        let reload_addr = self.addrs[reload_slot];
        if completed_is_pong {
            self.pong_slot = reload_slot;
        } else {
            self.ping_slot = reload_slot;
        }
        self.next_slot = (self.next_slot + 1) % self.count;
        self.active_is_pong = !completed_is_pong;
        self.frame_seq = self.frame_seq.wrapping_add(1);

        Some((
            completed_slot as u8,
            completed_addr,
            completed_is_pong,
            reload_addr,
        ))
    }
}

