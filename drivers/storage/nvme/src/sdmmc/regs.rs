//! Tegra210 SDHCI v3 / SDMMC register map, bitmasks, slot descriptors, and zero-`dyn` bus trait.

use kernel_driver_kit::mmio::MmioRegion;

/// Tegra210 physical MMIO base addresses for Switch 1 SDMMC slots.
pub const TEGRA_SDMMC1_MMIO_BASE: u64 = 0x700B_0000;
pub const TEGRA_SDMMC4_MMIO_BASE: u64 = 0x700B_0600;

/// Standard SDHCI v3 / Tegra210 SDMMC MMIO register offsets.
pub const SDHCI_DMA_ADDR: u64 = 0x00;
pub const SDHCI_BLK_SIZE: u64 = 0x04;
pub const SDHCI_BLK_COUNT: u64 = 0x06;
pub const SDHCI_ARGUMENT: u64 = 0x08;
pub const SDHCI_TRANSFER_MODE: u64 = 0x0C;
pub const SDHCI_COMMAND: u64 = 0x0E;
pub const SDHCI_RESPONSE0: u64 = 0x10;
pub const SDHCI_RESPONSE1: u64 = 0x14;
pub const SDHCI_RESPONSE2: u64 = 0x18;
pub const SDHCI_RESPONSE3: u64 = 0x1C;
pub const SDHCI_BUFFER_DATA: u64 = 0x20;
pub const SDHCI_PRESENT_STATE: u64 = 0x24;
pub const SDHCI_HOST_CTRL: u64 = 0x28;
pub const SDHCI_PWR_CTRL: u64 = 0x29;
pub const SDHCI_CLK_CTRL: u64 = 0x2C;
pub const SDHCI_TIMEOUT_CTRL: u64 = 0x2E;
pub const SDHCI_SW_RESET: u64 = 0x2F;
pub const SDHCI_INT_STATUS: u64 = 0x30;
pub const SDHCI_INT_ENABLE: u64 = 0x34;
pub const SDHCI_INT_SIG_ENABLE: u64 = 0x38;
pub const SDHCI_HOST_CTRL2: u64 = 0x3E;
pub const SDHCI_CAPABILITIES: u64 = 0x40;

/// Tegra210 vendor SDMMC MMIO register offsets (`0x100..0x1FC`).
pub const TEGRA_SDMMC_VENDOR_CLOCK_CNTRL: u64 = 0x100;
pub const TEGRA_SDMMC_VENDOR_DLLCAL_CFG: u64 = 0x1B0;
pub const TEGRA_SDMMC_VENDOR_TUNING_CTRL0: u64 = 0x1C0;
pub const TEGRA_SDMMC_VENDOR_TUNING_CTRL1: u64 = 0x1C4;

/// Tegra210 vendor tuning control bitmasks.
pub const TEGRA_SDMMC_TUNING_TAP_HW_UPDATED: u32 = 1 << 17;

/// SDHCI Transfer Mode register (`0x0C`) bitmasks.
pub const SDHCI_TRNS_DMA: u16 = 1 << 0;
pub const SDHCI_TRNS_BLK_CNT_EN: u16 = 1 << 1;
pub const SDHCI_TRNS_AUTO_CMD12: u16 = 1 << 2;
pub const SDHCI_TRNS_READ: u16 = 1 << 4;
pub const SDHCI_TRNS_MULTI: u16 = 1 << 5;

/// SDHCI Command register (`0x0E`) lower-byte flags.
pub const SDHCI_CMD_RESP_NONE: u16 = 0x00;
pub const SDHCI_CMD_RESP_136: u16 = 0x01;
pub const SDHCI_CMD_RESP_48: u16 = 0x02;
pub const SDHCI_CMD_RESP_48_BUSY: u16 = 0x03;
pub const SDHCI_CMD_CRC: u16 = 1 << 3;
pub const SDHCI_CMD_INDEX: u16 = 1 << 4;
pub const SDHCI_CMD_DATA: u16 = 1 << 5;

/// SDHCI Host Control (`0x28`), Power (`0x29`), Reset (`0x2F`) & Clock (`0x2C`) bitmasks.
pub const SDHCI_HOST_4BIT: u8 = 1 << 1;
pub const SDHCI_HOST_HIGH_SPEED: u8 = 1 << 2;
pub const SDHCI_HOST_8BIT: u8 = 1 << 5;

pub const SDHCI_PWR_ON: u8 = 1 << 0;
pub const SDHCI_PWR_3V3: u8 = (0x07 << 1) | SDHCI_PWR_ON;

pub const SDHCI_RESET_ALL: u8 = 1 << 0;
pub const SDHCI_RESET_CMD: u8 = 1 << 1;
pub const SDHCI_RESET_DAT: u8 = 1 << 2;

pub const SDHCI_CLK_INT_EN: u16 = 1 << 0;
pub const SDHCI_CLK_INT_STABLE: u16 = 1 << 1;
pub const SDHCI_CLK_CARD_EN: u16 = 1 << 2;

/// SDHCI Host Control 2 (`0x3E`) UHS-I & tuning bitmasks.
pub const SDHCI_CTRL2_UHS_MASK: u16 = 0x0007;
pub const SDHCI_CTRL2_UHS_SDR12: u16 = 0x0000;
pub const SDHCI_CTRL2_UHS_SDR25: u16 = 0x0001;
pub const SDHCI_CTRL2_UHS_SDR50: u16 = 0x0002;
pub const SDHCI_CTRL2_UHS_SDR104: u16 = 0x0003;
pub const SDHCI_CTRL2_UHS_DDR50: u16 = 0x0004;
pub const SDHCI_CTRL2_VDD_180: u16 = 1 << 3;
pub const SDHCI_CTRL2_EXEC_TUNING: u16 = 1 << 6;
pub const SDHCI_CTRL2_TUNED_CLK: u16 = 1 << 7;

/// SDHCI Present State (`0x24`) & Interrupt Status (`0x30`) bitmasks.
pub const SDHCI_PRESENT_CMD_INHIBIT: u32 = 1 << 0;
pub const SDHCI_PRESENT_DAT_INHIBIT: u32 = 1 << 1;
pub const SDHCI_PRESENT_CARD_INSERTED: u32 = 1 << 16;

pub const SDHCI_INT_CMD_COMPLETE: u32 = 1 << 0;
pub const SDHCI_INT_XFER_COMPLETE: u32 = 1 << 1;
pub const SDHCI_INT_DMA_INT: u32 = 1 << 3;
pub const SDHCI_INT_BWR: u32 = 1 << 4;
pub const SDHCI_INT_BRR: u32 = 1 << 5;
pub const SDHCI_INT_ERROR: u32 = 1 << 15;
pub const SDHCI_INT_ERR_MASK: u32 = 0xFFFF_8000;
/// Standard SDHCI CMD/DATA/ERR status mask (excludes Tegra210 vendor bits 26..31 that overlap `ERR_MASK`).
pub const SDHCI_INT_ST_MASK: u32 = 0x027F_00FB;

/// Standard SD / eMMC command opcodes.
pub const CMD0_GO_IDLE_STATE: u8 = 0;
pub const CMD2_ALL_SEND_CID: u8 = 2;
pub const CMD3_SEND_RELATIVE_ADDR: u8 = 3;
pub const CMD6_SET_BUS_WIDTH: u8 = 6;
pub const CMD6_SWITCH_FUNC: u8 = 6;
pub const CMD7_SELECT_CARD: u8 = 7;
pub const CMD8_SEND_IF_COND: u8 = 8;
pub const CMD11_VOLTAGE_SWITCH: u8 = 11;
pub const CMD12_STOP_TRANSMISSION: u8 = 12;
pub const CMD16_SET_BLOCKLEN: u8 = 16;
pub const CMD17_READ_SINGLE: u8 = 17;
pub const CMD18_READ_MULTI: u8 = 18;
pub const CMD19_SEND_TUNING_BLOCK: u8 = 19;
pub const CMD24_WRITE_SINGLE: u8 = 24;
pub const CMD25_WRITE_MULTI: u8 = 25;
pub const CMD41_SD_SEND_OP_COND: u8 = 41;
pub const CMD55_APP_CMD: u8 = 55;

/// Standard SD / eMMC block size (512 bytes).
pub const SDMMC_SECTOR_SIZE: u32 = 512;

/// Number of 512-byte sectors cached in detached RAM-backed test/fallback mode (8 KiB total).
pub(super) const SDMMC_RAM_CACHE_SLOTS: usize = 16;

/// Encodes an SDHCI `SDHCI_COMMAND (0x0E)` 16-bit register word from opcode + response/data flags.
#[inline]
pub const fn sdhci_make_cmd(opcode: u8, flags: u16) -> u16 {
    (((opcode & 0x3F) as u16) << 8) | (flags & 0xFF)
}

/// Nintendo Switch 1 Tegra210 SDMMC controller slot selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TegraSdmmcSlot {
    /// SDMMC1 (`0x700B_0000`) — external microSDXC card slot (4-bit).
    MicroSd1,
    /// SDMMC4 (`0x700B_0600`) — onboard eMMC 5.1 flash (8-bit).
    Emmc4,
}

impl TegraSdmmcSlot {
    /// Hardware physical MMIO base address on Tegra X1 (`T210` / `T210B01`).
    #[inline]
    pub const fn phys_base(self) -> u64 {
        match self {
            Self::MicroSd1 => TEGRA_SDMMC1_MMIO_BASE,
            Self::Emmc4 => TEGRA_SDMMC4_MMIO_BASE,
        }
    }

    /// Active SD/eMMC bus data width in bits.
    #[inline]
    pub const fn bus_width_bits(self) -> u8 {
        match self {
            Self::MicroSd1 => 4,
            Self::Emmc4 => 8,
        }
    }

    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MicroSd1 => "tegra-sdmmc1-microsd",
            Self::Emmc4 => "tegra-sdmmc4-emmc",
        }
    }
}

/// Zero-`dyn` register transport trait for SDHCI v3 controllers.
pub trait SdhciBus {
    fn is_attached(&self) -> bool;
    fn read8(&mut self, offset: u64) -> u8;
    fn write8(&mut self, offset: u64, val: u8);
    fn read16(&mut self, offset: u64) -> u16;
    fn write16(&mut self, offset: u64, val: u16);
    fn read32(&mut self, offset: u64) -> u32;
    fn write32(&mut self, offset: u64, val: u32);
}

/// Production MMIO SDHCI bus wrapping `Option<MmioRegion>` (live silicon or `None` detached).
#[derive(Debug, Clone, Copy)]
pub struct MmioSdhciBus {
    regs: Option<MmioRegion>,
}

impl MmioSdhciBus {
    pub const fn new(mmio_base: Option<u64>) -> Self {
        Self {
            regs: match mmio_base {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
        }
    }
}

impl SdhciBus for MmioSdhciBus {
    #[inline]
    fn is_attached(&self) -> bool {
        self.regs.is_some()
    }

    #[inline]
    fn read8(&mut self, offset: u64) -> u8 {
        self.regs.map_or(0, |r| r.read8(offset))
    }

    #[inline]
    fn write8(&mut self, offset: u64, val: u8) {
        if let Some(r) = self.regs {
            r.write8(offset, val);
        }
    }

    #[inline]
    fn read16(&mut self, offset: u64) -> u16 {
        self.regs.map_or(0, |r| r.read16(offset))
    }

    #[inline]
    fn write16(&mut self, offset: u64, val: u16) {
        if let Some(r) = self.regs {
            r.write16(offset, val);
        }
    }

    #[inline]
    fn read32(&mut self, offset: u64) -> u32 {
        self.regs.map_or(0, |r| r.read32(offset))
    }

    #[inline]
    fn write32(&mut self, offset: u64, val: u32) {
        if let Some(r) = self.regs {
            r.write32(offset, val);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct SdmmcRamSlot {
    pub(super) lba: Option<u64>,
    pub(super) data: [u8; SDMMC_SECTOR_SIZE as usize],
}

impl SdmmcRamSlot {
    pub(super) const fn empty() -> Self {
        Self {
            lba: None,
            data: [0u8; SDMMC_SECTOR_SIZE as usize],
        }
    }
}
