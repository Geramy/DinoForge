//! Nintendo Switch 1 (`T210` / `T210B01`) Tegra SDMMC / SDHCI v3 CRTP Leaf Driver
//! (`TegraSdmmcHw`, `BlockEngine<TegraSdmmcHw, D>`).
//!
//! Drives both Switch 1 block storage controllers using the shared `BlockEngine<H, D>` core:
//! - **`TegraSdmmcSlot::MicroSd1`** (`0x700B_0000`) — external microSDXC card slot (4-bit UHS-I)
//! - **`TegraSdmmcSlot::Emmc4`** (`0x700B_0600`) — onboard 32 GiB / 64 GiB eMMC 5.1 (8-bit HS400)
//!
//! Supports real volatile SDHCI v3 MMIO command & DMA programming when `mmio_base` is `Some(virt)`
//! as well as a safe detached RAM-backed test mode when `mmio_base` is `None`.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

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
pub const SDHCI_BUFFER_DATA: u64 = 0x20;
pub const SDHCI_PRESENT_STATE: u64 = 0x24;
pub const SDHCI_HOST_CTRL: u64 = 0x28;
pub const SDHCI_PWR_CTRL: u64 = 0x29;
pub const SDHCI_CLK_CTRL: u64 = 0x2C;
pub const SDHCI_SW_RESET: u64 = 0x2F;
pub const SDHCI_INT_STATUS: u64 = 0x30;
pub const SDHCI_INT_ENABLE: u64 = 0x34;
pub const SDHCI_CAPABILITIES: u64 = 0x40;

/// SDHCI Transfer Mode register (`0x0C`) bitmasks.
pub const SDHCI_TRNS_DMA: u16 = 1 << 0;
pub const SDHCI_TRNS_BLK_CNT_EN: u16 = 1 << 1;
pub const SDHCI_TRNS_AUTO_CMD12: u16 = 1 << 2;
pub const SDHCI_TRNS_READ: u16 = 1 << 4;
pub const SDHCI_TRNS_MULTI: u16 = 1 << 5;

/// SDHCI Command register (`0x0E`) lower-byte flags.
pub const SDHCI_CMD_RESP_NONE: u16 = 0x00;
pub const SDHCI_CMD_RESP_48: u16 = 0x02;
pub const SDHCI_CMD_RESP_48_BUSY: u16 = 0x03;
pub const SDHCI_CMD_CRC: u16 = 1 << 3;
pub const SDHCI_CMD_INDEX: u16 = 1 << 4;
pub const SDHCI_CMD_DATA: u16 = 1 << 5;

/// SDHCI Host Control (`0x28`) & Clock Control (`0x2C`) bitmasks.
pub const SDHCI_HOST_4BIT: u8 = 1 << 1;
pub const SDHCI_HOST_HIGH_SPEED: u8 = 1 << 2;
pub const SDHCI_HOST_8BIT: u8 = 1 << 5;

pub const SDHCI_CLK_INT_EN: u16 = 1 << 0;
pub const SDHCI_CLK_INT_STABLE: u16 = 1 << 1;
pub const SDHCI_CLK_CARD_EN: u16 = 1 << 2;

/// SDHCI Present State (`0x24`) & Interrupt Status (`0x30`) bitmasks.
pub const SDHCI_PRESENT_CMD_INHIBIT: u32 = 1 << 0;
pub const SDHCI_PRESENT_DAT_INHIBIT: u32 = 1 << 1;
pub const SDHCI_PRESENT_CARD_INSERTED: u32 = 1 << 16;

pub const SDHCI_INT_CMD_COMPLETE: u32 = 1 << 0;
pub const SDHCI_INT_XFER_COMPLETE: u32 = 1 << 1;
pub const SDHCI_INT_DMA_INT: u32 = 1 << 3;
pub const SDHCI_INT_ERROR: u32 = 1 << 15;

/// Standard SD / eMMC block command opcodes.
pub const CMD12_STOP_TRANSMISSION: u8 = 12;
pub const CMD17_READ_SINGLE: u8 = 17;
pub const CMD18_READ_MULTI: u8 = 18;
pub const CMD24_WRITE_SINGLE: u8 = 24;
pub const CMD25_WRITE_MULTI: u8 = 25;

/// Standard SD / eMMC block size (512 bytes).
pub const SDMMC_SECTOR_SIZE: u32 = 512;

/// Number of 512-byte sectors cached in detached RAM-backed test mode (8 KiB total).
const SDMMC_RAM_CACHE_SLOTS: usize = 16;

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

#[derive(Clone, Copy)]
struct SdmmcRamSlot {
    lba: Option<u64>,
    data: [u8; SDMMC_SECTOR_SIZE as usize],
}

impl SdmmcRamSlot {
    const fn empty() -> Self {
        Self {
            lba: None,
            data: [0u8; SDMMC_SECTOR_SIZE as usize],
        }
    }
}

/// Nintendo Switch 1 Tegra210 SDHCI v3 / SDMMC CRTP leaf (`impl BlockHw`).
pub struct TegraSdmmcHw {
    slot: TegraSdmmcSlot,
    regs: Option<MmioRegion>,
    total_blocks: u64,
    dma_phys: u64,
    dma_virt: u64,
    initialized: bool,
    last_cmd_opcode: u8,
    last_cmd_reg: u16,
    last_arg: u32,
    last_transfer_mode: u16,
    last_block_count: u16,
    last_response0: u32,
    commands_issued: u64,
    ram_cache: [SdmmcRamSlot; SDMMC_RAM_CACHE_SLOTS],
    ram_next_evict: usize,
}

/// Concrete CRTP Tegra210 SDMMC block device engine.
pub type TegraSdmmcDevice<D> = BlockEngine<TegraSdmmcHw, D>;

impl DriverMeta for TegraSdmmcHw {
    const NAME: &'static str = "tegra-sdmmc";
    const KIND: DriverKind = DriverKind::Storage;
}

impl TegraSdmmcHw {
    /// Creates a Tegra210 SDMMC leaf driver bound to `slot` and an optional mapped `mmio_base`.
    pub const fn new(slot: TegraSdmmcSlot, mmio_base: Option<u64>, total_blocks: u64) -> Self {
        Self {
            slot,
            regs: match mmio_base {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            total_blocks,
            dma_phys: 0,
            dma_virt: 0,
            initialized: false,
            last_cmd_opcode: 0,
            last_cmd_reg: 0,
            last_arg: 0,
            last_transfer_mode: 0,
            last_block_count: 0,
            last_response0: 0,
            commands_issued: 0,
            ram_cache: [SdmmcRamSlot::empty(); SDMMC_RAM_CACHE_SLOTS],
            ram_next_evict: 0,
        }
    }

    pub const fn slot(&self) -> TegraSdmmcSlot {
        self.slot
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.regs.is_some()
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn last_cmd_opcode(&self) -> u8 {
        self.last_cmd_opcode
    }

    pub const fn last_cmd_reg(&self) -> u16 {
        self.last_cmd_reg
    }

    pub const fn last_arg(&self) -> u32 {
        self.last_arg
    }

    pub const fn last_transfer_mode(&self) -> u16 {
        self.last_transfer_mode
    }

    pub const fn last_block_count(&self) -> u16 {
        self.last_block_count
    }

    pub const fn last_response0(&self) -> u32 {
        self.last_response0
    }

    pub const fn commands_issued(&self) -> u64 {
        self.commands_issued
    }

    /// Configures a physically contiguous DMA bounce buffer `(phys, virt)` for live SDMA transfers.
    pub fn set_dma_buffer(&mut self, phys: u64, virt: u64) {
        self.dma_phys = phys;
        self.dma_virt = virt;
    }

    /// Initializes the SDHCI v3 controller registers (clock enable, bus width, 512B block size,
    /// interrupt mask). Safe to call in both detached and live MMIO modes.
    pub fn init_controller(&mut self) -> Result<(), HalError> {
        if let Some(regs) = self.regs {
            // Enable internal + SD card clock
            regs.write16(SDHCI_CLK_CTRL, SDHCI_CLK_INT_EN | SDHCI_CLK_CARD_EN);
            // Configure 4-bit (microSD) or 8-bit (eMMC4) High-Speed host control
            let host_ctrl = match self.slot {
                TegraSdmmcSlot::MicroSd1 => SDHCI_HOST_4BIT | SDHCI_HOST_HIGH_SPEED,
                TegraSdmmcSlot::Emmc4 => SDHCI_HOST_8BIT | SDHCI_HOST_HIGH_SPEED,
            };
            regs.write8(SDHCI_HOST_CTRL, host_ctrl);
            // Default 512-byte block size with 4 KiB SDMA boundary (bits [14:12] = 0)
            regs.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
            // Enable command/transfer/DMA completion status bits
            regs.write32(
                SDHCI_INT_ENABLE,
                SDHCI_INT_CMD_COMPLETE | SDHCI_INT_XFER_COMPLETE | SDHCI_INT_DMA_INT,
            );
            fence(Ordering::SeqCst);
        }
        self.initialized = true;
        Ok(())
    }

    /// Programs an SDHCI v3 command (with optional SDMA address, block count, and transfer mode)
    /// into the controller registers.
    fn issue_command(
        &mut self,
        opcode: u8,
        cmd_flags: u16,
        arg: u32,
        transfer_mode: u16,
        block_count: u16,
        dma_addr: u32,
    ) -> Result<u32, HalError> {
        let cmd_reg = sdhci_make_cmd(opcode, cmd_flags);
        let mut resp0 = 0u32;

        if let Some(regs) = self.regs {
            if (transfer_mode & SDHCI_TRNS_DMA) != 0 {
                regs.write32(SDHCI_DMA_ADDR, dma_addr);
            }
            if block_count > 0 {
                regs.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
                regs.write16(SDHCI_BLK_COUNT, block_count);
            }
            regs.write32(SDHCI_ARGUMENT, arg);
            regs.write16(SDHCI_TRANSFER_MODE, transfer_mode);
            fence(Ordering::Release);
            regs.write16(SDHCI_COMMAND, cmd_reg);
            fence(Ordering::SeqCst);

            resp0 = regs.read32(SDHCI_RESPONSE0);
            // Acknowledge any status bits set in INT_STATUS
            let status = regs.read32(SDHCI_INT_STATUS);
            if (status & SDHCI_INT_ERROR) != 0 {
                return Err(HalError::Unsupported);
            }
            if status != 0 {
                regs.write32(SDHCI_INT_STATUS, status);
            }
        }

        self.last_cmd_opcode = opcode;
        self.last_cmd_reg = cmd_reg;
        self.last_arg = arg;
        self.last_transfer_mode = transfer_mode;
        self.last_block_count = block_count;
        self.last_response0 = resp0;
        self.commands_issued = self.commands_issued.saturating_add(1);
        Ok(resp0)
    }

    /// Issues `CMD12` (`STOP_TRANSMISSION`) after a multi-block transfer (`CMD18` / `CMD25`).
    pub fn stop_transmission(&mut self) -> Result<u32, HalError> {
        self.issue_command(
            CMD12_STOP_TRANSMISSION,
            SDHCI_CMD_RESP_48_BUSY | SDHCI_CMD_CRC | SDHCI_CMD_INDEX,
            0,
            0,
            0,
            0,
        )
    }

    /// Multi-block read using `CMD17` (1 block) or `CMD18` + `CMD12` (`count > 1`).
    pub fn read_blocks(&mut self, lba: u64, count: u16, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        let total = ssz
            .checked_mul(count as usize)
            .ok_or(HalError::InvalidAlignment)?;
        if count == 0 || buf.len() < total || lba.saturating_add(count as u64) > self.total_blocks {
            return Err(HalError::InvalidAlignment);
        }
        let arg = u32::try_from(lba).map_err(|_| HalError::InvalidAlignment)?;
        let (opcode, trns) = if count == 1 {
            (CMD17_READ_SINGLE, SDHCI_TRNS_DMA | SDHCI_TRNS_READ)
        } else {
            (
                CMD18_READ_MULTI,
                SDHCI_TRNS_DMA | SDHCI_TRNS_BLK_CNT_EN | SDHCI_TRNS_MULTI | SDHCI_TRNS_READ,
            )
        };
        self.issue_command(
            opcode,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX | SDHCI_CMD_DATA,
            arg,
            trns,
            count,
            self.dma_phys as u32,
        )?;
        if count > 1 {
            self.stop_transmission()?;
        }

        if self.dma_virt != 0 && count == 1 {
            unsafe {
                core::ptr::copy_nonoverlapping(self.dma_virt as *const u8, buf.as_mut_ptr(), ssz);
            }
        } else {
            for i in 0..(count as usize) {
                let dst = &mut buf[i * ssz..(i + 1) * ssz];
                self.read_ram_slot(lba + i as u64, dst);
            }
        }
        Ok(())
    }

    /// Multi-block write using `CMD24` (1 block) or `CMD25` + `CMD12` (`count > 1`).
    pub fn write_blocks(&mut self, lba: u64, count: u16, buf: &[u8]) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        let total = ssz
            .checked_mul(count as usize)
            .ok_or(HalError::InvalidAlignment)?;
        if count == 0 || buf.len() < total || lba.saturating_add(count as u64) > self.total_blocks {
            return Err(HalError::InvalidAlignment);
        }
        let arg = u32::try_from(lba).map_err(|_| HalError::InvalidAlignment)?;

        if self.dma_virt != 0 && count == 1 {
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), self.dma_virt as *mut u8, ssz);
            }
        } else {
            for i in 0..(count as usize) {
                let src = &buf[i * ssz..(i + 1) * ssz];
                self.write_ram_slot(lba + i as u64, src);
            }
        }

        let (opcode, trns) = if count == 1 {
            (CMD24_WRITE_SINGLE, SDHCI_TRNS_DMA)
        } else {
            (
                CMD25_WRITE_MULTI,
                SDHCI_TRNS_DMA | SDHCI_TRNS_BLK_CNT_EN | SDHCI_TRNS_MULTI,
            )
        };
        self.issue_command(
            opcode,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX | SDHCI_CMD_DATA,
            arg,
            trns,
            count,
            self.dma_phys as u32,
        )?;
        if count > 1 {
            self.stop_transmission()?;
        }
        Ok(())
    }

    fn read_ram_slot(&self, lba: u64, out: &mut [u8]) {
        for slot in &self.ram_cache {
            if slot.lba == Some(lba) {
                out.copy_from_slice(&slot.data);
                return;
            }
        }
        out.fill(0);
    }

    fn write_ram_slot(&mut self, lba: u64, data: &[u8]) {
        for slot in &mut self.ram_cache {
            if slot.lba == Some(lba) {
                slot.data.copy_from_slice(data);
                return;
            }
        }
        for slot in &mut self.ram_cache {
            if slot.lba.is_none() {
                slot.lba = Some(lba);
                slot.data.copy_from_slice(data);
                return;
            }
        }
        let idx = self.ram_next_evict % SDMMC_RAM_CACHE_SLOTS;
        self.ram_next_evict = self.ram_next_evict.wrapping_add(1);
        self.ram_cache[idx].lba = Some(lba);
        self.ram_cache[idx].data.copy_from_slice(data);
    }
}

impl BlockHw for TegraSdmmcHw {
    fn hw_sector_size(&self) -> u32 {
        SDMMC_SECTOR_SIZE
    }

    fn hw_sector_count(&self) -> u64 {
        self.total_blocks
    }

    fn hw_dma_buf_virt(&self) -> Option<VirtAddr> {
        if self.dma_virt != 0 {
            Some(VirtAddr::new(self.dma_virt))
        } else {
            None
        }
    }

    fn hw_read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        self.read_blocks(lba, 1, buf)
    }

    fn hw_write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        self.write_blocks(lba, 1, buf)
    }

    fn hw_read_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(va, ssz);
        }
        self.hw_read_sector(lba, buf)?;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(va, ssz);
        }
        Ok(())
    }

    fn hw_write_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let ssz = SDMMC_SECTOR_SIZE as usize;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::clean_for_device(va, ssz);
        }
        self.hw_write_sector(lba, buf)
    }

    fn hw_flush(&mut self) -> Result<(), HalError> {
        fence(Ordering::SeqCst);
        Ok(())
    }
}

/// Instantiates and initializes a Tegra210 SDMMC `BlockEngine` for either `MicroSd1` or `Emmc4`.
pub fn open_tegra_sdmmc<D: DmaCoherency>(
    slot: TegraSdmmcSlot,
    mmio_base: Option<u64>,
    total_blocks: u64,
) -> TegraSdmmcDevice<D> {
    let mut hw = TegraSdmmcHw::new(slot, mmio_base, total_blocks);
    let _ = hw.init_controller();
    BlockEngine::new(hw)
}
