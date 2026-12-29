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


mod regs;
pub use regs::*;

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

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
