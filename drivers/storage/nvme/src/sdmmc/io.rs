//! Low-level SDHCI v3 command dispatch and PIO/SDMA sector transfer primitives.

use super::TegraSdmmcCore;
use super::regs::*;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::HalError;

const INHIBIT_POLL_LIMIT: u32 = 2_000_000;
const CMD_POLL_LIMIT: u32 = 2_000_000;
const DATA_POLL_LIMIT: u32 = 5_000_000;

impl<B: SdhciBus> TegraSdmmcCore<B> {
    pub(super) fn wait_inhibit_clear(&mut self, mask: u32) -> Result<(), HalError> {
        for _ in 0..INHIBIT_POLL_LIMIT {
            if (self.bus.read32(SDHCI_PRESENT_STATE) & mask) == 0 {
                return Ok(());
            }
        }
        let st = self.bus.read32(SDHCI_INT_STATUS);
        let op = self.last_cmd_opcode;
        self.record_hw_err(1, op, st, 0);
        self.recover_cmd_dat_lines();
        Err(HalError::Unsupported)
    }

    fn record_hw_err(&mut self, stage: u8, op: u8, int_st: u32, lba: u32) {
        self.diag.last_err_stage = stage;
        self.diag.last_err_op = op;
        self.diag.last_err_int_st = int_st;
        self.diag.last_err_present = self.bus.read32(SDHCI_PRESENT_STATE);
        if lba != 0 || self.diag.last_err_lba == 0 {
            self.diag.last_err_lba = lba;
        }
    }

    fn recover_cmd_dat_lines(&mut self) {
        let stale = self.bus.read32(SDHCI_INT_STATUS);
        if stale != 0 {
            self.bus.write32(SDHCI_INT_STATUS, stale);
        }
        self.bus
            .write8(SDHCI_SW_RESET, SDHCI_RESET_CMD | SDHCI_RESET_DAT);
        for _ in 0..1_000 {
            if (self.bus.read8(SDHCI_SW_RESET) & (SDHCI_RESET_CMD | SDHCI_RESET_DAT)) == 0 {
                break;
            }
        }
    }

    fn wait_int_bits(
        &mut self,
        bits: u32,
        limit: u32,
        err_stage: u8,
        to_stage: u8,
        op: u8,
        lba: u32,
    ) -> Result<u32, HalError> {
        for _ in 0..limit {
            let st = self.bus.read32(SDHCI_INT_STATUS);
            if (st & SDHCI_INT_ERR_MASK) != 0 {
                self.record_hw_err(err_stage, op, st, lba);
                self.recover_cmd_dat_lines();
                return Err(HalError::Unsupported);
            }
            if (st & bits) != 0 {
                return Ok(st);
            }
        }
        let st = self.bus.read32(SDHCI_INT_STATUS);
        self.record_hw_err(to_stage, op, st, lba);
        self.recover_cmd_dat_lines();
        Err(HalError::Unsupported)
    }

    pub(super) fn send_live_nodata_cmd(
        &mut self,
        opcode: u8,
        flags: u16,
        arg: u32,
    ) -> Result<u32, HalError> {
        let inhibit = if opcode == CMD12_STOP_TRANSMISSION {
            SDHCI_PRESENT_CMD_INHIBIT
        } else {
            SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT
        };
        self.wait_inhibit_clear(inhibit)?;
        let stale = self.bus.read32(SDHCI_INT_STATUS);
        if stale != 0 {
            self.bus.write32(SDHCI_INT_STATUS, stale);
        }
        let cmd_reg = sdhci_make_cmd(opcode, flags);
        self.bus.write32(SDHCI_ARGUMENT, arg);
        self.bus.write16(SDHCI_TRANSFER_MODE, 0);
        fence(Ordering::Release);
        self.bus.write16(SDHCI_COMMAND, cmd_reg);
        fence(Ordering::SeqCst);

        let st = self.wait_int_bits(SDHCI_INT_CMD_COMPLETE, CMD_POLL_LIMIT, 2, 3, opcode, arg)?;
        let ack = st & (SDHCI_INT_CMD_COMPLETE | SDHCI_INT_XFER_COMPLETE);
        if ack != 0 {
            self.bus.write32(SDHCI_INT_STATUS, ack);
        }
        if (flags & SDHCI_CMD_RESP_48_BUSY) == SDHCI_CMD_RESP_48_BUSY {
            let _ = self.wait_inhibit_clear(SDHCI_PRESENT_DAT_INHIBIT);
            let done = self.bus.read32(SDHCI_INT_STATUS) & SDHCI_INT_XFER_COMPLETE;
            if done != 0 {
                self.bus.write32(SDHCI_INT_STATUS, done);
            }
        }
        let resp0 = self.bus.read32(SDHCI_RESPONSE0);
        self.record_cmd(opcode, cmd_reg, arg, 0, 0, resp0);
        Ok(resp0)
    }

    pub(super) fn issue_passive_command(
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

        if self.bus.is_attached() {
            if (transfer_mode & SDHCI_TRNS_DMA) != 0 {
                self.bus.write32(SDHCI_DMA_ADDR, dma_addr);
            }
            if block_count > 0 {
                self.bus.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
                self.bus.write16(SDHCI_BLK_COUNT, block_count);
            }
            self.bus.write32(SDHCI_ARGUMENT, arg);
            self.bus.write16(SDHCI_TRANSFER_MODE, transfer_mode);
            fence(Ordering::Release);
            self.bus.write16(SDHCI_COMMAND, cmd_reg);
            fence(Ordering::SeqCst);

            resp0 = self.bus.read32(SDHCI_RESPONSE0);
            let status = self.bus.read32(SDHCI_INT_STATUS);
            if (status & SDHCI_INT_ERROR) != 0 {
                return Err(HalError::Unsupported);
            }
            if status != 0 {
                self.bus.write32(SDHCI_INT_STATUS, status);
            }
        }

        self.record_cmd(opcode, cmd_reg, arg, transfer_mode, block_count, resp0);
        Ok(resp0)
    }

    /// Issues `CMD12` (`STOP_TRANSMISSION`) after a multi-block transfer (`CMD18` / `CMD25`).
    pub fn stop_transmission(&mut self) -> Result<u32, HalError> {
        let flags = SDHCI_CMD_RESP_48_BUSY | SDHCI_CMD_CRC | SDHCI_CMD_INDEX;
        if self.live_card {
            self.send_live_nodata_cmd(CMD12_STOP_TRANSMISSION, flags, 0)
        } else {
            self.issue_passive_command(CMD12_STOP_TRANSMISSION, flags, 0, 0, 0, 0)
        }
    }

    pub(super) fn read_raw_blocks_live(
        &mut self,
        phys_lba: u64,
        count: u16,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let mut res = self.read_raw_blocks_live_inner(phys_lba, count, buf);
        if res.is_err() && self.live_card {
            self.diag.read_errs = self.diag.read_errs.saturating_add(1);
            let _ = self.step_down_sdclk_divider(1, true);
            res = self.read_raw_blocks_live_inner(phys_lba, count, buf);
            if res.is_err() {
                self.diag.read_errs = self.diag.read_errs.saturating_add(1);
            }
        }
        res
    }

    fn read_raw_blocks_live_inner(
        &mut self,
        phys_lba: u64,
        count: u16,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let addr_arg = self.sector_arg(phys_lba)?;
        let use_sdma = self.dma_phys != 0 && self.dma_virt != 0 && count == 1;
        let (opcode, trns) = if count == 1 {
            (
                CMD17_READ_SINGLE,
                if use_sdma {
                    SDHCI_TRNS_DMA | SDHCI_TRNS_READ
                } else {
                    SDHCI_TRNS_READ
                },
            )
        } else {
            (
                CMD18_READ_MULTI,
                SDHCI_TRNS_BLK_CNT_EN
                    | SDHCI_TRNS_MULTI
                    | SDHCI_TRNS_AUTO_CMD12
                    | SDHCI_TRNS_READ,
            )
        };
        let cmd_reg = sdhci_make_cmd(
            opcode,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX | SDHCI_CMD_DATA,
        );

        self.wait_inhibit_clear(SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT)?;
        let stale = self.bus.read32(SDHCI_INT_STATUS);
        if stale != 0 {
            self.bus.write32(SDHCI_INT_STATUS, stale);
        }
        if use_sdma {
            self.bus.write32(SDHCI_DMA_ADDR, self.dma_phys as u32);
        }
        self.bus.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
        self.bus.write16(SDHCI_BLK_COUNT, count);
        self.bus.write16(SDHCI_TRANSFER_MODE, trns);
        self.bus.write32(SDHCI_ARGUMENT, addr_arg);
        fence(Ordering::Release);
        self.bus.write16(SDHCI_COMMAND, cmd_reg);
        fence(Ordering::SeqCst);

        self.wait_int_bits(SDHCI_INT_CMD_COMPLETE, CMD_POLL_LIMIT, 2, 3, opcode, addr_arg)?;
        let resp0 = self.bus.read32(SDHCI_RESPONSE0);
        self.record_cmd(opcode, cmd_reg, addr_arg, trns, count, resp0);

        if use_sdma {
            self.wait_int_bits(SDHCI_INT_XFER_COMPLETE, DATA_POLL_LIMIT, 4, 5, opcode, addr_arg)?;
            self.bus.write32(
                SDHCI_INT_STATUS,
                SDHCI_INT_CMD_COMPLETE | SDHCI_INT_XFER_COMPLETE | SDHCI_INT_DMA_INT,
            );
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.dma_virt as *const u8,
                    buf.as_mut_ptr(),
                    SDMMC_SECTOR_SIZE as usize,
                );
            }
            return Ok(());
        }

        let mut xfer_done_seen = false;
        for blk in 0..(count as usize) {
            let st = self.wait_int_bits(SDHCI_INT_BRR, DATA_POLL_LIMIT, 4, 5, opcode, addr_arg)?;
            if blk + 1 == count as usize && (st & SDHCI_INT_XFER_COMPLETE) != 0 {
                xfer_done_seen = true;
            }
            // CRITICAL SDHCI ordering: clear INT_BRR BEFORE draining the 128 FIFO words.
            self.bus.write32(SDHCI_INT_STATUS, SDHCI_INT_BRR);
            let base = blk * (SDMMC_SECTOR_SIZE as usize);
            for w in 0..128 {
                let word = self.bus.read32(SDHCI_BUFFER_DATA);
                buf[base + w * 4..base + w * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
        }

        if !xfer_done_seen {
            self.wait_int_bits(SDHCI_INT_XFER_COMPLETE, DATA_POLL_LIMIT, 4, 5, opcode, addr_arg)?;
        }
        self.bus.write32(
            SDHCI_INT_STATUS,
            SDHCI_INT_CMD_COMPLETE | SDHCI_INT_BRR | SDHCI_INT_BWR | SDHCI_INT_XFER_COMPLETE,
        );
        let _ = self.wait_inhibit_clear(SDHCI_PRESENT_DAT_INHIBIT);
        Ok(())
    }

    pub(super) fn write_raw_blocks_live(
        &mut self,
        phys_lba: u64,
        count: u16,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let mut res = self.write_raw_blocks_live_inner(phys_lba, count, buf);
        if res.is_err() && self.live_card {
            self.diag.write_errs = self.diag.write_errs.saturating_add(1);
            let _ = self.step_down_sdclk_divider(2, true);
            res = self.write_raw_blocks_live_inner(phys_lba, count, buf);
            if res.is_err() {
                self.diag.write_errs = self.diag.write_errs.saturating_add(1);
            }
        }
        res
    }

    fn write_raw_blocks_live_inner(
        &mut self,
        phys_lba: u64,
        count: u16,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let addr_arg = self.sector_arg(phys_lba)?;
        let use_sdma = self.dma_phys != 0 && self.dma_virt != 0 && count == 1;
        let (opcode, trns) = if count == 1 {
            (CMD24_WRITE_SINGLE, if use_sdma { SDHCI_TRNS_DMA } else { 0 })
        } else {
            (
                CMD25_WRITE_MULTI,
                SDHCI_TRNS_BLK_CNT_EN | SDHCI_TRNS_MULTI | SDHCI_TRNS_AUTO_CMD12,
            )
        };
        let cmd_reg = sdhci_make_cmd(
            opcode,
            SDHCI_CMD_RESP_48 | SDHCI_CMD_CRC | SDHCI_CMD_INDEX | SDHCI_CMD_DATA,
        );

        if use_sdma {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    buf.as_ptr(),
                    self.dma_virt as *mut u8,
                    SDMMC_SECTOR_SIZE as usize,
                );
            }
        }

        self.wait_inhibit_clear(SDHCI_PRESENT_CMD_INHIBIT | SDHCI_PRESENT_DAT_INHIBIT)?;
        let stale = self.bus.read32(SDHCI_INT_STATUS);
        if stale != 0 {
            self.bus.write32(SDHCI_INT_STATUS, stale);
        }
        if use_sdma {
            self.bus.write32(SDHCI_DMA_ADDR, self.dma_phys as u32);
        }
        self.bus.write16(SDHCI_BLK_SIZE, SDMMC_SECTOR_SIZE as u16);
        self.bus.write16(SDHCI_BLK_COUNT, count);
        self.bus.write16(SDHCI_TRANSFER_MODE, trns);
        self.bus.write32(SDHCI_ARGUMENT, addr_arg);
        fence(Ordering::Release);
        self.bus.write16(SDHCI_COMMAND, cmd_reg);
        fence(Ordering::SeqCst);

        self.wait_int_bits(SDHCI_INT_CMD_COMPLETE, CMD_POLL_LIMIT, 2, 3, opcode, addr_arg)?;
        let resp0 = self.bus.read32(SDHCI_RESPONSE0);
        self.record_cmd(opcode, cmd_reg, addr_arg, trns, count, resp0);

        if use_sdma {
            self.wait_int_bits(SDHCI_INT_XFER_COMPLETE, DATA_POLL_LIMIT, 4, 5, opcode, addr_arg)?;
            self.bus.write32(
                SDHCI_INT_STATUS,
                SDHCI_INT_CMD_COMPLETE | SDHCI_INT_XFER_COMPLETE | SDHCI_INT_DMA_INT,
            );
            let _ = self.wait_inhibit_clear(SDHCI_PRESENT_DAT_INHIBIT);
            return Ok(());
        }

        for blk in 0..(count as usize) {
            self.wait_int_bits(SDHCI_INT_BWR, DATA_POLL_LIMIT, 4, 5, opcode, addr_arg)?;
            // CRITICAL SDHCI ordering: clear INT_BWR BEFORE writing the 128 FIFO words.
            self.bus.write32(SDHCI_INT_STATUS, SDHCI_INT_BWR);
            let base = blk * (SDMMC_SECTOR_SIZE as usize);
            for w in 0..128 {
                let word = u32::from_le_bytes([
                    buf[base + w * 4],
                    buf[base + w * 4 + 1],
                    buf[base + w * 4 + 2],
                    buf[base + w * 4 + 3],
                ]);
                self.bus.write32(SDHCI_BUFFER_DATA, word);
            }
        }

        self.wait_int_bits(SDHCI_INT_XFER_COMPLETE, DATA_POLL_LIMIT, 4, 5, opcode, addr_arg)?;
        self.bus.write32(
            SDHCI_INT_STATUS,
            SDHCI_INT_CMD_COMPLETE | SDHCI_INT_BRR | SDHCI_INT_BWR | SDHCI_INT_XFER_COMPLETE,
        );
        let _ = self.wait_inhibit_clear(SDHCI_PRESENT_DAT_INHIBIT);
        Ok(())
    }

    fn sector_arg(&self, phys_lba: u64) -> Result<u32, HalError> {
        let val = if self.sdhc {
            phys_lba
        } else {
            phys_lba
                .checked_mul(SDMMC_SECTOR_SIZE as u64)
                .ok_or(HalError::InvalidAlignment)?
        };
        u32::try_from(val).map_err(|_| HalError::InvalidAlignment)
    }
}
