//! Bare-metal Tegra210 I2C master driver for BPMP Stage-0 (`I2C1` / `I2C5` PMIC bus).
//!
//! Matches `/tmp/hekate_ref/i2c.c`: `I2C_CONFIG_LOAD = 0x25` (`BIT(5) | TIMEOUT | MSTR`) with
//! bounded completion polling, `NEW_MASTER_FSM | DEBOUNCE_CNT_4T`, and retry handling.

use crate::bringup::{mmio_read32, mmio_write32, usleep};

const I2C_CNFG: u32 = 0x00;
const I2C_CMD_ADDR0: u32 = 0x04;
const I2C_CMD_DATA1: u32 = 0x0C;
const I2C_STATUS: u32 = 0x1C;
const I2C_INT_STATUS: u32 = 0x68;
const I2C_CLK_DIVISOR: u32 = 0x6C;
const I2C_BUS_CLEAR_CONFIG: u32 = 0x84;
const I2C_BUS_CLEAR_STATUS: u32 = 0x88;
const I2C_CONFIG_LOAD: u32 = 0x8C;

const CMD1_WRITE: u32 = 0 << 6;
const CMD1_READ: u32 = 1 << 6;
const NORMAL_MODE_GO: u32 = 1 << 9;
const NEW_MASTER_FSM: u32 = 1 << 11;
const DEBOUNCE_CNT_4T: u32 = 2 << 12;

const I2C_STATUS_NOACK: u32 = 0x0F;
const I2C_STATUS_BUSY: u32 = 1 << 8;

const MSTR_CONFIG_LOAD: u32 = 1 << 0;
const I2C_CONFIG_LOAD_VAL: u32 = (1 << 5) | (1 << 2) | MSTR_CONFIG_LOAD; // 0x25

fn i2c_load_cfg_wait(base: u32) -> Result<(), &'static str> {
    mmio_write32(base + I2C_CONFIG_LOAD, I2C_CONFIG_LOAD_VAL);
    for _ in 0..20u32 {
        if (mmio_read32(base + I2C_CONFIG_LOAD) & MSTR_CONFIG_LOAD) == 0 {
            return Ok(());
        }
        usleep(1);
    }
    Err("I2C cfg timeout")
}

/// Initializes a Tegra210 I2C master controller (matching Hekate `i2c_init`, QEMU-safe).
pub fn i2c_init(base: u32) -> Result<(), &'static str> {
    mmio_write32(base + I2C_CLK_DIVISOR, (5 << 16) | 1);
    mmio_write32(base + I2C_BUS_CLEAR_CONFIG, (9 << 16) | 3);
    i2c_load_cfg_wait(base)?;
    for _ in 0..10u32 {
        if (mmio_read32(base + I2C_INT_STATUS) & (1 << 11)) != 0 {
            break;
        }
        usleep(25);
    }
    let _ = mmio_read32(base + I2C_BUS_CLEAR_STATUS);
    let int_st = mmio_read32(base + I2C_INT_STATUS);
    mmio_write32(base + I2C_INT_STATUS, int_st);
    Ok(())
}

fn i2c_wait_done(base: u32) -> Result<(), &'static str> {
    for _ in 0..50_000u32 {
        let st = mmio_read32(base + I2C_STATUS);
        if (st & I2C_STATUS_BUSY) == 0 {
            return if (st & I2C_STATUS_NOACK) != 0 {
                Err("I2C NACK")
            } else {
                Ok(())
            };
        }
    }
    Err("I2C timeout")
}

fn i2c_send_normal(base: u32, addr: u8, data: &[u8]) -> Result<(), &'static str> {
    if data.is_empty() || data.len() > 4 {
        return Err("I2C bad len");
    }
    let mut word = 0u32;
    for (i, &b) in data.iter().enumerate() {
        word |= (b as u32) << (i * 8);
    }
    mmio_write32(base + I2C_CMD_ADDR0, ((addr as u32) & 0x7F) << 1);
    mmio_write32(base + I2C_CMD_DATA1, word);
    let cnfg = (((data.len() - 1) as u32) << 1) | DEBOUNCE_CNT_4T | NEW_MASTER_FSM | CMD1_WRITE;
    mmio_write32(base + I2C_CNFG, cnfg);
    i2c_load_cfg_wait(base)?;
    mmio_write32(base + I2C_CNFG, cnfg | NORMAL_MODE_GO);
    i2c_wait_done(base)
}

fn i2c_recv_normal(base: u32, addr: u8, len: usize) -> Result<u32, &'static str> {
    if len == 0 || len > 4 {
        return Err("I2C bad len");
    }
    mmio_write32(base + I2C_CMD_ADDR0, (((addr as u32) & 0x7F) << 1) | 1);
    let cnfg = (((len - 1) as u32) << 1) | DEBOUNCE_CNT_4T | NEW_MASTER_FSM | CMD1_READ;
    mmio_write32(base + I2C_CNFG, cnfg);
    i2c_load_cfg_wait(base)?;
    mmio_write32(base + I2C_CNFG, cnfg | NORMAL_MODE_GO);
    i2c_wait_done(base)?;
    Ok(mmio_read32(base + I2C_CMD_DATA1))
}

/// Writes 1 byte `val` to 8-bit register `reg` of 7-bit I2C slave `addr` (with bounded retries).
pub fn i2c_write_reg(base: u32, addr: u8, reg: u8, val: u8) -> Result<(), &'static str> {
    let mut last_err = "I2C write failed";
    for _ in 0..4u32 {
        match i2c_send_normal(base, addr, &[reg, val]) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e;
                usleep(50);
            }
        }
    }
    Err(last_err)
}

/// Reads 1 byte from 8-bit register `reg` of 7-bit I2C slave `addr` (with bounded retries).
pub fn i2c_read_reg(base: u32, addr: u8, reg: u8) -> Result<u8, &'static str> {
    let mut last_err = "I2C read failed";
    for _ in 0..4u32 {
        match i2c_send_normal(base, addr, &[reg]).and_then(|()| i2c_recv_normal(base, addr, 1)) {
            Ok(word) => return Ok((word & 0xFF) as u8),
            Err(e) => {
                last_err = e;
                usleep(50);
            }
        }
    }
    Err(last_err)
}
