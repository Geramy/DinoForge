//! NVIDIA Tegra210 (`T210` / `T210B01`) MMIO I2C master controller transport.
//!
//! Implements both Normal Mode (`<= 8` bytes via `I2C_CMD_DATA1/2`) and Packet Mode
//! (`<= 32` bytes via `I2C_TX_FIFO` / `I2C_RX_FIFO` with `I2C_HEADER_REP_START` repeated-start
//! combined write-then-read transactions) required by Nintendo Switch 1 peripherals (`I2C3` STMicro
//! FingerTip S touchscreen @ `0x49`, `I2C5` Maxim `MAX77620` PMIC @ `0x3C`, `I2C1` sensors).
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

// --- Tegra210 I2C Register Offsets ---
pub const TEGRA_I2C_CNFG: u64 = 0x00;
pub const TEGRA_I2C_CMD_ADDR0: u64 = 0x04;
pub const TEGRA_I2C_CMD_DATA1: u64 = 0x0C;
pub const TEGRA_I2C_CMD_DATA2: u64 = 0x10;
pub const TEGRA_I2C_STATUS: u64 = 0x1C;
pub const TEGRA_I2C_TX_FIFO: u64 = 0x50;
pub const TEGRA_I2C_RX_FIFO: u64 = 0x54;
pub const TEGRA_I2C_PKT_XFER_STATUS: u64 = 0x58;
pub const TEGRA_I2C_FIFO_CONTROL: u64 = 0x5C;
pub const TEGRA_I2C_FIFO_STATUS: u64 = 0x60;
pub const TEGRA_I2C_INT_STATUS: u64 = 0x68;
pub const TEGRA_I2C_CLK_DIVISOR: u64 = 0x6C;
pub const TEGRA_I2C_BUS_CLEAR_CONFIG: u64 = 0x84;
pub const TEGRA_I2C_BUS_CLEAR_STATUS: u64 = 0x88;
pub const TEGRA_I2C_CONFIG_LOAD: u64 = 0x8C;

pub const TEGRA_I2C_CMD1_WRITE: u32 = 0 << 6;
pub const TEGRA_I2C_CMD1_READ: u32 = 1 << 6;
pub const TEGRA_I2C_NORMAL_MODE_GO: u32 = 1 << 9;
pub const TEGRA_I2C_PACKET_MODE_GO: u32 = 1 << 10;
pub const TEGRA_I2C_NEW_MASTER_FSM: u32 = 1 << 11;
pub const TEGRA_I2C_DEBOUNCE_4T: u32 = 2 << 12;

pub const TEGRA_I2C_STATUS_NOACK: u32 = 0x0F;
pub const TEGRA_I2C_STATUS_BUSY: u32 = 1 << 8;

pub const TEGRA_I2C_FIFO_RX_FLUSH: u32 = 1 << 0;
pub const TEGRA_I2C_FIFO_TX_FLUSH: u32 = 1 << 1;
pub const TEGRA_I2C_FIFO_RX_FULL_MASK: u32 = 0x0F;

pub const TEGRA_I2C_INT_BUS_CLEAR_DONE: u32 = 1 << 11;
pub const TEGRA_I2C_CFG_LOAD_MSTR: u32 = 1 << 0;
pub const TEGRA_I2C_CFG_LOAD_VAL: u32 = (1 << 5) | (1 << 2) | TEGRA_I2C_CFG_LOAD_MSTR; // 0x25

pub const TEGRA_I2C_PKT_PROT_I2C: u32 = 1 << 4;
pub const TEGRA_I2C_HDR_CONT_XFER: u32 = 1 << 15;
pub const TEGRA_I2C_HDR_REP_START: u32 = 1 << 16;
pub const TEGRA_I2C_HDR_IE_ENABLE: u32 = 1 << 17;
pub const TEGRA_I2C_HDR_READ: u32 = 1 << 19;

fn load_cfg_wait(r: MmioRegion) -> Result<(), HalError> {
    r.write32(TEGRA_I2C_CONFIG_LOAD, TEGRA_I2C_CFG_LOAD_VAL);
    // On 1.02–1.785 GHz Cortex-A57, APB->I2C clock-domain sync can take up to ~20 us.
    for _ in 0..25_000u32 {
        if (r.read32(TEGRA_I2C_CONFIG_LOAD) & TEGRA_I2C_CFG_LOAD_MSTR) == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(HalError::Exhausted)
}

fn flush_fifos(r: MmioRegion) {
    let flush = TEGRA_I2C_FIFO_RX_FLUSH | TEGRA_I2C_FIFO_TX_FLUSH;
    r.write32(TEGRA_I2C_FIFO_CONTROL, flush);
    for _ in 0..2_000u32 {
        if (r.read32(TEGRA_I2C_FIFO_CONTROL) & flush) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

fn wait_normal_done(r: MmioRegion) -> Result<(), HalError> {
    for _ in 0..200_000u32 {
        let st = r.read32(TEGRA_I2C_STATUS);
        if (st & TEGRA_I2C_STATUS_BUSY) == 0 {
            return if (st & TEGRA_I2C_STATUS_NOACK) != 0 {
                Err(HalError::Unsupported)
            } else {
                Ok(())
            };
        }
        core::hint::spin_loop();
    }
    Err(HalError::Exhausted)
}

/// Initializes a Tegra210 I2C master controller (`SF` div 6 -> 400 kHz from 19.2 MHz CLK_M,
/// executes bus clear, and clears latched interrupt status).
pub fn tegra_i2c_init(r: MmioRegion) -> Result<(), HalError> {
    r.write32(TEGRA_I2C_CLK_DIVISOR, (5 << 16) | 1);
    r.write32(TEGRA_I2C_BUS_CLEAR_CONFIG, (9 << 16) | 3);
    load_cfg_wait(r)?;
    for _ in 0..50_000u32 {
        if (r.read32(TEGRA_I2C_INT_STATUS) & TEGRA_I2C_INT_BUS_CLEAR_DONE) != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    let _ = r.read32(TEGRA_I2C_BUS_CLEAR_STATUS);
    let int_st = r.read32(TEGRA_I2C_INT_STATUS);
    r.write32(TEGRA_I2C_INT_STATUS, int_st);
    Ok(())
}

fn pack_le_u32(bytes: &[u8]) -> u32 {
    let mut w = 0u32;
    for (i, &b) in bytes.iter().take(4).enumerate() {
        w |= (b as u32) << (i * 8);
    }
    w
}

/// Normal-mode write of `1..=8` bytes (`I2C_CMD_DATA1` / `I2C_CMD_DATA2`).
pub fn tegra_i2c_send_normal(r: MmioRegion, addr_7bit: u8, tx: &[u8]) -> Result<(), HalError> {
    if tx.is_empty() || tx.len() > 8 {
        return Err(HalError::InvalidAlignment);
    }
    r.write32(TEGRA_I2C_CMD_ADDR0, ((addr_7bit as u32) & 0x7F) << 1);
    r.write32(TEGRA_I2C_CMD_DATA1, pack_le_u32(tx));
    if tx.len() > 4 {
        r.write32(TEGRA_I2C_CMD_DATA2, pack_le_u32(&tx[4..]));
    }
    let cnfg = (((tx.len() - 1) as u32) << 1)
        | TEGRA_I2C_DEBOUNCE_4T
        | TEGRA_I2C_NEW_MASTER_FSM
        | TEGRA_I2C_CMD1_WRITE;
    r.write32(TEGRA_I2C_CNFG, cnfg);
    load_cfg_wait(r)?;
    r.write32(TEGRA_I2C_CNFG, cnfg | TEGRA_I2C_NORMAL_MODE_GO);
    wait_normal_done(r)
}

/// Normal-mode read of `1..=8` bytes (`I2C_CMD_DATA1` / `I2C_CMD_DATA2`).
pub fn tegra_i2c_recv_normal(r: MmioRegion, addr_7bit: u8, rx: &mut [u8]) -> Result<(), HalError> {
    if rx.is_empty() || rx.len() > 8 {
        return Err(HalError::InvalidAlignment);
    }
    r.write32(TEGRA_I2C_CMD_ADDR0, (((addr_7bit as u32) & 0x7F) << 1) | 1);
    let cnfg = (((rx.len() - 1) as u32) << 1)
        | TEGRA_I2C_DEBOUNCE_4T
        | TEGRA_I2C_NEW_MASTER_FSM
        | TEGRA_I2C_CMD1_READ;
    r.write32(TEGRA_I2C_CNFG, cnfg);
    load_cfg_wait(r)?;
    r.write32(TEGRA_I2C_CNFG, cnfg | TEGRA_I2C_NORMAL_MODE_GO);
    wait_normal_done(r)?;
    let w1 = r.read32(TEGRA_I2C_CMD_DATA1);
    let n1 = rx.len().min(4);
    for (i, dst) in rx.iter_mut().take(n1).enumerate() {
        *dst = ((w1 >> (i * 8)) & 0xFF) as u8;
    }
    if rx.len() > 4 {
        let w2 = r.read32(TEGRA_I2C_CMD_DATA2);
        for (i, dst) in rx[4..].iter_mut().enumerate() {
            *dst = ((w2 >> (i * 8)) & 0xFF) as u8;
        }
    }
    Ok(())
}

/// Packet-mode write of `1..=32` bytes via `I2C_TX_FIFO`.
fn tegra_i2c_send_packet(r: MmioRegion, addr_7bit: u8, tx: &[u8]) -> Result<(), HalError> {
    if tx.is_empty() || tx.len() > 32 {
        return Err(HalError::InvalidAlignment);
    }
    let addr_wr = ((addr_7bit as u32) & 0x7F) << 1;
    r.write32(TEGRA_I2C_CMD_ADDR0, addr_wr);
    let cnfg = TEGRA_I2C_DEBOUNCE_4T | TEGRA_I2C_NEW_MASTER_FSM | TEGRA_I2C_CMD1_WRITE;
    r.write32(TEGRA_I2C_CNFG, cnfg);
    flush_fifos(r);
    let int_st = r.read32(TEGRA_I2C_INT_STATUS);
    if int_st != 0 {
        r.write32(TEGRA_I2C_INT_STATUS, int_st);
    }
    load_cfg_wait(r)?;
    r.write32(TEGRA_I2C_CNFG, cnfg | TEGRA_I2C_PACKET_MODE_GO);

    r.write32(TEGRA_I2C_TX_FIFO, TEGRA_I2C_PKT_PROT_I2C);
    r.write32(TEGRA_I2C_TX_FIFO, (tx.len() - 1) as u32);
    r.write32(
        TEGRA_I2C_TX_FIFO,
        TEGRA_I2C_HDR_IE_ENABLE | TEGRA_I2C_HDR_CONT_XFER | addr_wr,
    );
    for chunk in tx.chunks(4) {
        r.write32(TEGRA_I2C_TX_FIFO, pack_le_u32(chunk));
    }

    let want = (tx.len() - 1) as u32;
    let mut done = false;
    for _ in 0..400_000u32 {
        let pxs = r.read32(TEGRA_I2C_PKT_XFER_STATUS);
        if ((pxs >> 4) & 0xFFF) == want || (pxs & (1 << 24)) != 0 {
            done = true;
            break;
        }
        core::hint::spin_loop();
    }
    let noack = (r.read32(TEGRA_I2C_STATUS) & TEGRA_I2C_STATUS_NOACK) != 0;
    for _ in 0..256u32 {
        core::hint::spin_loop();
    }
    r.write32(TEGRA_I2C_CNFG, cnfg);
    if !done {
        return Err(HalError::Exhausted);
    }
    if noack {
        return Err(HalError::Unsupported);
    }
    Ok(())
}

/// Packet-mode combined write-then-repeated-start-read transaction (`tx <= 20 B`, `rx <= 32 B`),
/// matching Tegra210 `i2c_xfer_packet` required by STMicro FingerTip S (`FTS4`).
pub fn tegra_i2c_xfer_packet(
    r: MmioRegion,
    addr_7bit: u8,
    tx: &[u8],
    rx: &mut [u8],
) -> Result<(), HalError> {
    if tx.is_empty() || tx.len() > 20 || rx.is_empty() || rx.len() > 32 {
        return Err(HalError::InvalidAlignment);
    }
    let addr_wr = ((addr_7bit as u32) & 0x7F) << 1;
    r.write32(TEGRA_I2C_CMD_ADDR0, addr_wr | 1);
    let cnfg = TEGRA_I2C_DEBOUNCE_4T | TEGRA_I2C_NEW_MASTER_FSM | TEGRA_I2C_CMD1_READ;
    r.write32(TEGRA_I2C_CNFG, cnfg);
    flush_fifos(r);
    let int_st = r.read32(TEGRA_I2C_INT_STATUS);
    if int_st != 0 {
        r.write32(TEGRA_I2C_INT_STATUS, int_st);
    }
    load_cfg_wait(r)?;
    r.write32(TEGRA_I2C_CNFG, cnfg | TEGRA_I2C_PACKET_MODE_GO);

    // 1. Write phase with repeated-start flag (no STOP between TX and RX)
    r.write32(TEGRA_I2C_TX_FIFO, TEGRA_I2C_PKT_PROT_I2C);
    r.write32(TEGRA_I2C_TX_FIFO, (tx.len() - 1) as u32);
    r.write32(
        TEGRA_I2C_TX_FIFO,
        TEGRA_I2C_HDR_IE_ENABLE | TEGRA_I2C_HDR_REP_START | addr_wr,
    );
    for chunk in tx.chunks(4) {
        r.write32(TEGRA_I2C_TX_FIFO, pack_le_u32(chunk));
    }

    let mut res = Ok(());
    let want = (tx.len() - 1) as u32;
    let mut tx_done = false;
    for _ in 0..400_000u32 {
        let pxs = r.read32(TEGRA_I2C_PKT_XFER_STATUS);
        if ((pxs >> 4) & 0xFFF) == want || (pxs & (1 << 24)) != 0 {
            tx_done = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !tx_done {
        res = Err(HalError::Exhausted);
    }

    // 2. Repeated-start read phase
    if res.is_ok() {
        r.write32(TEGRA_I2C_TX_FIFO, TEGRA_I2C_PKT_PROT_I2C);
        r.write32(TEGRA_I2C_TX_FIFO, (rx.len() - 1) as u32);
        r.write32(
            TEGRA_I2C_TX_FIFO,
            TEGRA_I2C_HDR_IE_ENABLE | TEGRA_I2C_HDR_READ | addr_wr,
        );

        let mut pos = 0usize;
        while pos < rx.len() {
            let mut got_word = false;
            for _ in 0..400_000u32 {
                if (r.read32(TEGRA_I2C_FIFO_STATUS) & TEGRA_I2C_FIFO_RX_FULL_MASK) != 0 {
                    got_word = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !got_word {
                res = Err(HalError::Exhausted);
                break;
            }
            let word = r.read32(TEGRA_I2C_RX_FIFO);
            let take = (rx.len() - pos).min(4);
            for i in 0..take {
                rx[pos + i] = ((word >> (i * 8)) & 0xFF) as u8;
            }
            pos += take;
        }
    }

    if res.is_ok() && (r.read32(TEGRA_I2C_STATUS) & TEGRA_I2C_STATUS_NOACK) != 0 {
        res = Err(HalError::Unsupported);
    }
    for _ in 0..256u32 {
        core::hint::spin_loop();
    }
    r.write32(TEGRA_I2C_CNFG, cnfg);
    res
}

/// Normal-mode 1-byte register read (`send [reg]` then `recv 1 byte`), matching proven
/// Tegra210 `I2C5` PMIC (`MAX77620`) transactions.
pub fn tegra_i2c_read_reg_normal(r: MmioRegion, addr_7bit: u8, reg: u8) -> Result<u8, HalError> {
    tegra_i2c_send_normal(r, addr_7bit, &[reg])?;
    let mut out = [0u8; 1];
    tegra_i2c_recv_normal(r, addr_7bit, &mut out)?;
    Ok(out[0])
}

/// Dispatches a generic `(tx, rx)` I2C transaction over Tegra210 MMIO registers.
pub fn tegra_write_read(
    r: MmioRegion,
    addr_7bit: u8,
    tx: &[u8],
    rx: &mut [u8],
) -> Result<(), HalError> {
    if !tx.is_empty() && !rx.is_empty() {
        tegra_i2c_xfer_packet(r, addr_7bit, tx, rx)
    } else if !tx.is_empty() {
        if tx.len() <= 8 {
            tegra_i2c_send_normal(r, addr_7bit, tx)
        } else {
            tegra_i2c_send_packet(r, addr_7bit, tx)
        }
    } else if !rx.is_empty() {
        tegra_i2c_recv_normal(r, addr_7bit, rx)
    } else {
        Ok(())
    }
}
