//! Switch 1 Power button state from the MAX77620 on Tegra I2C5.

use kernel_driver_kit::mmio::MmioRegion;

const I2C_CNFG: u64 = 0x00;
const I2C_CMD_ADDR0: u64 = 0x04;
const I2C_CMD_DATA1: u64 = 0x0c;
const I2C_STATUS: u64 = 0x1c;
const I2C_CONFIG_LOAD: u64 = 0x8c;
const I2C_CONFIG_LOAD_VALUE: u32 = 0x25;
const I2C_BUSY: u32 = 1 << 8;
const I2C_NOACK: u32 = 0x0f;
const I2C_NORMAL_GO: u32 = 1 << 9;
const I2C_NEW_MASTER_FSM: u32 = 1 << 11;
const I2C_DEBOUNCE_4T: u32 = 2 << 12;
const I2C_READ: u32 = 1 << 6;
const MAX77620_ADDRESS: u32 = 0x3c;
const MAX77620_ONOFFSTAT: u32 = 0x15;
const MAX77620_ONOFFSTAT_EN0: u8 = 1 << 2;
const POLL_INTERVAL_NS: u64 = 10_000_000;

/// A statically dispatched source for the physical Power key.
pub trait PowerButtonSource {
    /// `None` means no new valid sample; the caller keeps the previous state.
    fn sample(&mut self, now_ns: u64) -> Option<bool>;
}

/// Reads the MAX77620 ONOFFSTAT register using the I2C5 master initialized at boot.
pub struct TegraPmicPowerButton {
    i2c5: Option<MmioRegion>,
    next_poll_ns: u64,
    last_state: Option<bool>,
}

impl TegraPmicPowerButton {
    pub const fn new(i2c5_virt: Option<u64>) -> Self {
        Self {
            i2c5: match i2c5_virt {
                Some(base) => Some(MmioRegion::new(base)),
                None => None,
            },
            next_poll_ns: 0,
            last_state: None,
        }
    }

    pub const fn decode_onoffstat(status: u8) -> bool {
        status & MAX77620_ONOFFSTAT_EN0 != 0
    }

    fn load_config(i2c5: MmioRegion) -> bool {
        i2c5.write32(I2C_CONFIG_LOAD, I2C_CONFIG_LOAD_VALUE);
        for _ in 0..20_000 {
            if i2c5.read32(I2C_CONFIG_LOAD) & 1 == 0 {
                return true;
            }
        }
        false
    }

    fn wait_done(i2c5: MmioRegion) -> bool {
        for _ in 0..50_000 {
            let status = i2c5.read32(I2C_STATUS);
            if status & I2C_BUSY == 0 {
                return status & I2C_NOACK == 0;
            }
        }
        false
    }

    fn transfer(i2c5: MmioRegion, read: bool) -> bool {
        let config = I2C_NEW_MASTER_FSM | I2C_DEBOUNCE_4T | if read { I2C_READ } else { 0 };
        i2c5.write32(I2C_CMD_ADDR0, (MAX77620_ADDRESS << 1) | u32::from(read));
        if !read {
            i2c5.write32(I2C_CMD_DATA1, MAX77620_ONOFFSTAT);
        }
        i2c5.write32(I2C_CNFG, config);
        if !Self::load_config(i2c5) {
            return false;
        }
        i2c5.write32(I2C_CNFG, config | I2C_NORMAL_GO);
        Self::wait_done(i2c5)
    }

    fn read_status(i2c5: MmioRegion) -> Option<u8> {
        if !Self::transfer(i2c5, false) || !Self::transfer(i2c5, true) {
            return None;
        }
        Some(i2c5.read32(I2C_CMD_DATA1) as u8)
    }
}

impl PowerButtonSource for TegraPmicPowerButton {
    fn sample(&mut self, now_ns: u64) -> Option<bool> {
        let i2c5 = self.i2c5?;
        if now_ns < self.next_poll_ns {
            return self.last_state;
        }
        self.next_poll_ns = now_ns.saturating_add(POLL_INTERVAL_NS);
        if let Some(status) = Self::read_status(i2c5) {
            self.last_state = Some(Self::decode_onoffstat(status));
        }
        self.last_state
    }
}
