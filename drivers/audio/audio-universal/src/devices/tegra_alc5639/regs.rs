
/// Default Tegra210 AHUB I2S1 physical MMIO base (`0x702D_1000`).
pub const TEGRA_I2S1_PHYS_BASE: u64 = 0x702D_1000;
/// Default Tegra210 ADMA physical MMIO base (`0x702E_2000`).
pub const TEGRA_ADMA_PHYS_BASE: u64 = 0x702E_2000;

// --- Real Tegra210 AHUB / I2S1 MMIO Register Offsets ---

pub const TEGRA_I2S_ENABLE: u64 = 0x00;
pub const TEGRA_I2S_SOFT_RESET: u64 = 0x04;
pub const TEGRA_I2S_CTRL: u64 = 0x20;
pub const TEGRA_I2S_TIMING: u64 = 0x24;
pub const TEGRA_I2S_TX_ENABLE: u64 = 0x28;
pub const TEGRA_I2S_RX_ENABLE: u64 = 0x2C;

// --- Real Tegra210 ADMA Channel MMIO Register Offsets ---

pub const TEGRA_ADMA_CH_CMD: u64 = 0x00;
pub const TEGRA_ADMA_CH_CTRL: u64 = 0x24;
pub const TEGRA_ADMA_CH_TC: u64 = 0x2C;

/// `TEGRA_I2S_CTRL` bitfields (Master mode, LRCK polarity, I2S frame format, bit size).
pub const TEGRA_I2S_CTRL_MASTER_EN: u32 = 1 << 10;
pub const TEGRA_I2S_CTRL_BIT_SIZE_16: u32 = 3 << 0;
pub const TEGRA_I2S_CTRL_BIT_SIZE_24: u32 = 5 << 0;
pub const TEGRA_I2S_CTRL_BIT_SIZE_32: u32 = 7 << 0;

/// `TEGRA_I2S_TIMING` channel bit count field (`32 - 1` = 31 bits/channel for 64-bit I2S frame).
pub const TEGRA_I2S_TIMING_CH_BIT_CNT_32: u32 = 31;

/// `TEGRA_ADMA_CH_CMD` transfer enable bit.
pub const TEGRA_ADMA_CH_CMD_XFER_EN: u32 = 1 << 0;

// --- Real Realtek ALC5639 I2C Codec Constants (`0x1C`) ---

/// Realtek ALC5639 7-bit I2C slave address on Nintendo Switch 1.
pub const ALC5639_I2C_ADDR: u8 = 0x1C;

/// ALC5639 software reset register.
pub const ALC5639_REG_RESET: u8 = 0x00;
/// ALC5639 stereo speaker output volume & mute control.
pub const ALC5639_REG_SPK_VOL: u8 = 0x01;
/// ALC5639 3.5mm headphone output volume & mute control.
pub const ALC5639_REG_HP_VOL: u8 = 0x02;
/// ALC5639 stereo DAC digital mixer routing register.
pub const ALC5639_REG_STEREO_DAC_MIXER: u8 = 0x2A;
/// ALC5639 digital power management register 1 (I2S1 + DAC L/R power).
pub const ALC5639_REG_PWR_DIG1: u8 = 0x61;

/// ALC5639 L+R channel mute mask (`bit 15 | bit 7`) for `REG_SPK_VOL` / `REG_HP_VOL`.
pub const ALC5639_VOL_MUTE_LR: u16 = 0x8080;
/// ALC5639 `REG_PWR_DIG1`: I2S1 + Stereo DAC L/R + ADC L/R digital power enable.
pub const ALC5639_PWR_DIG1_ACTIVE: u16 = 0xF800;
/// ALC5639 `REG_STEREO_DAC_MIXER`: Unmute DAC L1/R1 to stereo mixer.
pub const ALC5639_STEREO_DAC_MIXER_UNMUTE: u16 = 0x2020;

pub const TEGRA_AUDIO_DMA_BUF_BYTES: usize = 4096;
pub const ALC5639_I2C_LOG_CAP: usize = 64;

/// Recorded Realtek ALC5639 16-bit I2C register write frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Alc5639I2cWrite {
    pub i2c_addr: u8,
    pub reg: u8,
    pub val: u16,
}

