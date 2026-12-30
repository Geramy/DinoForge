//! Arch-neutral MMIO I2C host controller engine (DesignWare APB, Qualcomm GENI QUPv3,
//! Apple Silicon I2C, NVIDIA Tegra210 I2C) and CRTP capacitive touchscreen hardware leaves
//! (`GoodixGt9xxHw`, `FocalTechFt5xHw`, `I2cHidTouchHw`).

mod bus;
mod panels;
pub mod tegra;

pub use bus::*;
pub use panels::*;
pub use tegra::*;
