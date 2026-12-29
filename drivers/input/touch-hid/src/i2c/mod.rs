//! Arch-neutral MMIO I2C host controller engine (DesignWare APB, Qualcomm GENI QUPv3,
//! Apple Silicon I2C) and CRTP capacitive touchscreen hardware leaves (`GoodixGt9xxHw`,
//! `FocalTechFt5xHw`, `I2cHidTouchHw`).


mod bus;
mod panels;

pub use bus::*;
pub use panels::*;
