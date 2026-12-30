#![no_std]

//! CRTP Phone Capacitive Multi-Touchscreen Driver Suite (`TouchEngine<H: TouchControllerHw>`).
//!
//! Zero-`dyn`, zero-alloc, arch-neutral (`#![no_std]`) multi-touch driver stack targeting real
//! Android ARM64 smartphones (Snapdragon / Tensor / MediaTek over MMIO I2C + DeviceTree),
//! Apple Silicon I2C, and x86/ARM I2C-HID tablets & laptops:
//! - **`MmioI2cBus`**: Multi-controller MMIO I2C engine supporting DesignWare APB I2C (full
//!   `init_designware`, `TFNF`/`RFNE`/`TX_ABRT`, `STOP`/`RESTART`), Qualcomm GENI QUPv3 I2C,
//!   and Apple Silicon I2C.
//! - **`GoodixGt9xxHw`**: Goodix GT9xx / GT9886 (`0x5D` / `0x14`, reg `0x814E`/`0x814F`, 10-point).
//! - **`FocalTechFt5xHw`**: FocalTech FT5x06 / FT8719 (`0x38`, reg `0x02`/`0x03`, 10-point).
//! - **`I2cHidTouchHw`**: Compliant HID-over-I2C v1.0 driver with 30-byte HID Descriptor fetch,
//!   SET_POWER + RESET command sequence, and 10-point report decoding.
//! - **`TouchEngine<H>`**: Real 10-finger slot tracker (`[Option<FingerSlot>; 10]`) keyed by
//!   `tracking_id`, aspect-ratio-correct `0/90/180/270` rotation, and Tap/Drag/Swipe/Pinch gestures.

pub mod apple_spi;
pub mod gestures;
pub mod i2c;
pub mod joycon;
pub mod switch_buttons;
pub mod switch_pmic_power;
pub mod wacom_spen;

pub use apple_spi::*;
pub use gestures::*;
pub use i2c::*;
pub use joycon::*;
pub use switch_buttons::*;
pub use switch_pmic_power::*;
pub use wacom_spen::*;
