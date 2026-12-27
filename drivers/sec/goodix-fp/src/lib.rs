#![no_std]

//! Bare-metal Goodix Under-Display Optical Fingerprint Driver (`soc:goodix_fingerprint`)
//! for Motorola Edge 70 Fusion (`marvel`, Qualcomm `SM7635`).
//!
//! Hardware Bus & Peripherals:
//! - Qualcomm QUPv3 GENI SPI master at `0x00A8_0000` (`GENI_SPI_TX_TRANS_LEN`, `GENI_M_CMD0`,
//!   `GENI_TX_FIFOn`, `GENI_RX_FIFOn`, `GENI_M_IRQ_STATUS`).
//! - RPMh LDO regulator `ldob13` (3.0 V optical sensor rail).
//! - Qualcomm TLMM GPIO controller at `0x0F00_0000` (sensor reset + IRQ lines).
//!
//! Security & Biometrics:
//! - Pure `#![no_std]`, arch-neutral (no arch conditionals, static CRTP dispatch only).
//! - Real ridge-block gradient orientation + local minutiae template extractor over 16-bit
//!   raw optical sensor frames (`32x32`).
//! - Constant-time template comparison across all `MAX_ENROLLED_FINGERS = 5` slots per user
//!   with 5-strike lockout (`MAX_FAILED_ATTEMPTS = 5`).
//! - Hardware-bound signed `VaultUnlockToken` hook for unlocking `SecurityEngine` FBE Class-A
//!   Complete Protection vaults (`ProtectionClass::UserVaultA`).

pub mod matcher;
pub mod profiles;
pub mod spi;

pub use matcher::*;
pub use profiles::*;
pub use spi::*;
