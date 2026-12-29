#![no_std]

//! Modern USB 3.x / USB4 xHCI Host Controller CRTP leaf driver (PCI class `0C.03.30`).
//!
//! Implements:
//! - `USBLEGSUP` BIOS-to-OS ownership handoff via xHCI Extended Capabilities
//! - Scratchpad Buffer Array allocation from `HCSPARAMS2`
//! - Command Ring + Link TRB wrap + Command Doorbell (`DB[0]`)
//! - Event Ring + ERST + Interrupter 0 (`IMAN`/`ERSTSZ`/`ERSTBA`/`ERDP`) polling
//! - Real USB enumeration: `port_reset`, `enable_slot`, `address_device`,
//!   `control_transfer`, `get_device_descriptor`, and USB class classification

pub mod enum_usb;
pub mod regs;
pub mod rings;
pub mod zc_xhci;

pub use enum_usb::*;
pub use regs::*;
pub use rings::*;
pub use zc_xhci::*;
