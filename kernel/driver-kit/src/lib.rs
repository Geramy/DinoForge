#![no_std]

//! Zero-cost CRTP-style static driver framework for DinoForgeOS.
//!
//! Every hardware layer follows the same pattern:
//! - A leaf driver implements a small `<Domain>Hw: Sized` trait containing ONLY silicon-specific
//!   register/queue operations.
//! - A CRTP base engine struct (`ConsoleEngine<H>`, `BlockEngine<H, D>`, `NetEngine<H, D>`,
//!   `AccelEngine<H, D>`, `Usb4ConnectionManager<H>`) owns all shared state machines, DMA
//!   coherency, bounds checking, telemetry, and bus/MMIO lifecycle.
//! - `forge/codegen` instantiates concrete engine types in `MachineDevices` with zero `dyn`
//!   vtables and full fat-LTO inlining.

pub mod accel_crtp;
pub mod audio_crtp;
pub mod block_crtp;
pub mod camera_crtp;
pub mod console_crtp;
pub mod display_crtp;
pub mod dma_crtp;
pub mod eth_ring_crtp;
pub mod hid_crtp;
pub mod mmio;
pub mod net_crtp;
pub mod pci_crtp;
pub mod power_crtp;
pub mod rtkit_crtp;
pub mod sec_crtp;
pub mod usb4_crtp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverKind {
    Bus,
    Input,
    Hid,
    Display,
    Audio,
    Power,
    Camera,
    Storage,
    Network,
    Accelerator,
    Tunnel,
    Security,
}

/// Static metadata shared by every CRTP hardware leaf driver.
pub trait DriverMeta: Sized {
    const NAME: &'static str;
    const KIND: DriverKind;
}
