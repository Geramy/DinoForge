#![no_std]

//! Intel 82574L / e1000e PCIe Gigabit Ethernet CRTP leaf.
//!
//! Uses `EthernetRingEngine<H, D>`: all 32×2048B dedicated DMA ring management, wrap-around,
//! VPP burst wiring, coherency, and `NetDevice` implementation live once inside `kernel/driver-kit`.

pub mod device;
pub mod regs;
pub mod zc_e1000e;

use kernel_driver_kit::eth_ring_crtp::EthernetRingEngine;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PageTable};

pub use device::{IntelE1000eDevice, IntelE1000eHw};
pub use regs::{E1000RxDesc, E1000TxDesc};
pub use zc_e1000e::*;

/// Binds an Intel e1000e PCIe NIC and initializes its `EthernetRingEngine`.
pub fn bind_engine<D: DmaCoherency, PT: PageTable, FA: FrameAllocator>(
    ctx: &mut PciBindCtx<'_, PT, FA>,
) -> Result<IntelE1000eDevice<D>, HalError> {
    let hw = IntelE1000eHw::bind(ctx)?;
    EthernetRingEngine::init(hw, ctx.hhdm_offset, ctx.alloc)
}
