#![no_std]

//! Modern VirtIO 1.0+ PCI MMIO network driver (`virtio-net`, PCI `0x1AF4:0x1041/0x1000`)
//! implementing CRTP `PciDriverHw` + `NetHw` with rotating 16-entry TX/RX rings.

pub mod device;
pub mod header;
pub mod zc_virtio_net;

use kernel_driver_kit::net_crtp::NetEngine;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw};
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PageTable};
use kernel_net::vpp::PacketSlot;

pub use device::{VirtioNetDevice, VirtioNetHw};
pub use header::VirtioNetHdrV1;
pub use zc_virtio_net::*;

/// Direct VPP RX burst helper operating on a `VirtioNetDevice<D>`.
pub fn rx_burst<D: DmaCoherency>(dev: &mut VirtioNetDevice<D>, slots: &mut [PacketSlot]) -> usize {
    dev.hw.rx_burst(slots)
}

/// Binds a VirtIO PCI NIC and wraps it in a `NetEngine`.
pub fn bind_engine<D: DmaCoherency, PT: PageTable, FA: FrameAllocator>(
    ctx: &mut PciBindCtx<'_, PT, FA>,
) -> Result<VirtioNetDevice<D>, HalError> {
    Ok(NetEngine::new(VirtioNetHw::bind(ctx)?))
}
