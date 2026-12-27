use crate::DriverMeta;
use drv_pci::PciBdf;
use drv_pci::rebar::{SparseBarSlot, SparseRebarAllocator};
use kernel_hal::HalError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usb4LinkSpeed {
    Gen2_20Gbps,
    Gen3_40Gbps,       // USB4 v1 / Thunderbolt 4
    Gen4_80Gbps,       // USB4 v2 / Thunderbolt 5 symmetric
    Tb5Asym120Gbps,    // Thunderbolt 5 asymmetric (120 Gbps TX / 40 Gbps RX)
}

#[derive(Debug, Clone, Copy)]
pub struct PcieTunnelPath {
    pub router_depth: u8,
    pub hop_id: u16,
    pub speed: Usb4LinkSpeed,
    pub downstream_bdf: PciBdf,
    pub sparse_slot: Option<SparseBarSlot>,
}

/// CRTP leaf trait for USB4 v1/v2 & Thunderbolt 4/5 Host Routers (Intel Barlow Ridge, AMD Strix
/// Halo USB4 NHI, Apple Silicon CIO/USB4 controller).
pub trait Usb4RouterHw: DriverMeta {
    fn hw_max_speed(&self) -> Usb4LinkSpeed;
    fn hw_setup_pcie_tunnel(&mut self, router_depth: u8, hop_id: u16) -> Result<(), HalError>;
    fn hw_teardown_pcie_tunnel(&mut self, hop_id: u16) -> Result<(), HalError>;
}

/// CRTP Connection Manager coordinating USB4 v1/v2 & TB4/TB5 PCIe tunneling directly with
/// DinoForgeOS's `SparseRebarAllocator` so hotplugged eGPUs (`gfx1201`) and NVMe enclosures
/// receive aligned high-64-bit ReBAR apertures without resetting existing bridges or siblings.
pub struct Usb4ConnectionManager<H: Usb4RouterHw> {
    pub hw: H,
    next_hop_id: u16,
    tunnels: [Option<PcieTunnelPath>; 8],
    count: usize,
}

impl<H: Usb4RouterHw> Usb4ConnectionManager<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            next_hop_id: 8,
            tunnels: [None; 8],
            count: 0,
        }
    }

    pub fn attach_pcie_tunnel(
        &mut self,
        router_depth: u8,
        downstream_bdf: PciBdf,
        requested_rebar_bytes: Option<u64>,
        rebar_alloc: &mut SparseRebarAllocator,
    ) -> Result<PcieTunnelPath, HalError> {
        if self.count >= self.tunnels.len() {
            return Err(HalError::Exhausted);
        }
        let hop_id = self.next_hop_id;
        self.next_hop_id += 1;
        self.hw.hw_setup_pcie_tunnel(router_depth, hop_id)?;

        let sparse_slot = match requested_rebar_bytes {
            Some(bytes) => Some(rebar_alloc.reserve_sparse_slot(
                downstream_bdf,
                0,
                bytes.min(256 * 1024 * 1024),
                bytes,
            )?),
            None => None,
        };

        let path = PcieTunnelPath {
            router_depth,
            hop_id,
            speed: self.hw.hw_max_speed(),
            downstream_bdf,
            sparse_slot,
        };
        self.tunnels[self.count] = Some(path);
        self.count += 1;
        Ok(path)
    }

    pub fn active_tunnels(&self) -> usize {
        self.count
    }
}
