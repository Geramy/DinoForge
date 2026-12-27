//! Declarative USB4 / Thunderbolt 5 silicon descriptors and Apple Silicon DART IOMMU bindings.

use crate::nhi::Usb4NhiHw;
use crate::regs::{
    APPLE_DART_MAX_STREAMS, APPLE_DART_PAGE_SIZE, NHI_REG_RX_OPTIONS_BASE, NHI_REG_RX_RING_BASE,
    NHI_REG_TX_OPTIONS_BASE, NHI_REG_TX_RING_BASE, NHI_RING_OPT_RAW, NHI_RING_OPT_VALID,
    NHI_RING_SIZE, NhiRingDesc, Usb4LaneMode,
};
use core::sync::atomic::{Ordering, fence};
use drv_pci::PciDevice;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::usb4_crtp::Usb4LinkSpeed;
use kernel_hal::HalError;

/// Bus attachment mechanism for a USB4 / Thunderbolt Host Interface (NHI) controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usb4BusAttachment {
    /// Standard PCIe `0C.03.40` Native Host Interface (AMD Strix Halo, Intel Barlow Ridge).
    PciNhi {
        vendor_id: u16,
        device_ids: &'static [u16],
    },
    /// Apple Silicon CIO/ATN Thunderbolt 5 NHI enumerated via Apple Device Tree (ADT) behind DART.
    AppleAdtDart {
        adt_compatible: &'static str,
        adt_node_prefix: &'static str,
        dart_granule_bytes: usize,
    },
}

/// Declarative silicon descriptor for USB4 v1/v2 & Thunderbolt 5 Host Interface controllers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usb4ControllerDescriptor {
    pub name: &'static str,
    pub vendor: &'static str,
    pub attachment: Usb4BusAttachment,
    pub port_count: u8,
    pub max_speed: Usb4LinkSpeed,
    pub symmetric_gbps: u16,
    pub asym_tx_gbps: u16,
    pub asym_rx_gbps: u16,
    pub supports_asymmetric_boost: bool,
    pub pcie_tunnel_max_gbps: u16,
    pub dp_tunneling: bool,
    pub usb3_tunneling: bool,
    pub requires_apple_dart: bool,
    pub default_dart_stream_id: Option<u16>,
}

impl Usb4ControllerDescriptor {
    /// AMD Strix Halo (Ryzen AI Max+ 395) dual-port USB4 v1 40 Gb/s PCIe `0C.03.40` NHI.
    pub const AMD_STRIX_HALO_USB4: Self = Self {
        name: "AMD Strix Halo USB4 40 Gb/s Dual-Port NHI",
        vendor: "AMD",
        attachment: Usb4BusAttachment::PciNhi {
            vendor_id: 0x1022,
            device_ids: &[0x162E, 0x162F],
        },
        port_count: 2,
        max_speed: Usb4LinkSpeed::Gen3_40Gbps,
        symmetric_gbps: 40,
        asym_tx_gbps: 40,
        asym_rx_gbps: 40,
        supports_asymmetric_boost: false,
        pcie_tunnel_max_gbps: 32,
        dp_tunneling: true,
        usb3_tunneling: true,
        requires_apple_dart: false,
        default_dart_stream_id: None,
    };

    /// Apple M5 Max Thunderbolt 5 / USB4 v2 120 Gb/s Asymmetric Boost NHI behind Apple DART IOMMU.
    pub const APPLE_M5_MAX_TB5: Self = Self {
        name: "Apple M5 Max Thunderbolt 5 / USB4 v2 120 Gb/s NHI",
        vendor: "Apple",
        attachment: Usb4BusAttachment::AppleAdtDart {
            adt_compatible: "apple,acio-tb5",
            adt_node_prefix: "/arm-io/acio",
            dart_granule_bytes: APPLE_DART_PAGE_SIZE,
        },
        port_count: 3,
        max_speed: Usb4LinkSpeed::Tb5Asym120Gbps,
        symmetric_gbps: 80,
        asym_tx_gbps: 120,
        asym_rx_gbps: 40,
        supports_asymmetric_boost: true,
        pcie_tunnel_max_gbps: 64,
        dp_tunneling: true,
        usb3_tunneling: true,
        requires_apple_dart: true,
        default_dart_stream_id: Some(0),
    };

    /// Returns true if a PCI device matches this descriptor's PCI vendor/device IDs and `0C.03.40`.
    pub fn matches_pci(&self, dev: &PciDevice) -> bool {
        if !Usb4NhiHw::matches_pci(dev) {
            return false;
        }
        match self.attachment {
            Usb4BusAttachment::PciNhi {
                vendor_id,
                device_ids,
            } => dev.vendor_id == vendor_id && device_ids.contains(&dev.device_id),
            Usb4BusAttachment::AppleAdtDart { .. } => false,
        }
    }

    /// Returns true if an Apple Device Tree compatible string matches this descriptor.
    pub fn matches_adt_compatible(&self, compatible: &str) -> bool {
        match self.attachment {
            Usb4BusAttachment::AppleAdtDart { adt_compatible, .. } => compatible == adt_compatible,
            Usb4BusAttachment::PciNhi { .. } => false,
        }
    }

    /// Default lane mode for this controller descriptor.
    pub const fn default_lane_mode(&self) -> Usb4LaneMode {
        if self.supports_asymmetric_boost {
            Usb4LaneMode::Tb5Asymmetric120Tx40Rx
        } else if self.symmetric_gbps >= 80 {
            Usb4LaneMode::Gen4Symmetric80Gbps
        } else {
            Usb4LaneMode::Gen3Symmetric40Gbps
        }
    }
}

pub const AMD_STRIX_HALO_USB4_NHI: Usb4ControllerDescriptor =
    Usb4ControllerDescriptor::AMD_STRIX_HALO_USB4;
pub const APPLE_M5_MAX_TB5_NHI: Usb4ControllerDescriptor =
    Usb4ControllerDescriptor::APPLE_M5_MAX_TB5;

/// Apple Silicon ADT MMIO & DART IOMMU stream binding helper for M5 Max Thunderbolt 5 NHI ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleTb5DartBinding {
    pub port_index: u8,
    pub adt_node_path: &'static str,
    pub adt_compatible: &'static str,
    pub nhi_mmio_phys: u64,
    pub nhi_mmio_size: u64,
    pub dart_mmio_phys: u64,
    pub dart_stream_id: u16,
    pub dart_granule_bytes: usize,
    pub iova_base: u64,
}

impl AppleTb5DartBinding {
    /// Creates an Apple M5 Max Thunderbolt 5 ADT MMIO + DART stream binding descriptor.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        port_index: u8,
        adt_node_path: &'static str,
        nhi_mmio_phys: u64,
        nhi_mmio_size: u64,
        dart_mmio_phys: u64,
        dart_stream_id: u16,
        iova_base: u64,
    ) -> Self {
        Self {
            port_index,
            adt_node_path,
            adt_compatible: "apple,acio-tb5",
            nhi_mmio_phys,
            nhi_mmio_size,
            dart_mmio_phys,
            dart_stream_id,
            dart_granule_bytes: APPLE_DART_PAGE_SIZE,
            iova_base,
        }
    }

    /// Validates 16 KiB Apple Silicon DART alignment, stream ID bounds, and NHI MMIO window size.
    pub const fn validate(&self) -> Result<(), HalError> {
        let granule_mask = (APPLE_DART_PAGE_SIZE as u64) - 1;
        if self.nhi_mmio_phys == 0
            || (self.nhi_mmio_phys & granule_mask) != 0
            || self.nhi_mmio_size < 0x40000
        {
            return Err(HalError::InvalidAlignment);
        }
        if self.dart_mmio_phys == 0 || (self.dart_mmio_phys & granule_mask) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        if self.dart_granule_bytes != APPLE_DART_PAGE_SIZE {
            return Err(HalError::InvalidAlignment);
        }
        if self.dart_stream_id >= APPLE_DART_MAX_STREAMS {
            return Err(HalError::Unsupported);
        }
        if self.iova_base == 0 || (self.iova_base & granule_mask) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        Ok(())
    }

    /// Computes the 16 KiB-aligned Apple DART IOVA for NHI Ring 0 DMA buffer slot `page_index`.
    pub const fn ring_dma_iova(&self, page_index: u64) -> u64 {
        self.iova_base
            .wrapping_add(page_index.wrapping_mul(self.dart_granule_bytes as u64))
    }

    /// Binds an Apple M5 Max TB5 NHI controller over ADT-mapped MMIO using DART-translated IOVAs
    /// for TX/RX descriptor rings and payload buffers.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_nhi_mmio(
        &self,
        nhi_regs_virt: u64,
        tx_desc_iova: u64,
        rx_desc_iova: u64,
        tx_buf_iova: u64,
        rx_buf_iova: u64,
        rx_desc_virt: u64,
        hhdm_offset: u64,
    ) -> Result<Usb4NhiHw, HalError> {
        self.validate()?;
        let granule_mask = (APPLE_DART_PAGE_SIZE as u64) - 1;
        if nhi_regs_virt == 0
            || (tx_desc_iova & granule_mask) != 0
            || (rx_desc_iova & granule_mask) != 0
            || (tx_buf_iova & granule_mask) != 0
            || (rx_buf_iova & granule_mask) != 0
        {
            return Err(HalError::InvalidAlignment);
        }

        if rx_desc_virt != 0 {
            let rx_descs = unsafe {
                core::slice::from_raw_parts_mut(rx_desc_virt as *mut NhiRingDesc, NHI_RING_SIZE)
            };
            for (i, d) in rx_descs.iter_mut().enumerate() {
                let slot_iova = rx_buf_iova + (i as u64) * 256;
                *d = NhiRingDesc::new(slot_iova, 256, 0);
            }
            fence(Ordering::Release);
        }

        let regs = MmioRegion::new(nhi_regs_virt);
        // Program NHI TX Ring 0 with DART-translated IOVAs
        regs.write32(NHI_REG_TX_RING_BASE, tx_desc_iova as u32);
        regs.write32(NHI_REG_TX_RING_BASE + 4, (tx_desc_iova >> 32) as u32);
        regs.write32(NHI_REG_TX_RING_BASE + 8, 0);
        regs.write32(NHI_REG_TX_RING_BASE + 12, NHI_RING_SIZE as u32);
        regs.write32(
            NHI_REG_TX_OPTIONS_BASE,
            NHI_RING_OPT_VALID | NHI_RING_OPT_RAW,
        );

        // Program NHI RX Ring 0 with DART-translated IOVAs
        regs.write32(NHI_REG_RX_RING_BASE, rx_desc_iova as u32);
        regs.write32(NHI_REG_RX_RING_BASE + 4, (rx_desc_iova >> 32) as u32);
        regs.write32(NHI_REG_RX_RING_BASE + 8, ((NHI_RING_SIZE - 1) as u32) << 16);
        regs.write32(
            NHI_REG_RX_RING_BASE + 12,
            (256u32 << 16) | (NHI_RING_SIZE as u32),
        );
        regs.write32(
            NHI_REG_RX_OPTIONS_BASE,
            NHI_RING_OPT_VALID | NHI_RING_OPT_RAW,
        );
        fence(Ordering::Release);

        Ok(Usb4NhiHw::from_dart_mmio(
            *self,
            regs,
            hhdm_offset,
            tx_desc_iova,
            rx_desc_iova,
            tx_buf_iova,
            rx_buf_iova,
        ))
    }

    /// Validates this Apple DART + ADT binding and constructs a detached TB5 `Usb4NhiHw`.
    pub fn bind_detached(&self) -> Result<Usb4NhiHw, HalError> {
        self.validate()?;
        Ok(Usb4NhiHw::from_dart_detached(*self))
    }
}
