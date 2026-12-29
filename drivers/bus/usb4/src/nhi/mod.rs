//! USB4 / Thunderbolt 5 Native Host Interface (NHI) CRTP hardware engine and hop programming.


mod ops;
pub use ops::{new_amd_strix_halo_manager, new_apple_m5_tb5_manager, new_tb5_manager};

use crate::config_pkt::{Usb4ConfigPacket, Usb4PathHopEntry};
use crate::descriptors::{
    AMD_STRIX_HALO_USB4_NHI, APPLE_M5_MAX_TB5_NHI, AppleTb5DartBinding, Usb4ControllerDescriptor,
};
use crate::regs::{USB4_LANE_ASYM_CTRL_DW, Usb4ConfigSpace, Usb4LaneMode};
use drv_pci::PciDevice;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::usb4_crtp::{Usb4ConnectionManager, Usb4LinkSpeed};
use kernel_hal::HalError;

#[derive(Clone, Copy)]
pub(super) struct NhiRingHw {
    pub(super) regs: MmioRegion,
    pub(super) hhdm_offset: u64,
    pub(super) tx_desc_phys: u64,
    pub(super) rx_desc_phys: u64,
    pub(super) tx_buf_phys: u64,
    pub(super) rx_buf_phys: u64,
    pub(super) tx_prod: u16,
    pub(super) rx_cons: u16,
}

/// CRTP `Usb4RouterHw` + `PciDriverHw` leaf for USB4 v1/v2 & Thunderbolt 4/5 Host Interface (NHI)
/// routers (Barlow Ridge, AMD Strix Halo USB4, Apple Silicon CIO).
pub struct Usb4NhiHw {
    pub(super) speed: Usb4LinkSpeed,
    pub(super) lane_mode: Usb4LaneMode,
    pub(super) descriptor: Option<Usb4ControllerDescriptor>,
    pub(super) dart_binding: Option<AppleTb5DartBinding>,
    pub(super) active_hops: u8,
    pub(super) next_seq: u8,
    pub(super) tx_packets_sent: u64,
    pub(super) last_hop: Option<Usb4PathHopEntry>,
    pub(super) hw: Option<NhiRingHw>,
}

pub type Usb4Controller = Usb4ConnectionManager<Usb4NhiHw>;

impl Usb4NhiHw {
    pub const fn new_tb5() -> Self {
        Self {
            speed: Usb4LinkSpeed::Tb5Asym120Gbps,
            lane_mode: Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
            descriptor: None,
            dart_binding: None,
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: None,
        }
    }

    pub const fn new_usb4_v2() -> Self {
        Self {
            speed: Usb4LinkSpeed::Gen4_80Gbps,
            lane_mode: Usb4LaneMode::Gen4Symmetric80Gbps,
            descriptor: None,
            dart_binding: None,
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: None,
        }
    }

    /// Constructs a detached `Usb4NhiHw` initialized from a declarative `Usb4ControllerDescriptor`.
    pub const fn from_descriptor(desc: Usb4ControllerDescriptor) -> Self {
        Self {
            speed: desc.max_speed,
            lane_mode: desc.default_lane_mode(),
            descriptor: Some(desc),
            dart_binding: None,
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: None,
        }
    }

    /// Constructs an AMD Strix Halo dual-port USB4 40 Gb/s NHI controller instance.
    pub const fn new_amd_strix_halo() -> Self {
        Self::from_descriptor(AMD_STRIX_HALO_USB4_NHI)
    }

    /// Constructs an Apple M5 Max Thunderbolt 5 / USB4 v2 120 Gb/s NHI controller instance.
    pub const fn new_apple_m5_max_tb5() -> Self {
        Self::from_descriptor(APPLE_M5_MAX_TB5_NHI)
    }

    pub(crate) const fn from_dart_mmio(
        binding: AppleTb5DartBinding,
        regs: MmioRegion,
        hhdm_offset: u64,
        tx_desc_iova: u64,
        rx_desc_iova: u64,
        tx_buf_iova: u64,
        rx_buf_iova: u64,
    ) -> Self {
        Self {
            speed: Usb4LinkSpeed::Tb5Asym120Gbps,
            lane_mode: Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
            descriptor: Some(APPLE_M5_MAX_TB5_NHI),
            dart_binding: Some(binding),
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: Some(NhiRingHw {
                regs,
                hhdm_offset,
                tx_desc_phys: tx_desc_iova,
                rx_desc_phys: rx_desc_iova,
                tx_buf_phys: tx_buf_iova,
                rx_buf_phys: rx_buf_iova,
                tx_prod: 0,
                rx_cons: 0,
            }),
        }
    }

    pub(crate) const fn from_dart_detached(binding: AppleTb5DartBinding) -> Self {
        Self {
            speed: Usb4LinkSpeed::Tb5Asym120Gbps,
            lane_mode: Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
            descriptor: Some(APPLE_M5_MAX_TB5_NHI),
            dart_binding: Some(binding),
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: None,
        }
    }

    pub const fn descriptor(&self) -> Option<Usb4ControllerDescriptor> {
        self.descriptor
    }

    pub const fn dart_binding(&self) -> Option<AppleTb5DartBinding> {
        self.dart_binding
    }

    pub const fn lane_mode(&self) -> Usb4LaneMode {
        self.lane_mode
    }

    pub const fn supports_asymmetric_boost(&self) -> bool {
        match self.descriptor {
            Some(desc) => desc.supports_asymmetric_boost,
            None => matches!(self.speed, Usb4LinkSpeed::Tb5Asym120Gbps),
        }
    }

    /// Configures symmetric or 120 Gb/s asymmetric Bandwidth Boost lane mode on the host router.
    ///
    /// Rejects asymmetric boost requests on USB4 v1 40 Gb/s controllers (such as AMD Strix Halo)
    /// with `HalError::Unsupported`.
    pub fn set_asymmetric_boost(&mut self, mode: Usb4LaneMode) -> Result<Usb4LaneMode, HalError> {
        if mode.is_asymmetric() && !self.supports_asymmetric_boost() {
            return Err(HalError::Unsupported);
        }
        if matches!(mode, Usb4LaneMode::Gen4Symmetric80Gbps)
            && matches!(self.descriptor, Some(d) if d.symmetric_gbps < 80)
        {
            return Err(HalError::Unsupported);
        }
        let seq = self.next_seq & 0x3;
        self.next_seq = self.next_seq.wrapping_add(1);
        let ctrl_word = mode.encode_cs_ctrl_word();
        let pkt = Usb4ConfigPacket::write_req(
            0,
            Usb4ConfigSpace::Adapter,
            1,
            USB4_LANE_ASYM_CTRL_DW,
            &[ctrl_word],
            seq,
        );
        self.send_config_packet(&pkt)?;
        self.lane_mode = mode;
        self.speed = mode.link_speed();
        Ok(mode)
    }

    /// Matches any PCIe USB4 Native Host Interface controller (`class 0C.03.40`).
    pub fn matches_pci(dev: &PciDevice) -> bool {
        dev.class_code == 0x0C && dev.subclass == 0x03 && dev.prog_if == 0x40
    }

    pub fn is_hw_bound(&self) -> bool {
        self.hw.is_some()
    }

    pub fn tx_packets_sent(&self) -> u64 {
        self.tx_packets_sent
    }

    pub fn last_programmed_hop(&self) -> Option<Usb4PathHopEntry> {
        self.last_hop
    }

}
