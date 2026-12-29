#![no_std]

//! USB4 v1/v2 & Thunderbolt 4/5 Native Host Interface (NHI) CRTP leaf driver (`0C.03.40`).

pub mod config_pkt;
pub mod descriptors;
pub mod nhi;
pub mod regs;
pub mod zc_usb4;

pub use config_pkt::{
    Usb4ConfigPacket, Usb4PathHopEntry, decode_config_packet, encode_config_packet,
};
pub use descriptors::{
    AMD_STRIX_HALO_USB4_NHI, APPLE_M5_MAX_TB5_NHI, AppleTb5DartBinding, Usb4BusAttachment,
    Usb4ControllerDescriptor,
};
pub use nhi::{
    Usb4Controller, Usb4NhiHw, new_amd_strix_halo_manager, new_apple_m5_tb5_manager,
    new_tb5_manager,
};
pub use regs::{
    APPLE_DART_MAX_STREAMS, APPLE_DART_PAGE_SIZE, NHI_REG_RX_OPTIONS_BASE, NHI_REG_RX_RING_BASE,
    NHI_REG_TX_OPTIONS_BASE, NHI_REG_TX_RING_BASE, NHI_RING_OPT_RAW, NHI_RING_OPT_VALID,
    NHI_RING_SIZE, NhiRingDesc, USB4_LANE_ASYM_CTRL_DW, USB4_PDF_HOT_PLUG, USB4_PDF_NOTIFY,
    USB4_PDF_NOTIFY_ACK, USB4_PDF_READ_REQ, USB4_PDF_WRITE_REQ, Usb4ConfigSpace, Usb4LaneMode,
};
pub use zc_usb4::*;
