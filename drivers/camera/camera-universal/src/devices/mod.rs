//! Real-silicon leaf camera & ISP drivers (`impl CameraHw`), each wrapped in `CameraEngine<H>`.
//!
//! Each device file owns ONLY its real silicon register map, control/payload codecs,
//! and transport protocol—taking its runtime/probed `mmio_base` (`Option<u64>`) from the caller.

pub mod apple_isp;
pub mod qcom_spectra;
pub mod usb_uvc;

pub use apple_isp::*;
pub use qcom_spectra::*;
pub use usb_uvc::*;
