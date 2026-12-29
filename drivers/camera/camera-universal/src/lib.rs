#![no_std]

//! Universal Declarative Camera & ISP Driver (`drv-camera-universal`).
//!
//! Built directly on `kernel_driver_kit::camera_crtp::CameraEngine<UniversalCameraHw>` with
//! declarative `CameraSubsystemDescriptor` profiles covering:
//! - **AMD Ryzen AI Max+ PRO 395 (`Strix Halo`)** USB UVC 1.5 webcam + IR Windows Hello (`AMD_STRIX_HALO_UVC`)
//! - **Apple M5 Max RTKit ISP** 12 MP Center Stage + Desk View (`APPLE_M5_MAX_ISP`)
//! - **Samsung Galaxy S25 Ultra (`SM-S938W`)** SM8750 Spectra CamSS 5-sensor array (`SAMSUNG_S25_ULTRA_CAMSS`)
//! - **Motorola Edge 70 Fusion (`SM7635`)** Spectra CamSS triple-camera array (`MOTO_EDGE70_FUSION_CAMSS`)
//!
//! Wires `apply_awb_srgb_pixel` ISP frame processing, dual-back sync, and exposure/ISO/AF/OIS
//! hardware controls with zero `alloc`, zero `dyn`, and zero `#[cfg(target_arch)]`.

pub mod devices;
pub mod engine;
pub mod profiles;
pub mod zc_camera;

pub use devices::*;
pub use engine::*;
pub use profiles::*;
pub use zc_camera::*;
