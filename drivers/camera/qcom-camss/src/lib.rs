#![no_std]

//! Triple-Camera + Dual-Back Synchronous Fusion Driver (`drv-qcom-camss`) for DinoForgeOS.
//!
//! Targets the probed **Motorola Edge 70 Fusion (`marvel`, Qualcomm `SM7635`)** Spectra CamSS
//! subsystem with zero `#[cfg(target_arch)]`, zero `dyn` vtables, and 100% `#![no_std]`:
//! - **CRTP Framework (`engine`)**: `CameraHw: DriverMeta` + `CameraEngine<H: CameraHw>`
//! - **SM7635 Hardware Leaf (`device`)**: `CamssMmioMap` + `QcomCamssHw`
//! - **Qualcomm CCI I2C Master (`cci`)**: `CAM_CCI0_BASE` & `CAM_CCI1_BASE`
//! - **CPAS + MIPI CSI-2 PHY + TFE CSID (`csiphy`)**
//! - **Triple Sensors + Dual-Back Fusion (`sensors`)**
//! - **Fast `#![no_std]` ISP (`isp`)**: RAW10/RAW12 demosaic + AWB + sRGB gamma + PiP + Stereo SAD.

pub mod cci;
pub mod csiphy;
pub mod device;
pub mod engine;
pub mod isp;
pub mod sensors;
pub mod zc_camss;

pub use device::{CamssMmioMap, QcomCamssHw};
pub use engine::{CameraEngine, CameraEngineState, CameraHw};
pub use zc_camss::*;
