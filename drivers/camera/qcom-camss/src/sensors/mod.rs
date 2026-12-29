//! Declarative Sensor Descriptors, Actuator/OIS/Flash Controls & Dual-Back Fusion Session
//! for Motorola Edge 70 Fusion (`marvel`, Qualcomm `SM7635`):
//!
//! 1. `CameraId::RearMain`: **Sony LYT-710 50 MP** (`8192×6144` full / `4096×3072` 4-in-1 binned /
//!    `1920×1080` preview, 2-axis OIS actuator + 10-bit VCM autofocus + `camera-flash0`, `CCI0/M0`, `CSIPHY0`, `TFE_CSID0`)
//! 2. `CameraId::RearUltrawide`: **13 MP 120° Ultrawide + Macro** (`4160×3120` full / `1920×1080`
//!    preview, 3 cm AF macro focus + `camera-flash2`, `CCI0/M1`, `CSIPHY1`, `TFE_CSID1`)
//! 3. `CameraId::FrontSelfie`: **32 MP Front Selfie** (`6560×4920` full / `1920×1080` preview,
//!    `camera-flash3`, `CCI1/M0`, `CSIPHY2`, `TFE_CSID2`)
//! 4. `DualBackCameraSession`: Synchronized double back camera mode configuring `csiphy0`+`tfe_csid0`
//!    AND `csiphy1`+`tfe_csid1` simultaneously on `cci0` with hardware timestamp alignment for
//!    seamless zoom handoff, stereo depth map, and dual-view PiP capture.


mod dual_sync;
mod ops;
mod tables;
mod types;

pub use dual_sync::*;
pub use ops::*;
pub use tables::*;
pub use types::*;
