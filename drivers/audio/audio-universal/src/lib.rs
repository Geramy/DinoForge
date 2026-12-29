#![no_std]

//! Real-Silicon & Universal Audio Driver Crate (`drv-audio-universal`).
//!
//! Architecture:
//! - Shared CRTP audio engine lives in `kernel_driver_kit::audio_crtp::{AudioHw, AudioEngine}`.
//! - Real-silicon leaf drivers live in [`devices`]:
//!   - [`devices::intel_hda`] — Intel HD Audio Spec Rev 1.0a (BAR0, CORB/RIRB, BDL, codec verbs)
//!   - [`devices::amd_acp_v6`] — AMD ACP v6.3 (PGFSM, soft reset, WOV PDM DMIC, I2STDM)
//!   - [`devices::apple_mca`] — Apple Silicon MCA cluster + ADMAC + 6x TI TAS2764 smart amps
//!   - [`devices::qcom_lpass`] — Qualcomm SM8750 / SM7635 LPASS ADSP GPR v2 + IPCC + LPAIF DMA
//!   - [`devices::tegra_alc5639`] — NVIDIA Tegra210 AHUB/I2S1 + ADMA + Realtek ALC5639 (`0x1C`)
//! - [`profiles`] and [`engine`] remain exported for backwards compatibility with legacy codegen.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

pub mod devices;
pub mod engine;
pub mod profiles;
pub mod zc_audio;

pub use devices::*;
pub use engine::*;
pub use profiles::*;
pub use zc_audio::*;
