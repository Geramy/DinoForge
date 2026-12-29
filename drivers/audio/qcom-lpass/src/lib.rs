#![no_std]

//! Bare-metal Qualcomm SM7635 (`marvel` / Motorola Edge 70 Fusion) LPASS Audio DSP,
//! Stereo Smart Speaker Amps (`WSA883x/WSA884x`), Dual DMIC Beamformer, and
//! Cellular Voice Call Audio Bridge (`AudioEngine<QcomLpassHw>`).
//!
//! Architecture:
//! - Static-dispatch CRTP, zero-alloc, arch-neutral (`#![no_std]`, no arch conditionals, no vtables).
//! - CRTP `AudioHw: DriverMeta` leaf trait + `AudioEngine<H: AudioHw>` shared audio engine.
//! - Qualcomm GPR v2 (Generic Packet Router / Audio-Pkt-Core) command framing for
//!   `APM`, `AUDPROC`, and `VOICE` services over LPASS IPCC/GPR MMIO mailboxes.
//! - Stereo Smart Speaker Amps (`WSA883x/WSA884x` controlled via `wsa_spkr_en1`/`en2`) +
//!   Earpiece Receiver + USB-C routing with 48 kHz 16-bit/24-bit stereo PCM DMA playback ring.
//! - Dual PDM/DMIC Microphones (`MicPrimaryBottom` + `MicSecondaryTop`) with 48 kHz PCM DMA
//!   capture ring and fixed-point NLMS dual-mic noise subtraction / beamformer.
//! - Cellular `VoiceCallAudioPath` bridging 48 kHz primary mic TX and 8/16 kHz WB-AMR / EVS
//!   modem RX voice PCM with adaptive acoustic echo attenuation and DMA period IRQ wakeups.

pub mod dsp;
pub mod gpr;
pub mod zc_lpass;

pub use dsp::*;
pub use gpr::*;
pub use zc_lpass::*;
