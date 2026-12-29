//! Intel HD Audio Specification Rev 1.0a Real-Silicon Controller Driver (`IntelHdaHw`).
//!
//! Implements real PCIe BAR0 MMIO bringup:
//! - Controller Reset (`GCTL.CRST`), codec enumeration (`STATESTS`), global/stream IRQs (`INTCTL`)
//! - CORB/RIRB DMA command/response ring setup (`0x40..=0x5E`)
//! - Stream descriptor programming (`SDn` at `0x80 + n * 0x20`) with 16-byte `HdaBdlEntry` descriptors
//! - HDA 1.0a codec verbs (`SET_STREAM_FORMAT = 0x2`, `SET_AMP_GAIN_MUTE = 0x3`, `SET_PIN_WIDGET_CTRL = 0x707`)
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.


mod hw;
mod regs;
pub use hw::*;
pub use regs::*;

use kernel_driver_kit::audio_crtp::{
    AudioEngine, 
    
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};

/// Concrete CRTP Intel HD Audio 1.0a device engine.
pub type IntelHdaDevice = AudioEngine<IntelHdaHw>;

/// Real-silicon Intel HD Audio 1.0a controller leaf driver (`impl AudioHw`).
pub struct IntelHdaHw {
    pub(super) mmio: Option<MmioRegion>,
    pub(super) mmio_base: u64,
    pub(super) irq: u32,
    pub(super) codec_addr: u8,
    pub(super) dac_nid: u8,
    pub(super) adc_nid: u8,
    pub(super) speaker_pin_nid: u8,
    pub(super) hp_pin_nid: u8,
    pub(super) capture_sd_idx: u8,
    pub(super) playback_sd_idx: u8,
    pub(super) statests: u16,
    pub(super) corb: [u32; HDA_CORB_ENTRIES],
    pub(super) rirb: [u64; HDA_RIRB_ENTRIES],
    pub(super) corb_wp: u16,
    pub(super) corb_cmds_sent: u32,
    pub(super) playback_bdl: [HdaBdlEntry; HDA_BDL_ENTRIES],
    pub(super) capture_bdl: [HdaBdlEntry; HDA_BDL_ENTRIES],
    pub(super) playback_buf: [u8; HDA_DMA_BUF_BYTES],
    pub(super) playback_len: usize,
    pub(super) capture_buf: [u8; HDA_DMA_BUF_BYTES],
    pub(super) capture_len: usize,
    pub(super) capture_pos: usize,
    pub(super) playback_running: bool,
    pub(super) capture_running: bool,
    pub(super) playback_fmt: u16,
    pub(super) capture_fmt: u16,
    pub(super) last_verb: u32,
}

impl DriverMeta for IntelHdaHw {
    const NAME: &'static str = "intel-hda";
    const KIND: DriverKind = DriverKind::Audio;
}

impl IntelHdaHw {
    /// Creates an Intel HD Audio 1.0a controller bound to a runtime-probed BAR0 MMIO base (or `None`).
    pub const fn new(mmio_base: Option<u64>, irq: u32) -> Self {
        Self {
            mmio: match mmio_base {
                Some(addr) => Some(MmioRegion::new(addr)),
                None => None,
            },
            mmio_base: match mmio_base {
                Some(addr) => addr,
                None => 0,
            },
            irq,
            codec_addr: 0,
            dac_nid: 0x02,
            adc_nid: 0x08,
            speaker_pin_nid: 0x14,
            hp_pin_nid: 0x21,
            capture_sd_idx: 0,
            playback_sd_idx: 4,
            statests: 0,
            corb: [0u32; HDA_CORB_ENTRIES],
            rirb: [0u64; HDA_RIRB_ENTRIES],
            corb_wp: 0,
            corb_cmds_sent: 0,
            playback_bdl: [HdaBdlEntry {
                addr: 0,
                len: 0,
                ioc: 0,
            }; HDA_BDL_ENTRIES],
            capture_bdl: [HdaBdlEntry {
                addr: 0,
                len: 0,
                ioc: 0,
            }; HDA_BDL_ENTRIES],
            playback_buf: [0u8; HDA_DMA_BUF_BYTES],
            playback_len: 0,
            capture_buf: [0u8; HDA_DMA_BUF_BYTES],
            capture_len: 0,
            capture_pos: 0,
            playback_running: false,
            capture_running: false,
            playback_fmt: 0,
            capture_fmt: 0,
            last_verb: 0,
        }
    }

    pub const fn new_detached(irq: u32) -> Self {
        Self::new(None, irq)
    }

    pub const fn new_mmio(mmio_base: u64, irq: u32) -> Self {
        Self::new(Some(mmio_base), irq)
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mmio.is_some()
    }

    pub const fn playback_sd_idx(&self) -> u8 {
        self.playback_sd_idx
    }

    pub const fn capture_sd_idx(&self) -> u8 {
        self.capture_sd_idx
    }

    pub const fn corb_wp(&self) -> u16 {
        self.corb_wp
    }

    pub const fn corb_cmds_sent(&self) -> u32 {
        self.corb_cmds_sent
    }

    pub const fn last_verb(&self) -> u32 {
        self.last_verb
    }

    pub const fn statests(&self) -> u16 {
        self.statests
    }

    pub const fn playback_fmt(&self) -> u16 {
        self.playback_fmt
    }

    pub const fn capture_fmt(&self) -> u16 {
        self.capture_fmt
    }

    pub fn corb_entries(&self) -> &[u32] {
        &self.corb
    }

    pub fn playback_bdl(&self) -> &[HdaBdlEntry; HDA_BDL_ENTRIES] {
        &self.playback_bdl
    }

    pub fn capture_bdl(&self) -> &[HdaBdlEntry; HDA_BDL_ENTRIES] {
        &self.capture_bdl
    }

    pub fn last_playback_bytes(&self) -> &[u8] {
        &self.playback_buf[..self.playback_len]
    }

    pub fn inject_capture_pcm(&mut self, pcm: &[u8]) -> usize {
        let n = pcm.len().min(HDA_DMA_BUF_BYTES);
        self.capture_buf[..n].copy_from_slice(&pcm[..n]);
        self.capture_len = n;
        self.capture_pos = 0;
        n
    }

    /// Pushes one 32-bit HDA codec verb into the CORB ring and updates `HDA_REG_CORBWP`.
    pub fn send_verb(&mut self, verb: u32) {
        let next_wp = ((self.corb_wp as usize) + 1) % HDA_CORB_ENTRIES;
        self.corb[next_wp] = verb;
        self.corb_wp = next_wp as u16;
        self.corb_cmds_sent = self.corb_cmds_sent.saturating_add(1);
        self.last_verb = verb;
        if let Some(m) = self.mmio {
            m.write16(HDA_REG_CORBWP, self.corb_wp);
        }
    }
}

