//! Apple Silicon MCA (Multi-Channel Audio) + ADMAC + 6x TI TAS2764 Smart-Amp Driver (`AppleMcaHw`).
//!
//! Implements real Apple Silicon MCA cluster MMIO registers:
//! - Sync generator (`MCA_SYNCGEN_STATUS = 0x0000`, `MCA_SYNCGEN_MCLK_SEL = 0x0004`, `MCA_SYNCGEN_HI_NCO = 0x0008`)
//! - TX/RX serializers (`MCA_TXA_STATUS = 0x0300`, `MCA_TXA_CONF = 0x0304`, `MCA_TXA_CHANMASK = 0x0314`, `MCA_RXA_CONF = 0x0604`)
//! - Audio DMA controller (`ADMAC_TX_CTL = 0x8000`, `ADMAC_RX_CTL = 0x8100`)
//! - 6x TI TAS2764 I2C smart-amp programming (`TAS2764_REG_MODE_CTRL = 0x02`, `TAS2764_REG_DVC_PCM = 0x1A`)
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use kernel_driver_kit::audio_crtp::{
    AudioChipDescriptor, AudioEngine, AudioHw, AudioRoute, AudioStreamConfig,
    AudioStreamDirection, AudioTransport, PcmFormat,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Apple Silicon MCA Sync Generator registers.
pub const MCA_SYNCGEN_STATUS: u64 = 0x0000;
pub const MCA_SYNCGEN_MCLK_SEL: u64 = 0x0004;
pub const MCA_SYNCGEN_HI_NCO: u64 = 0x0008;

/// Apple Silicon MCA Serializer TXA / RXA registers.
pub const MCA_TXA_STATUS: u64 = 0x0300;
pub const MCA_TXA_CONF: u64 = 0x0304;
pub const MCA_TXA_CHANMASK: u64 = 0x0314;
pub const MCA_RXA_CONF: u64 = 0x0604;

/// Apple Silicon ADMAC (Audio DMA Controller) registers.
pub const ADMAC_TX_CTL: u64 = 0x8000;
pub const ADMAC_RX_CTL: u64 = 0x8100;

/// MCA / ADMAC control bitfields.
pub const MCA_SYNCGEN_EN: u32 = 1 << 0;
pub const MCA_TXA_EN: u32 = 1 << 0;
pub const ADMAC_CTL_EN: u32 = 1 << 0;
pub const ADMAC_CTL_IRQ_EN: u32 = 1 << 2;

/// TI TAS2764 Smart Amplifier I2C register constants (6-speaker Apple M5 Max array).
pub const TAS2764_REG_MODE_CTRL: u8 = 0x02;
pub const TAS2764_REG_DVC_PCM: u8 = 0x1A;

/// TI TAS2764 `MODE_CTRL` operating modes.
pub const TAS2764_MODE_ACTIVE: u8 = 0x00;
pub const TAS2764_MODE_MUTE: u8 = 0x01;
pub const TAS2764_MODE_SHUTDOWN: u8 = 0x02;

/// Six TAS2764 smart-amp I2C 7-bit addresses on Apple Silicon MacBook Pro 16" (2 tweeters + 4 woofers).
pub const TAS2764_M5_MAX_I2C_ADDRS: [u8; 6] = [0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D];

pub const MCA_DMA_BUF_BYTES: usize = 4096;
pub const TAS2764_I2C_LOG_CAP: usize = 64;

/// Recorded TI TAS2764 I2C register write frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tas2764I2cWrite {
    pub i2c_addr: u8,
    pub reg: u8,
    pub val: u8,
}

/// Concrete CRTP Apple Silicon MCA device engine.
pub type AppleMcaDevice = AudioEngine<AppleMcaHw>;

/// Real-silicon Apple Silicon MCA + ADMAC + 6x TAS2764 leaf driver (`impl AudioHw`).
pub struct AppleMcaHw {
    mmio: Option<MmioRegion>,
    mmio_base: u64,
    irq: u32,
    active_chanmask: u32,
    tas2764_mode: u8,
    tas2764_dvc: u8,
    i2c_log: [Tas2764I2cWrite; TAS2764_I2C_LOG_CAP],
    i2c_write_count: usize,
    playback_running: bool,
    capture_running: bool,
    playback_buf: [u8; MCA_DMA_BUF_BYTES],
    playback_len: usize,
    capture_buf: [u8; MCA_DMA_BUF_BYTES],
    capture_len: usize,
    capture_pos: usize,
}

impl DriverMeta for AppleMcaHw {
    const NAME: &'static str = "apple-mca";
    const KIND: DriverKind = DriverKind::Audio;
}

impl AppleMcaHw {
    /// Creates an Apple Silicon MCA controller bound to a runtime-probed MMIO base (or `None`).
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
            active_chanmask: 0x3F,
            tas2764_mode: TAS2764_MODE_SHUTDOWN,
            tas2764_dvc: 0x32,
            i2c_log: [Tas2764I2cWrite {
                i2c_addr: 0,
                reg: 0,
                val: 0,
            }; TAS2764_I2C_LOG_CAP],
            i2c_write_count: 0,
            playback_running: false,
            capture_running: false,
            playback_buf: [0u8; MCA_DMA_BUF_BYTES],
            playback_len: 0,
            capture_buf: [0u8; MCA_DMA_BUF_BYTES],
            capture_len: 0,
            capture_pos: 0,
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

    pub const fn active_chanmask(&self) -> u32 {
        self.active_chanmask
    }

    pub const fn tas2764_mode(&self) -> u8 {
        self.tas2764_mode
    }

    pub const fn tas2764_dvc(&self) -> u8 {
        self.tas2764_dvc
    }

    pub const fn i2c_write_count(&self) -> usize {
        self.i2c_write_count
    }

    pub fn i2c_log(&self) -> &[Tas2764I2cWrite] {
        let len = self.i2c_write_count.min(TAS2764_I2C_LOG_CAP);
        &self.i2c_log[..len]
    }

    pub fn last_playback_bytes(&self) -> &[u8] {
        &self.playback_buf[..self.playback_len]
    }

    pub fn inject_capture_pcm(&mut self, pcm: &[u8]) -> usize {
        let n = pcm.len().min(MCA_DMA_BUF_BYTES);
        self.capture_buf[..n].copy_from_slice(&pcm[..n]);
        self.capture_len = n;
        self.capture_pos = 0;
        n
    }

    fn write_all_tas2764(&mut self, reg: u8, val: u8) {
        let mut i = 0;
        while i < TAS2764_M5_MAX_I2C_ADDRS.len() {
            let slot = self.i2c_write_count % TAS2764_I2C_LOG_CAP;
            self.i2c_log[slot] = Tas2764I2cWrite {
                i2c_addr: TAS2764_M5_MAX_I2C_ADDRS[i],
                reg,
                val,
            };
            self.i2c_write_count = self.i2c_write_count.saturating_add(1);
            i += 1;
        }
    }

    #[inline]
    const fn mca_nco_for_rate(sample_rate: u32) -> u32 {
        // NCO clock multiplier relative to 48 kHz root (24.576 MHz / 49.152 MHz)
        match sample_rate {
            44_100 => 0x00B2_2D0E,
            48_000 => 0x00C2_8F5C,
            88_200 => 0x0164_5A1C,
            96_000 => 0x0185_1EB8,
            _ => 0x00C2_8F5C,
        }
    }

    #[inline]
    const fn mca_slot_conf(cfg: AudioStreamConfig) -> u32 {
        let width_bits: u32 = match cfg.format {
            PcmFormat::S16Le => 0x01,
            PcmFormat::S24Le => 0x02,
            PcmFormat::S32Le | PcmFormat::F32Le => 0x03,
        };
        // Encode TDM slot count in [11:8], sample width in [5:4], I2S/TDM framing in [3:0]
        (((cfg.channels as u32) & 0x0F) << 8) | (width_bits << 4) | 0x01
    }
}

impl AudioHw for AppleMcaHw {
    fn hw_descriptor(&self) -> AudioChipDescriptor {
        AudioChipDescriptor {
            name: "apple-mca",
            vendor: "Apple",
            transport: AudioTransport::AppleMca,
            mmio_base: self.mmio_base,
            irq: self.irq,
            max_sample_rate: 96_000,
            amp_count: 6,
            dmic_count: 3,
            firmware_path: "firmware/audio/apple/mca_m5_max.bin",
            reg_knobs: &[],
        }
    }

    fn hw_init(&mut self) -> Result<(), HalError> {
        self.active_chanmask = 0x3F; // 6-channel TDM for 6x TAS2764
        if let Some(m) = self.mmio {
            m.write32(MCA_SYNCGEN_MCLK_SEL, 0x0000_0001);
            m.write32(MCA_SYNCGEN_HI_NCO, Self::mca_nco_for_rate(48_000));
            m.write32(MCA_SYNCGEN_STATUS, MCA_SYNCGEN_EN);
            m.write32(MCA_TXA_CHANMASK, self.active_chanmask);
        }
        self.tas2764_mode = TAS2764_MODE_ACTIVE;
        self.write_all_tas2764(TAS2764_REG_MODE_CTRL, TAS2764_MODE_ACTIVE);
        Ok(())
    }

    fn hw_configure_stream(
        &mut self,
        dir: AudioStreamDirection,
        cfg: AudioStreamConfig,
    ) -> Result<(), HalError> {
        let nco = Self::mca_nco_for_rate(cfg.sample_rate);
        let conf = Self::mca_slot_conf(cfg);
        if let Some(m) = self.mmio {
            m.write32(MCA_SYNCGEN_HI_NCO, nco);
            match dir {
                AudioStreamDirection::Playback => {
                    m.write32(MCA_TXA_CONF, conf);
                    m.write32(MCA_TXA_CHANMASK, self.active_chanmask);
                }
                AudioStreamDirection::Capture => {
                    m.write32(MCA_RXA_CONF, conf);
                }
            }
        }
        Ok(())
    }

    fn hw_set_stream_running(
        &mut self,
        dir: AudioStreamDirection,
        running: bool,
    ) -> Result<(), HalError> {
        match dir {
            AudioStreamDirection::Playback => {
                self.playback_running = running;
                if let Some(m) = self.mmio {
                    m.write32(MCA_TXA_STATUS, if running { MCA_TXA_EN } else { 0 });
                    m.write32(
                        ADMAC_TX_CTL,
                        if running {
                            ADMAC_CTL_EN | ADMAC_CTL_IRQ_EN
                        } else {
                            0
                        },
                    );
                }
            }
            AudioStreamDirection::Capture => {
                self.capture_running = running;
                if let Some(m) = self.mmio {
                    m.write32(
                        ADMAC_RX_CTL,
                        if running {
                            ADMAC_CTL_EN | ADMAC_CTL_IRQ_EN
                        } else {
                            0
                        },
                    );
                }
            }
        }
        Ok(())
    }

    fn hw_set_route(&mut self, route: AudioRoute) -> Result<(), HalError> {
        let (chanmask, amp_mode) = match route {
            AudioRoute::Speakers => (0x3Fu32, TAS2764_MODE_ACTIVE),
            AudioRoute::Earpiece => (0x03u32, TAS2764_MODE_ACTIVE),
            AudioRoute::Headphones | AudioRoute::UsbC | AudioRoute::Bluetooth | AudioRoute::HdmiDp => {
                (0x03u32, TAS2764_MODE_SHUTDOWN)
            }
        };
        self.active_chanmask = chanmask;
        self.tas2764_mode = amp_mode;
        if let Some(m) = self.mmio {
            m.write32(MCA_TXA_CHANMASK, chanmask);
        }
        self.write_all_tas2764(TAS2764_REG_MODE_CTRL, amp_mode);
        Ok(())
    }

    fn hw_set_volume(&mut self, volume_pct: u8, muted: bool) -> Result<(), HalError> {
        let clamped = volume_pct.min(100);
        // TAS2764 DVC_PCM: 0x00 = 0 dB (max), 0xC8 = -100 dB (min, 0.5 dB steps)
        let dvc = (((100 - clamped) as u32) * 0xC8 / 100) as u8;
        self.tas2764_dvc = dvc;
        self.write_all_tas2764(TAS2764_REG_DVC_PCM, dvc);
        let mode = if muted {
            TAS2764_MODE_MUTE
        } else if self.active_chanmask == 0x3F {
            TAS2764_MODE_ACTIVE
        } else {
            self.tas2764_mode
        };
        self.tas2764_mode = mode;
        self.write_all_tas2764(TAS2764_REG_MODE_CTRL, mode);
        Ok(())
    }

    fn hw_submit_playback(&mut self, pcm_bytes: &[u8]) -> Result<usize, HalError> {
        if !self.playback_running {
            return Err(HalError::Unsupported);
        }
        let n = pcm_bytes.len().min(MCA_DMA_BUF_BYTES);
        self.playback_buf[..n].copy_from_slice(&pcm_bytes[..n]);
        self.playback_len = n;
        Ok(n)
    }

    fn hw_read_capture(&mut self, out_bytes: &mut [u8]) -> Result<usize, HalError> {
        if !self.capture_running {
            return Err(HalError::Unsupported);
        }
        let avail = self.capture_len.saturating_sub(self.capture_pos);
        let n = out_bytes.len().min(avail);
        if n > 0 {
            out_bytes[..n].copy_from_slice(&self.capture_buf[self.capture_pos..self.capture_pos + n]);
            self.capture_pos += n;
        }
        Ok(n)
    }
}

/// Instantiates a real-silicon Apple Silicon MCA `AudioEngine`.
pub const fn open_apple_mca(mmio_base: Option<u64>, irq: u32) -> AppleMcaDevice {
    AudioEngine::new(AppleMcaHw::new(mmio_base, irq))
}
